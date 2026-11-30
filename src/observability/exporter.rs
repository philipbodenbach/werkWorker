//! `ww observe serve`: a read-only, loopback-only, authenticated exporter.
//!
//! It never owns a session store. Each collection opens every configured store
//! read-only, folds the stored events into content-free totals and caches the
//! result for two seconds; one collector runs at a time. A small hand-rolled
//! GET-only HTTP/1.1 server (bounded request size, time and connections, in the
//! style of the browser panel) serves two routes:
//!
//! * `GET /metrics`: Prometheus text exposition 0.0.4.
//! * `GET /werkworker/v1/observability`: protocol envelope with the snapshot.
//!
//! Both require the API key (`Authorization: Bearer` or `X-API-Key`).
use super::{Snapshot, Telemetry, prometheus};
use crate::core::{Result, WorkerError};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::Semaphore,
};

pub const DEFAULT_LISTEN: &str = "127.0.0.1:9464";
pub const METRICS_PATH: &str = "/metrics";
pub const SNAPSHOT_PATH: &str = "/werkworker/v1/observability";
const CACHE_TTL: Duration = Duration::from_secs(2);
const COLLECT_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_REQUEST_BYTES: usize = 16 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONNECTIONS: usize = 16;

/// Parse `--listen`. Only loopback addresses (or `localhost`) are accepted: the
/// exporter publishes operational statistics and must not leave the machine.
pub fn parse_listen(text: &str) -> Result<SocketAddr> {
    let refuse = || {
        WorkerError::new(
            "observe_listen",
            format!(
                "Refusing to listen on {text:?}: the exporter only binds loopback addresses \
                 (for example 127.0.0.1:9464 or [::1]:9464). It serves operational statistics \
                 behind a single shared key over plain HTTP, so it is never exposed to the network"
            ),
        )
    };
    let address = match text.strip_prefix("localhost:") {
        Some(port) => SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port.parse().map_err(|_| refuse())?,
        ),
        None => text.parse::<SocketAddr>().map_err(|_| refuse())?,
    };
    if address.ip().is_loopback() {
        Ok(address)
    } else {
        Err(refuse())
    }
}

/// One finished collection.
pub struct Sample {
    pub snapshot: Snapshot,
    pub store_sessions: u64,
    collected: Instant,
}

pub struct Exporter {
    stores: Vec<PathBuf>,
    key_digest: [u8; 32],
    started: Instant,
    ttl: Duration,
    cache: Mutex<Option<Arc<Sample>>>,
    gate: Arc<tokio::sync::Mutex<()>>,
    read_errors: Arc<AtomicU64>,
    scrape_errors: AtomicU64,
    collections: AtomicU64,
    sequence: AtomicU64,
    instance: String,
}

/// A parsed request, reduced to what the router needs.
pub struct Request {
    pub method: String,
    pub path: String,
    pub authorization: Option<String>,
    pub api_key: Option<String>,
}

pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

fn digest(text: &str) -> [u8; 32] {
    Sha256::digest(text.as_bytes()).into()
}
fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl Exporter {
    pub fn new(stores: Vec<PathBuf>, key: &str) -> Arc<Self> {
        Self::with_ttl(stores, key, CACHE_TTL)
    }
    pub fn with_ttl(stores: Vec<PathBuf>, key: &str, ttl: Duration) -> Arc<Self> {
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        Arc::new(Self {
            stores,
            key_digest: digest(key),
            started: Instant::now(),
            ttl,
            cache: Mutex::new(None),
            gate: Arc::new(tokio::sync::Mutex::new(())),
            read_errors: Arc::new(AtomicU64::new(0)),
            scrape_errors: AtomicU64::new(0),
            collections: AtomicU64::new(0),
            sequence: AtomicU64::new(0),
            instance: nonce[..16].to_owned(),
        })
    }

    /// Number of store collections performed so far (cache hits do not count).
    pub fn collections(&self) -> u64 {
        self.collections.load(Ordering::Relaxed)
    }

    fn cached(&self) -> Option<Arc<Sample>> {
        self.cache.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
    fn fresh(&self) -> Option<Arc<Sample>> {
        self.cached().filter(|s| s.collected.elapsed() < self.ttl)
    }

    /// The cached sample, collecting a new one when it is older than the TTL.
    /// Concurrent callers share one collection; the gate is held by the blocking
    /// job itself, so a hung store read never spawns a second collector.
    pub async fn sample(&self) -> Option<Arc<Sample>> {
        if let Some(sample) = self.fresh() {
            return Some(sample);
        }
        let attempt = async {
            let gate = self.gate.clone().lock_owned().await;
            // Another scrape may have refreshed the cache while we waited.
            if let Some(sample) = self.fresh() {
                return Some(sample);
            }
            let stores = self.stores.clone();
            let errors = self.read_errors.clone();
            // The job carries the gate and hands it back, so the cache is filled
            // before the next waiter can start a second collection.
            let (collected, gate) = tokio::task::spawn_blocking(move || {
                let sample = collect(&stores, &errors);
                (sample, gate)
            })
            .await
            .ok()?;
            self.collections.fetch_add(1, Ordering::Relaxed);
            let sample = Arc::new(collected);
            *self.cache.lock().unwrap_or_else(|e| e.into_inner()) = Some(sample.clone());
            drop(gate);
            Some(sample)
        };
        match tokio::time::timeout(COLLECT_TIMEOUT, attempt).await {
            Ok(Some(sample)) => Some(sample),
            _ => {
                self.scrape_errors.fetch_add(1, Ordering::Relaxed);
                // A stale sample is better than none; its age says so.
                self.cached()
            }
        }
    }

    fn request_id(&self) -> String {
        let n = self.sequence.fetch_add(1, Ordering::Relaxed) + 1;
        format!("req_ww_{}_{n}", self.instance)
    }

    fn authorized(&self, request: &Request) -> bool {
        let bearer = request.authorization.as_deref().and_then(|value| {
            let (scheme, token) = value.split_once(' ')?;
            scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
        });
        [bearer, request.api_key.as_deref().map(str::trim)]
            .into_iter()
            .flatten()
            .any(|candidate| constant_time_eq(&digest(candidate), &self.key_digest))
    }

    fn respond(
        &self,
        status: u16,
        content_type: &'static str,
        id: &str,
        body: Vec<u8>,
    ) -> Response {
        Response {
            status,
            content_type,
            headers: vec![
                ("Cache-Control", "no-store".into()),
                ("X-Content-Type-Options", "nosniff".into()),
                ("X-Request-Id", id.into()),
            ],
            body,
        }
    }
    fn error(&self, status: u16, id: &str, code: &str, message: &str) -> Response {
        let body = json!({"error": {"code": code, "message": message}, "request_id": id});
        self.respond(
            status,
            "application/json; charset=utf-8",
            id,
            body.to_string().into_bytes(),
        )
    }

    pub async fn handle(&self, request: &Request) -> Response {
        let id = self.request_id();
        if request.method != "GET" {
            let mut response = self.error(405, &id, "method_not_allowed", "Only GET is supported");
            response.headers.push(("Allow", "GET".into()));
            return response;
        }
        if !self.authorized(request) {
            let mut response = self.error(
                401,
                &id,
                "unauthorized",
                "Send the exporter key as a Bearer token or X-API-Key header",
            );
            response
                .headers
                .push(("WWW-Authenticate", "Bearer realm=\"werkworker\"".into()));
            return response;
        }
        match request.path.as_str() {
            METRICS_PATH => {
                let sample = self.sample().await;
                let empty;
                let (snapshot, sessions, age) = match &sample {
                    Some(sample) => (
                        &sample.snapshot,
                        sample.store_sessions,
                        Some(sample.collected.elapsed().as_secs_f64()),
                    ),
                    None => {
                        empty = super::aggregate(&[]);
                        (&empty, 0, None)
                    }
                };
                let text = prometheus::render(&prometheus::Exposition {
                    snapshot,
                    uptime_seconds: self.started.elapsed().as_secs_f64(),
                    store_sessions: sessions,
                    store_read_errors: self.read_errors.load(Ordering::Relaxed),
                    scrape_errors: self.scrape_errors.load(Ordering::Relaxed),
                    sample_age_seconds: age,
                });
                self.respond(200, prometheus::CONTENT_TYPE, &id, text.into_bytes())
            }
            SNAPSHOT_PATH => {
                let sample = self.sample().await;
                let mut data = match &sample {
                    Some(sample) => serde_json::to_value(&sample.snapshot).unwrap_or(Value::Null),
                    None => serde_json::to_value(super::aggregate(&[])).unwrap_or(Value::Null),
                };
                data["exporter"] = json!({
                    "uptime_seconds": self.started.elapsed().as_secs_f64(),
                    "stores_configured": self.stores.len(),
                    "store_sessions": sample.as_ref().map(|s| s.store_sessions),
                    "store_read_errors_total": self.read_errors.load(Ordering::Relaxed),
                    "scrape_errors_total": self.scrape_errors.load(Ordering::Relaxed),
                    "store_sample_age_seconds": sample.as_ref().map(|s| s.collected.elapsed().as_secs_f64()),
                });
                let envelope = json!({
                    "protocol": {"major": 1, "minor": 0},
                    "request_id": id,
                    "data": data,
                });
                let mut response = self.respond(
                    200,
                    "application/json; charset=utf-8",
                    &id,
                    envelope.to_string().into_bytes(),
                );
                response
                    .headers
                    .push(("X-Werkworker-Protocol-Version", "1.0".into()));
                response
            }
            _ => self.error(404, &id, "not_found", "Unknown path"),
        }
    }
}

/// Fold every configured store, read-only. Missing stores are skipped (a fresh
/// machine has none yet); unreadable stores and rows count as read errors.
fn collect(stores: &[PathBuf], read_errors: &AtomicU64) -> Sample {
    let telemetry = Telemetry::new();
    let mut sessions = 0u64;
    for path in stores {
        if !path.exists() {
            continue;
        }
        match crate::sessions::visit_sessions_readonly(path, |session| {
            for event in &session.events {
                telemetry.record(event);
            }
            telemetry.finish_session(&session.id);
        }) {
            Ok(stats) => {
                sessions += stats.sessions;
                read_errors.fetch_add(stats.unreadable, Ordering::Relaxed);
            }
            Err(_) => {
                read_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    let mut snapshot = telemetry.snapshot();
    // Live gauge of this process, if it observed one.
    if let Some(pending) = super::global().snapshot().totals.cleanup_pending {
        snapshot.totals.cleanup_pending = Some(pending);
    }
    Sample {
        snapshot,
        store_sessions: sessions,
        collected: Instant::now(),
    }
}

// ------------------------------------------------------------------ server

/// Parse the request head; `None` for anything malformed.
pub fn parse_request(head: &str) -> Option<Request> {
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_owned();
    let target = first.next()?;
    let version = first.next()?;
    if first.next().is_some() || !version.starts_with("HTTP/1.") || !target.starts_with('/') {
        return None;
    }
    let mut request = Request {
        method,
        path: target.split(['?', '#']).next()?.to_owned(),
        authorization: None,
        api_key: None,
    };
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            match name.trim().to_ascii_lowercase().as_str() {
                "authorization" => request.authorization = Some(value.trim().to_owned()),
                "x-api-key" => request.api_key = Some(value.trim().to_owned()),
                _ => {}
            }
        }
    }
    Some(request)
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Response",
    }
}

async fn write_response(
    socket: &mut tokio::net::TcpStream,
    response: &Response,
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        response.status,
        reason(response.status),
        response.content_type,
        response.body.len()
    );
    for (name, value) in &response.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    socket.write_all(head.as_bytes()).await?;
    socket.write_all(&response.body).await?;
    socket.shutdown().await
}

fn plain(exporter: &Exporter, status: u16, code: &str, message: &str) -> Response {
    exporter.error(status, &exporter.request_id(), code, message)
}

async fn serve_connection(exporter: Arc<Exporter>, mut socket: tokio::net::TcpStream) {
    let _ = tokio::time::timeout(REQUEST_TIMEOUT, async {
        let mut bytes = Vec::new();
        let mut buffer = [0u8; 2048];
        let end = loop {
            if let Some(position) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                break position;
            }
            if bytes.len() >= MAX_REQUEST_BYTES {
                let response = plain(&exporter, 431, "too_large", "Request headers too large");
                // Drain so Windows does not reset the connection before the reply.
                let _ = write_response(&mut socket, &response).await;
                return;
            }
            match socket.read(&mut buffer).await {
                Ok(0) | Err(_) => return,
                Ok(n) => bytes.extend_from_slice(&buffer[..n]),
            }
        };
        let head = String::from_utf8_lossy(&bytes[..end]).into_owned();
        let response = match parse_request(&head) {
            Some(request) => exporter.handle(&request).await,
            None => plain(&exporter, 400, "bad_request", "Malformed request"),
        };
        let _ = write_response(&mut socket, &response).await;
    })
    .await;
}

/// Accept connections until `shutdown` completes. At most 16 connections are
/// served at once; further ones receive 503 immediately.
pub async fn serve(
    exporter: Arc<Exporter>,
    listener: TcpListener,
    shutdown: impl std::future::Future<Output = ()>,
) {
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut connections = tokio::task::JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            accepted = listener.accept() => {
                let Ok((mut socket, peer)) = accepted else { continue };
                // Defence in depth: the listener is loopback, so is every peer.
                if !peer.ip().is_loopback() {
                    continue;
                }
                let exporter = exporter.clone();
                match permits.clone().try_acquire_owned() {
                    Ok(permit) => {
                        connections.spawn(async move {
                            serve_connection(exporter, socket).await;
                            drop(permit);
                        });
                    }
                    Err(_) => {
                        connections.spawn(async move {
                            let response = plain(&exporter, 503, "busy", "Too many connections");
                            let _ = write_response(&mut socket, &response).await;
                        });
                    }
                }
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
    connections.abort_all();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observability::tests::stored_session;
    use crate::sessions::{SessionStore, SqliteStore};

    const KEY: &str = "test-exporter-key-0123456789";

    fn request(path: &str, key: Option<&str>) -> Request {
        Request {
            method: "GET".into(),
            path: path.into(),
            authorization: key.map(|k| format!("Bearer {k}")),
            api_key: None,
        }
    }
    fn text(response: &Response) -> String {
        String::from_utf8(response.body.clone()).unwrap()
    }
    fn header<'a>(response: &'a Response, name: &str) -> Option<&'a str> {
        response
            .headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    async fn store_with_secrets(dir: &std::path::Path) -> (PathBuf, SqliteStore) {
        let path = dir.join("sessions.sqlite");
        let store = SqliteStore::open(&path).await.unwrap();
        let mut data = stored_session("s1");
        // Content that must never reach any output.
        data.metadata = json!({"note": "SECRET-METADATA"});
        store.save(&data, None).await.unwrap();
        (path, store)
    }

    #[test]
    fn listen_is_loopback_only() {
        for good in [
            "127.0.0.1:9464",
            "[::1]:9464",
            "localhost:9464",
            "127.0.0.1:0",
        ] {
            assert!(parse_listen(good).unwrap().ip().is_loopback(), "{good}");
        }
        for bad in [
            "0.0.0.0:9464",
            "[::]:9464",
            "192.168.1.5:9464",
            "example.com:9464",
            "9464",
            "",
        ] {
            let error = parse_listen(bad).unwrap_err();
            assert_eq!(error.code, "observe_listen", "{bad}");
            assert!(error.message.contains("loopback"));
        }
    }

    #[tokio::test]
    async fn both_routes_require_the_key_and_accept_either_header() {
        let exporter = Exporter::new(vec![], KEY);
        for path in [METRICS_PATH, SNAPSHOT_PATH] {
            let denied = exporter.handle(&request(path, None)).await;
            assert_eq!(denied.status, 401, "{path}");
            assert_eq!(
                header(&denied, "WWW-Authenticate"),
                Some("Bearer realm=\"werkworker\"")
            );
            assert_eq!(
                exporter
                    .handle(&request(path, Some("wrong-key-0123456789")))
                    .await
                    .status,
                401
            );
            assert_eq!(exporter.handle(&request(path, Some(KEY))).await.status, 200);
            let mut by_header = request(path, None);
            by_header.api_key = Some(KEY.into());
            assert_eq!(exporter.handle(&by_header).await.status, 200);
            let mut lower = request(path, None);
            lower.authorization = Some(format!("bearer {KEY}"));
            assert_eq!(exporter.handle(&lower).await.status, 200);
        }
        // Unauthenticated callers cannot distinguish routes.
        assert_eq!(exporter.handle(&request("/nope", None)).await.status, 401);
        assert_eq!(
            exporter.handle(&request("/nope", Some(KEY))).await.status,
            404
        );
        let mut post = request(METRICS_PATH, Some(KEY));
        post.method = "POST".into();
        let response = exporter.handle(&post).await;
        assert_eq!(response.status, 405);
        assert_eq!(header(&response, "Allow"), Some("GET"));
    }

    #[tokio::test]
    async fn metrics_and_envelope_headers_and_shape() {
        let exporter = Exporter::new(vec![], KEY);
        let metrics = exporter.handle(&request(METRICS_PATH, Some(KEY))).await;
        assert_eq!(
            metrics.content_type,
            "text/plain; version=0.0.4; charset=utf-8"
        );
        assert_eq!(header(&metrics, "Cache-Control"), Some("no-store"));
        let body = text(&metrics);
        assert!(body.contains("werkworker_uptime_seconds"));
        assert!(body.contains("werkworker_runs_active 0\n"));
        assert!(!body.contains("# EOF"));

        let json = exporter.handle(&request(SNAPSHOT_PATH, Some(KEY))).await;
        assert_eq!(header(&json, "X-Werkworker-Protocol-Version"), Some("1.0"));
        assert_eq!(header(&json, "Cache-Control"), Some("no-store"));
        assert_eq!(header(&json, "X-Content-Type-Options"), Some("nosniff"));
        let envelope: Value = serde_json::from_slice(&json.body).unwrap();
        assert_eq!(envelope["protocol"], json!({"major": 1, "minor": 0}));
        assert_eq!(
            header(&json, "X-Request-Id"),
            envelope["request_id"].as_str()
        );
        let id = envelope["request_id"].as_str().unwrap();
        let (prefix, rest) = id.split_at(7);
        assert_eq!(prefix, "req_ww_");
        let (instance, n) = rest.split_once('_').unwrap();
        assert_eq!(instance.len(), 16);
        assert!(instance.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(n.parse::<u64>().is_ok());
        assert_eq!(envelope["data"]["schema_version"], 1);
        assert!(envelope["data"]["totals"].is_object());
    }

    #[tokio::test]
    async fn outputs_are_content_free_and_ids_stay_out_of_labels() {
        let dir = tempfile::tempdir().unwrap();
        let (path, store) = store_with_secrets(dir.path()).await;
        let exporter = Exporter::new(vec![path], KEY);
        let metrics = text(&exporter.handle(&request(METRICS_PATH, Some(KEY))).await);
        let json = text(&exporter.handle(&request(SNAPSHOT_PATH, Some(KEY))).await);
        for secret in [
            "SECRET",
            "C:\\\\secret",
            "C:\\secret",
            "victim",
            "workspace",
            "sbx",
            "SECRET-ARGV",
            "SECRET-PROMPT-TEXT",
            "SECRET-STDOUT",
            "SECRET-GOAL",
            "home",
            "sessions.sqlite",
        ] {
            assert!(!metrics.contains(secret), "{secret} in metrics");
            assert!(!json.contains(secret), "{secret} in json");
        }
        // Correlation ids belong to the JSON only.
        assert!(json.contains("req_abc123"));
        assert!(json.contains("\"s1\""));
        for id in ["req_abc123", "s1", "run_a", "child1"] {
            assert!(!metrics.contains(id), "{id} leaked into metrics");
        }
        assert!(metrics.contains("werkworker_store_sessions 1\n"));
        store.close().await.unwrap();
    }

    #[tokio::test]
    async fn collection_is_cached_and_runs_once_for_concurrent_scrapes() {
        let dir = tempfile::tempdir().unwrap();
        let (path, store) = store_with_secrets(dir.path()).await;
        let exporter = Exporter::new(vec![path], KEY);
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let exporter = exporter.clone();
            tasks.push(tokio::spawn(async move {
                exporter
                    .handle(&request(METRICS_PATH, Some(KEY)))
                    .await
                    .status
            }));
        }
        for task in tasks {
            assert_eq!(task.await.unwrap(), 200);
        }
        assert_eq!(exporter.collections(), 1);
        exporter.handle(&request(SNAPSHOT_PATH, Some(KEY))).await;
        assert_eq!(exporter.collections(), 1, "cache serves the JSON route too");
        let metrics = text(&exporter.handle(&request(METRICS_PATH, Some(KEY))).await);
        assert!(metrics.contains("werkworker_store_sample_age_seconds"));
        store.close().await.unwrap();

        // An expired cache collects again.
        let quick = Exporter::with_ttl(vec![], KEY, Duration::from_millis(20));
        quick.sample().await.unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        quick.sample().await.unwrap();
        assert_eq!(quick.collections(), 2);
    }

    #[tokio::test]
    async fn serves_while_a_host_owns_the_store_and_counts_bad_rows() {
        let dir = tempfile::tempdir().unwrap();
        let (path, store) = store_with_secrets(dir.path()).await;
        {
            let raw = rusqlite::Connection::open(&path).unwrap();
            raw.busy_timeout(Duration::from_secs(2)).unwrap();
            raw.execute(
                "INSERT INTO sessions (id,revision,data) VALUES ('bad',0,'nope')",
                [],
            )
            .unwrap();
        }
        let missing = dir.path().join("absent.sqlite");
        let exporter = Exporter::new(vec![path, missing.clone()], KEY);
        let metrics = text(&exporter.handle(&request(METRICS_PATH, Some(KEY))).await);
        assert!(
            metrics.contains("werkworker_store_sessions 1\n"),
            "{metrics}"
        );
        assert!(
            metrics.contains("werkworker_store_read_errors_total 1\n"),
            "{metrics}"
        );
        assert!(metrics.contains("werkworker_runs_total{status=\"completed\"} 1\n"));
        assert!(!missing.exists(), "a missing store is never created");
        store.close().await.unwrap();
    }

    #[tokio::test]
    async fn real_socket_round_trip_and_limits() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let exporter = Exporter::new(vec![], KEY);
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve(exporter, listener, async {
            let _ = stopped.await;
        }));
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let base = format!("http://{address}");
        let denied = client.get(format!("{base}/metrics")).send().await.unwrap();
        assert_eq!(denied.status(), 401);
        let ok = client
            .get(format!("{base}/metrics"))
            .header("X-API-Key", KEY)
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), 200);
        assert_eq!(
            ok.headers()["content-type"],
            "text/plain; version=0.0.4; charset=utf-8"
        );
        assert!(
            ok.text()
                .await
                .unwrap()
                .contains("werkworker_uptime_seconds")
        );
        let post = client.post(format!("{base}/metrics")).send().await.unwrap();
        assert_eq!(post.status(), 405);
        // Oversized headers are refused, not buffered without bound.
        let big = client
            .get(format!("{base}/metrics"))
            .header("X-Padding", "x".repeat(MAX_REQUEST_BYTES))
            .send()
            .await;
        if let Ok(response) = big {
            assert_eq!(response.status(), 431);
        }
        assert_eq!(
            client
                .get(format!("{base}/metrics"))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        let _ = stop.send(());
        server.await.unwrap();
    }

    #[test]
    fn request_parsing_is_strict() {
        let ok = parse_request(
            "GET /metrics?x=1 HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer k\r\nX-API-Key: v",
        )
        .unwrap();
        assert_eq!(ok.path, "/metrics");
        assert_eq!(ok.authorization.as_deref(), Some("Bearer k"));
        assert_eq!(ok.api_key.as_deref(), Some("v"));
        for bad in [
            "",
            "GET",
            "GET /a",
            "GET a HTTP/1.1",
            "GET /a FTP/1",
            "GET /a HTTP/1.1 x",
        ] {
            assert!(parse_request(bad).is_none(), "{bad:?}");
        }
    }
}
