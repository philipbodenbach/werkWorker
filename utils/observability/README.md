# werkWorker observability

`ww observe serve` is an opt-in, read-only exporter for the agent and its
sandbox. It runs next to the Prometheus and Grafana you may already use for
werk1112 (`utils/observability/` in that repository) and adds a second job and a
second dashboard. Nothing is exported unless you start it.

## Privacy rules

* **Content-free.** Only counts, durations and states leave the process. Prompts,
  model output, file names, paths, command arguments, process output, URLs and
  secrets are never read into telemetry. Tool names outside the built-in list
  appear as `other`.
* **Opt-in.** The exporter does not run unless you start `ww observe serve`, and
  it needs a key you create yourself.
* **Loopback only.** `--listen` accepts only loopback addresses; anything else is
  refused. Both endpoints require the API key (Bearer or `X-API-Key`).
* **Read-only.** The exporter opens the session stores read-only, never takes the
  store owner lock, and never creates, migrates or writes a store. It works next
  to a running TUI. The key file is the only thing it stores.
* **Bounded labels.** Labels come from small fixed sets (`status`, `route`,
  `tool`, `outcome`, `decision`, `backend`, `result`, `kind`, `category`).
  Session, run and request ids are never labels.

## Setup

1. Create the key once and copy it from the output. It is stored protected
   (SYSTEM, Administrators and your account on Windows) and shown only now:

   ```sh
   ww observe key generate
   ```

   Put the same key, by itself, in a protected `werkworker-api-key` file next to
   `prometheus.yml` (or adjust `credentials_file`). The file is ignored by Git.
   `ww observe key show-path` prints where the key lives; `ww observe key remove`
   deletes it. Setting `WERKWORKER_OBSERVE_API_KEY` overrides the key file.
2. Start the exporter and leave it running:

   ```sh
   ww observe serve                       # 127.0.0.1:9464, default session store
   ww observe serve --store D:\sessions\a.sqlite --store D:\sessions\b.sqlite
   ```
3. Add the `werkworker` job from `prometheus.yml` to your Prometheus
   configuration, next to the `werk` job. One Prometheus scrapes both.
4. Import `grafana-dashboard.json` in Grafana (uid `werkworker-observability`,
   "werkWorker · Agent & Sandbox") and select your Prometheus data source. The
   werk1112 dashboard keeps working side by side.

## Data contract

* `GET /metrics`: Prometheus text exposition 0.0.4, `Cache-Control: no-store`.
* `GET /werkworker/v1/observability`: `{"protocol":{"major":1,"minor":0},
  "request_id":"req_ww_<16 hex>_<n>","data":{"schema_version":1,...}}` with
  `X-Werkworker-Protocol-Version: 1.0`. The JSON also lists active and recent
  runs with the werk1112 `request_id`s of their model requests, so an agent run
  can be laid next to the matching inference requests in `werk top` and the
  werk1112 logs.

| Metric | Type | Labels |
| --- | --- | --- |
| `werkworker_runs_total` | counter | `status` |
| `werkworker_runs_active` | gauge | |
| `werkworker_model_requests_total` | counter | `route` (`local`, `remote`, `unknown`) |
| `werkworker_input_tokens_total`, `werkworker_output_tokens_total` | counter | `route` |
| `werkworker_tool_invocations_total` | counter | `tool`, `outcome` |
| `werkworker_approvals_total` | counter | `decision` |
| `werkworker_approval_wait_seconds_total` | counter | |
| `werkworker_process_runs_total` | counter | `backend`, `result` |
| `werkworker_process_duration_seconds_total` | counter | `backend` |
| `werkworker_sandbox_denials_total` | counter | `backend`, `kind` (`process`, `memory`, `cpu`, `output`) |
| `werkworker_sandbox_errors_total` | counter | `backend`, `category` |
| `werkworker_process_last_success_timestamp_seconds` | gauge | `backend` (last run with exit class zero and confirmed cleanup) |
| `werkworker_process_last_run_timestamp_seconds` | gauge | `backend` |
| `werkworker_cleanup_unconfirmed_total` | counter | |
| `werkworker_cleanup_pending` | gauge | live process only |
| `werkworker_subagents_active`, `werkworker_subagents_total` | gauge, counter | |
| `werkworker_store_sessions` | gauge | |
| `werkworker_store_read_errors_total` | counter | |
| `werkworker_store_sample_age_seconds` | gauge | |
| `werkworker_exporter_scrape_errors_total` | counter | |
| `werkworker_uptime_seconds` | gauge | |

Unknown or non-finite values are
omitted, never `NaN` or an invented zero. The share of frontier use is
`rate(werkworker_model_requests_total{route="remote"})` over the total rate.

Counters are derived from the stored sessions on each collection, so they are
exact for finished and running work alike and survive exporter restarts. Deleting
or pruning sessions lowers them; Prometheus treats that as a counter reset, so
always use `rate()` or `increase()`. A read-only reader may create the store's
`-wal` and `-shm` sidecars; they are covered by the store cleanup (AP6), and the
database file itself is never modified. The exporter re-reads the stores at
most every 2 seconds, one collector at a time; scrapes in between share the
cached sample, and `werkworker_store_sample_age_seconds` shows its age. A store
that does not exist yet is skipped without being created.

## Development

```sh
cargo test-observability
python -I utils/observability/validate.py
cargo build --locked --bin ww
python -I utils/observability/smoke.py
```

`smoke.py` starts an isolated exporter on a free loopback port with an empty
temporary store and a fixture key, checks 401 without the key, both endpoints
and the loopback-only refusal, and stops only its own child process. No model is
needed.
