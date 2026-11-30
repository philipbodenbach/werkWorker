//! `ww observe`: the opt-in, loopback-only, read-only metrics exporter and its key.
use clap::{Subcommand, ValueEnum};
use std::path::PathBuf;
use werk_worker::{
    Result, WorkerError,
    observability::{
        exporter::{self, DEFAULT_LISTEN, Exporter},
        key::{self, KeyFormat},
    },
};

#[derive(Clone, Subcommand)]
pub enum ObserveCommand {
    /// Serve Prometheus metrics and a JSON snapshot derived read-only from session stores.
    ///
    /// Off unless started. Binds loopback only and requires the exporter key.
    /// Exports counts and states only: never prompts, paths, arguments or output.
    Serve {
        /// Loopback address to listen on.
        #[arg(long, default_value = DEFAULT_LISTEN)]
        listen: String,
        /// Session store to read; repeatable. Defaults to the global --store or the user store.
        #[arg(long = "store")]
        stores: Vec<PathBuf>,
    },
    /// Manage the exporter API key.
    Key {
        #[command(subcommand)]
        action: KeyCommand,
    },
}

#[derive(Clone, Subcommand)]
pub enum KeyCommand {
    /// Create a random 256-bit key and print it once.
    Generate {
        /// Replace an existing key.
        #[arg(long)]
        force: bool,
        #[arg(long, value_enum, default_value_t = Format::Hex)]
        format: Format,
    },
    /// Print where the key file lives.
    ShowPath,
    /// Delete the key file (the exporter cannot start without a key afterwards).
    Remove,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Format {
    Hex,
    Base64url,
}

pub async fn run(action: &ObserveCommand, default_store: Option<PathBuf>) -> Result<()> {
    match action {
        ObserveCommand::Key { action } => key_command(action),
        ObserveCommand::Serve { listen, stores } => {
            let mut stores = stores.clone();
            if stores.is_empty() {
                stores.extend(default_store);
            }
            if stores.is_empty() {
                return Err(WorkerError::new(
                    "invalid_store",
                    "Set --store or configure the user's state directory",
                ));
            }
            serve(listen, stores).await
        }
    }
}

fn key_command(action: &KeyCommand) -> Result<()> {
    let path = key::default_key_path()?;
    match action {
        KeyCommand::Generate { force, format } => {
            let key = key::generate(
                &path,
                *force,
                match format {
                    Format::Hex => KeyFormat::Hex,
                    Format::Base64url => KeyFormat::Base64Url,
                },
            )?;
            println!("Exporter key written to {}", path.display());
            println!("It is shown only now. Copy it for Prometheus as ./werkworker-api-key:");
            println!("{key}");
            Ok(())
        }
        KeyCommand::ShowPath => {
            println!("{}", path.display());
            Ok(())
        }
        KeyCommand::Remove => {
            if key::remove(&path)? {
                println!("Removed {}", path.display());
            } else {
                println!("No exporter key at {}", path.display());
            }
            Ok(())
        }
    }
}

async fn serve(listen: &str, stores: Vec<PathBuf>) -> Result<()> {
    let address = exporter::parse_listen(listen)?;
    let key = key::load(&key::default_key_path()?)?;
    let listener = tokio::net::TcpListener::bind(address).await.map_err(|e| {
        WorkerError::new("observe_listen", format!("Cannot listen on {address}: {e}"))
    })?;
    let bound = listener.local_addr()?;
    for store in &stores {
        println!(
            "Reading {} read-only{}",
            store.display(),
            if store.exists() {
                ""
            } else {
                " (not found yet; it is never created)"
            }
        );
    }
    println!(
        "Serving http://{bound}{} and http://{bound}{} (loopback only, key required). Press Ctrl-C to stop.",
        exporter::METRICS_PATH,
        exporter::SNAPSHOT_PATH
    );
    exporter::serve(Exporter::new(stores, &key), listener, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await;
    Ok(())
}
