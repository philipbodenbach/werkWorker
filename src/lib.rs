//! werkWorker: explicit, durable, policy-controlled agent execution.
pub mod agents;
pub mod api;
pub mod attachments;
mod browser;
mod browser_control;
pub mod browser_policy;
mod browser_progress;
mod browser_view;
mod browser_workspace;
mod completion;
pub mod context;
pub mod core;
pub mod data_lifecycle;
mod discovery;
pub mod error_guide;
mod failure_progress;
mod file_io;
pub mod harness;
pub mod native_host_config;
pub mod net_proxy;
pub mod observability;
pub mod parallel;
pub mod policy;
mod process_input;
pub mod profiles;
pub mod project;
pub mod protected_paths;
pub mod providers;
mod read_progress;
mod reasoning;
mod repair_cycle;
#[cfg(test)]
mod repetition_tests;
mod review_progress;
pub mod runtime;
pub mod sandbox_audit;
pub mod sessions;
pub mod skills;
pub mod tools;
pub mod transport;
#[doc(hidden)]
pub mod trusted_file;
pub mod user_dirs;
mod work_cycle;
mod working_state;

pub use api::{EngineBuilder, RunHandle, SessionHandle, WorkerEngine};
pub use core::*;
