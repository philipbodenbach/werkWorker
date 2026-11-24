//! Explicit administrator setup and removal of the Windows process-tree profile.
//! Never elevates itself and never starts a sandbox workload.
#[cfg(windows)]
fn execute(
    arguments: Vec<std::ffi::OsString>,
    out: &mut dyn std::io::Write,
) -> werk_worker::Result<()> {
    use werk_worker::{
        WorkerError,
        runtime::windows_provision::{
            ProvisionRequest, attach, deprovision, deprovision_dry_run, detach,
            inspect_installed_toolchain, list_provisioned_accounts, provision,
            require_administrator,
        },
    };
    const USAGE: &str = "Usage:
  ww-windows-provision --request REQUEST.json
  ww-windows-provision --deprovision PROVISIONING_ROOT [--remove-workspace] [--keep-unrestorable-attachments] [--dry-run]
  ww-windows-provision --attach PROVISIONING_ROOT DIRECTORY [--deny-file LIST] [--accept-large]
  ww-windows-provision --detach PROVISIONING_ROOT DIRECTORY
  ww-windows-provision --list
  ww-windows-provision --inspect-installed-toolchain DIRECTORY

Any command may end with `--report-pipe NAME`: NAME is a pipe
below the pipe namespace prefix ww-provision-; the output is then also sent to that pipe, which `ww sandbox setup|remove` creates to show the result of the
elevated run. The pipe only receives text; nothing is read from it.";
    let usage = || WorkerError::new("invalid_arguments", USAGE);
    let mut arguments = arguments.into_iter();
    let option = arguments.next().ok_or_else(usage)?;
    match option.to_str() {
        Some("--inspect-installed-toolchain") => {
            let root = arguments
                .next()
                .filter(|_| arguments.next().is_none())
                .ok_or_else(usage)?;
            writeln!(
                out,
                "{}",
                inspect_installed_toolchain(std::path::Path::new(&root))?
            )?;
            Ok(())
        }
        Some("--deprovision") => {
            let root = arguments.next().ok_or_else(usage)?;
            let (mut remove_workspace, mut dry_run, mut keep_attachments) = (false, false, false);
            for flag in arguments {
                match flag.to_str() {
                    Some("--remove-workspace") if !remove_workspace => remove_workspace = true,
                    Some("--keep-unrestorable-attachments") if !keep_attachments => {
                        keep_attachments = true
                    }
                    Some("--dry-run") if !dry_run => dry_run = true,
                    _ => return Err(usage()),
                }
            }
            if dry_run {
                let plan = deprovision_dry_run(std::path::Path::new(&root), remove_workspace)?;
                writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(&plan)
                        .map_err(|e| WorkerError::new("internal", e.to_string()))?
                )?;
                return Ok(());
            }
            let report = deprovision(
                std::path::Path::new(&root),
                remove_workspace,
                keep_attachments,
            )?;
            writeln!(
                out,
                "{}",
                serde_json::to_string_pretty(&report)
                    .map_err(|e| WorkerError::new("internal", e.to_string()))?
            )?;
            if !report.workspace_removed && report.workspace.exists() {
                writeln!(
                    out,
                    "Workspace retained: {} (pass --remove-workspace to delete it).",
                    report.workspace.display()
                )?;
            }
            Ok(())
        }
        Some("--attach") => {
            let root = arguments.next().ok_or_else(usage)?;
            let directory = arguments.next().ok_or_else(usage)?;
            let (mut deny_file, mut accept_large) = (None, false);
            while let Some(flag) = arguments.next() {
                match flag.to_str() {
                    Some("--deny-file") if deny_file.is_none() => {
                        deny_file = Some(std::path::PathBuf::from(
                            arguments.next().ok_or_else(usage)?,
                        ))
                    }
                    Some("--accept-large") if !accept_large => accept_large = true,
                    _ => return Err(usage()),
                }
            }
            let report = attach(
                std::path::Path::new(&root),
                std::path::Path::new(&directory),
                deny_file.as_deref(),
                accept_large,
            )?;
            writeln!(
                out,
                "{}",
                serde_json::to_string_pretty(&report)
                    .map_err(|e| WorkerError::new("internal", e.to_string()))?
            )?;
            Ok(())
        }
        Some("--detach") => {
            let root = arguments.next().ok_or_else(usage)?;
            let directory = arguments
                .next()
                .filter(|_| arguments.next().is_none())
                .ok_or_else(usage)?;
            let report = detach(
                std::path::Path::new(&root),
                std::path::Path::new(&directory),
            )?;
            writeln!(
                out,
                "{}",
                serde_json::to_string_pretty(&report)
                    .map_err(|e| WorkerError::new("internal", e.to_string()))?
            )?;
            Ok(())
        }
        Some("--list") => {
            if arguments.next().is_some() {
                return Err(usage());
            }
            writeln!(
                out,
                "{}",
                serde_json::to_string_pretty(&list_provisioned_accounts()?)
                    .map_err(|e| WorkerError::new("internal", e.to_string()))?
            )?;
            Ok(())
        }
        Some("--request") => {
            require_administrator()?;
            let request = arguments
                .next()
                .filter(|_| arguments.next().is_none())
                .ok_or_else(usage)?;
            let bytes = std::fs::read(&request)?;
            let parsed: ProvisionRequest = serde_json::from_slice(&bytes)
                .map_err(|e| WorkerError::new("invalid_arguments", e.to_string()))?;
            // The request is consumed: delete it right away (the host keeps a safety net).
            if let Some(note) = remove_request_file(std::path::Path::new(&request)) {
                writeln!(out, "{note}")?;
            }
            let request = parsed;
            let path = provision(request)?;
            writeln!(out, "Provisioned: {}", path.display())?;
            writeln!(
                out,
                "Remove with: ww-windows-provision --deprovision {} [--remove-workspace]",
                path.parent().unwrap_or(&path).display()
            )?;
            Ok(())
        }
        _ => Err(usage()),
    }
}

/// Splits a trailing `--report-pipe NAME` off the arguments and opens the pipe for writing.
/// The client side asks for the anonymous impersonation level, so a process that created
/// the pipe name cannot act with this elevated token; it only receives the text.
#[cfg(windows)]
fn split_report_pipe(
    mut arguments: Vec<std::ffi::OsString>,
) -> (Vec<std::ffi::OsString>, Option<std::fs::File>) {
    use std::os::windows::fs::OpenOptionsExt;
    let n = arguments.len();
    if n >= 2 && arguments[n - 2] == "--report-pipe" {
        let name = arguments.pop().unwrap_or_default();
        arguments.pop();
        let valid = name
            .to_str()
            .is_some_and(|n| n.starts_with(r"\\.\pipe\ww-provision-") && !n.contains(['"', '/']));
        if valid {
            // SECURITY_ANONYMOUS (0); std adds SECURITY_SQOS_PRESENT.
            let pipe = std::fs::OpenOptions::new()
                .write(true)
                .security_qos_flags(0)
                .open(&name)
                .ok();
            return (arguments, pipe);
        }
    }
    (arguments, None)
}

/// Deletes the consumed request file. Errors are reported, never fatal: while the host still
/// holds the file open (it denies delete sharing) the host removes it itself.
#[cfg(windows)]
fn remove_request_file(path: &std::path::Path) -> Option<String> {
    match std::fs::remove_file(path) {
        Ok(()) => None,
        Err(error) if error.raw_os_error() == Some(32) => Some(format!(
            "Request file {} is still held by the host, which removes it.",
            path.display()
        )),
        Err(error) => Some(format!(
            "Could not delete the request file {}: {error}",
            path.display()
        )),
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::remove_request_file;

    #[test]
    fn consumed_request_file_is_deleted_and_errors_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ww-provision-request-test.json");
        std::fs::write(&path, b"{}").unwrap();
        assert_eq!(remove_request_file(&path), None);
        assert!(!path.exists());
        // A missing file is reported, not fatal.
        assert!(
            remove_request_file(&path)
                .unwrap()
                .contains("Could not delete")
        );
        // A file the host still holds open (no delete sharing) is reported as the host's job.
        use std::os::windows::fs::OpenOptionsExt;
        let held = dir.path().join("held.json");
        std::fs::write(&held, b"{}").unwrap();
        let _guard = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&held)
            .unwrap();
        assert!(
            remove_request_file(&held)
                .unwrap()
                .contains("held by the host")
        );
        assert!(held.exists());
    }
}

/// Report pipe shared by the output writer and the progress reporter.
#[cfg(windows)]
static REPORT_PIPE: std::sync::Mutex<Option<std::fs::File>> = std::sync::Mutex::new(None);

/// Write to the console and, when present, to the report pipe.
#[cfg(windows)]
fn emit(text: &str) {
    use std::io::Write;
    let _ = std::io::stdout().write_all(text.as_bytes());
    let _ = std::io::stdout().flush();
    if let Ok(mut pipe) = REPORT_PIPE.lock()
        && let Some(pipe) = pipe.as_mut()
    {
        let _ = pipe.write_all(text.as_bytes());
    }
}

fn main() {
    #[cfg(windows)]
    {
        use std::io::Write;
        let (arguments, pipe) = split_report_pipe(std::env::args_os().skip(1).collect());
        if let Ok(mut slot) = REPORT_PIPE.lock() {
            *slot = pipe;
        }
        werk_worker::runtime::windows_provision::set_progress_reporter(|message| {
            emit(&format!("{message}\n"))
        });
        struct Tee;
        impl Write for Tee {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                emit(&String::from_utf8_lossy(data));
                Ok(data.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        if let Err(error) = execute(arguments, &mut Tee) {
            let text = werk_worker::error_guide::render_error(&error);
            eprintln!("{text}");
            if let Ok(mut pipe) = REPORT_PIPE.lock()
                && let Some(pipe) = pipe.as_mut()
            {
                let _ = writeln!(pipe, "{text}");
            }
            std::process::exit(2);
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!("Native Windows administrator setup is required; no changes made");
        std::process::exit(2);
    }
}
