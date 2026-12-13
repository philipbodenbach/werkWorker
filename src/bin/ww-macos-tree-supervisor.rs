//! Helper of the macOS process-tree backend. Started only by the host with a fixed descriptor
//! contract; see `docs/macos-process-tree-design.md`.

#[cfg(target_os = "macos")]
fn main() {
    std::process::exit(werk_worker::runtime::macos_tree_supervisor_main())
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("macOS only");
    std::process::exit(2)
}
