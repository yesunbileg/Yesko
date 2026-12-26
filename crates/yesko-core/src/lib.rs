//! Shared contracts, authorization, execution and Linux platform primitives.
pub mod auth;
pub mod contract;
pub mod exec;
pub mod integrations;
pub mod ops;
pub mod platform;
pub mod verify;

/// A worker always runs in a child process. Explicit external helpers keep
/// their original argv, including the test and deployment adapters.
fn worker_command(path: &std::path::Path, role: &str) -> std::process::Command {
    let mut command = std::process::Command::new(path);
    if path.file_name().is_some_and(|name| name == "Yesko")
        || std::env::current_exe().is_ok_and(|exe| exe == path)
    {
        command.args(["worker", role]);
    }
    command
}
