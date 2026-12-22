#![cfg(target_os = "linux")]
mod command_tools;
pub mod compact;
pub mod compact_cli;
pub mod daemon;
pub mod dispatch;
mod file_backups;
mod file_mutations;
pub mod http_policy;
pub(crate) mod modern_mcp;
pub mod remote_http;
pub mod server;

mod async_search;
mod desktop_tools;
mod read_capabilities;
mod search_capability;
mod session_core;
