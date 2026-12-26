#![cfg(target_os = "linux")]
mod activity;
mod command_tools;
pub mod compact;
pub mod compact_cli;
pub mod daemon;
pub mod dispatch;
mod file_backups;
mod file_mutations;
mod grouped;
pub mod http_policy;
pub(crate) mod modern_mcp;
mod private_modules;
mod private_web_stdio;
pub mod remote_http;
mod secure_activity;
pub mod secure_tunnel_socket;
pub mod server;

mod async_search;
#[cfg(feature = "native-clipboard")]
mod desktop_clipboard;
mod desktop_tools;
mod read_capabilities;
mod search_capability;
mod session_core;
