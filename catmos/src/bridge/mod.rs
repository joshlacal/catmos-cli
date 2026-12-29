//! CTL bridge runtime is supported on Unix hosts. Configuration, cached state,
//! and diagnostics remain available for read-only MCP use on other platforms.

pub mod config;
#[cfg(unix)]
pub mod ctl_client;
#[cfg(unix)]
pub mod diag;
#[cfg(unix)]
pub mod egress;
#[cfg(unix)]
pub mod ingress;
#[cfg(unix)]
pub mod mls_port;
pub mod redact;
pub mod state;

#[cfg(unix)]
mod runtime;
#[cfg(unix)]
pub use runtime::{run_bridge_cli, BridgeRuntime};

/// Non-Unix hosts cannot connect to the CTL Unix socket. Fail before opening
/// profile, credential, or bridge state.
#[cfg(not(unix))]
pub async fn run_bridge_cli(
    _config_path: Option<std::path::PathBuf>,
    _ctl_socket_override: Option<std::path::PathBuf>,
) -> anyhow::Result<()> {
    anyhow::bail!("catmos bridge requires a Unix host with the CTL Unix socket")
}
