use std::{future::Future, sync::OnceLock, time::Duration};

use anyhow::Context;

/// Whether this build has the `dev-mode` feature, which lets the sign-in
/// flows open plain-http pages on hosts other than loopback (see
/// [`oidc::open_in_browser`]). Only the local examples build with it.
pub const DEV_MODE: bool = cfg!(feature = "dev-mode");

/// The version printed by `--version`: the release version, followed by
/// `(dev-mode)` in builds with the `dev-mode` feature.
pub fn display_version() -> &'static str {
    if !DEV_MODE {
        return agentdesktop_core::VERSION;
    }
    static VERSION: OnceLock<String> = OnceLock::new();
    VERSION.get_or_init(|| format!("{} (dev-mode)", agentdesktop_core::VERSION))
}

/// How long the process waits at exit for blocking work still running, such
/// as a discovery scan stuck reading a file on a hung network share.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// Runs `future` to completion on a new multi-threaded runtime, then shuts
/// the runtime down, waiting at most [`SHUTDOWN_GRACE`] for blocking tasks.
///
/// Dropping a runtime waits for every `spawn_blocking` task without a limit,
/// and a timed-out discovery scan keeps its blocking thread until its reads
/// return, so without this a stuck read could keep the daemon from exiting.
pub fn block_on<F: Future>(future: F) -> anyhow::Result<F::Output> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("create the async runtime")?;
    let output = runtime.block_on(future);
    runtime.shutdown_timeout(SHUTDOWN_GRACE);
    Ok(output)
}

pub use subscription_oauth::anthropic as anthropic_oauth;
pub mod api;
pub mod cli;
pub mod daemon;
pub mod enrollment;
pub mod gateway_oidc;
mod github_oauth;
pub mod identity;
mod inventory;
mod inventory_watch;
mod llm_proxy;
pub mod oidc;
use subscription_oauth::openai as openai_oauth;
mod program_choice;
pub mod provider;
pub mod reconcile;
pub mod remote;
pub mod secret_store;
pub mod secure_fs;
pub mod session;
pub mod subscription;
mod subscription_oauth;
mod tick;

#[cfg(windows)]
mod windows_security;

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    #[test]
    fn exiting_does_not_wait_for_stuck_blocking_work() {
        let (release, stuck) = std::sync::mpsc::channel::<()>();
        let started = Instant::now();
        let output = super::block_on(async move {
            // Stands in for a discovery scan stuck in a read: it holds its
            // blocking thread until released.
            tokio::task::spawn_blocking(move || {
                let _ = stuck.recv();
            });
            42
        })
        .unwrap();
        assert_eq!(output, 42);
        assert!(
            started.elapsed() < super::SHUTDOWN_GRACE + Duration::from_secs(5),
            "waited {:?} for blocking work",
            started.elapsed()
        );
        drop(release);
    }
}
