use std::sync::OnceLock;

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
