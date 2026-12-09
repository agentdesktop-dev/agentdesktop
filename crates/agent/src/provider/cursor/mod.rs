use std::path::PathBuf;

use agentdesktop_core::config::DaemonConfig;
use agentdesktop_core::model::{DaemonScope, Discovery};

use super::shared::CommandSpec;
use super::{Provider, ReconcileContext};
use crate::reconcile::ReconcilePlan;

mod discovery;
mod reconcile;

#[derive(Clone)]
pub struct Cursor {
    /// The policy file Cursor reads; `None` where Cursor has no system
    /// policy file (see [`default_cursor_policy_path`]).
    pub policy_path: Option<PathBuf>,
    /// Cursor's enterprise `hooks.json`.
    pub hooks_path: PathBuf,
}

impl Default for Cursor {
    fn default() -> Self {
        Self {
            policy_path: default_cursor_policy_path(),
            hooks_path: default_cursor_hooks_path(),
        }
    }
}

impl Cursor {
    pub const ID: &'static str = "cursor";
    pub const DISPLAY_NAME: &'static str = "Cursor";

    fn tool_use_hook_command(&self, ctx: &ReconcileContext, include_input: bool) -> CommandSpec {
        let mut args = vec![
            "--socket".to_owned(),
            ctx.socket.to_string_lossy().into_owned(),
            "hook".to_owned(),
            "cursor-pre-tool-use".to_owned(),
        ];
        if include_input {
            args.push("--include-input".to_owned());
        }
        CommandSpec::new(&ctx.credential_helper, args)
    }

    fn session_hook_command(&self, ctx: &ReconcileContext) -> CommandSpec {
        CommandSpec::new(
            &ctx.credential_helper,
            [
                "--socket".to_owned(),
                ctx.socket.to_string_lossy().into_owned(),
                "hook".to_owned(),
                "cursor-session-start".to_owned(),
            ],
        )
    }
}

#[async_trait::async_trait]
impl Provider for Cursor {
    fn id(&self) -> &'static str {
        Self::ID
    }

    async fn discover(&self) -> Discovery {
        Discovery {
            agents: discovery::discover().into_iter().collect(),
            model_runtimes: Vec::new(),
        }
    }

    fn plan(&self, ctx: &ReconcileContext, config: &DaemonConfig) -> anyhow::Result<ReconcilePlan> {
        if let Some(plan) = ctx.skip_unless(
            DaemonScope::System,
            config.programs.cursor.is_some(),
            Self::DISPLAY_NAME,
        ) {
            return Ok(plan);
        }
        let tool_use = config
            .telemetry
            .collects_tool_use()
            .then(|| self.tool_use_hook_command(ctx, config.telemetry.includes_tool_input()));
        let session_new = config
            .telemetry
            .collects_session_new()
            .then(|| self.session_hook_command(ctx));
        let plan = ReconcilePlan::default();
        reconcile::plan(
            self,
            reconcile::Hooks::new(tool_use.as_ref(), session_new.as_ref()),
            config.programs.cursor.as_ref(),
            &plan,
        )?;
        Ok(plan)
    }
}

/// Returns the system policy file Cursor reads, where there is one.
///
/// Cursor on macOS reads its policy like any other managed macOS
/// application: from the preference domain named after its bundle ID
/// (`com.todesktop.230313mzl4w4u92`, the production channel), backed by a
/// property list under `/Library/Managed Preferences/`.
#[cfg(target_os = "macos")]
pub fn default_cursor_policy_path() -> Option<PathBuf> {
    Some(PathBuf::from(
        "/Library/Managed Preferences/com.todesktop.230313mzl4w4u92.plist",
    ))
}

/// Returns the system policy file Cursor reads, where there is one.
///
/// Cursor reads its policy from Group Policy on Windows and from the user's
/// `~/.cursor/policy.json` on Linux: neither is a system file, so there is
/// no default and `programs.cursor` policy keys are reported as inactive.
#[cfg(not(target_os = "macos"))]
pub fn default_cursor_policy_path() -> Option<PathBuf> {
    None
}

/// Returns Cursor's enterprise hooks file, which applies to every user of
/// the device.
pub fn default_cursor_hooks_path() -> PathBuf {
    #[cfg(target_os = "macos")]
    return PathBuf::from("/Library/Application Support/Cursor/hooks.json");
    #[cfg(windows)]
    return std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join(r"Cursor\hooks.json");
    #[cfg(not(any(target_os = "macos", windows)))]
    return PathBuf::from("/etc/cursor/hooks.json");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_hooks_keep_the_executable_and_arguments_separate() {
        let provider = Cursor::default();
        let context = ReconcileContext {
            llm_proxy: None,
            merge_user_settings: false,
            user_mode: false,
            credential_helper: PathBuf::from("/Applications/Agent Desktop/agentdesktop"),
            socket: PathBuf::from("/var/run/agentdesktop.sock"),
        };

        let tool = provider.tool_use_hook_command(&context, true);
        assert_eq!(tool.program, "/Applications/Agent Desktop/agentdesktop");
        assert_eq!(
            tool.args,
            [
                "--socket",
                "/var/run/agentdesktop.sock",
                "hook",
                "cursor-pre-tool-use",
                "--include-input",
            ]
        );
        assert_eq!(
            provider.session_hook_command(&context).args,
            [
                "--socket",
                "/var/run/agentdesktop.sock",
                "hook",
                "cursor-session-start",
            ]
        );
    }
}
