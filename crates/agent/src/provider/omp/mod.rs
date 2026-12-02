use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

use agentdesktop_core::config::DaemonConfig;
use agentdesktop_core::model::{DaemonScope, Discovery};

use super::{Provider, ReconcileContext, metadata};
use crate::reconcile::ReconcilePlan;

mod discovery;
mod reconcile;

#[derive(Clone, Default)]
pub struct Omp {
    /// The user's agent directory; system daemons have no oh-my-pi files to
    /// manage.
    pub agent_dir: Option<PathBuf>,
}

impl Omp {
    pub const ID: &'static str = "omp";
    pub const DISPLAY_NAME: &'static str = "oh-my-pi";
    pub const PACKAGE_NAME: &'static str = "@oh-my-pi/pi-coding-agent";
}

#[async_trait::async_trait]
impl Provider for Omp {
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
            DaemonScope::User,
            config.programs.omp.is_some(),
            Self::DISPLAY_NAME,
        ) {
            return Ok(plan);
        }
        let plan = ReconcilePlan::default();
        let Some(agent_dir) = &self.agent_dir else {
            // Without a directory there is nothing of ours to take back out.
            if config.programs.omp.is_none() {
                return Ok(plan);
            }
            anyhow::bail!("oh-my-pi user configuration paths are unavailable");
        };
        let configured = config.programs.omp.as_ref().map(|provider| {
            let gateway = config
                .llm_gateway
                .as_ref()
                .filter(|_| provider.use_llm_gateway);
            (provider, gateway)
        });
        reconcile::plan(
            &agent_dir.join("models.yml"),
            &config_path(agent_dir),
            &ctx.credential_helper,
            &ctx.socket,
            configured,
            &plan,
        )?;
        Ok(plan)
    }
}

/// oh-my-pi reads the first of `config.yml` and `config.yaml` that exists.
fn config_path(agent_dir: &Path) -> PathBuf {
    let preferred = agent_dir.join("config.yml");
    let alternative = agent_dir.join("config.yaml");
    if !preferred.exists() && alternative.exists() {
        alternative
    } else {
        preferred
    }
}

/// The default profile's agent directory. oh-my-pi kept Pi's
/// `PI_CODING_AGENT_DIR` override; named profiles and `PI_CONFIG_DIR` are not
/// followed.
pub fn user_omp_agent_dir(home: &Path) -> PathBuf {
    agent_dir_with(std::env::var_os("PI_CODING_AGENT_DIR"), home)
}

/// The agent directory of the user the daemon runs as.
pub fn default_agent_dir() -> Option<PathBuf> {
    metadata::home_dir().map(|home| user_omp_agent_dir(&home))
}

fn agent_dir_with(configured: Option<OsString>, home: &Path) -> PathBuf {
    configured
        .filter(|value| !value.is_empty())
        .map(|value| {
            let path = PathBuf::from(value);
            // Path components handle ~/ on every platform and ~\ on Windows.
            match path.strip_prefix("~") {
                Ok(relative) => home.join(relative),
                Err(_) => path,
            }
        })
        .unwrap_or_else(|| home.join(".omp/agent"))
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use agentdesktop_core::config::{DaemonConfig, parse_daemon};

    use super::{Omp, Provider, ReconcileContext, agent_dir_with, config_path};

    fn context(root: &Path, user_mode: bool) -> ReconcileContext {
        ReconcileContext {
            llm_proxy: None,
            merge_user_settings: user_mode,
            user_mode,
            credential_helper: root.join("agentdesktop"),
            socket: root.join("agentdesktop.sock"),
        }
    }

    #[test]
    fn agent_dir_defaults_to_the_omp_home_and_honors_the_override() {
        let home = Path::new("/home/tester");
        assert_eq!(agent_dir_with(None, home), home.join(".omp/agent"));
        assert_eq!(
            agent_dir_with(Some("".into()), home),
            home.join(".omp/agent")
        );
        assert_eq!(
            agent_dir_with(Some("~/custom/agent".into()), home),
            home.join("custom/agent")
        );
        assert_eq!(
            agent_dir_with(Some("/srv/omp".into()), home),
            PathBuf::from("/srv/omp")
        );
    }

    #[test]
    fn config_path_follows_an_existing_yaml_extension() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(config_path(root.path()), root.path().join("config.yml"));
        std::fs::write(root.path().join("config.yaml"), "theme: {}\n").unwrap();
        assert_eq!(config_path(root.path()), root.path().join("config.yaml"));
        std::fs::write(root.path().join("config.yml"), "theme: {}\n").unwrap();
        assert_eq!(config_path(root.path()), root.path().join("config.yml"));
    }

    #[test]
    fn skips_configured_omp_in_system_mode() {
        let root = tempfile::tempdir().unwrap();
        let omp = Omp {
            agent_dir: Some(root.path().join("agent")),
        };
        let config =
            parse_daemon("programs:\n  omp:\n    managedConfig:\n      theme: {}\n").unwrap();

        let plan = omp
            .plan(&context(root.path(), false), &config)
            .expect("oh-my-pi is skipped in system mode");
        assert!(plan.inactive_reason().unwrap().contains("--user"));
        plan.apply().unwrap();
        assert!(!root.path().join("agent").exists());
    }

    #[test]
    fn system_mode_needs_no_omp_paths_and_leaves_user_files_untouched() {
        let root = tempfile::tempdir().unwrap();
        Omp::default()
            .plan(&context(root.path(), false), &DaemonConfig::default())
            .unwrap()
            .apply()
            .unwrap();

        let omp = Omp {
            agent_dir: Some(root.path().join("agent")),
        };
        let config =
            parse_daemon("programs:\n  omp:\n    managedConfig:\n      theme: {}\n").unwrap();
        omp.plan(&context(root.path(), true), &config)
            .unwrap()
            .apply()
            .unwrap();
        let written = root.path().join("agent/config.yml");
        assert!(written.exists());

        omp.plan(&context(root.path(), false), &DaemonConfig::default())
            .unwrap()
            .apply()
            .unwrap();
        assert!(written.exists());
    }
}
