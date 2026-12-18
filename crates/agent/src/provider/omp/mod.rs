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
            &yaml_path(agent_dir, "models"),
            &yaml_path(agent_dir, "config"),
            &ctx.credential_helper,
            &ctx.socket,
            configured,
            &plan,
        )?;
        Ok(plan)
    }
}

/// oh-my-pi reads the first of `<name>.yml` and `<name>.yaml` that exists, so
/// writing a `.yml` next to an existing `.yaml` would hide the user's file.
fn yaml_path(agent_dir: &Path, name: &str) -> PathBuf {
    let preferred = agent_dir.join(format!("{name}.yml"));
    let alternative = agent_dir.join(format!("{name}.yaml"));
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

    use super::{Omp, Provider, ReconcileContext, agent_dir_with, yaml_path};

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
    fn yaml_path_follows_an_existing_yaml_extension() {
        let root = tempfile::tempdir().unwrap();
        for name in ["config", "models"] {
            let yml = root.path().join(format!("{name}.yml"));
            let yaml = root.path().join(format!("{name}.yaml"));
            assert_eq!(yaml_path(root.path(), name), yml);
            std::fs::write(&yaml, "{}\n").unwrap();
            assert_eq!(yaml_path(root.path(), name), yaml);
            std::fs::write(&yml, "{}\n").unwrap();
            assert_eq!(yaml_path(root.path(), name), yml);
        }
    }

    #[test]
    fn an_existing_models_yaml_is_merged_in_place_and_restored() {
        let root = tempfile::tempdir().unwrap();
        let agent_dir = root.path().join("agent");
        std::fs::create_dir_all(&agent_dir).unwrap();
        let models_yaml = agent_dir.join("models.yaml");
        std::fs::write(
            &models_yaml,
            "providers:\n  personal:\n    baseUrl: https://personal.example.com/v1\n    models:\n      - id: personal-model\n",
        )
        .unwrap();
        let omp = Omp {
            agent_dir: Some(agent_dir.clone()),
        };
        let config = parse_daemon(
            "llmGateway:\n  url: https://gateway.example.com\nprograms:\n  omp:\n    modelRoles:\n      default: fast\n",
        )
        .unwrap();

        omp.plan(&context(root.path(), true), &config)
            .unwrap()
            .apply()
            .unwrap();
        assert!(
            !agent_dir.join("models.yml").exists(),
            "a models.yml would hide the user's models.yaml"
        );
        let merged = std::fs::read_to_string(&models_yaml).unwrap();
        assert!(merged.contains("personal-model"), "{merged}");
        assert!(merged.contains("agentdesktop"), "{merged}");

        omp.plan(&context(root.path(), true), &DaemonConfig::default())
            .unwrap()
            .apply()
            .unwrap();
        let restored = std::fs::read_to_string(&models_yaml).unwrap();
        assert!(restored.contains("personal-model"), "{restored}");
        assert!(!restored.contains("agentdesktop"), "{restored}");
        assert!(!agent_dir.join("models.yml").exists());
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
