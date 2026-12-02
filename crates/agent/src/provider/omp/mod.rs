use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

use agentdesktop_core::model::Discovery;

use super::Provider;

mod discovery;

pub struct Omp;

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
}

/// The default profile's agent directory. oh-my-pi kept Pi's
/// `PI_CODING_AGENT_DIR` override; named profiles and `PI_CONFIG_DIR` are not
/// followed.
pub fn user_omp_agent_dir(home: &Path) -> PathBuf {
    agent_dir_with(std::env::var_os("PI_CODING_AGENT_DIR"), home)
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

    use super::agent_dir_with;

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
}
