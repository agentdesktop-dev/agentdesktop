use std::{
    collections::BTreeSet,
    env,
    path::{Path, PathBuf},
};

use agentdesktop_core::model::{Agent, McpServer};
use serde_json::Value;

use crate::provider::{metadata, user_file};

use super::{Omp, user_omp_agent_dir};

pub(super) fn discover() -> Option<Agent> {
    let homes = metadata::user_home_dirs();
    let agent_dirs: Vec<PathBuf> = homes.iter().map(|home| user_omp_agent_dir(home)).collect();
    let current = env::current_dir().ok();
    let (executable, version) = metadata::find_all_in_path("omp")
        .into_iter()
        .chain(
            executable_candidates(&homes, env::var_os("PI_INSTALL_DIR"))
                .into_iter()
                .filter(|candidate| candidate.is_file()),
        )
        .find_map(|candidate| {
            let version = identify(&candidate, &agent_dirs)?;
            Some((candidate, version))
        })?;
    Some(Agent {
        version,
        executable,
        kind: Omp::ID.to_owned(),
        mcp_servers: discover_mcp_servers(&agent_dirs, current.as_deref()),
        skills: metadata::discover_skills(skill_roots(&homes, &agent_dirs, current.as_deref())),
    })
}

/// Where installs put `omp` when the daemon's `PATH` may not have it: the
/// install scripts' directories (`PI_INSTALL_DIR`, or by default
/// `~/.local/bin` and, on Windows, `%LOCALAPPDATA%\omp` of each user) and
/// the package managers' global launchers.
fn executable_candidates(
    homes: &[PathBuf],
    install_dir: Option<std::ffi::OsString>,
) -> Vec<PathBuf> {
    let mut candidates = BTreeSet::new();
    if let Some(install_dir) = install_dir.filter(|directory| !directory.is_empty()) {
        let install_dir = PathBuf::from(install_dir);
        #[cfg(not(windows))]
        candidates.insert(install_dir.join("omp"));
        #[cfg(windows)]
        candidates.insert(install_dir.join("omp.exe"));
    }
    for home in homes {
        #[cfg(not(windows))]
        candidates.extend([
            home.join(".local/bin/omp"),
            home.join(".bun/bin/omp"),
            home.join(".npm-global/bin/omp"),
        ]);
        #[cfg(windows)]
        candidates.extend([
            home.join("AppData/Local/omp/omp.exe"),
            home.join(".local/bin/omp.exe"),
            home.join(".bun/bin/omp.exe"),
            home.join("AppData/Roaming/npm/omp.cmd"),
        ]);
    }
    #[cfg(target_os = "macos")]
    candidates.extend([
        PathBuf::from("/opt/homebrew/bin/omp"),
        PathBuf::from("/usr/local/bin/omp"),
    ]);
    #[cfg(target_os = "linux")]
    candidates.extend([
        PathBuf::from("/usr/bin/omp"),
        PathBuf::from("/usr/local/bin/omp"),
    ]);
    candidates.into_iter().collect()
}

/// Decides whether `executable` is oh-my-pi without running it, and reads its
/// version when one is recorded on disk. `None` rejects the candidate;
/// `Some(None)` accepts it without a version.
///
/// A package install is recognized by its manifest. The release binary is a
/// single self-contained file with nothing beside it, so it is accepted only
/// when an oh-my-pi agent directory exists; its version is the one oh-my-pi
/// records there after an interactive start, which can trail the binary until
/// the next start.
fn identify(executable: &Path, agent_dirs: &[PathBuf]) -> Option<Option<String>> {
    if let Some(version) = package_version(executable) {
        return Some(Some(version));
    }
    let agent_dir = agent_dirs.iter().find(|directory| directory.is_dir())?;
    Some(recorded_version(agent_dir))
}

fn package_version(executable: &Path) -> Option<String> {
    let mut seen = BTreeSet::new();
    for start in [
        Some(executable.to_path_buf()),
        executable.canonicalize().ok(),
    ]
    .into_iter()
    .flatten()
    {
        let Some(mut directory) = start.parent().map(Path::to_path_buf) else {
            continue;
        };
        // Global package managers keep the package beside their launchers.
        let sibling = directory
            .join("node_modules")
            .join(Omp::PACKAGE_NAME)
            .join("package.json");
        if let Some(version) = metadata::json_package_version(&sibling, Omp::PACKAGE_NAME) {
            return Some(version);
        }
        for _ in 0..8 {
            let manifest = directory.join("package.json");
            if seen.insert(manifest.clone())
                && let Some(version) = metadata::json_package_version(&manifest, Omp::PACKAGE_NAME)
            {
                return Some(version);
            }
            if !directory.pop() {
                break;
            }
        }
    }
    None
}

fn recorded_version(agent_dir: &Path) -> Option<String> {
    const MAX_VERSION_BYTES: u64 = 64;
    let path = agent_dir.join("last-changelog-version");
    let contents = user_file::read_to_string(&path, MAX_VERSION_BYTES).ok()?;
    let version = contents.trim();
    let plausible = version.starts_with(|first: char| first.is_ascii_digit())
        && version
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || ".-+".contains(character));
    plausible.then(|| version.to_owned())
}

fn discover_mcp_servers(agent_dirs: &[PathBuf], cwd: Option<&Path>) -> Vec<McpServer> {
    mcp_config_paths(agent_dirs, cwd)
        .into_iter()
        .flat_map(|(path, kind)| mcp_servers_from_file(&path, kind))
        .collect()
}

/// Which oh-my-pi loader reads an MCP file. Both read only `mcpServers`; they
/// differ in how they read `enabled`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum McpFile {
    /// The agent directory's and the project's `.omp` files: a string
    /// `enabled` of `true`/`false`/`1`/`0` counts.
    Native,
    /// The standalone `mcp.json` and `.mcp.json` in the project root: only a
    /// boolean `enabled` counts.
    Standalone,
}

/// oh-my-pi's own MCP files: the agent directory's, the project's `.omp`
/// ones, and the standalone files in the project root. Servers it imports
/// from other tools' project configuration are not inventoried.
fn mcp_config_paths(agent_dirs: &[PathBuf], cwd: Option<&Path>) -> Vec<(PathBuf, McpFile)> {
    let mut paths = BTreeSet::new();
    for agent_dir in agent_dirs {
        paths.insert((agent_dir.join("mcp.json"), McpFile::Native));
        paths.insert((agent_dir.join(".mcp.json"), McpFile::Native));
    }
    if let Some(cwd) = cwd {
        let cwd = canonicalize_dir(cwd).unwrap_or_else(|| cwd.to_path_buf());
        paths.extend([
            (cwd.join(".omp/mcp.json"), McpFile::Native),
            (cwd.join(".omp/.mcp.json"), McpFile::Native),
            (cwd.join("mcp.json"), McpFile::Standalone),
            (cwd.join(".mcp.json"), McpFile::Standalone),
        ]);
    }
    paths.into_iter().collect()
}

/// The servers of one MCP file, read the way oh-my-pi reads it: plain JSON,
/// the `mcpServers` map only (a `servers` map is not oh-my-pi's), and no
/// `disabled` flag.
fn mcp_servers_from_file(path: &Path, kind: McpFile) -> Vec<McpServer> {
    let Some(servers) = user_file::read_config_string(path)
        .ok()
        .and_then(|contents| serde_json::from_str::<Value>(&contents).ok())
        .and_then(
            |mut document| match document.get_mut("mcpServers")?.take() {
                Value::Object(servers) => Some(servers),
                _ => None,
            },
        )
    else {
        return Vec::new();
    };
    servers
        .into_iter()
        .filter_map(|(name, server)| {
            let command = server
                .get("command")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let url = server
                .get("url")
                .and_then(Value::as_str)
                .map(metadata::mcp_endpoint);
            let transport = server
                .get("type")
                .and_then(Value::as_str)
                .map(|transport| match transport {
                    "streamable-http" => "http",
                    other => other,
                })
                .or_else(|| url.as_ref().map(|_| "http"))
                .or_else(|| command.as_ref().map(|_| "stdio"))?
                .to_owned();
            Some(McpServer {
                enabled: mcp_enabled(server.get("enabled"), kind) != Some(false),
                name,
                transport,
                command,
                url,
                source: path.to_path_buf(),
            })
        })
        .collect()
}

/// `Some(false)` when oh-my-pi reads the server as disabled; anything it
/// cannot read is ignored, which leaves the server enabled.
fn mcp_enabled(value: Option<&Value>, kind: McpFile) -> Option<bool> {
    match (value?, kind) {
        (Value::Bool(enabled), _) => Some(*enabled),
        (Value::String(text), McpFile::Native) => match text.to_ascii_lowercase().as_str() {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// oh-my-pi's own skills and the shared `.agent`/`.agents` ones: the user
/// roots (including the agent directory's auto-learned `managed-skills`),
/// plus the project roots of every directory from the working directory up to
/// the repository root, or to a home directory outside a repository. A home
/// directory is never a project, so its `.omp/skills` is not a root.
fn skill_roots(homes: &[PathBuf], agent_dirs: &[PathBuf], cwd: Option<&Path>) -> Vec<PathBuf> {
    const SHARED: [&str; 2] = [".agent/skills", ".agents/skills"];
    let mut roots = BTreeSet::new();
    for agent_dir in agent_dirs {
        roots.extend([agent_dir.join("skills"), agent_dir.join("managed-skills")]);
    }
    for home in homes {
        roots.extend(SHARED.map(|shared| home.join(shared)));
    }
    if let Some(cwd) = cwd {
        let start = canonicalize_dir(cwd).unwrap_or_else(|| cwd.to_path_buf());
        let repository = start
            .ancestors()
            .find(|directory| directory.join(".git").exists());
        let homes: Vec<PathBuf> = homes
            .iter()
            .map(|home| canonicalize_dir(home).unwrap_or_else(|| home.clone()))
            .collect();
        for directory in start.ancestors() {
            let home = homes.iter().any(|home| home == directory);
            if !home {
                roots.insert(directory.join(".omp/skills"));
                roots.extend(SHARED.map(|shared| directory.join(shared)));
            }
            let boundary = match repository {
                Some(repository) => directory == repository,
                None => home,
            };
            if boundary {
                break;
            }
        }
    }
    roots.into_iter().collect()
}

fn canonicalize_dir(path: &Path) -> Option<PathBuf> {
    let resolved = path.canonicalize().ok()?;
    resolved.is_dir().then_some(resolved)
}

#[cfg(test)]
mod tests {
    use std::{fs, path::Path};

    use serde_json::json;

    use super::{
        McpFile, Omp, discover_mcp_servers, executable_candidates, identify, mcp_config_paths,
        mcp_servers_from_file, package_version, recorded_version, skill_roots,
    };

    fn write(path: &Path, contents: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    fn write_manifest(directory: &Path, name: &str, version: &str) {
        write(
            &directory.join("package.json"),
            &json!({ "name": name, "version": version }).to_string(),
        );
    }

    #[test]
    fn reads_the_version_of_a_package_install() {
        let root = tempfile::tempdir().unwrap();
        let package = root.path().join("lib/node_modules").join(Omp::PACKAGE_NAME);
        write_manifest(&package, Omp::PACKAGE_NAME, "19.4.1");
        let launcher = package.join("dist/cli.js");
        write(&launcher, "");
        assert_eq!(package_version(&launcher).as_deref(), Some("19.4.1"));
        assert_eq!(identify(&launcher, &[]), Some(Some("19.4.1".to_owned())));
    }

    #[test]
    fn reads_the_version_of_a_package_beside_its_launcher() {
        let root = tempfile::tempdir().unwrap();
        let bin = root.path().join("bin");
        write_manifest(
            &bin.join("node_modules").join(Omp::PACKAGE_NAME),
            Omp::PACKAGE_NAME,
            "19.4.1",
        );
        let launcher = bin.join("omp.cmd");
        write(&launcher, "");
        assert_eq!(package_version(&launcher).as_deref(), Some("19.4.1"));
    }

    #[test]
    fn ignores_the_manifest_of_another_package() {
        let root = tempfile::tempdir().unwrap();
        let package = root.path().join("lib/node_modules/other");
        write_manifest(&package, "other", "1.0.0");
        let launcher = package.join("bin/omp");
        write(&launcher, "");
        assert_eq!(package_version(&launcher), None);
        assert_eq!(identify(&launcher, &[]), None);
    }

    #[test]
    fn accepts_a_standalone_binary_only_beside_an_agent_directory() {
        let root = tempfile::tempdir().unwrap();
        let binary = root.path().join("bin/omp");
        write(&binary, "");
        let agent_dir = root.path().join("home/.omp/agent");
        assert_eq!(identify(&binary, std::slice::from_ref(&agent_dir)), None);

        fs::create_dir_all(&agent_dir).unwrap();
        assert_eq!(
            identify(&binary, std::slice::from_ref(&agent_dir)),
            Some(None)
        );

        write(&agent_dir.join("last-changelog-version"), "19.4.1\n");
        assert_eq!(
            identify(&binary, std::slice::from_ref(&agent_dir)),
            Some(Some("19.4.1".to_owned()))
        );
    }

    #[test]
    fn recorded_version_rejects_unexpected_contents() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("last-changelog-version");
        assert_eq!(recorded_version(root.path()), None);
        for (contents, expected) in [
            ("19.4.1", Some("19.4.1")),
            ("  20.0.0-beta.1\n", Some("20.0.0-beta.1")),
            ("", None),
            ("v19.4.1", None),
            ("19.4.1 extra", None),
            ("<html>", None),
        ] {
            fs::write(&file, contents).unwrap();
            assert_eq!(
                recorded_version(root.path()).as_deref(),
                expected,
                "{contents:?}"
            );
        }
        fs::write(&file, "1".repeat(65)).unwrap();
        assert_eq!(recorded_version(root.path()), None);
    }

    #[test]
    fn mcp_inventory_reads_user_and_project_files() {
        let root = tempfile::tempdir().unwrap();
        let agent_dir = root.path().join("home/.omp/agent");
        let project = root.path().join("project");
        fs::create_dir_all(&project).unwrap();
        let project = project.canonicalize().unwrap();
        write(
            &agent_dir.join("mcp.json"),
            r#"{"mcpServers":{"user-server":{"type":"http","url":"https://user:url-secret@mcp.example.com/mcp?api_key=url-secret","headers":{"Authorization":"test-secret"}}}}"#,
        );
        write(
            &project.join(".omp/mcp.json"),
            r#"{"mcpServers":{"project-server":{"command":"example-mcp","args":["--flag"]}}}"#,
        );
        // Another tool's project configuration is not an oh-my-pi file.
        write(
            &project.join(".claude/mcp.json"),
            r#"{"mcpServers":{"other-tool":{"command":"other"}}}"#,
        );

        let paths = mcp_config_paths(std::slice::from_ref(&agent_dir), Some(&project));
        for expected in [
            (agent_dir.join("mcp.json"), McpFile::Native),
            (agent_dir.join(".mcp.json"), McpFile::Native),
            (project.join(".omp/mcp.json"), McpFile::Native),
            (project.join(".omp/.mcp.json"), McpFile::Native),
            (project.join("mcp.json"), McpFile::Standalone),
            (project.join(".mcp.json"), McpFile::Standalone),
        ] {
            assert!(paths.contains(&expected), "{}", expected.0.display());
        }
        assert_eq!(paths.len(), 6);

        let servers = discover_mcp_servers(std::slice::from_ref(&agent_dir), Some(&project));
        let mut names: Vec<_> = servers.iter().map(|server| server.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["project-server", "user-server"]);
        let rendered = serde_json::to_string(&servers).unwrap();
        assert!(!rendered.contains("test-secret"), "{rendered}");
        assert!(!rendered.contains("--flag"), "{rendered}");
        // Credentials in the URL are left out too.
        assert!(!rendered.contains("url-secret"), "{rendered}");
        let user_server = servers.iter().find(|server| server.name == "user-server");
        assert_eq!(
            user_server.and_then(|server| server.url.as_deref()),
            Some("https://mcp.example.com/mcp?api_key=")
        );

        assert_eq!(
            mcp_config_paths(std::slice::from_ref(&agent_dir), None).len(),
            2
        );
    }

    #[test]
    fn mcp_files_are_read_with_oh_my_pi_rules() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("mcp.json");
        let servers = |contents: &str, kind: McpFile| {
            fs::write(&file, contents).unwrap();
            let mut servers: Vec<_> = mcp_servers_from_file(&file, kind)
                .into_iter()
                .map(|server| (server.name, server.enabled))
                .collect();
            servers.sort();
            servers
        };

        // Only `mcpServers` is read, even next to a `servers` map.
        let both =
            r#"{"servers":{"other":{"command":"other"}},"mcpServers":{"own":{"command":"own"}}}"#;
        assert_eq!(servers(both, McpFile::Native), [("own".to_owned(), true)]);
        assert!(servers(r#"{"servers":{"other":{"command":"x"}}}"#, McpFile::Native).is_empty());
        // Plain JSON only: oh-my-pi reads nothing from a commented file.
        assert!(
            servers(
                "// note\n{\"mcpServers\":{\"a\":{\"command\":\"a\"}}}",
                McpFile::Native
            )
            .is_empty()
        );

        let flags = r#"{"mcpServers":{
            "bool-off":{"command":"a","enabled":false},
            "text-off":{"command":"a","enabled":"FALSE"},
            "zero":{"command":"a","enabled":"0"},
            "text-on":{"command":"a","enabled":"true"},
            "unreadable":{"command":"a","enabled":"no"},
            "disabled-key":{"command":"a","disabled":true}
        }}"#;
        let enabled = |kind| -> Vec<(String, bool)> { servers(flags, kind) };
        assert_eq!(
            enabled(McpFile::Native),
            [
                ("bool-off".to_owned(), false),
                ("disabled-key".to_owned(), true),
                ("text-off".to_owned(), false),
                ("text-on".to_owned(), true),
                ("unreadable".to_owned(), true),
                ("zero".to_owned(), false),
            ]
        );
        // The standalone loader reads a boolean only.
        assert_eq!(
            enabled(McpFile::Standalone),
            [
                ("bool-off".to_owned(), false),
                ("disabled-key".to_owned(), true),
                ("text-off".to_owned(), true),
                ("text-on".to_owned(), true),
                ("unreadable".to_owned(), true),
                ("zero".to_owned(), true),
            ]
        );
    }

    #[test]
    fn install_script_directories_are_candidates() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home");
        let custom = root.path().join("tools");
        let candidates =
            executable_candidates(std::slice::from_ref(&home), Some(custom.clone().into()));
        #[cfg(not(windows))]
        for expected in [custom.join("omp"), home.join(".local/bin/omp")] {
            assert!(candidates.contains(&expected), "{}", expected.display());
        }
        #[cfg(windows)]
        for expected in [
            custom.join("omp.exe"),
            home.join("AppData/Local/omp/omp.exe"),
        ] {
            assert!(candidates.contains(&expected), "{}", expected.display());
        }
        assert_eq!(
            executable_candidates(std::slice::from_ref(&home), Some("".into())).len(),
            candidates.len() - 1
        );
    }

    #[test]
    fn skill_roots_stop_at_the_repository_root() {
        let root = tempfile::tempdir().unwrap();
        let base = root.path().canonicalize().unwrap();
        let home = base.join("home");
        let agent_dir = home.join(".omp/agent");
        let repository = home.join("work/repository");
        let cwd = repository.join("crates/app");
        fs::create_dir_all(&cwd).unwrap();
        fs::create_dir_all(repository.join(".git")).unwrap();

        let roots = skill_roots(
            std::slice::from_ref(&home),
            std::slice::from_ref(&agent_dir),
            Some(&cwd),
        );
        for expected in [
            agent_dir.join("skills"),
            agent_dir.join("managed-skills"),
            home.join(".agent/skills"),
            home.join(".agents/skills"),
            cwd.join(".omp/skills"),
            cwd.join(".agent/skills"),
            cwd.join(".agents/skills"),
            repository.join("crates/.omp/skills"),
            repository.join(".omp/skills"),
            repository.join(".agent/skills"),
            repository.join(".agents/skills"),
        ] {
            assert!(roots.contains(&expected), "{}", expected.display());
        }
        assert!(!roots.contains(&home.join("work/.omp/skills")));
        assert!(!roots.contains(&home.join(".omp/skills")));
    }

    #[test]
    fn skill_roots_stop_at_the_home_directory_outside_a_repository() {
        let root = tempfile::tempdir().unwrap();
        let base = root.path().canonicalize().unwrap();
        let home = base.join("home");
        let agent_dir = home.join(".omp/agent");
        let cwd = home.join("notes/today");
        fs::create_dir_all(&cwd).unwrap();

        let roots = skill_roots(
            std::slice::from_ref(&home),
            std::slice::from_ref(&agent_dir),
            Some(&cwd),
        );
        assert!(roots.contains(&cwd.join(".omp/skills")));
        assert!(roots.contains(&home.join("notes/.omp/skills")));
        // The home directory is the user's root, not a project.
        assert!(!roots.contains(&home.join(".omp/skills")));
        assert!(!roots.contains(&base.join(".omp/skills")));

        let mut without_cwd = skill_roots(
            std::slice::from_ref(&home),
            std::slice::from_ref(&agent_dir),
            None,
        );
        without_cwd.sort();
        let mut expected = vec![
            home.join(".agent/skills"),
            home.join(".agents/skills"),
            agent_dir.join("managed-skills"),
            agent_dir.join("skills"),
        ];
        expected.sort();
        assert_eq!(without_cwd, expected);
    }
}
