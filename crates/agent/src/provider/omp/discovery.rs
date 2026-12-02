use std::{
    collections::BTreeSet,
    env, fs,
    path::{Path, PathBuf},
};

use agentdesktop_core::model::{Agent, McpServer};

use crate::provider::{metadata, vscode::discovery as vscode};

use super::{Omp, user_omp_agent_dir};

pub(super) fn discover() -> Option<Agent> {
    let homes = metadata::user_home_dirs();
    let agent_dirs: Vec<PathBuf> = homes.iter().map(|home| user_omp_agent_dir(home)).collect();
    let current = env::current_dir().ok();
    let (executable, version) = metadata::find_all_in_path("omp")
        .into_iter()
        .chain(
            executable_candidates(&homes)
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

fn executable_candidates(homes: &[PathBuf]) -> Vec<PathBuf> {
    let mut candidates = BTreeSet::new();
    for home in homes {
        #[cfg(not(windows))]
        candidates.extend([
            home.join(".local/bin/omp"),
            home.join(".bun/bin/omp"),
            home.join(".npm-global/bin/omp"),
        ]);
        #[cfg(windows)]
        candidates.extend([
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
    if fs::metadata(&path).ok()?.len() > MAX_VERSION_BYTES {
        return None;
    }
    let contents = fs::read_to_string(path).ok()?;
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
        .flat_map(|path| vscode::mcp_servers_from_json(&path))
        .collect()
}

/// oh-my-pi's own MCP files: the agent directory's, the project's `.omp`
/// ones, and the standalone files in the project root. Servers it imports
/// from other tools' project configuration are not inventoried.
fn mcp_config_paths(agent_dirs: &[PathBuf], cwd: Option<&Path>) -> Vec<PathBuf> {
    let mut paths = BTreeSet::new();
    for agent_dir in agent_dirs {
        paths.insert(agent_dir.join("mcp.json"));
        paths.insert(agent_dir.join(".mcp.json"));
    }
    if let Some(cwd) = cwd {
        let cwd = canonicalize_dir(cwd).unwrap_or_else(|| cwd.to_path_buf());
        paths.extend([
            cwd.join(".omp/mcp.json"),
            cwd.join(".omp/.mcp.json"),
            cwd.join("mcp.json"),
            cwd.join(".mcp.json"),
        ]);
    }
    paths.into_iter().collect()
}

/// oh-my-pi's own skills and the shared `.agents` ones: the user roots, plus
/// the project roots of every directory from the working directory up to the
/// repository root, or to a home directory outside a repository.
fn skill_roots(homes: &[PathBuf], agent_dirs: &[PathBuf], cwd: Option<&Path>) -> Vec<PathBuf> {
    let mut roots = BTreeSet::new();
    roots.extend(agent_dirs.iter().map(|directory| directory.join("skills")));
    roots.extend(homes.iter().map(|home| home.join(".agents/skills")));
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
            roots.insert(directory.join(".omp/skills"));
            roots.insert(directory.join(".agents/skills"));
            let boundary = match repository {
                Some(repository) => directory == repository,
                None => homes.iter().any(|home| home == directory),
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
        Omp, discover_mcp_servers, identify, mcp_config_paths, package_version, recorded_version,
        skill_roots,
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
            r#"{"mcpServers":{"user-server":{"type":"http","url":"https://mcp.example.com/mcp","headers":{"Authorization":"test-secret"}}}}"#,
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
            agent_dir.join("mcp.json"),
            agent_dir.join(".mcp.json"),
            project.join(".omp/mcp.json"),
            project.join(".omp/.mcp.json"),
            project.join("mcp.json"),
            project.join(".mcp.json"),
        ] {
            assert!(paths.contains(&expected), "{}", expected.display());
        }
        assert_eq!(paths.len(), 6);

        let servers = discover_mcp_servers(std::slice::from_ref(&agent_dir), Some(&project));
        let mut names: Vec<_> = servers.iter().map(|server| server.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["project-server", "user-server"]);
        let rendered = serde_json::to_string(&servers).unwrap();
        assert!(!rendered.contains("test-secret"), "{rendered}");
        assert!(!rendered.contains("--flag"), "{rendered}");

        assert_eq!(
            mcp_config_paths(std::slice::from_ref(&agent_dir), None).len(),
            2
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
            home.join(".agents/skills"),
            cwd.join(".omp/skills"),
            cwd.join(".agents/skills"),
            repository.join("crates/.omp/skills"),
            repository.join(".omp/skills"),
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
        assert!(roots.contains(&home.join(".omp/skills")));
        assert!(!roots.contains(&base.join(".omp/skills")));

        let without_cwd = skill_roots(
            std::slice::from_ref(&home),
            std::slice::from_ref(&agent_dir),
            None,
        );
        assert_eq!(
            without_cwd,
            [home.join(".agents/skills"), agent_dir.join("skills")]
        );
    }
}
