use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    process::Command,
};

use agentdesktop_core::model::Agent;

use crate::provider::metadata;

use super::Goose;

pub(super) fn discover() -> Option<Agent> {
    let executable = metadata::find_executable(Goose::ID, executable_candidates())?;
    Some(Agent {
        version: version(&executable),
        executable,
        kind: Goose::ID.to_owned(),
        mcp_servers: Vec::new(),
        skills: Vec::new(),
    })
}

/// Goose Desktop shares the CLI's configuration, so it is inventoried but never
/// managed. Only known install locations are checked; `PATH` would find the CLI.
pub(super) fn discover_desktop() -> Option<Agent> {
    let executable = desktop_executable_candidates()
        .into_iter()
        .find(|candidate| candidate.is_file())?;
    Some(Agent {
        version: desktop_version(&executable),
        executable,
        kind: DESKTOP_ID.to_owned(),
        mcp_servers: Vec::new(),
        skills: Vec::new(),
    })
}

pub(super) const DESKTOP_ID: &str = "goose-desktop";

fn desktop_executable_candidates() -> Vec<PathBuf> {
    let mut candidates = BTreeSet::new();
    #[cfg(target_os = "macos")]
    {
        candidates.insert(PathBuf::from(
            "/Applications/Goose.app/Contents/MacOS/Goose",
        ));
        for home in metadata::user_home_dirs() {
            candidates.insert(home.join("Applications/Goose.app/Contents/MacOS/Goose"));
        }
    }
    #[cfg(windows)]
    for home in metadata::user_home_dirs() {
        candidates.insert(home.join("AppData/Local/Programs/Goose/Goose.exe"));
    }
    #[cfg(windows)]
    for root in [
        metadata::env_path("ProgramFiles"),
        metadata::env_path("ProgramFiles(x86)"),
    ]
    .into_iter()
    .flatten()
    {
        candidates.insert(root.join("Goose/Goose.exe"));
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    candidates.extend([
        PathBuf::from("/opt/Goose/goose"),
        PathBuf::from("/usr/lib/goose/goose"),
    ]);
    candidates.into_iter().collect()
}

fn desktop_version(executable: &Path) -> Option<String> {
    let mut archives = BTreeSet::new();
    if let Some(directory) = executable.parent() {
        archives.insert(directory.join("resources/app.asar"));
        archives.insert(directory.join("../Resources/app.asar"));
    }
    archives
        .into_iter()
        .find_map(|archive| metadata::electron_asar_version(&archive, "Goose"))
}

fn executable_candidates() -> Vec<PathBuf> {
    let mut candidates = BTreeSet::new();
    for home in metadata::user_home_dirs() {
        candidates.insert(home.join(".local/bin/goose"));
        candidates.insert(home.join(".cargo/bin/goose"));
        #[cfg(windows)]
        {
            candidates.insert(home.join(".local/bin/goose.exe"));
            candidates.insert(home.join(".cargo/bin/goose.exe"));
        }
    }
    #[cfg(target_os = "macos")]
    candidates.extend([
        PathBuf::from("/opt/homebrew/bin/goose"),
        PathBuf::from("/usr/local/bin/goose"),
    ]);
    candidates.into_iter().collect()
}

fn version(executable: &Path) -> Option<String> {
    let output = Command::new(executable).arg("--version").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let output = String::from_utf8(output.stdout).ok()?;
    output.split_whitespace().find_map(|part| {
        let part = part
            .trim_start_matches('v')
            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-' && c != '+');
        let core = part.split_once(['-', '+']).map_or(part, |(core, _)| core);
        let components: Vec<_> = core.split('.').collect();
        (components.len() == 3
            && components.iter().all(|component| {
                !component.is_empty() && component.bytes().all(|byte| byte.is_ascii_digit())
            }))
        .then(|| part.to_owned())
    })
}

#[cfg(test)]
mod tests {
    use super::{desktop_version, version};

    /// Writes a minimal ASAR whose only file is a `package.json` for `product`.
    fn write_asar(path: &std::path::Path, product: &str, app_version: &str) {
        let contents = format!(r#"{{"productName":"{product}","version":"{app_version}"}}"#);
        let index = format!(
            r#"{{"files":{{"package.json":{{"size":{},"offset":"0"}}}}}}"#,
            contents.len()
        );
        let json_size = index.len() as u32;
        // Header pickle: payload size (4), then the string length prefix and JSON.
        let mut header = Vec::new();
        header.extend(4_u32.to_le_bytes());
        header.extend(json_size.to_le_bytes());
        header.extend(index.as_bytes());
        let mut bytes = Vec::new();
        bytes.extend(4_u32.to_le_bytes());
        bytes.extend((header.len() as u32).to_le_bytes());
        bytes.extend(&header);
        bytes.extend(contents.as_bytes());
        std::fs::write(path, bytes).unwrap();
    }

    #[test]
    fn reads_desktop_version_from_the_packaged_asar() {
        let root = tempfile::tempdir().unwrap();
        let executable = root.path().join("Goose");
        std::fs::write(&executable, "").unwrap();
        let resources = root.path().join("resources");
        std::fs::create_dir(&resources).unwrap();
        write_asar(&resources.join("app.asar"), "Goose", "2.4.1");
        assert_eq!(desktop_version(&executable).as_deref(), Some("2.4.1"));
    }

    #[test]
    fn ignores_an_asar_for_a_different_product() {
        let root = tempfile::tempdir().unwrap();
        let executable = root.path().join("Goose");
        std::fs::write(&executable, "").unwrap();
        let resources = root.path().join("resources");
        std::fs::create_dir(&resources).unwrap();
        write_asar(&resources.join("app.asar"), "Other", "9.9.9");
        assert_eq!(desktop_version(&executable), None);
    }

    #[cfg(unix)]
    #[test]
    fn reads_version_from_goose_executable() {
        use std::{fs, os::unix::fs::PermissionsExt};

        let root = tempfile::tempdir().unwrap();
        let executable = root.path().join("goose");
        fs::write(&executable, "#!/bin/sh\necho 'goose version v1.2.3'\n").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(version(&executable).as_deref(), Some("1.2.3"));
    }
}
