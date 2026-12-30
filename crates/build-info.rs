//! Build script helper shared by the desktop app and the controller.
//! Embeds AGENTDESKTOP_BUILD_VERSION, AGENTDESKTOP_GIT_COMMIT and AGENTDESKTOP_COMMIT_DATE.

use std::{
    env,
    path::{Path, PathBuf},
    process::Command,
};

/// Runs git in the crate directory; `None` when git is missing or fails.
fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?.trim().to_owned();
    (!text.is_empty()).then_some(text)
}

/// Reads a build input; empty and `unknown` count as unset.
fn env_value(name: &str) -> Option<String> {
    println!("cargo:rerun-if-env-changed={name}");
    env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty() && !value.eq_ignore_ascii_case("unknown"))
}

/// Each value comes from its env var first, then git. Without either the
/// build still succeeds: version falls back and commit and date stay empty.
pub fn embed() {
    let version_env = env_value("AGENTDESKTOP_VERSION");
    // `git describe` from outside the build, for builds without .git. Unlike
    // AGENTDESKTOP_VERSION it leaves agentdesktop_core::VERSION unchanged.
    let describe_env = env_value("AGENTDESKTOP_DESCRIBE")
        .map(|described| described.trim_start_matches('v').to_owned())
        .filter(|described| !described.contains('+'));
    let commit_env = env_value("AGENTDESKTOP_SOURCE_COMMIT");
    let date_env = env_value("AGENTDESKTOP_SOURCE_DATE");
    watch_git_state();

    let commit = commit_env.or_else(|| git(&["rev-parse", "HEAD"]));
    let commit_date = date_env.or_else(|| {
        git(&["log", "-1", "--format=%cI"]).and_then(|date| date.get(..10).map(str::to_owned))
    });
    // `git describe` gives `0.8.0-3-g50e84d1`; never `+g<sha>`, which reads as a release.
    let version = version_env
        .or(describe_env)
        .or_else(|| {
            git(&[
                "describe",
                "--tags",
                "--match",
                "v*",
                "--long",
                "--abbrev=7",
            ])
            .map(|described| described.trim_start_matches('v').to_owned())
        })
        .or_else(|| {
            commit
                .as_deref()
                .and_then(|sha| sha.get(..7))
                .map(|short| format!("0.0.0-{short}"))
        })
        .unwrap_or_else(|| env::var("CARGO_PKG_VERSION").unwrap_or_default());

    println!("cargo:rustc-env=AGENTDESKTOP_BUILD_VERSION={version}");
    println!(
        "cargo:rustc-env=AGENTDESKTOP_GIT_COMMIT={}",
        commit.unwrap_or_default()
    );
    println!(
        "cargo:rustc-env=AGENTDESKTOP_COMMIT_DATE={}",
        commit_date.unwrap_or_default()
    );
}

/// Rebuilds after a commit, checkout or new tag. Worktrees keep HEAD in their
/// own git dir and refs in the common dir, so both are watched.
fn watch_git_state() {
    let cwd = env::current_dir().unwrap_or_default();
    let absolute = |path: String| -> PathBuf {
        let path = PathBuf::from(path);
        if path.is_absolute() {
            path
        } else {
            cwd.join(path)
        }
    };
    let Some(git_dir) = git(&["rev-parse", "--git-dir"]).map(absolute) else {
        return;
    };
    let common_dir = git(&["rev-parse", "--git-common-dir"])
        .map(absolute)
        .unwrap_or_else(|| git_dir.clone());

    // logs/HEAD also catches commits to a branch that only lives in packed-refs.
    let mut watched = vec![
        git_dir.join("HEAD"),
        git_dir.join("logs/HEAD"),
        common_dir.join("packed-refs"),
        common_dir.join("refs/tags"),
        common_dir.join("reftable"),
    ];
    if let Some(branch) = git(&["symbolic-ref", "-q", "HEAD"]) {
        watched.push(common_dir.join(Path::new(&branch)));
    }
    for path in watched.iter().filter(|path| path.exists()) {
        println!("cargo:rerun-if-changed={}", path.display());
    }
}
