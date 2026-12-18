use std::{
    env,
    path::{Path, PathBuf},
    process::Command,
};

fn main() {
    // Generate the native desktop application context.
    tauri_build::build();
    embed_build_info();
}

/// Runs git in the crate directory; `None` when git is missing or fails.
fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?.trim().to_owned();
    (!text.is_empty()).then_some(text)
}

/// Embeds the version, commit and commit date shown in the About card.
/// Git is optional: without it the build falls back and never fails.
fn embed_build_info() {
    println!("cargo:rerun-if-env-changed=AGENTDESKTOP_VERSION");
    watch_git_state();

    let commit = git(&["rev-parse", "HEAD"]);
    let commit_date =
        git(&["log", "-1", "--format=%cI"]).and_then(|date| date.get(..10).map(str::to_owned));
    // `git describe` gives `0.8.0-3-g50e84d1`; never `+g<sha>`, which reads as a release.
    let version = env::var("AGENTDESKTOP_VERSION")
        .ok()
        .filter(|version| !version.trim().is_empty())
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
    ];
    if let Some(branch) = git(&["symbolic-ref", "-q", "HEAD"]) {
        watched.push(common_dir.join(Path::new(&branch)));
    }
    for path in watched.iter().filter(|path| path.exists()) {
        println!("cargo:rerun-if-changed={}", path.display());
    }
}
