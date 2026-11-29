//! Sandboxed launch of a managed program in a Windows AppContainer (MXC).
//!
//! `POST /v1/launch` writes an MXC request into a private launch directory,
//! registers a relay session and starts `wxc-exec.exe` on it. The box reaches
//! the gateway only through the local LLM proxy's relay. Everything that
//! touches the host (environment, filesystem, process creation, credentials)
//! goes through the traits below, so the behaviour is testable on every
//! platform; the production implementations live in [`host`].

use std::{
    collections::BTreeMap,
    io,
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use crate::{api, secure_fs};
use agentdesktop_core::{
    config::{ContainmentEgress, ContainmentStartupConfig, DaemonConfig},
    model::{
        ConsoleAttach, ContainmentInfo, DaemonScope, Launch, LaunchConsole, LaunchRequest,
        LaunchStatus, LlmGatewayCredential, WslLaunchEnded, WslLaunchGrant, WslLaunchRequest,
        WslLaunchStarted,
    },
};
use anyhow::Context;
use async_trait::async_trait;
use axum::{
    Json, Router,
    extract::{Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};

pub(crate) mod console;
pub(crate) mod engine;
pub mod git_ssh;
pub mod host;
pub mod integrity;
pub(crate) mod plan;
#[cfg(test)]
mod posix_tests;
pub(crate) mod profile;
pub(crate) mod ssh;
#[cfg(test)]
mod tests;
pub(crate) mod wrap;
#[cfg(test)]
mod wrap_tests;
#[cfg(test)]
mod writer_tests;
pub(crate) mod wsl_channel;
#[cfg(target_os = "linux")]
pub(crate) mod wsl_helper;
pub(crate) mod wsl_scan;
pub(crate) mod wsl_scanner;
#[cfg(target_os = "linux")]
pub(crate) mod wsl_ssh;

/// Exited launches kept in the registry after the running ones.
const KEPT_EXITED: usize = 32;
/// How long the handler watches a fresh box for an early exit; the ssh
/// pipe setup polls for the box process within the same window (AC 3).
pub(crate) const EARLY_EXIT_WATCH: Duration = Duration::from_secs(3);
/// Poll cadence for the exit of a running launch.
const POLL_INTERVAL: Duration = Duration::from_secs(1);
/// Bytes of `wxc-exec.log` returned with an early-exit error.
const LOG_TAIL: usize = 4096;

/// Startup snapshot for `daemon-info`. `None` when `daemon.containment` is
/// unconfigured; otherwise `available` only with
/// `user && windows && exists(executor)`.
/// The managed-settings posture fields are filled per request by `api::daemon_info`.
///
/// `daemon.claudeCode.config` (`_claude_settings_overridden`) no longer
/// gates containment as a whole: it refuses Claude Code launches only, in
/// the launch handler, because only the Claude box reads
/// `<home>\.claude\settings.json`.
pub fn containment_info(
    cfg: Option<&ContainmentStartupConfig>,
    user: bool,
    windows: bool,
    _claude_settings_overridden: bool,
    exists: &dyn Fn(&Path) -> bool,
    engine_name: &'static str,
) -> Option<ContainmentInfo> {
    let cfg = cfg?;
    let executor = cfg.executor.display().to_string();
    let error = if !user {
        Some("requires user mode".to_owned())
    } else if !windows {
        Some("Windows and Linux only".to_owned())
    } else if !exists(&cfg.executor) {
        Some(format!("executor not found: {executor}"))
    } else {
        None
    };
    Some(ContainmentInfo {
        executor,
        engine: engine_name.to_owned(),
        available: error.is_none(),
        error,
        managed_settings_source: None,
        managed_hooks_locked: false,
        managed_mcp_locked: false,
        managed_settings_error: None,
        // Per-program posture is filled per request from the device-local
        // violation ledger (`api::daemon_info`), not here.
        programs: BTreeMap::new(),
        wsl_distros: BTreeMap::new(),
    })
}

/// Identity of the process at the other end of a pipe connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PipePeer {
    /// SID string of the peer's token user; `None` when it could not be read.
    pub user_sid: Option<String>,
    /// Whether the peer runs in an AppContainer.
    pub app_container: bool,
    /// Process id of the peer (`GetNamedPipeClientProcessId`); `None` when it
    /// could not be read.
    pub pid: Option<u32>,
}

/// `user_sid == daemon_sid` and `!app_container`; a missing peer or an
/// unreadable SID is never allowed.
pub fn peer_allowed(peer: Option<&PipePeer>, daemon_sid: Option<&str>) -> bool {
    match (peer, daemon_sid) {
        (Some(peer), Some(daemon_sid)) => {
            !peer.app_container && peer.user_sid.as_deref() == Some(daemon_sid)
        }
        _ => false,
    }
}

/// Reads the identity of process `pid` (`TokenUser`, `TokenIsAppContainer`).
#[cfg(windows)]
pub use host::peer_identity;

/// `O:<sid>D:P(A;;GA;;;SY)(A;;GA;;;<sid>)`: the user-mode pipe is owned by
/// the daemon's own user and admits SYSTEM and that user only. The explicit
/// owner is what the client's owner check reads.
pub fn user_mode_pipe_sddl(sid: &str) -> String {
    format!("O:{sid}D:P(A;;GA;;;SY)(A;;GA;;;{sid})")
}

/// The system daemon's pipe: owned by SYSTEM (explicit, so the client's owner
/// check does not depend on the token's default owner), full access for
/// SYSTEM and Administrators, read/write for interactive users.
pub const SYSTEM_PIPE_SDDL: &str = "O:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathKind {
    pub is_dir: bool,
}

pub trait CwdFs {
    fn canonicalize(&self, p: &Path) -> io::Result<PathBuf>;
    fn kind(&self, p: &Path) -> io::Result<PathKind>;
}

/// Raw (uncanonicalised) directories the workspace must not be, or be under.
#[derive(Clone, Debug)]
pub struct CwdContext {
    pub home: PathBuf,
    pub state_dir: PathBuf,
    pub system_dirs: Vec<PathBuf>,
    pub denied: Vec<PathBuf>,
    pub app_data: Vec<PathBuf>,
}

/// Characters `cmd.exe` interprets inside a quoted path.
const PATH_FORBIDDEN: [char; 3] = ['"', '%', '!'];

/// Removes the `\\?\` (and `\\?\UNC\`) prefix `canonicalize` adds on Windows.
fn strip_verbatim(path: PathBuf) -> PathBuf {
    let Some(text) = path.to_str() else {
        return path;
    };
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path
    }
}

/// The form two paths are compared in: as they are on Unix, lower-cased on
/// Windows (NTFS is case-insensitive by default).
fn comparable(path: &Path) -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(path.to_string_lossy().to_lowercase())
    } else {
        path.to_owned()
    }
}

fn is_under(path: &Path, directory: &Path) -> bool {
    comparable(path).starts_with(comparable(directory))
}

/// A drive, volume or UNC share root: no normal component at all.
fn is_root(path: &Path) -> bool {
    !path
        .components()
        .any(|component| matches!(component, Component::Normal(_)))
}

/// Canonicalises `cwd` and applies the workspace rules; returns the canonical
/// path (`\\?\` stripped) or the reason for the rejection.
pub fn validate_cwd(cwd: &Path, ctx: &CwdContext, fs: &dyn CwdFs) -> Result<PathBuf, String> {
    let text = cwd.to_string_lossy();
    if text.contains(PATH_FORBIDDEN) {
        return Err("workspace path contains a character cmd.exe interprets".to_owned());
    }
    let canonical = fs
        .canonicalize(cwd)
        .map(strip_verbatim)
        .map_err(|error| format!("workspace {}: {error}", cwd.display()))?;
    match fs.kind(&canonical) {
        Ok(PathKind { is_dir: true }) => {}
        Ok(PathKind { is_dir: false }) => {
            return Err(format!("workspace {} is not a directory", cwd.display()));
        }
        Err(error) => return Err(format!("workspace {}: {error}", cwd.display())),
    }
    if canonical.to_string_lossy().contains(PATH_FORBIDDEN) {
        return Err("workspace path contains a character cmd.exe interprets".to_owned());
    }
    if is_root(&canonical) {
        return Err("workspace may not be a drive or share root".to_owned());
    }
    // Context directories are compared in their canonical form too, so a
    // junction or symlink to one of them is caught; a directory that does not
    // exist (such as `%ProgramFiles(x86)%` on ARM) still guards by its raw path.
    let canonical_dir = |raw: &Path| {
        fs.canonicalize(raw)
            .map(strip_verbatim)
            .unwrap_or_else(|_| raw.to_owned())
    };
    let home = canonical_dir(&ctx.home);
    if is_under(&home, &canonical) {
        return Err("workspace may not be the home directory or one of its ancestors".to_owned());
    }
    let mut guarded: Vec<(PathBuf, &str)> = vec![
        (canonical_dir(&ctx.state_dir), "the daemon state directory"),
        (canonical_dir(&home.join("AppData")), "AppData"),
        (
            canonical_dir(&home.join(".claude")),
            "the Claude Code directory",
        ),
        // The harness homes (and the box-private state of every program)
        // live under `~\.agentdesktop`; a workspace grant there would widen
        // the box to another program's home and pins.
        (
            canonical_dir(&home.join(".agentdesktop")),
            "the agentdesktop harness directory",
        ),
    ];
    guarded.extend(
        ctx.system_dirs
            .iter()
            .map(|dir| (canonical_dir(dir), "a system directory")),
    );
    guarded.extend(
        ctx.denied
            .iter()
            .map(|dir| (canonical_dir(dir), "a denied directory")),
    );
    guarded.extend(
        ctx.app_data
            .iter()
            .map(|dir| (canonical_dir(dir), "AppData")),
    );
    for (directory, what) in guarded {
        if is_under(&canonical, &directory) {
            return Err(format!(
                "workspace may not be under {what} ({})",
                directory.display()
            ));
        }
        if is_under(&directory, &canonical) {
            return Err(format!(
                "workspace may not contain {what} ({})",
                directory.display()
            ));
        }
    }
    Ok(canonical)
}

pub trait ProgramFs {
    fn canonicalize(&self, p: &Path) -> io::Result<PathBuf>;
    fn is_file(&self, p: &Path) -> bool;
}

/// Finds the native `claude.exe` for the daemon's user: `<home>\.local\bin`
/// first, then each daemon `PATH` directory.
pub fn resolve_program(
    home: &Path,
    path_dirs: &[PathBuf],
    fs: &dyn ProgramFs,
) -> Result<PathBuf, String> {
    resolve_program_for(&profile::CLAUDE_CODE, home, path_dirs, fs)
}

/// The refusal for a program whose native executable was not found. npm
/// shims (`.cmd`, `.ps1`, extensionless) never match: only the native exe
/// does.
fn program_not_found(profile: &profile::ProgramProfile) -> String {
    let message = format!(
        "{} native install ({}) not found for this user; npm installs are not supported in the box",
        profile.display_name, profile.exe_name
    );
    if profile.is_claude() {
        message
    } else {
        format!(
            "{message} (place the native {} in ~\\.local\\bin)",
            profile.exe_name
        )
    }
}

/// The native executable of `profile` for the daemon's user, from the
/// profile's home candidates, then each daemon `PATH` directory. A
/// candidate counts only when it really lives under the user's home or a
/// `PATH` directory: both sides canonical, so a junction elsewhere is
/// caught.
pub(crate) fn resolve_program_for(
    profile: &profile::ProgramProfile,
    home: &Path,
    path_dirs: &[PathBuf],
    fs: &dyn ProgramFs,
) -> Result<PathBuf, String> {
    resolve_program_styled(profile, home, path_dirs, fs, plan::PathStyle::Windows)
}

/// `resolve_program_for` on a host of `style`: a POSIX host has the program
/// under its name without the `.exe` suffix.
pub(crate) fn resolve_program_styled(
    profile: &profile::ProgramProfile,
    home: &Path,
    path_dirs: &[PathBuf],
    fs: &dyn ProgramFs,
    style: plan::PathStyle,
) -> Result<PathBuf, String> {
    let exe_name = match style {
        plan::PathStyle::Windows => profile.exe_name,
        plan::PathStyle::Posix => profile.exe_name.trim_end_matches(".exe"),
    };
    // An empty entry (a trailing `;` in PATH) would make every path "under" it.
    let path_dirs: Vec<&Path> = path_dirs
        .iter()
        .map(PathBuf::as_path)
        .filter(|dir| !dir.as_os_str().is_empty())
        .collect();
    let mut candidates: Vec<PathBuf> = profile
        .home_candidates
        .iter()
        .map(|relative| join_segments(home, relative).join(exe_name))
        .collect();
    candidates.extend(path_dirs.iter().map(|dir| dir.join(exe_name)));
    // A candidate counts only when it really lives under the user's home or a
    // PATH directory: both sides canonical, so a junction elsewhere is caught.
    let mut roots: Vec<PathBuf> = Vec::new();
    for root in std::iter::once(home).chain(path_dirs.iter().copied()) {
        roots.push(root.to_owned());
        if let Ok(canonical) = fs.canonicalize(root) {
            roots.push(strip_verbatim(canonical));
        }
    }
    for candidate in candidates {
        if !fs.is_file(&candidate) {
            continue;
        }
        let Ok(canonical) = fs.canonicalize(&candidate).map(strip_verbatim) else {
            continue;
        };
        if roots.iter().any(|root| is_under(&canonical, root)) {
            return Ok(canonical);
        }
    }
    Err(program_not_found(profile))
}

/// Characters `cmd.exe` interprets even inside double quotes (`%`, `!`) or that
/// end or split the command (`" ^ & | < >`).
const ARG_FORBIDDEN: [char; 8] = ['"', '%', '^', '&', '|', '<', '>', '!'];

/// `check_args` for the host's command line: `cmd.exe` rules on Windows;
/// on POSIX every argument is single-quoted for `sh`, and only control
/// characters are refused.
pub fn check_args_for(style: plan::PathStyle, args: &[String]) -> Result<Vec<String>, String> {
    match style {
        plan::PathStyle::Windows => check_args(args),
        plan::PathStyle::Posix => args
            .iter()
            .map(|arg| {
                if arg
                    .chars()
                    .any(|character| character.is_control() && character != '\t')
                {
                    return Err("argument contains a control character".to_owned());
                }
                Ok(sh_quote(arg))
            })
            .collect(),
    }
}

/// One word for `sh`: single-quoted, with each `'` written as `'\''`.
pub(crate) fn sh_quote(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

/// Rejects arguments `cmd.exe` would interpret and quotes the others.
pub fn check_args(args: &[String]) -> Result<Vec<String>, String> {
    args.iter()
        .map(|arg| {
            if arg.contains(ARG_FORBIDDEN)
                || arg
                    .chars()
                    .any(|character| character.is_control() && character != '\t')
            {
                return Err("argument contains a character cmd.exe interprets".to_owned());
            }
            if arg.is_empty() {
                return Ok("\"\"".to_owned());
            }
            if !arg.contains([' ', '\t']) {
                return Ok(arg.clone());
            }
            // Inside quotes a trailing backslash would escape the closing
            // quote; the Windows argument parser wants each one doubled.
            let trailing = arg.len() - arg.trim_end_matches('\\').len();
            Ok(format!(
                "\"{}{}\"",
                &arg[..arg.len() - trailing],
                "\\".repeat(trailing * 2)
            ))
        })
        .collect()
}

/// Everything `plan` may use. Paths are Windows-style strings in a
/// `PathBuf`; `exists` is called with `\`-joined paths.
pub struct LaunchInput<'a> {
    /// How paths and the command line are written (the host's style).
    pub style: plan::PathStyle,
    /// The relay on the host, for a box that reaches it through the engine's
    /// proxy gateway; `None` when the box shares host loopback.
    pub host_proxy: Option<std::net::SocketAddr>,
    pub launch_id: String,
    pub executable: PathBuf,
    pub client_exe_dir: PathBuf,
    pub cwd: PathBuf,
    /// Already quoted by `check_args`.
    pub args: Vec<String>,
    pub home: PathBuf,
    pub state_dir: PathBuf,
    pub launch_dir: PathBuf,
    pub git_dir: Option<PathBuf>,
    pub program_files_claude: Option<PathBuf>,
    pub egress: agentdesktop_core::config::ContainmentEgress,
    pub relay_base_url: String,
    pub pairing: String,
    pub base_env: BTreeMap<String, String>,
    /// Whether `daemon.containment.git.ssh.hosts` is non-empty: only then do
    /// the ssh env vars and file grants enter the request (AC 6; a launch
    /// without ssh keeps byte-identical request bytes, AC 9).
    pub ssh_enabled: bool,
    /// How the boxed program's console is provided (window or the client's).
    pub console: plan::ConsolePlan,
    pub exists: &'a dyn Fn(&Path) -> bool,
    pub is_dir: &'a dyn Fn(&Path) -> bool,
}

/// A path as the request carries it: `\` separators only.
pub(crate) fn win(path: &Path) -> String {
    path.to_string_lossy().replace('/', "\\")
}

/// `plan_program` for Claude Code (no model to inject); the byte oracles
/// and the request snapshot go through it.
#[cfg(test)]
pub(crate) fn plan(input: &LaunchInput, profile: &profile::ProgramProfile) -> plan::LaunchPlan {
    plan_program(input, profile, None)
}

/// `base` joined with a `\`-joined relative path, one `Path::join` per
/// segment (the integrity watch and the host-side reads use real paths).
pub(crate) fn join_segments(base: &Path, relative: &str) -> PathBuf {
    relative
        .split('\\')
        .fold(base.to_owned(), |path, segment| path.join(segment))
}

/// The search path of a POSIX box before the program's own directories: the
/// directories the engine's read-only baseline provides.
/// System-wide configuration directories masked in a POSIX box, by program.
///
/// OpenCode's carries the daemon's credential plugin, which talks to the
/// daemon's socket; the socket is not in the box and the box gets its
/// provider inline.
///
/// Copilot CLI accepts its managed settings only from a file owned by root.
/// In the box's user namespace a root-owned file shows the overflow owner,
/// so Copilot rejects it, treats the device policy as undetermined and turns
/// its own sandbox on, which cannot run inside the box. Masked, the file is
/// simply absent. The daemon's pre-flight reads the real file on the host.
const POSIX_MASKED_SYSTEM_CONFIG: [(&str, &str); 2] = [
    ("opencode", "/etc/opencode"),
    ("copilot", "/etc/github-copilot"),
];

/// The `.git` entry a POSIX plan cannot deny while it is absent.
const POSIX_GIT_COMMONDIR: &str = "commondir";

/// The temp directory of a POSIX box: the backend's private `/tmp`.
const POSIX_BOX_TMP: &str = "/tmp";

/// System tool directories outside the MXC bubblewrap baseline, granted
/// read-only to a POSIX box when they exist.
const POSIX_SYSTEM_TOOL_DIRS: [&str; 2] = ["/usr/local", "/opt"];

const POSIX_SYSTEM_PATH: [&str; 6] = [
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
];

/// Resolves a launch input into a plan for `profile`: the
/// canonical executable, validated args, final environment, and
/// existence-filtered paths. Existence filtering reflects MXC's grant rules.
/// `model` is the resolved model (OpenCode: `programs.openCode.model`;
/// Copilot: `copilot_wire_model`; Claude: `None`). Pure: no host
/// environment or filesystem reads beyond `input.exists` and `input.is_dir`.
pub(crate) fn plan_program(
    input: &LaunchInput,
    profile: &profile::ProgramProfile,
    model: Option<&str>,
) -> plan::LaunchPlan {
    let shared = &profile::SHARED;
    let style = input.style;
    let posix = style == plan::PathStyle::Posix;
    let win = |path: &Path| style.render(path);
    let join = |base: &str, rest: &str| style.join(base, rest);
    let join_relative = join;
    let exists = |path: &str| (input.exists)(Path::new(path));
    let is_dir = |path: &str| (input.is_dir)(Path::new(path));
    let cwd = win(&input.cwd);
    let home = win(&input.home);
    let launch_dir = win(&input.launch_dir);
    let executable = win(&input.executable);
    let client_exe_dir = win(&input.client_exe_dir);
    let exe_dir = executable
        .rsplit_once(style.sep())
        .map(|(dir, _)| dir.to_owned())
        .unwrap_or_default();
    let git_dir = input.git_dir.as_deref().map(win);
    let claude = profile.claude_home.as_ref();
    let claude_dir = claude.map(|claude| join(&home, claude.dir));
    let harness_root = join_relative(&home, profile::HARNESS_ROOT);
    let tmp = join(&launch_dir, "tmp");

    let path = if posix {
        // The backend's baseline directories, then the program's own.
        let mut path: Vec<String> = POSIX_SYSTEM_PATH
            .iter()
            .map(|dir| (*dir).to_owned())
            .collect();
        path.push(exe_dir.clone());
        path.push(client_exe_dir.clone());
        path.join(":")
    } else {
        let system_root = input
            .base_env
            .get("SystemRoot")
            .cloned()
            .unwrap_or_else(|| r"C:\Windows".to_owned());
        let mut path = vec![
            join(&system_root, "System32"),
            system_root.clone(),
            join(&system_root, r"System32\WindowsPowerShell\v1.0"),
        ];
        if input.ssh_enabled {
            path.push(join(&system_root, r"System32\OpenSSH"));
        }
        if let Some(git_dir) = &git_dir {
            path.push(join(git_dir, "cmd"));
        }
        path.push(exe_dir.clone());
        path.push(client_exe_dir.clone());
        path.join(";")
    };

    let mut env = input.base_env.clone();
    env.insert("PATH".into(), path);
    if posix {
        // The box has a private `/tmp` of its own. The launch directory is no
        // temp directory here: Unix socket paths are limited to 108 bytes, and
        // programs that put sockets under `TMPDIR` (Chromium does) fail with a
        // path as long as the launch directory's.
        env.insert("TMPDIR".into(), POSIX_BOX_TMP.into());
    } else {
        env.insert("TEMP".into(), tmp.clone());
        env.insert("TMP".into(), tmp.clone());
    }
    if let (Some(claude), Some(claude_dir)) = (claude, &claude_dir) {
        env.insert(claude.config_env.to_owned(), claude_dir.clone());
    }
    for (key, value) in profile.fixed_env {
        if posix && profile::WINDOWS_ONLY_ENV.contains(key) {
            continue;
        }
        env.insert((*key).to_owned(), (*value).to_owned());
    }
    // The relay and the session pairing, the only way to the model.
    match profile.injection {
        profile::InjectionStrategy::Env { base_url, headers } => {
            env.insert(base_url.to_owned(), input.relay_base_url.clone());
            env.insert(
                headers.to_owned(),
                format!("{}: {}", crate::llm_proxy::PAIRING_HEADER, input.pairing),
            );
        }
        profile::InjectionStrategy::OpenCodeInlineConfig => {
            // The handler refuses an unset or empty OpenCode model (409)
            // before a plan is built.
            debug_assert!(
                model.is_some_and(|model| !model.is_empty()),
                "an OpenCode plan needs a model"
            );
            env.insert(
                "OPENCODE_CONFIG_CONTENT".into(),
                opencode_config_content(
                    &input.relay_base_url,
                    &input.pairing,
                    model.unwrap_or_default(),
                )
                .to_string(),
            );
        }
    }
    if let (Some(key), Some(model)) = (profile.model_env, model) {
        env.insert(key.to_owned(), model.to_owned());
    }
    if let Some(harness) = &profile.harness_home {
        for (key, relative) in harness.env_dirs {
            env.insert((*key).to_owned(), join_relative(&harness_root, relative));
        }
    }
    env.insert("HOME".into(), home.clone());
    // AC 6: the box's git reads only the generated per-launch gitconfig.
    // GIT_CONFIG_GLOBAL replaces both global files (XDG and ~/.gitconfig),
    // which also fixes the documented [include] fail-closed breakage and
    // stops the box reading PATs out of the user's configuration. OpenCode's
    // `XDG_CONFIG_HOME` redirect therefore does not make git read anything in
    // the harness home.
    let git_config = join(&launch_dir, GIT_CONFIG_FILE);
    env.insert("GIT_CONFIG_GLOBAL".into(), git_config.clone());
    // A 401 or refusal fails fast instead of git prompting on a console
    // that cannot answer.
    env.insert("GIT_TERMINAL_PROMPT".into(), "0".into());
    // AC 6: with ssh hosts configured, the box's ssh talks to the per-launch
    // agent pipe (`IdentityAgent` did not work on Windows OpenSSH; the pipe
    // travels in SSH_AUTH_SOCK) and git runs ssh with the generated
    // per-launch client configuration. The pipe itself is created after
    // spawn, once the box's AppContainer SID can be read.
    if input.ssh_enabled && posix {
        // A POSIX box: the agent is a Unix socket in the launch directory,
        // and git runs ssh through `sh`, which works there.
        let sockets = join(&launch_dir, POSIX_SSH_SOCKET_DIR);
        env.insert(
            "SSH_AUTH_SOCK".into(),
            join(&sockets, POSIX_SSH_AGENT_SOCKET),
        );
        env.insert(
            "GIT_SSH_COMMAND".into(),
            format!("ssh -F {}", sh_quote(&join(&launch_dir, SSH_CONFIG_FILE))),
        );
    } else if input.ssh_enabled {
        env.insert(
            "SSH_AUTH_SOCK".into(),
            format!("{}{}", ssh::pipe::AGENT_PIPE_PREFIX, input.launch_id),
        );
        // No shell between git and ssh: git runs a `GIT_SSH_COMMAND` (or
        // `core.sshCommand`) through `sh`, and Git for Windows' msys `sh`
        // cannot start in the AppContainer. `GIT_SSH` is run without a
        // shell; it names the launcher script, which adds
        // `-F <launch-dir>\ssh_config` (see `git_ssh`). The variant skips
        // git's `-G` probe of an unrecognized program name.
        env.insert("GIT_SSH".into(), join(&launch_dir, GIT_SSH_FILE));
        env.insert("GIT_SSH_VARIANT".into(), "ssh".into());
    }

    let mut readonly: Vec<String> = Vec::new();
    let mut denied: Vec<String> = Vec::new();
    // Runtime directories: granted read-only when they exist, simply absent
    // otherwise (nothing the box could create there matters). Claude's
    // home-relative entry keeps its position among the discovered
    // directories; the request bytes pin the order.
    let runtime = [
        Some(exe_dir),
        claude.map(|claude| join(&home, claude.runtime_share)),
        git_dir,
        Some(client_exe_dir),
        claude.and(input.program_files_claude.as_deref().map(win)),
    ];
    for candidate in runtime.into_iter().flatten() {
        if exists(&candidate) && !readonly.contains(&candidate) {
            readonly.push(candidate);
        }
    }
    // The MXC bubblewrap baseline leaves `/usr/local` (apart from its `bin`)
    // and `/opt` out of the box. Tools an administrator installed there (a
    // Node.js tree, an MCP server, a browser) are system software like `/usr`:
    // readable, never writable.
    if posix {
        for directory in POSIX_SYSTEM_TOOL_DIRS {
            if exists(directory) && !readonly.iter().any(|path| path == directory) {
                readonly.push(directory.to_owned());
            }
        }
    }
    // Harness directories whose contents the program executes (Copilot's
    // package cache, OpenCode's downloaded tools), read-only: code one box
    // writes there would run in every later box.
    if let Some(harness) = &profile.harness_home {
        for relative in harness.readonly_dirs {
            let directory = join_relative(&harness_root, relative);
            if exists(&directory) {
                readonly.push(directory);
            }
        }
    }
    // The generated gitconfig: exactly the file, read-only (it is written
    // before the box starts).
    readonly.push(git_config);
    // AC 6: the generated ssh client configuration and git's ssh launcher
    // script, exactly the files, read-only (written before the box starts,
    // like the gitconfig).
    if input.ssh_enabled {
        readonly.push(join(&launch_dir, SSH_CONFIG_FILE));
        if posix {
            // The directory with the agent and leg sockets.
            readonly.push(join(&launch_dir, POSIX_SSH_SOCKET_DIR));
        } else {
            readonly.push(join(&launch_dir, GIT_SSH_FILE));
        }
    }
    // Executable configuration: read-only when present, denied when absent, so
    // the box can neither change nor create it.
    let mut executable_config: Vec<String> = Vec::new();
    if let (Some(claude), Some(claude_dir)) = (claude, &claude_dir) {
        executable_config.extend(
            claude
                .home_executable_config
                .iter()
                .map(|entry| join(claude_dir, entry)),
        );
    }
    // The harness home's executable configuration; the daemon creates
    // every parent before the plan runs.
    if let Some(harness) = &profile.harness_home {
        executable_config.extend(
            harness
                .executable_config
                .iter()
                .map(|entry| join_relative(&harness_root, entry)),
        );
    }
    executable_config.push(join(&cwd, shared.mcp_json));
    executable_config.push(join(&cwd, shared.workspace_head));
    // MXC refuses a denied path whose parent folder does not exist
    // (lab-verified, 0x80070003), so a workspace without `.claude` gets the
    // folder itself denied instead of its executable-config entries.
    let workspace_claude = join(&cwd, ".claude");
    let workspace_claude_entries: Vec<String> = shared
        .workspace_claude_entries
        .iter()
        .map(|entry| join(&workspace_claude, entry))
        .collect();
    if exists(&workspace_claude) || workspace_claude_entries.iter().any(|path| exists(path)) {
        executable_config.extend(workspace_claude_entries);
    } else {
        denied.push(workspace_claude);
    }
    let git = join(&cwd, ".git");
    if !exists(&git) {
        // No repository: deny `.git` so the box cannot `git init` one that
        // the user's tools later trust.
        denied.push(git);
    } else if is_dir(&git) {
        // A `.git` directory: emit config, hooks and commondir guards whether
        // or not they exist. An empty directory gets the same guards as a
        // populated repository (prevents `git init` into an existing empty
        // folder). `.git\HEAD` stays writable: git replaces it by rename on
        // every branch switch, and the root `HEAD` rule already blocks a
        // bare-repo fall-through.
        executable_config.extend(
            shared
                .git_executable_config
                .iter()
                .map(|entry| join(&git, entry)),
        );
    }
    // A `.git` file (worktree, submodule) is left as it is.
    // The other harnesses' workspace executable configuration: pinned in
    // every box, because a later unboxed reader executes whatever a box
    // plants there. A program may ask for the entries read-only whether or
    // not they exist: a denied absent path is fatal to the program's config
    // scan, and the program's own switch keeps it from reading them.
    let workspace_union: Vec<String> = shared
        .workspace_union_entries
        .iter()
        .map(|entry| join(&cwd, entry))
        .collect();
    executable_config.extend(workspace_union.iter().cloned());
    // `.github` follows the `.claude` rule: its entries when the folder (or
    // one of them) exists, the folder itself denied otherwise.
    let workspace_github = join(&cwd, ".github");
    let workspace_github_entries: Vec<String> = shared
        .workspace_github_entries
        .iter()
        .map(|entry| join(&workspace_github, entry))
        .collect();
    if exists(&workspace_github) || workspace_github_entries.iter().any(|path| exists(path)) {
        executable_config.extend(workspace_github_entries);
    } else {
        denied.push(workspace_github);
    }
    // DV-10: the harness home's pre-created pins exist by the time the box
    // starts (the daemon writes `{}` into an absent one before the plan
    // runs), so they are read-only, never denied.
    let pre_created: Vec<String> = profile
        .harness_home
        .iter()
        .flat_map(|harness| harness.pre_created_files)
        .map(|entry| join_relative(&harness_root, entry))
        .collect();
    for path in executable_config {
        // The read-only-when-absent variant is a Windows need (a denied
        // absent path answers EPERM there). A POSIX box cannot bind a path
        // that does not exist; denied, it shows an empty read-only directory.
        let always_readonly = pre_created.contains(&path)
            || (!posix
                && profile.workspace_union_readonly_when_absent
                && workspace_union.contains(&path));
        if exists(&path) || always_readonly {
            readonly.push(path);
        } else {
            denied.push(path);
        }
    }
    // Git fails on anything at `.git/commondir` that is not a valid pointer,
    // and the backend can deny a missing path only by putting a directory
    // there. So a POSIX plan leaves an absent `commondir` out; the daemon
    // removes one the box creates when the launch ends (`FORBIDDEN_NEW_FILE`).
    if posix {
        let commondir = join(&join(&cwd, ".git"), POSIX_GIT_COMMONDIR);
        if !exists(&commondir) {
            denied.retain(|path| path != &commondir);
        }
    }
    // System-wide configuration a POSIX box must not see (see
    // `POSIX_MASKED_SYSTEM_CONFIG`).
    if posix {
        for (program, directory) in POSIX_MASKED_SYSTEM_CONFIG {
            if profile.program == program && exists(directory) {
                denied.push(directory.to_owned());
            }
        }
    }
    // Harness-home entries denied whether or not they exist; their parents
    // are created before the plan runs. No program lists one today.
    if let Some(harness) = &profile.harness_home {
        denied.extend(
            harness
                .denied
                .iter()
                .map(|entry| join_relative(&harness_root, entry)),
        );
    }
    for secret in shared.denied_secrets {
        // An entry under a home folder needs that folder (MXC parent rule):
        // Claude's launch creates `~\.claude`; for any other program the
        // entry is denied only when the folder exists (ungranted, the folder
        // is unreachable from the box anyway).
        if let Some((parent, _)) = secret.rsplit_once('\\') {
            let created = claude.is_some_and(|claude| claude.dir == parent);
            if !created && !exists(&join(&home, parent)) {
                continue;
            }
        }
        denied.push(join(&home, secret));
    }
    // AC 6: both real git user-configuration paths are denied, not granted
    // (the box reads the generated file via GIT_CONFIG_GLOBAL). Under MXC an
    // ungranted home path is unreachable by default, but we deny explicitly,
    // matching the denied-secrets posture. MXC's denied-path rule requires
    // the parent directory to exist at launch time (CreateProcessSecurityEnvironment
    // 0x80070003), else launch fails. `~/.gitconfig`'s parent ($HOME) always
    // exists; the XDG path's parent (`~/.config/git`) may not, so we only
    // deny it when the parent is present. Skipping the XDG deny when the
    // parent is absent is safe: under MXC that home path is unreachable anyway.
    denied.push(join(&home, shared.git_user_config));
    let xdg_config_path = join(&home, shared.git_xdg_config);
    // The XDG config path's parent directory may not exist on Windows hosts
    // without `~/.config/git`. MXC's denied-path rule requires the parent to
    // exist (CreateProcessSecurityEnvironment 0x80070003), so we only deny
    // the XDG config when the parent exists. Extract the parent by finding
    // the last backslash (these are Windows `\`-joined paths, even when
    // tested on Linux).
    if let Some(last_sep) = xdg_config_path.rfind(style.sep()) {
        let parent = &xdg_config_path[..last_sep];
        if exists(parent) {
            denied.push(xdg_config_path);
        }
    }

    let mut readwrite = vec![PathBuf::from(cwd)];
    if let Some(claude_dir) = claude_dir {
        readwrite.push(PathBuf::from(claude_dir));
    }
    // The harness home's state directories (sessions, database, cache
    // persist across launches, like `~\.claude\projects`).
    if let Some(harness) = &profile.harness_home {
        readwrite.extend(
            harness
                .readwrite_dirs
                .iter()
                .map(|relative| PathBuf::from(join_relative(&harness_root, relative))),
        );
    }
    readwrite.push(PathBuf::from(tmp));
    // AC 6: the per-launch known_hosts is read-write, exactly the file, so
    // `accept-new` persists across connections within the launch. Worst case
    // of the grant is the box corrupting its own per-launch file (self-DoS;
    // it dies with the launch directory; no secret).
    if input.ssh_enabled {
        readwrite.push(PathBuf::from(join(&launch_dir, KNOWN_HOSTS_FILE)));
    }

    // A POSIX box reads its environment from a file in the launch
    // directory: the bubblewrap backend passes the request's environment as
    // process arguments, which every local user can read, and the
    // environment carries the session pairing.
    let env_file = posix.then(|| PathBuf::from(join(&launch_dir, BOX_ENV_FILE)));
    if env_file.is_some() {
        readonly.push(join(&launch_dir, BOX_ENV_FILE));
    }

    plan::LaunchPlan {
        env_file,
        program: input.executable.clone(),
        args: input.args.clone(),
        window_title: profile.window_title,
        cwd: input.cwd.clone(),
        env,
        readwrite,
        readonly: readonly.into_iter().map(PathBuf::from).collect(),
        denied: denied.into_iter().map(PathBuf::from).collect(),
        egress: input.egress,
        console: input.console,
        style,
        host_proxy: input.host_proxy,
    }
}

/// The file in the launch directory a POSIX box reads its environment from.
pub(crate) const BOX_ENV_FILE: &str = "box_env";

/// The plan's environment as shell `export` lines. A name the shell cannot
/// export is left out.
pub(crate) fn box_env_contents(env: &BTreeMap<String, String>) -> String {
    let exportable = |name: &str| {
        let mut bytes = name.bytes();
        bytes
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
            && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    };
    env.iter()
        .filter(|(name, _)| exportable(name))
        .map(|(name, value)| format!("export {name}={}\n", sh_quote(value)))
        .collect()
}

/// Writes the environment file of a plan that has one (mode 0600).
pub(crate) fn write_box_env(plan: &plan::LaunchPlan) -> anyhow::Result<()> {
    let Some(path) = &plan.env_file else {
        return Ok(());
    };
    secure_fs::atomic_write(path, box_env_contents(&plan.env).as_bytes(), 0o600)
        .with_context(|| format!("write {}", path.display()))
}

/// Creates `launch_dir` (private) and writes `request.json` (UTF-8, no BOM,
/// mode 0600) into it; returns the file's path.
pub fn write_request(launch_dir: &Path, contents: &[u8]) -> anyhow::Result<PathBuf> {
    secure_fs::ensure_private_dir(launch_dir)?;
    let path = launch_dir.join("request.json");
    secure_fs::atomic_write(&path, contents, 0o600)?;
    Ok(path)
}

#[async_trait]
pub trait CredentialSource: Send + Sync {
    async fn credential(
        &self,
        client_id: &str,
        interactive: bool,
    ) -> Result<LlmGatewayCredential, (StatusCode, String)>;
}

/// The gateway rules every program shares: an `llmGateway` with
/// `authentication`.
fn gateway_preconditions(effective: &DaemonConfig) -> Result<(), String> {
    let Some(gateway) = effective.llm_gateway.as_ref() else {
        return Err("llmGateway (with authentication) must be configured for run".to_owned());
    };
    if gateway.authentication.is_none() {
        return Err("llmGateway.authentication must be configured for run".to_owned());
    }
    Ok(())
}

/// The effective-configuration rules a Claude Code launch needs; each
/// failure names the field.
pub(crate) fn preconditions(effective: &DaemonConfig) -> Result<(), String> {
    gateway_preconditions(effective)?;
    let Some(claude_code) = effective.programs.claude_code.as_ref() else {
        return Err("programs.claudeCode must be configured for run".to_owned());
    };
    if !claude_code.use_llm_gateway {
        return Err("programs.claudeCode.useLlmGateway must be true for run".to_owned());
    }
    if api::program_uses_subscription(effective, profile::CLAUDE_CODE.program) {
        return Err(
            "programs.claudeCode.auth: subscription sign-in is not available inside the box in PR 1"
                .to_owned(),
        );
    }
    if effective.sandbox.is_some() {
        return Err(
            "Claude Code's own sandbox is not available inside the box; remove `sandbox` or launch without `run`"
                .to_owned(),
        );
    }
    Ok(())
}

/// OpenCode and Copilot CLI are refused under egress `allow`: with direct
/// outbound access they could reach other providers, remote config, plugin
/// installs or a GitHub sign-in, past the relay. Under `gateway` the box has
/// no direct outbound access and the egress gateway's route decides what
/// they reach, so they launch.
fn require_egress_deny(egress: ContainmentEgress) -> Result<(), String> {
    if egress == ContainmentEgress::Allow {
        return Err("egress allow is supported for claude-code only".to_owned());
    }
    Ok(())
}

/// Claude Code's rules; `egress: allow` stays supported for it.
pub(crate) fn claude_code_preconditions(
    effective: &DaemonConfig,
    _egress: ContainmentEgress,
) -> Result<(), String> {
    preconditions(effective)
}

/// OpenCode's rules: egress deny, the gateway, `programs.openCode`
/// with `useLlmGateway`, and a `model` that is one of its `models`.
pub(crate) fn opencode_preconditions(
    effective: &DaemonConfig,
    egress: ContainmentEgress,
) -> Result<(), String> {
    require_egress_deny(egress)?;
    gateway_preconditions(effective)?;
    let Some(open_code) = effective.programs.open_code.as_ref() else {
        return Err("programs.openCode must be configured for run".to_owned());
    };
    if !open_code.use_llm_gateway {
        return Err("programs.openCode.useLlmGateway must be true for run".to_owned());
    }
    opencode_model(effective).map(|_| ())
}

/// The model a boxed OpenCode uses: `programs.openCode.model`, which must be
/// non-empty and one of `programs.openCode.models`.
fn opencode_model(effective: &DaemonConfig) -> Result<String, String> {
    effective
        .programs
        .open_code
        .as_ref()
        .and_then(|open_code| {
            open_code
                .model
                .as_ref()
                .filter(|model| !model.is_empty() && open_code.models.contains_key(*model))
        })
        .cloned()
        .ok_or_else(|| {
            "programs.openCode.model must be set (and present in programs.openCode.models) for run"
                .to_owned()
        })
}

/// Copilot CLI's rules: egress deny, the gateway,
/// `programs.copilot` with `useLlmGateway`, and a usable model entry with
/// provider `agentdesktop-anthropic`.
pub(crate) fn copilot_preconditions(
    effective: &DaemonConfig,
    egress: ContainmentEgress,
) -> Result<(), String> {
    require_egress_deny(egress)?;
    gateway_preconditions(effective)?;
    let Some(copilot) = effective.programs.copilot.as_ref() else {
        return Err("programs.copilot must be configured for run".to_owned());
    };
    if !copilot.use_llm_gateway {
        return Err("programs.copilot.useLlmGateway must be true for run".to_owned());
    }
    copilot_wire_model(effective).map(|_| ())
}

/// The effective-configuration rules of `program` under the
/// launch's effective egress; `Err` is the 409 text naming the field.
pub(crate) fn program_preconditions(
    effective: &DaemonConfig,
    program: &str,
    egress: ContainmentEgress,
) -> Result<(), String> {
    let Some(profile) = profile::program_profile(program) else {
        return Err(unknown_program());
    };
    (profile.preconditions)(effective, egress)
}

/// The refusal of a program without a profile.
fn unknown_program() -> String {
    format!("program must be one of {}", profile::PROGRAMS)
}

pub trait LaunchChild: Send {
    fn try_wait(&mut self) -> io::Result<Option<i32>>;
    fn pid(&self) -> u32;
    /// Creation time of the process (FILETIME on Windows).
    fn start_time(&self) -> u64;
    /// Stops the process; `Ok` if it has already exited.
    fn kill(&mut self) -> io::Result<()>;
}

/// Hex of a file's content hash; "N/A" for everything that is not a file.
fn format_sha256(snapshot: &integrity::FileSnapshot) -> String {
    match snapshot {
        integrity::FileSnapshot::File { sha256, .. } => {
            let mut hex = String::with_capacity(64);
            for byte in sha256 {
                hex.push_str(&format!("{:02x}", byte));
            }
            hex
        }
        _ => "N/A".to_string(),
    }
}

/// The launch-time integrity state: the checked roots, their snapshot taken
/// before spawn, and the filesystem the checks read.
struct IntegrityCheck {
    roots: Vec<integrity::IntegrityRoot>,
    baseline: BTreeMap<PathBuf, integrity::FileSnapshot>,
    fs: Arc<dyn integrity::IntegrityFs>,
    /// The denied paths that did not exist at launch. The sandbox backend
    /// puts an empty directory at each of them while the box runs; that is
    /// not a change the box made.
    placeholders: Arc<[PathBuf]>,
}

/// Whether a reported change is a placeholder of this launch and nothing
/// more: something appeared at a denied path that did not exist at launch,
/// and it is an empty directory or an empty file. Anything with content at
/// such a path is a change.
fn is_placeholder(
    fs: &dyn integrity::IntegrityFs,
    placeholders: &[PathBuf],
    path: &Path,
    change: &integrity::Change,
) -> bool {
    if change.kind != integrity::ChangeKind::Appeared || !placeholders.iter().any(|p| p == path) {
        return false;
    }
    match fs.metadata(path) {
        Ok(integrity::EntryKind::Folder) => fs
            .read_dir_names(path)
            .map(|names| names.is_empty())
            .unwrap_or(false),
        Ok(integrity::EntryKind::File { len }) => len == 0,
        _ => false,
    }
}

impl IntegrityCheck {
    /// Verifies against the launch-time snapshot off the async runtime, logs
    /// each change, and returns whether anything changed.
    async fn verify_and_log(&self, launch_id: &str) -> bool {
        !self.verify_and_list(launch_id).await.is_empty()
    }

    /// As [`Self::verify_and_log`], returning the changed paths.
    async fn verify_and_list(&self, launch_id: &str) -> Vec<PathBuf> {
        let roots = self.roots.clone();
        let baseline = self.baseline.clone();
        let fs = self.fs.clone();
        let result = match tokio::task::spawn_blocking(move || {
            integrity::verify(&roots, &baseline, fs.as_ref())
        })
        .await
        {
            Ok(result) => result,
            Err(error) => {
                tracing::warn!(launch_id, %error, "integrity check failed");
                return Vec::new();
            }
        };
        let mut changed = Vec::new();
        for (path, change) in result.changed {
            if is_placeholder(self.fs.as_ref(), &self.placeholders, &path, &change) {
                continue;
            }
            let before_sha256 = format_sha256(&change.before);
            let after_sha256 = format_sha256(&change.after);
            tracing::warn!(
                launch_id,
                path = %path.display(),
                change = %change.kind,
                before_sha256,
                after_sha256,
                "executable config changed while launch ran"
            );
            changed.push(path);
        }
        changed
    }
}

/// The placeholders of a POSIX launch: records the denied paths that do not
/// exist and the paths the box must not create, puts an empty file where a
/// file placeholder is needed, and turns those from denied into read-only in
/// the plan (a file placeholder makes a denied path a read-only one).
pub(crate) fn prepare_posix_placeholders(
    launch_dir: &Path,
    launch_plan: &mut plan::LaunchPlan,
    cwd: &Path,
    host: &dyn LaunchHost,
) -> io::Result<()> {
    record_denied_stubs(launch_dir, &launch_plan.denied, &|path| host.exists(path))?;
    record_forbidden_new(launch_dir, cwd, &|path| host.exists(path), &|path| {
        host.is_dir(path)
    })?;
    let files = create_file_placeholders(launch_dir)?;
    launch_plan.denied.retain(|path| !files.contains(path));
    launch_plan.readonly.extend(files);
    Ok(())
}

/// Whether an executor exit within the early-exit watch is the program's own
/// result rather than a failed box start.
///
/// In same-terminal mode: once the helper has written its started marker (the
/// executor was spawned and in the job). Before that marker the exit is an
/// attach-setup failure, whatever the code — the helper's failure exit is not
/// distinguishable by value, since a program may legitimately exit with it.
///
/// In a window of its own: only exit code 0. The executor ends with 0 once
/// the box it started has ended (`claude --version`); a box that could not
/// start ends with another code.
fn early_exit_is_program_result(console: &plan::ConsolePlan, launch_dir: &Path, code: i32) -> bool {
    match console {
        plan::ConsolePlan::Attach { .. } => launch_dir
            .join(crate::launch::console::ATTACH_STARTED_MARKER)
            .exists(),
        plan::ConsolePlan::Window => code == 0,
    }
}

fn stop_executor(child: &mut dyn LaunchChild, launch_id: &str) {
    if let Err(error) = child.kill() {
        tracing::warn!(launch_id, %error, "failed to stop the executor process");
    }
}

pub trait Executor: Send + Sync {
    fn spawn(
        &self,
        launch_id: &str,
        executor: &Path,
        request: &Path,
        log: &Path,
        console: plan::ConsolePlan,
    ) -> io::Result<Box<dyn LaunchChild>>;
}

pub trait LaunchHost: Send + Sync {
    fn home(&self) -> PathBuf;
    fn path_dirs(&self) -> Vec<PathBuf>;
    fn base_env(&self) -> BTreeMap<String, String>;
    fn cwd_context(&self) -> CwdContext;
    fn cwd_fs(&self) -> &dyn CwdFs;
    fn program_fs(&self) -> &dyn ProgramFs;
    fn exists(&self, path: &Path) -> bool;
    fn is_dir(&self, path: &Path) -> bool;
    fn git_dir(&self) -> Option<PathBuf>;
    fn program_files_claude(&self) -> Option<PathBuf>;
    fn client_exe_dir(&self) -> PathBuf;
    fn now(&self) -> u64;

    /// How this host writes paths and command lines. The default is the
    /// Windows style the launch code was first written for; the real host
    /// reports its own.
    fn path_style(&self) -> plan::PathStyle {
        plan::PathStyle::Windows
    }

    /// The file stem of the agentdesktop executable in `client_exe_dir`: the
    /// interpreter of git's ssh launcher script.
    fn client_exe_name(&self) -> String {
        "agentdesktop".to_owned()
    }

    fn integrity_fs(&self) -> Arc<dyn integrity::IntegrityFs> {
        Arc::new(integrity::REAL_FS)
    }
    fn managed_sources(&self) -> crate::provider::claude_code::managed::ManagedSources;

    /// Copilot CLI's local managed-policy documents (the
    /// `HKLM`/`HKCU\SOFTWARE\Policies\GitHubCopilot` keys and
    /// `%ProgramFiles%\GitHubCopilot\managed-settings.json`), parsed; empty
    /// off Windows.
    fn copilot_policies(&self) -> Vec<serde_json::Value> {
        host::copilot_policies()
    }

    /// One scan for the box of a running Windows launch: its AppContainer
    /// SID, `None` while no box process runs yet. Blocking.
    fn box_sid(
        &self,
        executor_pid: u32,
        executor_start_time: u64,
    ) -> anyhow::Result<Option<String>> {
        host::box_sid(executor_pid, executor_start_time)
    }

    /// Whether the Windows executor confines a box to the proxy its request
    /// names; `Err` carries the reason. Blocking: it runs the executor.
    fn proxy_enforcement(&self, executor: &Path) -> Result<(), String> {
        host::proxy_enforcement(executor)
    }

    /// The PE product version of `executable` (`a.b.c.d`), read from
    /// its version resource without running it; `None` when it has none or
    /// off Windows.
    fn product_version(&self, executable: &Path) -> Option<String> {
        host::product_version(executable)
    }

    /// The user's global git identity values the generated gitconfig copies
    /// read-only (AC 6), read host-side via `git config --global --get`
    /// (`--get-all` for the multi-valued `safe.directory`), which honors
    /// includes. Keys with no value are absent.
    fn git_identity(&self) -> Vec<(String, Vec<String>)> {
        read_git_identity()
    }

    /// The user's `known_hosts` entries for `hosts`, seeding the per-launch
    /// `known_hosts` file. The default reads them host-side with
    /// `ssh-keygen -F <host>`, comment lines (`# Host <h> found: ...`)
    /// stripped. A host without entries, or a missing `ssh-keygen`, is simply
    /// skipped: `StrictHostKeyChecking accept-new` then records that host's
    /// key on first use, per launch.
    fn known_hosts_seed(&self, hosts: &[String]) -> Vec<String> {
        let mut lines = Vec::new();
        for host in hosts {
            let Ok(output) = std::process::Command::new("ssh-keygen")
                .args(["-F", host])
                .output()
            else {
                continue;
            };
            if !output.status.success() {
                continue;
            }
            lines.extend(
                String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty() && !line.starts_with('#'))
                    .map(str::to_owned),
            );
        }
        lines
    }
}

/// Running launches plus the last 32 exited ones. Clones share state.
#[derive(Clone)]
pub struct LaunchRegistry {
    launches: Arc<Mutex<Vec<Launch>>>,
}

impl LaunchRegistry {
    pub fn new() -> Self {
        Self {
            launches: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Launch>> {
        self.launches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn insert(&self, launch: Launch) {
        self.lock().push(launch);
    }

    pub fn mark_exited(&self, launch_id: &str, exit_code: Option<i32>, ended_at: u64) {
        let mut launches = self.lock();
        let Some(launch) = launches
            .iter_mut()
            .find(|launch| launch.launch_id == launch_id)
        else {
            return;
        };
        launch.status = LaunchStatus::Exited;
        launch.exit_code = exit_code;
        launch.ended_at_unix_seconds = Some(ended_at);
        // Keep every running launch and the most recently ended exits.
        let mut exited: Vec<usize> = launches
            .iter()
            .enumerate()
            .filter(|(_, launch)| launch.status == LaunchStatus::Exited)
            .map(|(index, _)| index)
            .collect();
        if exited.len() > KEPT_EXITED {
            exited.sort_by_key(|&index| {
                (
                    launches[index].ended_at_unix_seconds,
                    launches[index].started_at_unix_seconds,
                )
            });
            let mut drop: Vec<usize> = exited[..exited.len() - KEPT_EXITED].to_vec();
            drop.sort_unstable_by(|a, b| b.cmp(a));
            for index in drop {
                launches.remove(index);
            }
        }
    }

    /// What the helper of a launch in a distro reports once the box is
    /// prepared: the workspace and the managed-settings state it found.
    pub fn set_started(
        &self,
        launch_id: &str,
        cwd: PathBuf,
        managed_settings_source: Option<agentdesktop_core::model::ManagedSettingsSource>,
        managed_hooks_locked: bool,
        managed_mcp_locked: bool,
    ) {
        if let Some(launch) = self
            .lock()
            .iter_mut()
            .find(|launch| launch.launch_id == launch_id)
        {
            launch.cwd = cwd;
            launch.managed_settings_source = managed_settings_source;
            launch.managed_hooks_locked = managed_hooks_locked;
            launch.managed_mcp_locked = managed_mcp_locked;
        }
    }

    pub fn set_integrity_drift(&self, launch_id: &str) {
        if let Some(launch) = self
            .lock()
            .iter_mut()
            .find(|launch| launch.launch_id == launch_id)
        {
            launch.integrity_drift = true;
        }
    }

    /// Ordered by `started_at_unix_seconds` ascending.
    pub fn list(&self) -> Vec<Launch> {
        let mut launches = self.lock().clone();
        launches.sort_by_key(|launch| launch.started_at_unix_seconds);
        launches
    }
}

impl Default for LaunchRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone)]
pub struct LaunchState {
    pub app: api::AppState,
    pub executor: Arc<dyn Executor>,
    pub credentials: Arc<dyn CredentialSource>,
    pub host: Arc<dyn LaunchHost>,
    pub registry: LaunchRegistry,
    pub availability: Option<ContainmentInfo>,
    /// The daemon's own SID; `Some` only for a Windows user-mode daemon.
    pub daemon_sid: Option<String>,
    pub(crate) sessions: crate::llm_proxy::sessions::SessionRegistry,
    pub(crate) proxy_address: Option<std::net::SocketAddr>,
    /// Opens a launch's own relay listener when the engine's box does not
    /// share host loopback. `None` when no relay runs; such a launch fails.
    pub(crate) launch_relay: Option<Arc<dyn crate::llm_proxy::LaunchRelay>>,
    pub(crate) session_policy: Arc<dyn crate::llm_proxy::sessions::SessionPolicy>,
    pub(crate) egress: agentdesktop_core::config::ContainmentEgress,
    /// `daemon.containment.git`: the generated gitconfig's insteadOf rewrites
    /// come from its `allow` list.
    pub(crate) git: Option<agentdesktop_core::config::GitConfig>,
    pub(crate) engine: Arc<dyn engine::Engine>,
    /// `daemon.claudeCode.config` is set (startup): Claude Code launches are
    /// refused (the Claude box reads `<home>\.claude\settings.json`); other
    /// programs are not affected.
    pub(crate) claude_settings_overridden: bool,
    /// Contained launches in WSL distros: set by the Windows daemon when
    /// `daemon.containment.wsl` is present, `None` everywhere else (the WSL
    /// routes then answer 404).
    pub(crate) wsl: Option<WslState>,
}

/// The Windows daemon's side of launches in WSL distros.
#[derive(Clone)]
pub(crate) struct WslState {
    /// `daemon.containment.wsl.executor`: `lxc-exec` inside the distros.
    pub(crate) executor: String,
    /// Opens the client processes that hold the launches.
    pub(crate) clients: Arc<dyn ClientProcesses>,
    /// Launches in progress, by launch id.
    pub(crate) launches: Arc<Mutex<std::collections::HashMap<String, WslLaunch>>>,
    /// Creates each launch's pipe and serves its channel.
    pub(crate) channels: Arc<dyn wsl_channel::ChannelPipes>,
    /// The executables the launches in each distro used; the violation scan
    /// watches them.
    pub(crate) launch_paths: wsl_scan::WslLaunchPaths,
    /// The user's Windows OpenSSH agent, which the agent streams of the
    /// launches are brokered to.
    pub(crate) windows_agent: Arc<dyn ssh::AgentUpstream>,
}

/// Opens a handle to a client process by pid; the handle is kept for the
/// whole launch so the pid cannot be reused. `Err` for a process that is not
/// the daemon user's.
pub(crate) trait ClientProcesses: Send + Sync {
    fn open(&self, pid: u32) -> Result<Arc<dyn ClientProcess>, String>;
}

pub(crate) trait ClientProcess: Send + Sync {
    fn pid(&self) -> u32;
    fn alive(&self) -> bool;
    /// Terminates the process.
    fn kill(&self);
}

/// One launch in a WSL distro, as the daemon tracks it.
pub(crate) struct WslLaunch {
    /// Ends the launch's channel with `GOAWAY stopping` when the daemon
    /// stops.
    pub(crate) stop: Option<tokio::sync::oneshot::Sender<()>>,
}

/// Tells the channel of every WSL launch that the daemon is stopping and
/// gives them a moment to say so before the process ends.
pub(crate) async fn stop_wsl_channels(state: &LaunchState) {
    let Some(wsl) = state.wsl.as_ref() else {
        return;
    };
    let stops: Vec<_> = wsl
        .launches
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .values_mut()
        .filter_map(|launch| launch.stop.take())
        .collect();
    if stops.is_empty() {
        return;
    }
    for stop in stops {
        let _ = stop.send(());
    }
    tokio::time::sleep(WSL_STOP_GRACE).await;
}

/// How long a stopping daemon waits for its WSL channels to say goodbye.
const WSL_STOP_GRACE: std::time::Duration = std::time::Duration::from_millis(600);

/// What a launch's channel does to the daemon's record of the launch. Its
/// channel is served on Windows only.
#[cfg_attr(not(windows), allow(dead_code))]
struct WslChannelHost {
    launch_id: String,
    session_id: String,
    /// The distro and program of the launch: where the executable its
    /// helper reports is watched.
    distro: String,
    program: &'static str,
    launch_paths: wsl_scan::WslLaunchPaths,
    registry: LaunchRegistry,
    sessions: crate::llm_proxy::sessions::SessionRegistry,
    host: Arc<dyn LaunchHost>,
    handle: RemoteHandle,
}

impl wsl_channel::ChannelHost for WslChannelHost {
    fn started(&self, started: WslLaunchStarted) {
        // The helper's word, from the distro: kept only as an absolute path.
        if let Some(executable) = started.executable.as_deref() {
            self.launch_paths
                .record(&self.distro, self.program, executable);
        }
        self.registry.set_started(
            &self.launch_id,
            started.cwd,
            started.managed_settings_source,
            started.managed_hooks_locked,
            started.managed_mcp_locked,
        );
    }

    fn ended(&self, ended: WslLaunchEnded) {
        let launch_id = self.launch_id.as_str();
        if ended.integrity_drift || !ended.drift_paths.is_empty() {
            self.registry.set_integrity_drift(launch_id);
        }
        // The helper's words, from the distro: quoted, and no more than a few.
        let reported = ended
            .drift_paths_total
            .map_or(ended.drift_paths.len(), |total| total as usize)
            .max(ended.drift_paths.len());
        if reported > WSL_DRIFT_PATHS_LOGGED {
            tracing::warn!(
                launch_id,
                reported,
                logged = WSL_DRIFT_PATHS_LOGGED,
                "the WSL launch's helper reports more changed paths than are logged"
            );
        }
        for path in ended.drift_paths.iter().take(WSL_DRIFT_PATHS_LOGGED) {
            let path: String = path.chars().take(WSL_DRIFT_PATH_CHARS).collect();
            tracing::warn!(
                launch_id,
                path = ?path,
                "executable config changed while the WSL launch ran, as its helper reports"
            );
        }
        if let Some(message) = ended.message.as_deref() {
            tracing::warn!(launch_id, %message, "WSL launch ended with a message from its helper");
        }
        if let Some(not_sent) = ended.agent_use_not_sent.filter(|count| *count > 0) {
            tracing::warn!(
                launch_id,
                not_sent,
                "the WSL launch's helper could not report some ssh agent use"
            );
        }
        self.handle.ended(ended.exit_code);
    }

    fn session_live(&self) -> bool {
        self.sessions.live(&self.session_id, self.host.now())
    }

    fn lost(&self) {
        self.handle.ended(None);
        self.sessions.revoke(&self.session_id);
    }

    fn revoked(&self) {
        self.handle.revoked();
        self.sessions.revoke(&self.session_id);
    }
}

/// Why a launch in a distro ended without an exit code: its session was
/// revoked or expired.
#[derive(Debug)]
pub(crate) struct LaunchRevoked;

impl std::fmt::Display for LaunchRevoked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the launch's session was revoked or expired")
    }
}

impl std::error::Error for LaunchRevoked {}

/// Why a launch ended without an exit code of its program: the process that
/// asked for it (the terminal client, or the client of a launch in a distro)
/// is gone, and the daemon ended the box.
#[derive(Debug)]
pub(crate) struct LaunchClientGone;

impl std::fmt::Display for LaunchClientGone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the client process of the launch is gone")
    }
}

impl std::error::Error for LaunchClientGone {}

/// What a [`RemoteChild`] and its [`RemoteHandle`] share: the reported end
/// of the launch.
#[derive(Default)]
struct RemoteState {
    /// `Some` once the launch was reported as ended; the inner value is the
    /// exit code when one is known.
    reported: Mutex<Option<Option<i32>>>,
    /// The launch ended because its session did.
    revoked: std::sync::atomic::AtomicBool,
}

/// The `LaunchChild` of a launch whose process runs in a distro: the poller
/// watches the client process and the reported exit.
pub(crate) struct RemoteChild {
    client: Arc<dyn ClientProcess>,
    state: Arc<RemoteState>,
}

/// The reporting side of a [`RemoteChild`].
#[derive(Clone)]
pub(crate) struct RemoteHandle {
    client: Arc<dyn ClientProcess>,
    state: Arc<RemoteState>,
}

impl RemoteHandle {
    /// Records that the launch ended with `exit` (`None`: no code known).
    /// The first report stands.
    pub(crate) fn ended(&self, exit: Option<i32>) {
        let mut reported = self
            .state
            .reported
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if reported.is_none() {
            *reported = Some(exit);
        }
    }

    /// Records that the launch ended because its session was revoked or
    /// expired (no exit code). The first report stands.
    pub(crate) fn revoked(&self) {
        let mut reported = self
            .state
            .reported
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if reported.is_none() {
            self.state
                .revoked
                .store(true, std::sync::atomic::Ordering::SeqCst);
            *reported = Some(None);
        }
    }

    fn client_pid(&self) -> u32 {
        self.client.pid()
    }
}

/// A `RemoteChild` for the client process and its handle.
pub(crate) fn remote_child(client: Arc<dyn ClientProcess>) -> (RemoteChild, RemoteHandle) {
    let state = Arc::new(RemoteState::default());
    (
        RemoteChild {
            client: client.clone(),
            state: state.clone(),
        },
        RemoteHandle { client, state },
    )
}

impl LaunchChild for RemoteChild {
    /// The reported exit code; an error when the launch ended without one
    /// (reported so, or the client process is gone), which the poller records
    /// as an exit without a code; `None` while the client lives and nothing
    /// was reported.
    fn try_wait(&mut self) -> io::Result<Option<i32>> {
        let reported = *self
            .state
            .reported
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match reported {
            Some(Some(code)) => Ok(Some(code)),
            Some(None) if self.state.revoked.load(std::sync::atomic::Ordering::SeqCst) => {
                Err(io::Error::other(LaunchRevoked))
            }
            // A killed helper ends the channel without a report and takes
            // its Windows client with it.
            Some(None) | None if !self.client.alive() => Err(io::Error::other(LaunchClientGone)),
            Some(None) => Err(io::Error::other("the launch ended without an exit code")),
            None => Ok(None),
        }
    }

    fn pid(&self) -> u32 {
        self.client.pid()
    }

    /// The handle to the client process is what pins it; no start time is
    /// read.
    fn start_time(&self) -> u64 {
        0
    }

    /// Ends the client of a launch that has not reported its end. The box
    /// is stopped by the helper, which sees the client or its `wait` request
    /// end. After the report the client is on its way out and is left to
    /// finish.
    fn kill(&mut self) -> io::Result<()> {
        let reported = self
            .state
            .reported
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some();
        if !reported {
            self.client.kill();
        }
        Ok(())
    }
}

/// A WSL distro name: 1 to 64 characters of `A-Z a-z 0-9 . _ -`, not
/// starting with `-`, so that it is never read as an option where it is an
/// argument (`wsl.exe -d <name>`).
pub(crate) fn wsl_distro_name_ok(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// `POST /v1/launch/wsl`: the daemon's half of a launch in a WSL distro. The
/// box is built and run in the distro by the helper that asked; this side
/// holds the session, the relay listener and the record of the launch.
async fn wsl_launch(
    State(state): State<LaunchState>,
    peer: Option<axum::Extension<PipePeer>>,
    Json(request): Json<WslLaunchRequest>,
) -> Result<Json<WslLaunchGrant>, LaunchError> {
    let Some(wsl) = state.wsl.clone() else {
        return Err((
            StatusCode::NOT_FOUND,
            "WSL launches are not configured (daemon.containment.wsl)".to_owned(),
        ));
    };
    available_executor(&state)?;
    let Some(profile) = profile::program_profile(&request.program) else {
        return Err(bad_request(unknown_program()));
    };
    if !wsl_distro_name_ok(&request.distro) {
        return Err(bad_request(
            "distro must be 1 to 64 characters of A-Z a-z 0-9 . _ - and not start with -"
                .to_owned(),
        ));
    }
    let forbidden = |message: &str| (StatusCode::FORBIDDEN, message.to_owned());
    let client_pid = peer
        .as_ref()
        .and_then(|peer| peer.pid)
        .ok_or_else(|| forbidden("the caller's process could not be identified"))?;
    let client = wsl
        .clients
        .open(client_pid)
        .map_err(|message| (StatusCode::FORBIDDEN, message))?;
    let effective = applied_config(&state)?;
    // A wrap entry makes the launch managed-only. It may name the distro's
    // managed executable; without that the helper takes the path its
    // launcher names, and never searches PATH.
    let wrap_entry = effective
        .containment
        .as_ref()
        .and_then(|policy| (profile.containment_policy)(&policy.programs))
        .filter(|entry| entry.mode == agentdesktop_core::config::ContainmentMode::Wrap);
    let managed_only = wrap_entry.is_some();
    let linux_executable = wrap_entry.and_then(|entry| entry.linux_executable.clone());
    let conflict = |message: String| (StatusCode::CONFLICT, message);
    (profile.preconditions)(&effective, state.egress).map_err(conflict)?;
    // The box in a distro is the bubblewrap box: its only way out is the
    // relay, so there is no open form of it.
    if state.egress == ContainmentEgress::Allow {
        return Err(conflict(
            "egress: allow is not available for WSL launches".to_owned(),
        ));
    }
    // The box reaches the relay through the helper's forwarder, under the
    // port the helper bound for it, and the forwarder through the launch's
    // channel. A helper or client without the channel would build a box
    // that reaches nothing.
    let box_port = match (request.channel, request.box_port) {
        (Some(WSL_CHANNEL_VERSION), Some(port)) if port != 0 => port,
        _ => return Err(conflict(WSL_CHANNEL_REFUSAL.to_owned())),
    };
    // The model only; the other launch checks describe this Windows host,
    // and the helper does its own in the distro.
    let model = match profile.program {
        "opencode" => Some(opencode_model(&effective).map_err(conflict)?),
        "copilot" => Some(copilot_wire_model(&effective).map_err(conflict)?),
        _ => None,
    };
    admit_session(&state, profile).await?;

    // One snapshot of `git.ssh` for the launch: the grant's hosts and keys
    // and the legs of its relay entry come from it.
    let ssh = state
        .git
        .as_ref()
        .and_then(|git| git.ssh.as_ref())
        .filter(|ssh| !ssh.hosts.is_empty())
        .cloned();

    // In a task of its own: a caller that disconnects now must not leave a
    // registered session and an open listener that nothing watches.
    let distro = request.distro;
    let granted = tokio::spawn(async move {
        let ssh = match ssh {
            Some(ssh) => {
                // The seed read shells `ssh-keygen -F` on Windows: off the
                // async runtime, as for a Windows launch.
                let host = state.host.clone();
                let hosts = ssh.hosts.clone();
                let seeds = tokio::task::spawn_blocking(move || host.known_hosts_seed(&hosts))
                    .await
                    .unwrap_or_default();
                Some(WslSsh { config: ssh, seeds })
            }
            None => None,
        };
        grant_wsl_launch(
            state,
            wsl,
            profile,
            distro,
            client,
            model,
            WslProgram {
                linux_executable: linux_executable.map(|path| path.to_string_lossy().into_owned()),
                managed_only,
            },
            box_port,
            ssh,
        )
    });
    match granted.await {
        Ok(result) => result.map(Json),
        Err(error) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("launch task failed: {error}"),
        )),
    }
}

/// The channel version this daemon speaks with a WSL launch's helper.
const WSL_CHANNEL_VERSION: u32 = 1;
const WSL_CHANNEL_REFUSAL: &str = "this launch needs agentdesktop with channel 1 in the distro and on Windows; update agentdesktop in the distro";

/// What the policy says about the program of a WSL launch.
struct WslProgram {
    /// The managed executable the policy names for the distro.
    linux_executable: Option<String>,
    /// The policy wraps the program.
    managed_only: bool,
}

/// The git over ssh part of a WSL launch: the snapshot of `git.ssh` taken
/// for it (hosts not empty) and the `known_hosts` seeds of those hosts.
struct WslSsh {
    config: agentdesktop_core::config::GitSshConfig,
    seeds: Vec<String>,
}

/// The relay entry of a WSL launch: the box names it by the gateway address
/// of its network under the forwarder's port; the pipe admitted the
/// channel, so streams carry no peer to check. With ssh hosts, the entry
/// serves their legs (under `deny` too), the hosts the grant names.
fn wsl_entry_spec(
    box_port: u16,
    ssh_legs: Option<Arc<ssh::RelaySshLegs>>,
) -> crate::llm_proxy::ListenerSpec {
    crate::llm_proxy::ListenerSpec {
        alias: std::net::SocketAddr::from(([10, 0, 2, 2], box_port)),
        peer: crate::llm_proxy::peer::PeerRule::Channel,
        ssh_legs,
    }
}

/// Registers the session, opens the launch's relay entry and its pipe,
/// records the launch and starts its poller. `box_port` is the helper's
/// forwarder's.
#[allow(clippy::too_many_arguments)]
fn grant_wsl_launch(
    state: LaunchState,
    wsl: WslState,
    profile: &'static profile::ProgramProfile,
    distro: String,
    client: Arc<dyn ClientProcess>,
    model: Option<String>,
    program: WslProgram,
    box_port: u16,
    ssh: Option<WslSsh>,
) -> Result<WslLaunchGrant, LaunchError> {
    let launch_id = format!("{:016x}", rand::random::<u64>());
    let internal = |message: String| (StatusCode::INTERNAL_SERVER_ERROR, message);
    let session = match state.sessions.register(
        profile.program,
        &format!("wsl {distro} {launch_id}"),
        crate::llm_proxy::sessions::DEFAULT_IDLE_TTL,
        state.host.now(),
    ) {
        Ok(session) => session,
        Err(crate::llm_proxy::sessions::SessionError::Full) => return Err(too_many_sessions()),
        Err(_) => return Err(internal("invalid session request".to_owned())),
    };
    let entry = state
        .launch_relay
        .as_ref()
        .ok_or_else(|| std::io::Error::other("no launch relay is available"))
        .and_then(|relay| {
            let legs = ssh.as_ref().map(|ssh| {
                Arc::new(ssh::RelaySshLegs::new(
                    ssh.config.hosts.clone(),
                    launch_id.clone(),
                ))
            });
            relay.open_entry(&session.id, wsl_entry_spec(box_port, legs))
        });
    let entry = match entry {
        Ok(entry) => entry,
        Err(error) => {
            state.sessions.revoke(&session.id);
            return Err(internal(format!("open the launch relay: {error}")));
        }
    };
    let (child, handle) = remote_child(client);
    let (stop, stopping) = tokio::sync::oneshot::channel();
    let served = wsl.channels.serve(wsl_channel::ChannelLaunch {
        launch_id: launch_id.clone(),
        client_pid: handle.client_pid(),
        host: Arc::new(WslChannelHost {
            launch_id: launch_id.clone(),
            session_id: session.id.clone(),
            distro: distro.clone(),
            program: profile.program,
            launch_paths: wsl.launch_paths.clone(),
            registry: state.registry.clone(),
            sessions: state.sessions.clone(),
            host: state.host.clone(),
            handle: handle.clone(),
        }),
        streams: Arc::new(ssh::agent_streams::SshChannelStreams::for_launch(
            entry,
            ssh.as_ref().map(|ssh| {
                Arc::new(ssh::agent_streams::AgentStreams::new(
                    &ssh.config.keys,
                    wsl.windows_agent.clone(),
                    Arc::new(ssh::SessionLiveness::new(
                        state.sessions.clone(),
                        session.id.clone(),
                        session_clock(&state.host),
                    )),
                    session.id.clone(),
                    launch_id.clone(),
                ))
            }),
            launch_id.clone(),
        )),
        stopping,
    });
    if let Err(error) = served {
        state.sessions.revoke(&session.id);
        let message = if error.kind() == std::io::ErrorKind::PermissionDenied {
            // The first-instance flag fails on a name that exists: a squat.
            tracing::warn!(
                launch_id,
                "the WSL launch's channel pipe exists already; launch refused"
            );
            "the launch's channel pipe exists already".to_owned()
        } else {
            format!("create the launch's channel pipe: {error}")
        };
        return Err(internal(message));
    }
    let launch = Launch {
        launch_id: launch_id.clone(),
        program: profile.program.to_owned(),
        cwd: PathBuf::new(),
        container_id: format!("agentdesktop-{launch_id}"),
        status: LaunchStatus::Running,
        exit_code: None,
        console: LaunchConsole::Attached,
        started_at_unix_seconds: state.host.now(),
        ended_at_unix_seconds: None,
        integrity_drift: false,
        managed_settings_source: None,
        managed_hooks_locked: false,
        managed_mcp_locked: false,
        session_id: session.id.clone(),
        distro: Some(distro.clone()),
    };
    state.registry.insert(launch);
    wsl.launches
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(launch_id.clone(), WslLaunch { stop: Some(stop) });
    tracing::info!(launch_id, session_id = %session.id, %distro, "WSL launch granted");

    let periodic = tokio::spawn(std::future::pending::<()>());
    let poller = poll_task(
        Box::new(child),
        state.sessions.clone(),
        session.id.clone(),
        periodic.abort_handle(),
        state.registry.clone(),
        state.host.clone(),
        launch_id.clone(),
        None,
        IntegrityCheck {
            roots: Vec::new(),
            baseline: BTreeMap::new(),
            fs: state.host.integrity_fs(),
            placeholders: Vec::new().into(),
        },
    );
    {
        let sessions = state.sessions.clone();
        let session_id = session.id.clone();
        let launches = wsl.launches.clone();
        let launch_id = launch_id.clone();
        let host = state.host.clone();
        let handle = handle.clone();
        tokio::spawn(async move {
            tokio::pin!(poller);
            loop {
                tokio::select! {
                    () = &mut poller => break,
                    // A session that ended first (revoked, or expired) ends
                    // the launch: the poller sees it as an exit without a
                    // code.
                    () = tokio::time::sleep(POLL_INTERVAL) => {
                        if !sessions.live(&session_id, host.now()) {
                            handle.revoked();
                        }
                    }
                }
            }
            launches
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&launch_id);
        });
    }
    Ok(WslLaunchGrant {
        launch_id,
        session_id: session.id.clone(),
        pairing: session.pairing.to_string(),
        relay: None,
        channel: Some(WSL_CHANNEL_VERSION),
        egress: state.egress,
        git_allow: state
            .git
            .as_ref()
            .map(|git| git.allow.clone())
            .unwrap_or_default(),
        model,
        linux_executable: program.linux_executable,
        managed_only: program.managed_only,
        executor: wsl.executor,
        program: profile.program.to_owned(),
        ssh_keys: ssh.as_ref().map(|ssh| ssh.config.keys.clone()),
        ssh_hosts: ssh
            .as_ref()
            .map(|ssh| ssh.config.hosts.clone())
            .unwrap_or_default(),
        ssh_known_hosts: ssh.map(|ssh| ssh.seeds).unwrap_or_default(),
    })
}

/// How many changed paths of one WSL launch are logged, and how much of each.
#[cfg_attr(not(windows), allow(dead_code))]
const WSL_DRIFT_PATHS_LOGGED: usize = 32;
#[cfg_attr(not(windows), allow(dead_code))]
const WSL_DRIFT_PATH_CHARS: usize = 1024;

/// `POST /v1/launch` and `GET /v1/launches`, behind the peer check.
pub fn router(state: LaunchState) -> Router {
    Router::new()
        .route("/v1/launch", post(launch))
        .route("/v1/launches", get(launches))
        .route("/v1/launch/wsl", post(wsl_launch))
        .layer(middleware::from_fn_with_state(state.clone(), guard))
        .with_state(state)
}

/// System mode has no user to launch for; in Windows user mode only the
/// daemon's own user outside an AppContainer may use the launch routes.
async fn guard(State(state): State<LaunchState>, request: Request, next: Next) -> Response {
    if state.app.daemon_info.scope == DaemonScope::System {
        return (
            StatusCode::CONFLICT,
            "containment needs the user-mode daemon (`agentdesktop daemon --user`); this is the system daemon",
        )
            .into_response();
    }
    if let Some(daemon_sid) = state.daemon_sid.as_deref()
        && !peer_allowed(request.extensions().get::<PipePeer>(), Some(daemon_sid))
    {
        return (
            StatusCode::FORBIDDEN,
            "launch is available to the daemon's own user only",
        )
            .into_response();
    }
    next.run(request).await
}

async fn launches(State(state): State<LaunchState>) -> Json<Vec<Launch>> {
    Json(state.registry.list())
}

type LaunchError = (StatusCode, String);

/// The executor of an available containment, or the refusal every launch
/// route answers with.
fn available_executor(state: &LaunchState) -> Result<PathBuf, LaunchError> {
    match state.availability.as_ref() {
        Some(info) if info.available => Ok(PathBuf::from(&info.executor)),
        Some(info) => Err((
            StatusCode::CONFLICT,
            info.error
                .clone()
                .unwrap_or_else(|| "containment is unavailable".to_owned()),
        )),
        None => Err((
            StatusCode::CONFLICT,
            "containment is not configured (daemon.containment.executor)".to_owned(),
        )),
    }
}

fn applied_config(
    state: &LaunchState,
) -> Result<agentdesktop_core::config::DaemonConfig, LaunchError> {
    api::load_effective_config(&state.app.config, &state.app.state_dir).map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("read applied configuration: {error:#}"),
        )
    })
}

/// The last checks before a launch gets a session: the relay runs, the
/// registry has room, the session policy admits the program and its gateway
/// credential is at hand. Returns the relay's address.
async fn admit_session(
    state: &LaunchState,
    profile: &'static profile::ProgramProfile,
) -> Result<std::net::SocketAddr, LaunchError> {
    let Some(proxy_address) = state.proxy_address else {
        return Err((
            StatusCode::CONFLICT,
            "the local LLM proxy is not running (daemon.llmProxy.listen)".to_owned(),
        ));
    };
    // Refuse a full registry before any interactive sign-in starts; the
    // register call stays the authoritative check.
    if state.sessions.len(state.host.now()) >= crate::llm_proxy::sessions::MAX_SESSIONS {
        return Err(too_many_sessions());
    }
    state.session_policy.check(profile.program).await?;
    let _credential = state.credentials.credential(profile.program, true).await?;
    Ok(proxy_address)
}

fn bad_request(message: String) -> LaunchError {
    (StatusCode::BAD_REQUEST, message)
}

async fn launch(
    State(state): State<LaunchState>,
    Json(request): Json<LaunchRequest>,
) -> Result<(StatusCode, Json<Launch>), LaunchError> {
    let executor = available_executor(&state)?;
    // Under `gateway` a Windows box's only way out is the proxy its request
    // names; an executor that does not enforce that would leave the box
    // with no relay or with more than the relay.
    if state.egress == ContainmentEgress::Gateway
        && state.host.path_style() == plan::PathStyle::Windows
    {
        let host = state.host.clone();
        let checked = executor.clone();
        tokio::task::spawn_blocking(move || host.proxy_enforcement(&checked))
            .await
            .map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("check the executor: {error}"),
                )
            })?
            .map_err(|reason| {
                // The client shows the 409; the daemon log keeps why too.
                tracing::warn!(
                    program = ?request.program,
                    %reason,
                    "gateway launch refused: the executor does not confine the box to its proxy"
                );
                (
                    StatusCode::CONFLICT,
                    format!("egress: gateway needs an executor that confines the box to its proxy: {reason}"),
                )
            })?;
    }
    let Some(profile) = profile::program_profile(&request.program) else {
        return Err(bad_request(unknown_program()));
    };
    let console = console_plan(request.console);
    // Only the Claude box reads `<home>\.claude\settings.json`, so a
    // redirected Claude settings path refuses Claude launches only.
    if profile.is_claude() && state.claude_settings_overridden {
        return Err((
            StatusCode::CONFLICT,
            "daemon.claudeCode.config must be unset for run (the box reads <home>\\.claude\\settings.json)"
                .to_owned(),
        ));
    }
    let host = state.host.clone();
    let cwd =
        validate_cwd(&request.cwd, &host.cwd_context(), host.cwd_fs()).map_err(bad_request)?;
    check_denied_args(profile, &request.args).map_err(bad_request)?;
    let args = check_args_for(host.path_style(), &request.args).map_err(bad_request)?;
    // The applied configuration is read BEFORE resolving: wrap mode
    // resolves the configured executable, so a config read failure (500)
    // precedes a native not-found (400).
    let effective = applied_config(&state)?;
    // In wrap mode only `containment.programs.<p>.executable` is resolved;
    // `~\.local\bin` and PATH are not searched. Native mode (the
    // explicit per-program opt-out, or no policy entry) keeps the native
    // resolution unchanged.
    let wrap_entry = effective
        .containment
        .as_ref()
        .and_then(|policy| (profile.containment_policy)(&policy.programs))
        .filter(|entry| entry.mode == agentdesktop_core::config::ContainmentMode::Wrap);
    let executable = match wrap_entry {
        Some(entry) => {
            // Each daemon launches only the managed executable named for its
            // own system; a policy that lacks it is refused here.
            let posix = host.path_style() == plan::PathStyle::Posix;
            let (configured, key) = if posix {
                (entry.linux_executable.clone(), "linuxExecutable")
            } else {
                (entry.executable.clone(), "executable")
            };
            let configured = configured.ok_or_else(|| {
                (
                    StatusCode::CONFLICT,
                    format!(
                        "containment.programs.{}.{key} is required in wrap mode",
                        profile.containment_field
                    ),
                )
            })?;
            let resolved = if posix {
                wrap::resolve_managed_program_posix(
                    profile,
                    &configured,
                    &host.home(),
                    host.program_fs(),
                )
            } else {
                wrap::resolve_managed_program(profile, &configured, &host.home(), host.program_fs())
            };
            resolved.map_err(|message| (StatusCode::CONFLICT, message))?
        }
        None => resolve_program_styled(
            profile,
            &host.home(),
            &host.path_dirs(),
            host.program_fs(),
            host.path_style(),
        )
        .map_err(bad_request)?,
    };
    if win(&executable).contains(PATH_FORBIDDEN) {
        return Err(bad_request(
            "program path contains a character cmd.exe interprets".to_owned(),
        ));
    }
    let conflict = |message: String| (StatusCode::CONFLICT, message);
    (profile.preconditions)(&effective, state.egress).map_err(conflict)?;
    let model = program_launch_checks(profile, effective, &host, &executable).await?;
    let proxy_address = admit_session(&state, profile).await?;

    // From here on the work runs in its own task: a client that disconnects
    // during the early-exit watch must not leave a running box unregistered,
    // unpolled and without its session revoked.
    let started = tokio::spawn(start_launch(
        state,
        StartInput {
            profile,
            model,
            executor,
            executable,
            cwd,
            args,
            proxy_address,
            console,
        },
    ));
    match started.await {
        Ok(result) => result,
        Err(error) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("launch task failed: {error}"),
        )),
    }
}

/// Validates the client's same-terminal attach request. Any failure, and any
/// platform without the console handoff, downgrades to the windowed launch;
/// the answer's `console` field reports what was used.
fn console_plan(request: Option<ConsoleAttach>) -> plan::ConsolePlan {
    #[cfg(windows)]
    if let Some(attach) = request {
        match crate::launch::console::validate_client(attach.client_pid) {
            Ok(()) => {
                return plan::ConsolePlan::Attach {
                    client_pid: attach.client_pid,
                };
            }
            Err(error) => {
                // The full chain names the cause (another session or user, an
                // elevated client) an operator needs.
                tracing::warn!(
                    client_pid = attach.client_pid,
                    error = format!("{error:#}"),
                    "console attach refused; launching windowed"
                );
            }
        }
    }
    #[cfg(target_os = "linux")]
    if let Some(attach) = request {
        match crate::launch::console::client_streams(attach.client_pid) {
            Ok(_) => {
                return plan::ConsolePlan::Attach {
                    client_pid: attach.client_pid,
                };
            }
            Err(error) => {
                tracing::warn!(
                    client_pid = attach.client_pid,
                    error = format!("{error:#}"),
                    "the client's standard streams cannot be used; output goes to the launch log"
                );
            }
        }
    }
    #[cfg(all(not(windows), not(target_os = "linux")))]
    let _ = request;
    plan::ConsolePlan::Window
}

fn too_many_sessions() -> LaunchError {
    (
        StatusCode::TOO_MANY_REQUESTS,
        crate::llm_proxy::sessions::too_many_sessions_message(),
    )
}

/// The model of a launch and the program's host-side launch checks
/// (`ProgramProfile::launch_checks`), run off the async runtime: they read
/// the registry, policy files, the exe's version resource and the package
/// cache. A refusal answers 409; a failed read task answers 500.
async fn program_launch_checks(
    profile: &'static profile::ProgramProfile,
    effective: DaemonConfig,
    host: &Arc<dyn LaunchHost>,
    executable: &Path,
) -> Result<Option<String>, LaunchError> {
    let checks = profile.launch_checks;
    let host = host.clone();
    let executable = executable.to_owned();
    tokio::task::spawn_blocking(move || checks(&effective, host.as_ref(), &executable))
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!(
                    "read {} launch prerequisites: {error}",
                    profile.display_name
                ),
            )
        })?
        .map_err(|message| (StatusCode::CONFLICT, message))
}

/// Claude Code's launch checks: none, and no model to inject.
pub(crate) fn no_launch_checks(
    _effective: &DaemonConfig,
    _host: &dyn LaunchHost,
    _executable: &Path,
) -> Result<Option<String>, String> {
    Ok(None)
}

/// OpenCode's launch checks: its configured model.
pub(crate) fn opencode_launch_checks(
    effective: &DaemonConfig,
    _host: &dyn LaunchHost,
    _executable: &Path,
) -> Result<Option<String>, String> {
    opencode_model(effective).map(Some)
}

/// Copilot CLI's launch checks: the model, the local managed-policy
/// pre-flight and the package-cache probe for the exe's version.
pub(crate) fn copilot_launch_checks(
    effective: &DaemonConfig,
    host: &dyn LaunchHost,
    executable: &Path,
) -> Result<Option<String>, String> {
    let model = copilot_wire_model(effective)?;
    copilot_sandbox_preflight(&host.copilot_policies())?;
    let version = host.product_version(executable);
    let cache_home = harness_path(&host.home(), profile::COPILOT_PKG_CACHE);
    let platform = match host.path_style() {
        plan::PathStyle::Windows => COPILOT_PKG_WINDOWS,
        plan::PathStyle::Posix => COPILOT_PKG_LINUX,
    };
    probe_copilot_pkg_cache_for(&cache_home, version.as_deref(), platform)?;
    Ok(Some(model))
}

/// What `start_launch` needs beyond the state: the checked request.
struct StartInput {
    profile: &'static profile::ProgramProfile,
    model: Option<String>,
    executor: PathBuf,
    executable: PathBuf,
    cwd: PathBuf,
    args: Vec<String>,
    proxy_address: std::net::SocketAddr,
    /// Validated console mode: window, or the requesting client's console.
    console: plan::ConsolePlan,
}

/// The relay as the box of this launch reaches it, and the host-side address
/// the engine names as the box's proxy (`None` for a box that shares host
/// loopback and uses the daemon listener). A box that does not share host
/// loopback gets a listener of its own from `launch_relay`, bound to
/// `session_id`.
///
/// The third element is the identity the listener checks its peers against:
/// `Some` for a Windows box under `egress: gateway`, whose SID the launch
/// sets once the box runs. Such a box reaches its ssh legs (`ssh_legs`)
/// through that listener too.
fn relay_addresses(
    engine: &dyn engine::Engine,
    style: plan::PathStyle,
    daemon_relay: std::net::SocketAddr,
    launch_relay: Option<&dyn crate::llm_proxy::LaunchRelay>,
    session_id: &str,
    egress: ContainmentEgress,
    ssh_legs: Option<Arc<ssh::RelaySshLegs>>,
) -> std::io::Result<(
    std::net::SocketAddr,
    Option<std::net::SocketAddr>,
    Option<Arc<crate::llm_proxy::peer::BoxIdentity>>,
)> {
    use crate::llm_proxy::{ListenerSpec, peer::PeerRule};
    let shares_loopback = engine.box_relay(style, daemon_relay) == daemon_relay;
    // A Windows box shares host loopback and uses the daemon listener, except
    // under `gateway`: then the executor lets it reach exactly one port, its
    // own listener, which takes only the box's connections.
    if shares_loopback && egress != ContainmentEgress::Gateway {
        return Ok((daemon_relay, None, None));
    }
    let Some(relay) = launch_relay else {
        return Err(std::io::Error::other("no launch relay is available"));
    };
    if shares_loopback {
        let identity = Arc::new(crate::llm_proxy::peer::BoxIdentity::new(
            crate::llm_proxy::peer::system_lookup(),
            EARLY_EXIT_WATCH,
        ));
        let host_relay = relay.open(
            session_id,
            ListenerSpec {
                alias: std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
                peer: PeerRule::AppContainer(identity.clone()),
                ssh_legs,
            },
        )?;
        return Ok((host_relay, Some(host_relay), Some(identity)));
    }
    // The peer check guards the requests that need no pairing; without a
    // gateway there are none to guard.
    let peer = match crate::llm_proxy::own_uid() {
        Some(uid) if egress == ContainmentEgress::Gateway => PeerRule::Uid(uid),
        _ => PeerRule::None,
    };
    let host_relay = relay.open(
        session_id,
        ListenerSpec {
            alias: std::net::SocketAddr::from(([10, 0, 2, 2], 0)),
            peer,
            ssh_legs: None,
        },
    )?;
    Ok((engine.box_relay(style, host_relay), Some(host_relay), None))
}

/// Creates the launch directory, starts the executor, watches it for an early
/// exit and registers the launch with its poller.
async fn start_launch(
    state: LaunchState,
    input: StartInput,
) -> Result<(StatusCode, Json<Launch>), LaunchError> {
    let host = state.host.clone();
    let launch_id = format!("{:016x}", rand::random::<u64>());
    let state_dir = std::path::absolute(&state.app.state_dir).map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("resolve the daemon state directory: {error}"),
        )
    })?;

    let profile = input.profile;
    let style = host.path_style();
    let session = match state.sessions.register(
        profile.program,
        &format!("run {}", launch_id),
        crate::llm_proxy::sessions::DEFAULT_IDLE_TTL,
        host.now(),
    ) {
        Ok(session) => session,
        Err(crate::llm_proxy::sessions::SessionError::Full) => {
            return Err(too_many_sessions());
        }
        Err(crate::llm_proxy::sessions::SessionError::InvalidClientId) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "invalid session request".to_owned(),
            ));
        }
        Err(crate::llm_proxy::sessions::SessionError::InvalidLabel) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "invalid session request".to_owned(),
            ));
        }
    };
    let session_id = session.id.clone();

    // The relay as the box reaches it, and, when that is not host loopback,
    // the host-side address the engine names as the box's proxy. Such a box
    // gets a relay listener of its own, bound to this launch's session: its
    // programs' outbound requests carry no credential, so the port is what
    // tells the relay whose they are.
    // A Windows box under `gateway` reaches nothing but its launch listener,
    // so its ssh legs are served there instead of on ports of their own.
    let relay_ssh_legs = state
        .git
        .as_ref()
        .and_then(|git| git.ssh.as_ref())
        .filter(|ssh| {
            !ssh.hosts.is_empty()
                && style == plan::PathStyle::Windows
                && state.egress == ContainmentEgress::Gateway
        })
        .map(|ssh| Arc::new(ssh::RelaySshLegs::new(ssh.hosts.clone(), launch_id.clone())));
    let (box_relay, host_proxy, box_identity) = match relay_addresses(
        state.engine.as_ref(),
        style,
        input.proxy_address,
        state.launch_relay.as_deref(),
        &session_id,
        state.egress,
        relay_ssh_legs.clone(),
    ) {
        Ok(addresses) => addresses,
        Err(error) => {
            state.sessions.revoke(&session_id);
            let message = format!("bind the launch relay listener: {error}");
            tracing::warn!(
                launch_id = %launch_id,
                session_id = %session_id,
                %message,
                "sandboxed launch failed; its session is revoked"
            );
            return Err((StatusCode::INTERNAL_SERVER_ERROR, message));
        }
    };

    let launch_dir = state_dir.join("launches").join(&launch_id);
    let log_path = launch_dir.join("wxc-exec.log");
    let fail = |launch_dir: &Path, message: String| {
        state.sessions.revoke(&session_id);
        tracing::warn!(
            launch_id = %launch_id,
            session_id = %session_id,
            %message,
            "sandboxed launch failed; its session is revoked"
        );
        remove_denied_stubs(launch_dir);
        let _ = std::fs::remove_dir_all(launch_dir);
        Err((StatusCode::INTERNAL_SERVER_ERROR, message))
    };
    // `~\.claude` (Claude) or the harness home is granted read-write
    // and its entries are denied or read-only: every one of those needs its
    // folder to exist.
    if let Err(error) = prepare_program_home(profile, &host.home()) {
        return fail(&launch_dir, format!("prepare launch: {error:#}"));
    }
    if let Err(error) = create_launch_dir(&launch_dir) {
        return fail(&launch_dir, format!("prepare launch: {error:#}"));
    }
    // AC 6: the per-launch gitconfig is written before the box starts; the
    // plan grants exactly this file read-only and points GIT_CONFIG_GLOBAL
    // at it.
    let git_allow = state
        .git
        .as_ref()
        .map(|git| git.allow.clone())
        .unwrap_or_default();
    // AC 6: `git.ssh` with a non-empty host list is the whole ssh
    // surface switch; absent or empty, nothing below changes a launch.
    let git_ssh = state
        .git
        .as_ref()
        .and_then(|git| git.ssh.as_ref())
        .filter(|ssh| !ssh.hosts.is_empty())
        .cloned();
    // The ssh agent pipe server finds the box among the descendants of the
    // launch child. In a same-terminal launch that child is the console
    // helper, and the executor and the box are below it, so both console
    // modes serve ssh.
    let console = input.console;
    let ssh_hosts: Vec<String> = git_ssh
        .as_ref()
        .map(|ssh| ssh.hosts.clone())
        .unwrap_or_default();
    // The identity read spawns up to a handful of `git config` processes:
    // off the async runtime, like the posture snapshot below.
    let identity = {
        let host = host.clone();
        tokio::task::spawn_blocking(move || host.git_identity())
            .await
            .unwrap_or_default()
    };
    if let Err(error) = generate_gitconfig(
        &launch_dir,
        &session.pairing,
        box_relay,
        &git_allow,
        &identity,
        &ssh_hosts,
    ) {
        return fail(&launch_dir, format!("prepare launch: {error:#}"));
    }
    if let Some(ssh) = &git_ssh {
        // The seed read shells `ssh-keygen -F` host-side: off the async
        // runtime, like the identity read above.
        let seeds = {
            let host = host.clone();
            let hosts = ssh.hosts.clone();
            tokio::task::spawn_blocking(move || host.known_hosts_seed(&hosts))
                .await
                .unwrap_or_default()
        };
        #[cfg(unix)]
        if style == plan::PathStyle::Posix
            && let Err(error) = start_posix_ssh(
                &launch_dir,
                &launch_id,
                ssh,
                &seeds,
                &host,
                &state.sessions,
                &session_id,
            )
        {
            return fail(&launch_dir, format!("prepare launch: {error:#}"));
        }
        // AC 5: one loopback leg per ssh host, bound BEFORE spawn so the
        // assigned ports go into the generated ssh_config.
        let mut legs = Vec::new();
        let ssh_hosts_for_tcp: &[String] =
            if style == plan::PathStyle::Posix || relay_ssh_legs.is_some() {
                &[]
            } else {
                &ssh.hosts
            };
        for ssh_host in ssh_hosts_for_tcp {
            let listener = match tokio::net::TcpListener::bind(("127.0.0.1", 0)).await {
                Ok(listener) => listener,
                Err(error) => {
                    return fail(
                        &launch_dir,
                        format!("bind an ssh leg for {ssh_host}: {error}"),
                    );
                }
            };
            let port = match listener.local_addr() {
                Ok(address) => address.port(),
                Err(error) => {
                    return fail(
                        &launch_dir,
                        format!("bind an ssh leg for {ssh_host}: {error}"),
                    );
                }
            };
            legs.push((ssh_host.clone(), listener, port));
        }
        let leg_ports: Vec<(String, u16)> = legs
            .iter()
            .map(|(ssh_host, _, port)| (ssh_host.clone(), *port))
            .collect();
        if style == plan::PathStyle::Windows {
            let config = match (&relay_ssh_legs, host_proxy) {
                (Some(legs), Some(listener)) => relay_ssh_config_contents(
                    &launch_dir,
                    legs.hosts(),
                    &host
                        .client_exe_dir()
                        .join(format!("{}.exe", host.client_exe_name())),
                    listener,
                ),
                _ => ssh_config_contents(&launch_dir, &leg_ports),
            };
            if let Err(error) =
                generate_ssh_files(&launch_dir, &config, &seeds, &host.client_exe_name())
            {
                return fail(&launch_dir, format!("prepare launch: {error:#}"));
            }
        }
        // The leg tasks hold the session registry and die with the session
        // (D7): every existing stop path revokes it, including the `fail`
        // closure above, so a failed launch closes its legs with no new hook.
        for (ssh_host, listener, port) in legs {
            tokio::spawn(ssh::serve_leg(
                listener,
                ssh_host,
                port,
                state.sessions.clone(),
                session_id.clone(),
                launch_id.clone(),
                session_clock(&host),
            ));
        }
    }
    // AC 4: deny is the default; an explicit allow is loud.
    warn_on_open_egress(state.egress);
    let exists = |path: &Path| host.exists(path);
    let is_dir = |path: &Path| host.is_dir(path);
    let mut launch_plan = plan_program(
        &LaunchInput {
            style,
            host_proxy,
            launch_id: launch_id.clone(),
            executable: input.executable,
            client_exe_dir: host.client_exe_dir(),
            cwd: input.cwd.clone(),
            args: input.args,
            home: host.home(),
            state_dir,
            launch_dir: launch_dir.clone(),
            git_dir: host.git_dir(),
            program_files_claude: host.program_files_claude(),
            egress: state.egress,
            relay_base_url: crate::llm_proxy::sessions::sandbox_base_url(box_relay),
            pairing: session.pairing.to_string(),
            base_env: host.base_env(),
            ssh_enabled: git_ssh.is_some(),
            console,
            exists: &exists,
            is_dir: &is_dir,
        },
        profile,
        input.model.as_deref(),
    );
    // Before the request is written: a file placeholder turns a denied path
    // into a read-only one.
    if style == plan::PathStyle::Posix
        && let Err(error) =
            prepare_posix_placeholders(&launch_dir, &mut launch_plan, &input.cwd, host.as_ref())
    {
        return fail(&launch_dir, format!("prepare launch: {error}"));
    }
    let request_bytes = match state.engine.request(&launch_plan, &launch_id) {
        Ok(bytes) => bytes,
        Err(error) => return fail(&launch_dir, format!("encode launch request: {error:#}")),
    };
    let request_path = match write_request(&launch_dir, &request_bytes) {
        Ok(path) => path,
        Err(error) => return fail(&launch_dir, format!("prepare launch: {error:#}")),
    };
    if let Err(error) = write_box_env(&launch_plan) {
        return fail(&launch_dir, format!("prepare launch: {error:#}"));
    }
    // Take the integrity snapshot before spawn
    let integrity_roots = integrity::integrity_paths_for(profile, &host.home(), &input.cwd);
    let integrity_fs = host.integrity_fs();
    let baseline = tokio::task::spawn_blocking({
        let roots = integrity_roots.clone();
        let fs = integrity_fs.clone();
        move || integrity::snapshot(&roots, fs.as_ref())
    })
    .await
    .unwrap_or_else(|error| {
        tracing::warn!(launch_id, %error, "integrity snapshot failed; every root will be reported as appeared");
        BTreeMap::new()
    });

    // Over-budget roots are watched by structure (names, sizes, identities),
    // not content; that is expected on real machines (plugins), so debug.
    for (path, snap) in &baseline {
        match snap {
            integrity::FileSnapshot::TooLarge { .. } => {
                tracing::debug!(launch_id, path = %path.display(), "integrity check: over the content budget, structure only");
            }
            integrity::FileSnapshot::Unreadable { kind } => {
                tracing::warn!(launch_id, path = %path.display(), ?kind, "integrity check: root unreadable at launch; content unwatched while it stays so");
            }
            _ => {}
        }
    }
    let integrity_check = IntegrityCheck {
        roots: integrity_roots,
        baseline,
        fs: integrity_fs,
        placeholders: recorded_denied_stubs(&launch_dir).into(),
    };

    // Snapshot the managed-settings posture before spawning the executor.
    // The posture is Claude Code's: other programs' launch rows carry none.
    let managed_posture = if !profile.is_claude() {
        crate::provider::claude_code::managed::ManagedSettingsPosture::default()
    } else {
        let host_clone = host.clone();
        match tokio::task::spawn_blocking(move || {
            crate::provider::claude_code::managed::managed_settings_state(
                &host_clone.managed_sources(),
            )
        })
        .await
        {
            Ok(posture) => posture,
            Err(error) => {
                tracing::warn!(launch_id = %launch_id, "failed to join managed-settings posture task: {error:#}");
                crate::provider::claude_code::managed::ManagedSettingsPosture::default()
            }
        }
    };

    if let Some(error) = &managed_posture.error {
        tracing::warn!(
            launch_id = %launch_id,
            error = %error,
            "managed-settings posture could not be determined at launch"
        );
    }

    let mut child = match state.executor.spawn(
        &launch_id,
        &input.executor,
        &request_path,
        &log_path,
        launch_plan.console,
    ) {
        Ok(child) => child,
        Err(error) => {
            return fail(
                &launch_dir,
                format!("start {}: {error}", style.executor_name()),
            );
        }
    };
    let started_at = host.now();
    // Connections that come before the box's SID is known wait for the scan
    // below, which runs from now; preparing the launch does not count.
    if let Some(identity) = &box_identity {
        identity.box_started();
    }
    // The pid file is the sweep's only way to tell a live box from a stale
    // directory; without it the launch is not started.
    if let Err(error) = std::fs::write(
        launch_dir.join("pid"),
        format!("{} {}", child.pid(), child.start_time()),
    ) {
        stop_executor(child.as_mut(), &launch_id);
        integrity_check.verify_and_log(&launch_id).await;
        return fail(&launch_dir, format!("record the launch pid: {error}"));
    }

    // The box's AppContainer SID can only be read from the running box. It
    // scopes the ssh agent pipe and, under `gateway`, tells the launch
    // listener which connections are the box's. One scan serves both.
    // Fail-closed: with ssh hosts configured, ANY ssh setup failure (SID
    // read, pipe create) stops and fails the launch — the box env already
    // names the pipe, so a launch must not run pointed at a name the daemon
    // does not own. The `fail` closure revokes the session, which also
    // closes the legs and the listener bound above.
    let windows_ssh = git_ssh
        .as_ref()
        .filter(|_| style == plan::PathStyle::Windows);
    if windows_ssh.is_some() || box_identity.is_some() {
        let (executor_pid, executor_start_time) = (child.pid(), child.start_time());
        let setup = async {
            let box_sid =
                wait_for_box_sid(&host, &launch_id, executor_pid, executor_start_time).await?;
            if let Some(identity) = &box_identity {
                identity.set_sid(box_sid.clone());
            }
            if let Some(ssh) = windows_ssh {
                ssh::pipe::start_agent_pipe_server(
                    &launch_id,
                    box_sid,
                    state.daemon_sid.as_deref(),
                    ssh::AgentPolicy::from_config_keys(&ssh.keys),
                    state.sessions.clone(),
                    session_id.clone(),
                    session_clock(&host),
                )
                .await
                .context("ssh agent proxy setup")?;
            }
            anyhow::Ok(())
        }
        .await;
        if let Err(error) = setup {
            // A box that already died is reported like any early exit, with
            // the executor's log tail, rather than as a missing box process.
            let exited = child.try_wait().ok().flatten();
            // In same-terminal mode a program that has already finished
            // (`claude --version`) needs no pipe and no listener: its exit is
            // its own result, handled by the early-exit watch below.
            let program_result = exited.is_some_and(|code| {
                early_exit_is_program_result(&launch_plan.console, &launch_dir, code)
            });
            if !program_result {
                let message = match exited {
                    Some(code) => format!(
                        "{} exited with code {code} within {}s: {}",
                        style.executor_name(),
                        EARLY_EXIT_WATCH.as_secs(),
                        log_tail(&log_path)
                    ),
                    None => format!("{error:#}"),
                };
                stop_executor(child.as_mut(), &launch_id);
                integrity_check.verify_and_log(&launch_id).await;
                return fail(&launch_dir, message);
            }
        }
    }

    // A box that dies within seconds (bad request, missing tier, MXC refusal)
    // is reported to the caller instead of lingering as a running launch.
    let deadline = tokio::time::Instant::now() + EARLY_EXIT_WATCH;
    loop {
        match child.try_wait() {
            Ok(None) => {}
            Ok(Some(code)) => {
                // A fast exit can be the program's own, legitimate result
                // (`claude --version`); register the launch and let the
                // poller record it. In same-terminal mode an exit before the
                // helper's started marker is an attach-setup failure and
                // stays a failed launch, as does any other code than 0 in a
                // window.
                if early_exit_is_program_result(&launch_plan.console, &launch_dir, code) {
                    break;
                }
                integrity_check.verify_and_log(&launch_id).await;
                let tail = log_tail(&log_path);
                return fail(
                    &launch_dir,
                    format!(
                        "{} exited with code {code} within {}s: {tail}",
                        style.executor_name(),
                        EARLY_EXIT_WATCH.as_secs()
                    ),
                );
            }
            Err(error) => {
                stop_executor(child.as_mut(), &launch_id);
                integrity_check.verify_and_log(&launch_id).await;
                return fail(
                    &launch_dir,
                    format!("watch {}: {error}", style.executor_name()),
                );
            }
        }
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    let launch = Launch {
        distro: None,
        launch_id: launch_id.clone(),
        program: profile.program.to_owned(),
        cwd: input.cwd,
        container_id: state.engine.container_id(&launch_id),
        status: LaunchStatus::Running,
        exit_code: None,
        console: match launch_plan.console {
            plan::ConsolePlan::Window => LaunchConsole::Window,
            plan::ConsolePlan::Attach { .. } => LaunchConsole::Attached,
        },
        started_at_unix_seconds: started_at,
        ended_at_unix_seconds: None,
        integrity_drift: false,
        managed_settings_source: managed_posture.source,
        managed_hooks_locked: managed_posture.hooks_locked,
        managed_mcp_locked: managed_posture.mcp_locked,
        session_id: session_id.clone(),
    };
    state.registry.insert(launch.clone());
    tracing::info!(launch_id, cwd = %launch.cwd.display(), "sandboxed launch started");
    tracing::info!(launch_id, session_id, "sandboxed launch session created");

    // Start periodic integrity check
    let periodic = {
        let registry = state.registry.clone();
        let launch_id_clone = launch_id.clone();
        let placeholders = integrity_check.placeholders.clone();
        let placeholder_fs = integrity_check.fs.clone();
        let on_drift = Arc::new(move |path: PathBuf, change: integrity::Change| {
            if is_placeholder(placeholder_fs.as_ref(), &placeholders, &path, &change) {
                return;
            }
            let before_sha256 = format_sha256(&change.before);
            let after_sha256 = format_sha256(&change.after);
            tracing::warn!(
                launch_id = launch_id_clone,
                path = %path.display(),
                change = %change.kind,
                before_sha256,
                after_sha256,
                "executable config changed during launch"
            );
            registry.set_integrity_drift(&launch_id_clone);
        });
        tokio::spawn(integrity::run_periodic(
            integrity_check.roots.clone(),
            integrity_check.baseline.clone(),
            integrity_check.fs.clone(),
            Duration::from_secs(60),
            on_drift,
        ))
    };

    tokio::spawn(poll_task(
        child,
        state.sessions.clone(),
        session_id,
        periodic.abort_handle(),
        state.registry.clone(),
        host.clone(),
        launch_id,
        Some(launch_dir),
        integrity_check,
    ));
    Ok((StatusCode::CREATED, Json(launch)))
}

/// How often the launch re-scans for the box process under the executor.
const BOX_SID_SCAN_INTERVAL: Duration = Duration::from_millis(100);

/// The running box's AppContainer SID: the first AppContainer descendant of
/// the executor, scanned for within the early-exit watch.
async fn wait_for_box_sid(
    host: &Arc<dyn LaunchHost>,
    launch_id: &str,
    executor_pid: u32,
    executor_start_time: u64,
) -> anyhow::Result<String> {
    let deadline = tokio::time::Instant::now() + EARLY_EXIT_WATCH;
    loop {
        let scan = host.clone();
        match tokio::task::spawn_blocking(move || scan.box_sid(executor_pid, executor_start_time))
            .await
            .context("join the box process scan")?
        {
            Ok(Some(sid)) => return Ok(sid),
            Ok(None) => {}
            Err(error) => {
                tracing::debug!(launch_id, error = %format!("{error:#}"), "box process scan failed; retrying");
            }
        }
        if tokio::time::Instant::now() >= deadline {
            anyhow::bail!(
                "no AppContainer box process found under the executor (pid {executor_pid})"
            );
        }
        tokio::time::sleep(BOX_SID_SCAN_INTERVAL).await;
    }
}

/// The launch host's clock, for the ssh accept loops' session checks.
fn session_clock(host: &Arc<dyn LaunchHost>) -> ssh::SessionClock {
    let host = host.clone();
    Arc::new(move || host.now())
}

/// Creates the program's home before the plan runs: Claude's
/// `~\.claude`; for a harness, `~\.agentdesktop` and `harness` private (the
/// DACL replacement stays on those two, so a running box's grant deeper down
/// is never stripped), then the pre-create list.
fn prepare_program_home(profile: &profile::ProgramProfile, home: &Path) -> anyhow::Result<()> {
    if profile.harness_home.is_some() {
        let agentdesktop = home.join(".agentdesktop");
        secure_fs::ensure_private_dir(&agentdesktop)?;
        secure_fs::ensure_private_dir(&agentdesktop.join("harness"))?;
    }
    // The program recreates the wiped directories itself; empty them before
    // the pre-create pass so a file or link in their place is replaced, and
    // before the integrity snapshot so the baseline is the prepared state.
    wipe_harness_dirs(profile, home)?;
    for directory in harness_pre_create(profile, home) {
        std::fs::create_dir_all(&directory)
            .with_context(|| format!("create {}", directory.display()))?;
    }
    // DV-10: the pinned files the box must be able to read are written as
    // an empty JSON object when absent; an existing file is left as it is.
    for file in harness_pre_create_files(profile, home) {
        match std::fs::symlink_metadata(&file) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                secure_fs::atomic_write(&file, PRE_CREATED_CONTENTS, 0o600)
                    .with_context(|| format!("create {}", file.display()))?;
            }
            Err(error) => {
                return Err(error).with_context(|| format!("inspect {}", file.display()));
            }
        }
    }
    Ok(())
}

/// Empties the harness directories `profile` lists in `wiped_dirs`.
///
/// A previous box can rename a read-write directory above them and recreate
/// the tree, so a stale file would otherwise be granted read-only and run.
/// Fail closed: a removal error fails the launch, and a reparse point at the
/// directory itself is refused instead of being followed.
fn wipe_harness_dirs(profile: &profile::ProgramProfile, home: &Path) -> anyhow::Result<()> {
    let Some(harness) = &profile.harness_home else {
        return Ok(());
    };
    for relative in harness.wiped_dirs {
        // A junction or symlink above the directory would make the leaf
        // lookup resolve through it, so check every component of the path
        // before touching anything.
        if !no_reparse_ancestors(home, relative)? {
            continue; // a missing component: nothing to wipe
        }
        wipe_directory(&harness_path(home, relative))?;
    }
    Ok(())
}

/// Checks `<home>\.agentdesktop\harness` and every component of `relative`
/// below it with `symlink_metadata` (never followed). A reparse point
/// anywhere fails: a box can rename a read-write directory above the wiped
/// one and plant a link, and looking up the leaf through it would reach the
/// target's real directory. Returns `false` when a component is missing
/// (nothing exists, the pre-create pass rebuilds the tree); any other error
/// fails the launch.
fn no_reparse_ancestors(home: &Path, relative: &str) -> anyhow::Result<bool> {
    let mut path = join_segments(home, profile::HARNESS_ROOT);
    if !check_wipe_component(&path)? {
        return Ok(false);
    }
    for segment in relative.split('\\') {
        path.push(segment);
        if !check_wipe_component(&path)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// One component of a wipe path: `true` when it exists and is not a reparse
/// point, `false` when it is missing.
fn check_wipe_component(path: &Path) -> anyhow::Result<bool> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error).with_context(|| format!("inspect {}", path.display()));
        }
    };
    if is_reparse_point(&metadata) {
        anyhow::bail!(
            "{} is a reparse point; refusing to empty a directory below it",
            path.display()
        );
    }
    Ok(true)
}

/// Removes everything below `directory`, or replaces a non-directory with an
/// empty directory. An absent directory is fine (the pre-create pass makes
/// it). A reparse point at `directory` itself fails: emptying through a link
/// would reach outside the harness home.
fn wipe_directory(directory: &Path) -> anyhow::Result<()> {
    let metadata = match std::fs::symlink_metadata(directory) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| format!("inspect {}", directory.display()));
        }
    };
    if is_reparse_point(&metadata) {
        anyhow::bail!(
            "{} is a reparse point; refusing to empty it",
            directory.display()
        );
    }
    if !metadata.is_dir() {
        std::fs::remove_file(directory)
            .with_context(|| format!("remove {}", directory.display()))?;
        std::fs::create_dir_all(directory)
            .with_context(|| format!("create {}", directory.display()))?;
        return Ok(());
    }
    let mut removed = 0usize;
    for entry in
        std::fs::read_dir(directory).with_context(|| format!("read {}", directory.display()))?
    {
        let entry = entry.with_context(|| format!("read {}", directory.display()))?;
        remove_entry_without_following(&entry.path())?;
        removed += 1;
    }
    if removed > 0 {
        tracing::warn!(
            removed,
            directory = %directory.display(),
            "emptied a harness directory before the launch"
        );
    }
    Ok(())
}

/// Removes `path`, recursing into real directories only: a reparse point is
/// removed as the link it is, so the target is untouched.
fn remove_entry_without_following(path: &Path) -> anyhow::Result<()> {
    let metadata =
        std::fs::symlink_metadata(path).with_context(|| format!("inspect {}", path.display()))?;
    if is_reparse_point(&metadata) {
        let removed = if metadata.is_dir() {
            std::fs::remove_dir(path)
        } else {
            std::fs::remove_file(path)
        };
        return removed.with_context(|| format!("remove {}", path.display()));
    }
    if metadata.is_dir() {
        for entry in std::fs::read_dir(path).with_context(|| format!("read {}", path.display()))? {
            let entry = entry.with_context(|| format!("read {}", path.display()))?;
            remove_entry_without_following(&entry.path())?;
        }
        return std::fs::remove_dir(path).with_context(|| format!("remove {}", path.display()));
    }
    std::fs::remove_file(path).with_context(|| format!("remove {}", path.display()))
}

/// Whether `metadata` (from `symlink_metadata`, so never followed) is a
/// symlink or another reparse point. The Windows check is the attribute
/// itself, which also catches junctions; `FileType::is_symlink` would not
/// necessarily report a junction.
#[cfg(windows)]
fn is_reparse_point(metadata: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_point(metadata: &std::fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

/// The contents of a pre-created harness pin (DV-10): an empty JSON object
/// and a newline, valid for OpenCode's `config.json`, `opencode.json` and
/// `opencode.jsonc` and Copilot CLI's `providers.json`.
pub(crate) const PRE_CREATED_CONTENTS: &[u8] = b"{}\n";

/// Creates the private launch directory with the box's `tmp`.
pub(crate) fn create_launch_dir(launch_dir: &Path) -> anyhow::Result<()> {
    secure_fs::ensure_private_dir(launch_dir)?;
    std::fs::create_dir_all(launch_dir.join("tmp")).context("create launch tmp")?;
    Ok(())
}

/// The last 4 KiB of the executor's log, for an early-exit error.
fn log_tail(log: &Path) -> String {
    let bytes = std::fs::read(log).unwrap_or_default();
    let start = bytes.len().saturating_sub(LOG_TAIL);
    String::from_utf8_lossy(&bytes[start..]).into_owned()
}

/// Watches the executor: copies new log lines to the daemon log. When it exits,
/// or when it can no longer be watched (then it is stopped first), revokes the
/// session, records the exit and removes the launch directory.
#[allow(clippy::too_many_arguments)]
async fn poll_task(
    mut child: Box<dyn LaunchChild>,
    sessions: crate::llm_proxy::sessions::SessionRegistry,
    session_id: String,
    periodic: tokio::task::AbortHandle,
    registry: LaunchRegistry,
    host: Arc<dyn LaunchHost>,
    launch_id: String,
    launch_dir: Option<PathBuf>,
    integrity_check: IntegrityCheck,
) {
    let log_path = launch_dir.as_ref().map(|dir| dir.join("wxc-exec.log"));
    let mut log_offset = 0u64;
    loop {
        tokio::time::sleep(POLL_INTERVAL).await;
        if let Some(log_path) = &log_path {
            log_offset = copy_log_lines(&launch_id, log_path, log_offset);
        }
        let exit = match child.try_wait() {
            Ok(None) => continue,
            Ok(Some(code)) => Some(code),
            Err(error)
                if error
                    .get_ref()
                    .is_some_and(|inner| inner.is::<LaunchRevoked>()) =>
            {
                tracing::info!(
                    launch_id,
                    "the launch's session was revoked or expired; the launch ends"
                );
                stop_executor(child.as_mut(), &launch_id);
                None
            }
            // The same record on every system: no exit code, since the
            // program did not end by itself.
            Err(error)
                if error
                    .get_ref()
                    .is_some_and(|inner| inner.is::<LaunchClientGone>()) =>
            {
                tracing::info!(
                    launch_id,
                    "the client process of the launch is gone; the launch ends"
                );
                stop_executor(child.as_mut(), &launch_id);
                None
            }
            Err(error) => {
                tracing::warn!(launch_id, %error, "lost track of the launch; stopping it");
                stop_executor(child.as_mut(), &launch_id);
                None
            }
        };

        // Stop the background tasks, then verify once against the launch
        // snapshot before the launch is recorded as exited.
        periodic.abort();
        // Verify before the placeholders go: they were in the snapshot, so
        // removing them first reports every one of them as a file that
        // disappeared during the launch.
        if integrity_check.verify_and_log(&launch_id).await {
            registry.set_integrity_drift(&launch_id);
        }
        // The box is gone, and with it the mounts over the stubs.
        if let Some(launch_dir) = &launch_dir {
            remove_denied_stubs(launch_dir);
        }
        sessions.revoke(&session_id);

        registry.mark_exited(&launch_id, exit, host.now());
        if let Some(launch_dir) = &launch_dir
            && let Err(error) = std::fs::remove_dir_all(launch_dir)
        {
            tracing::warn!(launch_id, %error, "failed to remove the launch directory");
        }
        tracing::info!(launch_id, exit_code = ?exit, "sandboxed launch exited");
        return;
    }
}

/// Logs the complete lines `wxc-exec.log` gained since `offset`; returns the
/// new offset.
fn copy_log_lines(launch_id: &str, log_path: &Path, offset: u64) -> u64 {
    use std::io::{Read, Seek, SeekFrom};

    let Ok(mut file) = std::fs::File::open(log_path) else {
        return offset;
    };
    if file.seek(SeekFrom::Start(offset)).is_err() {
        return offset;
    }
    let mut bytes = Vec::new();
    if file.read_to_end(&mut bytes).is_err() {
        return offset;
    }
    // Find the last newline in the raw bytes (not in the lossy string) so
    // non-UTF-8 bytes don't shift the file offset.
    let Some(complete) = bytes.iter().rposition(|&byte| byte == b'\n') else {
        return offset;
    };
    let text = String::from_utf8_lossy(&bytes[..complete]);
    for line in text.lines() {
        tracing::info!(launch_id, "wxc-exec: {line}");
    }
    offset + complete as u64 + 1
}

/// How long the sweep waits for a launch it ended to be gone.
const SWEEP_END_WAIT: Duration = Duration::from_secs(2);

/// Removes what a previous daemon left behind in `<state_dir>\launches`:
/// the secrets of every launch first, then the whole launch directory. A
/// launch whose `<launch_dir>\pid` (`"<pid> <start_time>"`) still names a
/// live process according to `alive(pid, start_time)` is ended with
/// `end(pid, start_time)`: a launch belongs to the daemon that started it
/// and does not outlive it. Its directory stays only if it does not end.
pub fn sweep(
    state_dir: &Path,
    alive: &dyn Fn(u32, u64) -> bool,
    end: &dyn Fn(u32, u64),
) -> anyhow::Result<()> {
    let launches = state_dir.join("launches");
    let entries = match std::fs::read_dir(&launches) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| format!("read {}", launches.display()));
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                tracing::warn!(%error, "skipping an unreadable launch directory entry");
                continue;
            }
        };
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let launch_id = entry.file_name().to_string_lossy().into_owned();
        let process = std::fs::read_to_string(dir.join("pid"))
            .ok()
            .and_then(|text| parse_pid_file(&text))
            .filter(|(pid, start_time)| alive(*pid, *start_time));
        // Secrets go first either way, so a directory that cannot be removed
        // as a whole never keeps a token behind. The generated gitconfig and
        // the box's environment file are among them: they carry the launch's
        // session pairing.
        for secret in [
            dir.join("credential"),
            dir.join("request.json"),
            dir.join(GIT_CONFIG_FILE),
            dir.join(BOX_ENV_FILE),
        ] {
            let removed = if secret.is_dir() {
                std::fs::remove_dir_all(&secret)
            } else {
                std::fs::remove_file(&secret)
            };
            if let Err(error) = removed
                && error.kind() != io::ErrorKind::NotFound
            {
                tracing::warn!(launch_id, %error, path = %secret.display(), "failed to remove a launch secret");
            }
        }
        if let Some((pid, start_time)) = process {
            end(pid, start_time);
            let deadline = std::time::Instant::now() + SWEEP_END_WAIT;
            while alive(pid, start_time) && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
            }
            if alive(pid, start_time) {
                tracing::warn!(
                    launch_id,
                    pid,
                    "a launch of the previous daemon could not be ended; its relay session is gone"
                );
                continue;
            }
            tracing::info!(
                launch_id,
                pid,
                "ended a launch the previous daemon left running"
            );
        }
        remove_denied_stubs(&dir);
        if let Err(error) = std::fs::remove_dir_all(&dir) {
            tracing::warn!(launch_id, %error, "failed to remove a stale launch directory");
        }
    }
    Ok(())
}

/// The file in a launch directory that lists the denied paths which did not
/// exist when the launch started, one per line.
const DENIED_STUBS_FILE: &str = "denied-stubs";

/// The paths `record_denied_stubs` wrote for this launch; none when it wrote
/// nothing (a Windows launch).
fn recorded_denied_stubs(launch_dir: &Path) -> Vec<PathBuf> {
    std::fs::read_to_string(launch_dir.join(DENIED_STUBS_FILE))
        .map(|list| {
            list.lines()
                .filter(|line| !line.is_empty())
                .map(PathBuf::from)
                .collect()
        })
        .unwrap_or_default()
}

/// Records the denied paths of a POSIX launch that do not exist yet. The
/// bubblewrap backend masks a denied path by mounting over it; a missing one
/// under a writable grant is first created on the host as an empty directory.
/// The list lets the daemon take those directories away again.
fn record_denied_stubs(
    launch_dir: &Path,
    denied: &[PathBuf],
    exists: &dyn Fn(&Path) -> bool,
) -> io::Result<()> {
    let missing: Vec<&str> = denied
        .iter()
        .filter(|path| !exists(path))
        .filter_map(|path| path.to_str())
        .filter(|path| !path.contains('\n'))
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    std::fs::write(launch_dir.join(DENIED_STUBS_FILE), missing.join("\n"))
}

/// Creates an empty file at each recorded path that ends in `.json` or
/// `.jsonc` and whose directory exists, and returns those paths; the launch
/// grants them read-only instead of denying them. The backend masks a
/// missing denied path with a directory and an existing denied file with
/// `/dev/null`, and a harness that reads such a configuration file fails on
/// both: OpenCode on `opencode.json` as a directory, Claude Code on
/// `.claude/settings.json` as a directory or a device, in a workspace that
/// has a `.claude` directory without one. With the placeholder it reads an
/// empty regular file it cannot write. Never over an existing path.
fn create_file_placeholders(launch_dir: &Path) -> io::Result<Vec<PathBuf>> {
    let Ok(list) = std::fs::read_to_string(launch_dir.join(DENIED_STUBS_FILE)) else {
        return Ok(Vec::new());
    };
    let mut created = Vec::new();
    for path in list.lines().map(Path::new) {
        let json = path
            .extension()
            .is_some_and(|extension| extension == "json" || extension == "jsonc");
        if !json {
            continue;
        }
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
        {
            Ok(_) => created.push(path.to_path_buf()),
            // Something is there already, or the directory is missing and
            // the backend's placeholder for it hides this path as well.
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::AlreadyExists | io::ErrorKind::NotFound
                ) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(created)
}

/// The file in a launch directory that names paths which did not exist when
/// the launch started, could not be denied, and must not exist after it.
const FORBIDDEN_NEW_FILE: &str = "forbidden-new";

/// Records `<cwd>/.git/commondir` for removal when `.git` is a directory
/// without one (see the plan's note on `commondir`).
fn record_forbidden_new(
    launch_dir: &Path,
    cwd: &Path,
    exists: &dyn Fn(&Path) -> bool,
    is_dir: &dyn Fn(&Path) -> bool,
) -> io::Result<()> {
    let git = cwd.join(".git");
    let commondir = git.join(POSIX_GIT_COMMONDIR);
    match commondir.to_str() {
        Some(path) if is_dir(&git) && !exists(&commondir) && !path.contains('\n') => {
            std::fs::write(launch_dir.join(FORBIDDEN_NEW_FILE), path)
        }
        _ => Ok(()),
    }
}

/// Removes whatever a box created at a recorded forbidden path, and says so.
fn remove_forbidden_new(launch_dir: &Path) {
    let Ok(list) = std::fs::read_to_string(launch_dir.join(FORBIDDEN_NEW_FILE)) else {
        return;
    };
    for path in list.lines().filter(|line| !line.is_empty()) {
        let Ok(metadata) = std::fs::symlink_metadata(path) else {
            continue;
        };
        let removed = if metadata.is_dir() {
            std::fs::remove_dir_all(path)
        } else {
            std::fs::remove_file(path)
        };
        match removed {
            Ok(()) => tracing::warn!(
                path,
                "the box created a forbidden configuration path; removed"
            ),
            Err(error) => tracing::warn!(
                path,
                %error,
                "the box created a forbidden configuration path; it could not be removed"
            ),
        }
    }
}

/// Removes the placeholders at the recorded paths: an empty directory (the
/// backend's) or an empty file (the daemon's). Anything with content that
/// appeared at such a path stays for the user to see.
fn remove_denied_stubs(launch_dir: &Path) {
    remove_forbidden_new(launch_dir);
    let Ok(list) = std::fs::read_to_string(launch_dir.join(DENIED_STUBS_FILE)) else {
        return;
    };
    for path in list.lines().filter(|line| !line.is_empty()) {
        let Ok(metadata) = std::fs::symlink_metadata(path) else {
            continue;
        };
        let removed = if metadata.is_dir() {
            std::fs::remove_dir(path)
        } else if metadata.is_file() && metadata.len() == 0 {
            std::fs::remove_file(path)
        } else {
            continue;
        };
        if let Err(error) = removed {
            tracing::warn!(path, %error, "a denied path's placeholder was not removed");
        }
    }
}

fn parse_pid_file(text: &str) -> Option<(u32, u64)> {
    let mut parts = text.split_whitespace();
    let pid = parts.next()?.parse().ok()?;
    let start_time = parts.next()?.parse().ok()?;
    Some((pid, start_time))
}

// --- PR 4: the generated per-launch gitconfig (AC 6).

/// File name of the generated gitconfig in the launch directory. Same
/// lifecycle as the launch's other secrets: created before the box starts,
/// removed with the launch directory, and in the secrets-first `sweep` list
/// (it carries the session pairing; never log its content).
pub(crate) const GIT_CONFIG_FILE: &str = "git_config";

/// File name of the generated per-launch ssh client configuration.
pub(crate) const SSH_CONFIG_FILE: &str = "ssh_config";

/// The directory in a POSIX launch directory that holds the ssh agent and
/// leg sockets, and the agent socket in it (see `ssh::unix`).
pub(crate) const POSIX_SSH_SOCKET_DIR: &str = "ssh";
pub(crate) const POSIX_SSH_AGENT_SOCKET: &str = "agent.sock";

/// The argument that makes the agentdesktop executable a stdio connector to
/// a Unix socket: the box's ssh reaches a leg through it (`ProxyCommand`).
pub const BOX_SSH_CONNECT_ARG: &str = "--box-ssh-connect";

/// The argument that makes the agentdesktop executable a stdio connector to
/// an ssh leg through the launch listener (`<listener> <leg>`): a Windows box
/// under `egress: gateway` reaches its legs only that way (`ProxyCommand`).
pub const BOX_SSH_RELAY_ARG: &str = "--box-ssh-relay";

/// File name of the per-launch `known_hosts` the generated `ssh_config`
/// points at.
pub(crate) const KNOWN_HOSTS_FILE: &str = "known_hosts";

/// File name of git's per-launch ssh launcher script (`GIT_SSH`), beside the
/// `ssh_config` it hands to ssh.
pub(crate) const GIT_SSH_FILE: &str = "git_ssh";

/// The identity allowlist the generated gitconfig copies from the user's
/// global git configuration, and whether the key is multi-valued (read with
/// `--get-all`). Intentionally NOT copied: aliases, advanced core settings,
/// credential helpers.
pub(crate) const GIT_IDENTITY_KEYS: &[(&str, bool)] = &[
    ("user.name", false),
    ("user.email", false),
    ("user.signingkey", false),
    ("commit.gpgsign", false),
    ("core.longpaths", false),
    ("safe.directory", true),
];

/// Reads the identity allowlist host-side via `git config --global --get`
/// (`--get-all` for `safe.directory`), which honors includes. Absent keys and
/// a missing git are simply skipped: the box then commits without them.
fn read_git_identity() -> Vec<(String, Vec<String>)> {
    let mut identity = Vec::new();
    for (key, multi) in GIT_IDENTITY_KEYS {
        let get = if *multi { "--get-all" } else { "--get" };
        let Ok(output) = std::process::Command::new("git")
            .args(["config", "--global", get, key])
            .output()
        else {
            continue;
        };
        if !output.status.success() {
            continue;
        }
        let values: Vec<String> = String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect();
        if !values.is_empty() {
            identity.push(((*key).to_owned(), values));
        }
    }
    identity
}

/// The authority (verbatim, port only when configured) and path of an allow
/// entry; the route shape mirrors the entry so the insteadOf rewrite is an
/// exact string prefix of the configured remote URL.
fn split_prefix_authority(entry: &str) -> Option<(&str, &str)> {
    let rest = entry
        .strip_prefix("https://")
        .or_else(|| entry.strip_prefix("http://"))?;
    Some(match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    })
}

/// A git config value in git's quoted form: `\` and `"` escaped, so `;`, `#`
/// and Windows paths survive git's value parser.
fn git_config_quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Renders the per-launch gitconfig (AC 6): insteadOf rewrites of every
/// allowed prefix to the loopback `/git/...` route, the session pairing as a
/// url-scoped `extraHeader` (sent only to the loopback relay), an empty
/// url-scoped `proxy` (so the loopback requests bypass any ambient proxy the
/// user's environment carries — the daemon itself sets no proxy variables),
/// an emptied `credential.helper`, the copied identity values, and ssh-form
/// insteadOf mappings of allowlisted hosts to the `/git-ssh` refusal route —
/// except hosts in `daemon.containment.git.ssh.hosts` (`ssh_hosts`), which
/// use their real remotes over `GIT_SSH` (D5).
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn gitconfig_contents(
    pairing: &str,
    proxy_port: u16,
    git_allow: &[String],
    identity: &[(String, Vec<String>)],
    ssh_hosts: &[String],
) -> String {
    gitconfig_contents_for(
        std::net::SocketAddr::from(([127, 0, 0, 1], proxy_port)),
        pairing,
        git_allow,
        identity,
        ssh_hosts,
    )
}

/// `gitconfig_contents` for a relay the box reaches at `relay` (host
/// loopback, or the engine's gateway address of the host).
pub(crate) fn gitconfig_contents_for(
    relay: std::net::SocketAddr,
    pairing: &str,
    git_allow: &[String],
    identity: &[(String, Vec<String>)],
    ssh_hosts: &[String],
) -> String {
    let loopback = format!("http://{relay}/");
    let mut contents = String::new();
    contents.push_str("# Generated by agentdesktop for one sandboxed launch; do not edit.\n");
    // Git for Windows' SYSTEM config sets credential.helper=manager and the
    // git install dir is granted, so the empty first entry is necessary.
    contents.push_str("[credential]\n\thelper =\n");
    contents.push_str(&format!(
        "[http \"{loopback}\"]\n\textraHeader = {}: {pairing}\n\tproxy =\n",
        crate::llm_proxy::PAIRING_HEADER
    ));
    let mut refused_hosts: Vec<&str> = Vec::new();
    for entry in git_allow {
        let Some((authority, path)) = split_prefix_authority(entry) else {
            continue;
        };
        contents.push_str(&format!(
            "[url \"{loopback}git/{authority}{path}\"]\n\tinsteadOf = {}\n",
            git_config_quote(entry),
        ));
        let host = authority.split(':').next().unwrap_or(authority);
        // D5: a host on the ssh allowlist loses its `/git-ssh` refusal
        // insteadOf; git then uses the real remote and `GIT_SSH`.
        if !host.is_empty()
            && !refused_hosts.contains(&host)
            && !ssh_hosts
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(host))
        {
            refused_hosts.push(host);
        }
    }
    for host in refused_hosts {
        contents.push_str(&format!(
            "[url \"{loopback}git-ssh/{host}/\"]\n\tinsteadOf = ssh://{host}/\n\tinsteadOf = git@{host}:\n",
        ));
    }
    for (key, values) in identity {
        let Some((section, name)) = key.split_once('.') else {
            continue;
        };
        contents.push_str(&format!("[{section}]\n"));
        for value in values {
            if value.chars().any(char::is_control) {
                continue;
            }
            contents.push_str(&format!("\t{name} = {}\n", git_config_quote(value)));
        }
    }
    contents
}

/// Writes the per-launch gitconfig into the launch directory (mode 0600; the
/// box gets exactly the file granted read-only) and returns its path.
pub(crate) fn generate_gitconfig(
    launch_dir: &Path,
    pairing: &str,
    relay: std::net::SocketAddr,
    git_allow: &[String],
    identity: &[(String, Vec<String>)],
    ssh_hosts: &[String],
) -> anyhow::Result<PathBuf> {
    let path = launch_dir.join(GIT_CONFIG_FILE);
    let contents = gitconfig_contents_for(relay, pairing, git_allow, identity, ssh_hosts);
    secure_fs::atomic_write(&path, contents.as_bytes(), 0o600)
        .with_context(|| format!("write {}", path.display()))?;
    Ok(path)
}

/// Renders the per-launch ssh client configuration (AC 6): one `Host` block
/// per allowlisted ssh host, pointing ssh at that host's loopback leg with
/// the host's real name as `HostKeyAlias`, the per-launch `known_hosts`, and
/// `accept-new` for hosts without a seeded entry. `IdentityAgent` is not
/// used; the agent pipe travels in `SSH_AUTH_SOCK`.
pub(crate) fn ssh_config_contents(launch_dir: &Path, legs: &[(String, u16)]) -> String {
    let known_hosts = format!("\"{}\\{KNOWN_HOSTS_FILE}\"", win(launch_dir));
    let mut contents =
        String::from("# Generated by agentdesktop for one sandboxed launch; do not edit.\n");
    for (host, port) in legs {
        contents.push_str(&format!(
            "Host {host}\n\tHostName 127.0.0.1\n\tPort {port}\n\tHostKeyAlias {host}\n\tUserKnownHostsFile {known_hosts}\n\tStrictHostKeyChecking accept-new\n\tIdentitiesOnly no\n"
        ));
    }
    contents
}

/// The ssh client configuration of a Windows launch under `egress:
/// gateway`: the box reaches only its launch listener (`listener`), so each
/// host is reached through it with a `CONNECT` for the host's leg, made by
/// the agentdesktop executable (`connector`) as `ProxyCommand`. Host keys
/// are checked in the box as with a leg port.
pub(crate) fn relay_ssh_config_contents(
    launch_dir: &Path,
    hosts: &[String],
    connector: &Path,
    listener: std::net::SocketAddr,
) -> String {
    let known_hosts = format!("\"{}\\{KNOWN_HOSTS_FILE}\"", win(launch_dir));
    // ssh expands `%` tokens in `ProxyCommand`.
    let connector = win(connector).replace('%', "%%");
    let mut contents =
        String::from("# Generated by agentdesktop for one sandboxed launch; do not edit.\n");
    // The leg carries ssh's port (`%p`): the connector refuses one other
    // than 22.
    for (index, host) in hosts.iter().enumerate() {
        contents.push_str(&format!(
            "Host {host}\n\tProxyCommand \"{connector}\" {BOX_SSH_RELAY_ARG} {listener} {}:%p\n\tHostKeyAlias {host}\n\tUserKnownHostsFile {known_hosts}\n\tStrictHostKeyChecking accept-new\n\tIdentitiesOnly no\n",
            ssh::relay_leg_name(index),
        ));
    }
    contents
}

/// Writes the per-launch `ssh_config` (granted read-only, exactly the file),
/// `known_hosts` (granted read-write so `accept-new` persists within the
/// launch) and git's ssh launcher script (granted read-only, exactly the
/// file) into the launch directory, all 0600. None carries a secret; all die
/// with the launch directory.
///
/// The script is one `#!` line naming the agentdesktop executable
/// (`client_exe_name`, the file stem; it is on the box PATH). Git for Windows
/// runs a `GIT_SSH` script as `<interpreter>.exe <script> <ssh args>`, the
/// interpreter found by name on PATH and started without a shell; the
/// executable then runs ssh with this directory's `ssh_config`
/// ([`git_ssh::run_if_invoked`]). Git cuts the interpreter name at the first
/// space, so a name with whitespace is refused.
pub(crate) fn generate_ssh_files(
    launch_dir: &Path,
    ssh_config: &str,
    seeds: &[String],
    client_exe_name: &str,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        !client_exe_name.is_empty() && !client_exe_name.contains(char::is_whitespace),
        "git over ssh needs an agentdesktop executable name without spaces (found {client_exe_name:?})"
    );
    anyhow::ensure!(
        client_exe_name.len() <= 90,
        "git over ssh needs an agentdesktop executable name that fits the #! line (found {client_exe_name:?}, {} bytes)",
        client_exe_name.len()
    );
    let config = launch_dir.join(SSH_CONFIG_FILE);
    secure_fs::atomic_write(&config, ssh_config.as_bytes(), 0o600)
        .with_context(|| format!("write {}", config.display()))?;
    let mut known = seeds.join("\n");
    if !known.is_empty() {
        known.push('\n');
    }
    let known_hosts = launch_dir.join(KNOWN_HOSTS_FILE);
    secure_fs::atomic_write(&known_hosts, known.as_bytes(), 0o600)
        .with_context(|| format!("write {}", known_hosts.display()))?;
    let script = launch_dir.join(GIT_SSH_FILE);
    secure_fs::atomic_write(&script, git_ssh_script(client_exe_name).as_bytes(), 0o600)
        .with_context(|| format!("write {}", script.display()))?;
    Ok(())
}

/// The ssh client configuration of a POSIX launch: each allowlisted host
/// is reached through its leg socket (`ProxyCommand`, the agentdesktop
/// executable as the connector), with the per-launch `known_hosts`. The host
/// name stays the real one, so no `HostKeyAlias` is needed.
#[cfg(unix)]
pub(crate) fn posix_ssh_config_contents(
    launch_dir: &Path,
    legs: &[(String, PathBuf)],
    connector: &Path,
) -> String {
    let known_hosts = launch_dir.join(KNOWN_HOSTS_FILE);
    let mut contents =
        String::from("# Generated by agentdesktop for one sandboxed launch; do not edit.\n");
    for (host, socket) in legs {
        contents.push_str(&format!(
            "Host {host}\n\tProxyCommand {} {BOX_SSH_CONNECT_ARG} {} %p\n\tUserKnownHostsFile \"{}\"\n\tStrictHostKeyChecking accept-new\n\tIdentitiesOnly no\n",
            sh_quote(&connector.to_string_lossy()),
            sh_quote(&socket.to_string_lossy()),
            known_hosts.display(),
        ));
    }
    contents
}

/// Everything git over ssh needs in a POSIX launch, before the box starts:
/// the socket directory, the agent broker, one leg per host, `ssh_config`
/// and `known_hosts`. All of it dies with the launch directory and the
/// session.
#[cfg(unix)]
fn start_posix_ssh(
    launch_dir: &Path,
    launch_id: &str,
    ssh: &agentdesktop_core::config::GitSshConfig,
    seeds: &[String],
    host: &Arc<dyn LaunchHost>,
    sessions: &crate::llm_proxy::sessions::SessionRegistry,
    session_id: &str,
) -> anyhow::Result<()> {
    use ssh::unix;
    let sockets = launch_dir.join(POSIX_SSH_SOCKET_DIR);
    secure_fs::ensure_private_dir(launch_dir)?;
    secure_fs::ensure_private_dir(&sockets)?;
    let agent = unix::bind_private(&sockets.join(POSIX_SSH_AGENT_SOCKET))?;
    unix::start_agent_socket_server(
        agent,
        std::env::var_os("SSH_AUTH_SOCK")
            .filter(|socket| !socket.is_empty())
            .map(PathBuf::from),
        ssh::AgentPolicy::from_config_keys(&ssh.keys),
        sessions.clone(),
        session_id.to_owned(),
        launch_id.to_owned(),
        session_clock(host),
    )?;
    let mut legs = Vec::new();
    for (index, ssh_host) in ssh.hosts.iter().enumerate() {
        let socket = sockets.join(unix::leg_socket_name(index));
        let listener = unix::bind_private(&socket)
            .with_context(|| format!("bind an ssh leg for {ssh_host}"))?;
        tokio::spawn(unix::serve_unix_leg(
            listener,
            ssh_host.clone(),
            sessions.clone(),
            session_id.to_owned(),
            launch_id.to_owned(),
            session_clock(host),
        ));
        legs.push((ssh_host.clone(), socket));
    }
    let connector = host.client_exe_dir().join(host.client_exe_name());
    let config = launch_dir.join(SSH_CONFIG_FILE);
    secure_fs::atomic_write(
        &config,
        posix_ssh_config_contents(launch_dir, &legs, &connector).as_bytes(),
        0o600,
    )
    .with_context(|| format!("write {}", config.display()))?;
    let mut known = seeds.join("\n");
    if !known.is_empty() {
        known.push('\n');
    }
    let known_hosts = launch_dir.join(KNOWN_HOSTS_FILE);
    secure_fs::atomic_write(&known_hosts, known.as_bytes(), 0o600)
        .with_context(|| format!("write {}", known_hosts.display()))?;
    Ok(())
}

/// The contents of git's ssh launcher script: `#!/<client_exe_name>`. Git for
/// Windows keeps only the last path component of a `#!` line.
pub(crate) fn git_ssh_script(client_exe_name: &str) -> String {
    format!("#!/{client_exe_name}\n")
}

/// AC 4: the egress default is deny; an explicit `egress: allow` keeps
/// today's open outbound and is called out once per launch.
pub(crate) fn warn_on_open_egress(egress: agentdesktop_core::config::ContainmentEgress) {
    if egress == agentdesktop_core::config::ContainmentEgress::Allow {
        tracing::warn!("egress allow: the box has unrestricted outbound");
    }
}

// --- OpenCode and Copilot CLI: argument, model, policy and cache rules.

/// Refuses (400 text) an argument equal to or prefixed by one of the
/// profile's `denied_args`, or equal to one of its `denied_tokens`. Runs on
/// the raw arguments, before `check_args` quotes them. The token rule is
/// fail-closed: no flag-arity parsing, so a space-separated flag value equal
/// to a denied token is refused too.
pub(crate) fn check_denied_args(
    profile: &profile::ProgramProfile,
    args: &[String],
) -> Result<(), String> {
    for arg in args {
        if let Some(denied) = profile
            .denied_args
            .iter()
            .find(|denied| arg.starts_with(**denied))
        {
            return Err(denied_argument(denied));
        }
        if let Some(token) = profile.denied_tokens.iter().find(|token| arg == **token) {
            return Err(denied_argument(token));
        }
    }
    Ok(())
}

/// The 400 text for a refused argument: Copilot's own sandbox, or an
/// in-box listener.
fn denied_argument(denied: &str) -> String {
    if denied == "--sandbox" {
        "argument --sandbox is not available inside the box (the box is the sandbox)".to_owned()
    } else {
        format!(
            "argument {denied} is not available inside the box (an in-box listener would expose the session pairing)"
        )
    }
}

/// The model name a boxed Copilot sends (`COPILOT_MODEL`): the first
/// `programs.copilot.models` entry (BTreeMap order) with provider
/// `agentdesktop-anthropic`; `wireModel` (must be a string), else `modelId`,
/// else the entry key. `Err` is the 409 text.
pub(crate) fn copilot_wire_model(effective: &DaemonConfig) -> Result<String, String> {
    let entry = effective.programs.copilot.as_ref().and_then(|copilot| {
        copilot.models.iter().find(|(_, model)| {
            model.provider == agentdesktop_core::config::CopilotProvider::AgentdesktopAnthropic
        })
    });
    let Some((key, model)) = entry else {
        return Err(
            "programs.copilot.models needs an entry with provider agentdesktop-anthropic for run"
                .to_owned(),
        );
    };
    match model.extra.get("wireModel") {
        Some(serde_json::Value::String(wire)) => Ok(wire.clone()),
        Some(_) => Err(format!(
            "programs.copilot.models entry {key}: wireModel must be a string"
        )),
        None => Ok(model.model_id.clone().unwrap_or_else(|| key.clone())),
    }
}

/// The `OPENCODE_CONFIG_CONTENT` document: the Anthropic provider
/// pointed at `<relay>/v1` with the placeholder key and the pairing header,
/// `model`/`enabled_providers` pinned (a committed workspace config cannot
/// re-route the model or re-enable another provider), autoupdate and share
/// off. The model is registered under its `programs.openCode.models` key,
/// which is also the model ID sent to the relay; the per-model object of
/// that entry is not carried into the box. The document carries the session
/// pairing: never log it.
pub(crate) fn opencode_config_content(
    relay_base_url: &str,
    pairing: &str,
    model: &str,
) -> serde_json::Value {
    let mut headers = serde_json::Map::new();
    headers.insert(
        crate::llm_proxy::PAIRING_HEADER.to_owned(),
        serde_json::Value::String(pairing.to_owned()),
    );
    let mut models = serde_json::Map::new();
    models.insert(model.to_owned(), serde_json::json!({}));
    serde_json::json!({
        "provider": {
            "anthropic": {
                "options": {
                    "baseURL": format!("{}/v1", relay_base_url.trim_end_matches('/')),
                    "apiKey": "placeholder",
                    "headers": headers,
                },
                "models": models,
            },
        },
        "model": format!("anthropic/{model}"),
        "enabled_providers": ["anthropic"],
        "autoupdate": false,
        "share": "disabled",
    })
}

/// Whether a policy value turns a setting on: `true`, a non-zero number, or
/// the strings `true`/`1` (registry policies carry strings and DWORDs).
fn policy_enabled(value: Option<&serde_json::Value>) -> bool {
    match value {
        Some(serde_json::Value::Bool(enabled)) => *enabled,
        Some(serde_json::Value::Number(number)) => number.as_f64().is_some_and(|n| n != 0.0),
        Some(serde_json::Value::String(text)) => {
            let text = text.trim();
            text.eq_ignore_ascii_case("true") || text == "1"
        }
        _ => false,
    }
}

/// The Copilot require-sandbox pre-flight over the local managed-policy
/// documents (registry keys and `managed-settings.json`, already parsed);
/// `Err` is the 409 text. A required Copilot sandbox cannot run inside the
/// box (nested MXC fails closed).
pub(crate) fn copilot_sandbox_preflight(policies: &[serde_json::Value]) -> Result<(), String> {
    let required = policies.iter().any(|policy| {
        policy_enabled(
            policy
                .get("sandbox")
                .and_then(|sandbox| sandbox.get("enabled")),
        )
    });
    if required {
        return Err("Copilot's managed settings require its own sandbox (sandbox.enabled), which cannot run inside the box; launch Copilot unboxed or lift the requirement for boxed devices".to_owned());
    }
    Ok(())
}

/// The first three dot-separated parts of a PE ProductVersion; a fourth
/// part is ignored.
fn three_part_version(version: &str) -> String {
    version
        .trim()
        .split('.')
        .take(3)
        .collect::<Vec<_>>()
        .join(".")
}

/// A directory with at least one entry.
fn non_empty_dir(path: &Path) -> bool {
    std::fs::read_dir(path).is_ok_and(|mut entries| entries.next().is_some())
}

/// The Copilot package-cache probe, a file read, never an
/// execution. `product_version` is the resolved exe's PE ProductVersion
/// (`None` when it has none: then exactly one version directory must be
/// present). Returns the non-empty `<cache_home>\pkg\win32-x64\<version>`
/// directory, or the 409 text naming the priming command.
#[cfg(test)]
pub(crate) fn probe_copilot_pkg_cache(
    cache_home: &Path,
    product_version: Option<&str>,
) -> Result<PathBuf, String> {
    probe_copilot_pkg_cache_for(cache_home, product_version, COPILOT_PKG_WINDOWS)
}

/// The platform directory of Copilot CLI's package cache on Windows.
const COPILOT_PKG_WINDOWS: &str = "win32-x64";
/// The same on Linux, for the architecture this daemon is built for.
const COPILOT_PKG_LINUX: &str = if cfg!(target_arch = "aarch64") {
    "linux-arm64"
} else {
    "linux-x64"
};

/// [`probe_copilot_pkg_cache`] for the package cache's `platform` directory
/// (`win32-x64`, `linux-x64`). A Linux executable carries no version
/// resource, so there exactly one primed version must be present.
pub(crate) fn probe_copilot_pkg_cache_for(
    cache_home: &Path,
    product_version: Option<&str>,
    platform: &str,
) -> Result<PathBuf, String> {
    let versions = cache_home.join("pkg").join(platform);
    let refusal = |version: &str| {
        format!(
            "Copilot package cache not found for {version}: run copilot --version once outside the box with COPILOT_PKG_CACHE_HOME={}",
            cache_home.display()
        )
    };
    match product_version {
        Some(version) => {
            let version = three_part_version(version);
            let directory = versions.join(&version);
            if non_empty_dir(&directory) {
                Ok(directory)
            } else {
                Err(refusal(&version))
            }
        }
        None => {
            // Without a PE version the cache must hold exactly one version
            // (a stale second one could be the wrong one).
            let directories: Vec<PathBuf> = std::fs::read_dir(&versions)
                .map(|entries| {
                    entries
                        .flatten()
                        .map(|entry| entry.path())
                        .filter(|path| path.is_dir())
                        .collect()
                })
                .unwrap_or_default();
            match directories.as_slice() {
                [only] if non_empty_dir(only) => Ok(only.clone()),
                _ if platform == COPILOT_PKG_WINDOWS => Err(refusal(
                    "this copilot.exe (it carries no version; exactly one primed version is expected)",
                )),
                _ => Err(refusal(
                    "this copilot executable (exactly one primed version is expected)",
                )),
            }
        }
    }
}

/// The pinned files the daemon writes as `{}` before `plan_program` runs
/// when they are absent (DV-10); their folders are on the pre-create list.
pub(crate) fn harness_pre_create_files(
    profile: &profile::ProgramProfile,
    home: &Path,
) -> Vec<PathBuf> {
    profile
        .harness_home
        .iter()
        .flat_map(|harness| harness.pre_created_files)
        .map(|entry| harness_path(home, entry))
        .collect()
}

/// `<home>\.agentdesktop\harness` and a `\`-joined path below it.
pub(crate) fn harness_path(home: &Path, relative: &str) -> PathBuf {
    join_segments(&join_segments(home, profile::HARNESS_ROOT), relative)
}

/// The directories the daemon creates before `plan_program` runs for
/// `profile` (the pre-create list), so the plan never denies a path whose
/// parent is absent: Claude's `~\.claude`; every harness directory the
/// environment points at, every read-write and read-only harness directory,
/// and the parent of every pinned or denied entry.
pub(crate) fn harness_pre_create(profile: &profile::ProgramProfile, home: &Path) -> Vec<PathBuf> {
    let mut directories: Vec<PathBuf> = Vec::new();
    let mut add = |directory: PathBuf| {
        if !directories.contains(&directory) {
            directories.push(directory);
        }
    };
    if let Some(claude) = &profile.claude_home {
        add(home.join(claude.dir));
    }
    if let Some(harness) = &profile.harness_home {
        add(harness_path(home, harness.dir));
        for (_, relative) in harness.env_dirs {
            add(harness_path(home, relative));
        }
        for relative in harness.readwrite_dirs.iter().chain(harness.readonly_dirs) {
            add(harness_path(home, relative));
        }
        for entry in harness.executable_config.iter().chain(harness.denied) {
            if let Some((parent, _)) = entry.rsplit_once('\\') {
                add(harness_path(home, parent));
            }
        }
    }
    directories
}
