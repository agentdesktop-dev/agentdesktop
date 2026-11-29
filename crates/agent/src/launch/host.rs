//! Production implementations of the launch traits: the daemon's own
//! environment and filesystem, `wxc-exec.exe` as a child process, the gateway
//! credential through the local API's own path, and the Windows identity calls.

use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

use agentdesktop_core::model::LlmGatewayCredential;
use async_trait::async_trait;
use axum::http::StatusCode;

use super::{
    CredentialSource, CwdContext, CwdFs, Executor, LaunchChild, LaunchHost, PathKind, ProgramFs,
    program_preconditions,
};
use crate::api;

/// Directories a workspace may never be under, by environment variable.
const SYSTEM_DIRS: [&str; 4] = [
    "SystemRoot",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramData",
];

/// The daemon's user, as the process environment describes it.
pub struct HostEnvironment {
    home: PathBuf,
    state_dir: PathBuf,
    client_exe_dir: PathBuf,
    client_exe_name: String,
}

impl HostEnvironment {
    /// `client_executable` is the agentdesktop executable the box may run:
    /// its directory goes on the box PATH, its file stem names the
    /// interpreter of git's ssh launcher script.
    pub fn new(home: PathBuf, state_dir: PathBuf, client_executable: &Path) -> Self {
        Self {
            home,
            state_dir,
            client_exe_dir: client_executable
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_default(),
            client_exe_name: client_executable
                .file_stem()
                .map(|stem| stem.to_string_lossy().into_owned())
                .unwrap_or_default(),
        }
    }
}

struct RealFs;

impl CwdFs for RealFs {
    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
        std::fs::canonicalize(path)
    }

    fn kind(&self, path: &Path) -> io::Result<PathKind> {
        Ok(PathKind {
            is_dir: std::fs::metadata(path)?.is_dir(),
        })
    }
}

impl ProgramFs for RealFs {
    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
        std::fs::canonicalize(path)
    }

    fn is_file(&self, path: &Path) -> bool {
        path.is_file()
    }
}

static REAL_FS: RealFs = RealFs;

impl LaunchHost for HostEnvironment {
    fn home(&self) -> PathBuf {
        self.home.clone()
    }

    fn path_dirs(&self) -> Vec<PathBuf> {
        std::env::var_os("PATH")
            .map(|path| std::env::split_paths(&path).collect())
            .unwrap_or_default()
    }

    fn base_env(&self) -> BTreeMap<String, String> {
        let keys = match super::plan::PathStyle::host() {
            super::plan::PathStyle::Windows => super::profile::SHARED.base_env_keys,
            super::plan::PathStyle::Posix => super::profile::SHARED.posix_base_env_keys,
        };
        keys.iter()
            .filter_map(|name| {
                std::env::var(name)
                    .ok()
                    .map(|value| ((*name).to_owned(), value))
            })
            .collect()
    }

    fn cwd_context(&self) -> CwdContext {
        CwdContext {
            home: self.home.clone(),
            state_dir: self.state_dir.clone(),
            system_dirs: SYSTEM_DIRS
                .iter()
                .filter_map(|name| std::env::var_os(name).map(PathBuf::from))
                .collect(),
            // Directories under the home the box must never see; the
            // workspace may not be under them either. These are the profile's
            // top-level denied secrets (the `.claude` entries are guarded by
            // the workspace rules separately).
            denied: super::profile::SHARED
                .denied_secrets
                .iter()
                .filter(|entry| !entry.contains('\\'))
                .map(|name| self.home.join(name))
                .collect(),
            app_data: ["APPDATA", "LOCALAPPDATA"]
                .iter()
                .filter_map(|name| std::env::var_os(name).map(PathBuf::from))
                .collect(),
        }
    }

    fn cwd_fs(&self) -> &dyn CwdFs {
        &REAL_FS
    }

    fn program_fs(&self) -> &dyn ProgramFs {
        &REAL_FS
    }

    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn is_dir(&self, path: &Path) -> bool {
        std::fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false)
    }

    /// The Git root above the first `git.exe` on the daemon's PATH, when that
    /// directory is one of Git for Windows' launcher directories.
    fn git_dir(&self) -> Option<PathBuf> {
        // Git for Windows is a Windows install. A Linux daemon in a WSL
        // distro has the Windows PATH appended to its own and would find
        // `git.exe` under `/mnt/c`, and the launch would grant that Windows
        // directory to the box.
        if !cfg!(windows) {
            return None;
        }
        self.path_dirs().into_iter().find_map(|dir| {
            if !dir.join("git.exe").is_file() {
                return None;
            }
            let name = dir.file_name()?.to_str()?.to_ascii_lowercase();
            let parent = dir.parent()?;
            match name.as_str() {
                "bin"
                    if parent
                        .file_name()
                        .is_some_and(|name| name.eq_ignore_ascii_case("mingw64")) =>
                {
                    parent.parent().map(Path::to_path_buf)
                }
                "cmd" | "bin" => Some(parent.to_path_buf()),
                _ => None,
            }
        })
    }

    fn program_files_claude(&self) -> Option<PathBuf> {
        let dir = PathBuf::from(std::env::var_os("ProgramFiles")?).join("ClaudeCode");
        dir.is_dir().then_some(dir)
    }

    fn client_exe_dir(&self) -> PathBuf {
        self.client_exe_dir.clone()
    }

    fn client_exe_name(&self) -> String {
        self.client_exe_name.clone()
    }

    fn path_style(&self) -> super::plan::PathStyle {
        super::plan::PathStyle::host()
    }

    fn now(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or_default()
    }

    fn managed_sources(&self) -> crate::provider::claude_code::managed::ManagedSources {
        crate::provider::claude_code::managed::managed_sources_now()
    }
}

/// Asks the executor whether this Linux host can run a box confined to the
/// relay. Run once at daemon startup; the answer is the containment error
/// daemon-info reports.
#[cfg(target_os = "linux")]
pub fn bubblewrap_ready(executor: &Path) -> Result<(), String> {
    let output = Command::new(executor)
        .arg("--available-backends")
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("run {} --available-backends: {error}", executor.display()))?;
    super::engine::mxc::bubblewrap_ready(&output.stdout)
}

/// One scan for the box of a running Windows launch: the AppContainer SID of
/// the first AppContainer process under the executor `pid` started at
/// `start_time`; `None` while there is none yet.
pub(crate) fn box_sid(pid: u32, start_time: u64) -> anyhow::Result<Option<String>> {
    #[cfg(windows)]
    {
        windows::app_container_descendant_sid(pid, start_time)
    }
    #[cfg(not(windows))]
    {
        let _ = (pid, start_time);
        anyhow::bail!("there is no AppContainer box on this operating system")
    }
}

/// How long the executor has to answer `--probe` and exit. Every `gateway`
/// launch waits for it, so an executor that hangs must not hang the launch.
pub(crate) const PROXY_ENFORCEMENT_TIMEOUT: std::time::Duration = if cfg!(test) {
    std::time::Duration::from_millis(500)
} else {
    std::time::Duration::from_secs(5)
};

/// Asks the Windows executor (`--probe`) whether it runs a box that reaches
/// only the proxy the request names. `Err` carries the reason a launch under
/// `egress: gateway` is refused, also when the executor has not answered and
/// exited within `PROXY_ENFORCEMENT_TIMEOUT` (it is killed then) or exits
/// with an error.
pub(crate) fn proxy_enforcement(executor: &Path) -> Result<(), String> {
    let deadline = std::time::Instant::now() + PROXY_ENFORCEMENT_TIMEOUT;
    let mut command = Command::new(executor);
    command
        .arg("--probe")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let run_error = |error: io::Error| format!("run {} --probe: {error}", executor.display());
    let mut child = command.spawn().map_err(run_error)?;
    let mut stdout = child.stdout.take().ok_or("the executor has no output")?;
    // Read on a thread of its own, so the wait can end.
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = sender.send(io::Read::read_to_end(&mut stdout, &mut bytes).map(|_| bytes));
    });
    // Every early return stops and reaps the child first: an executor left
    // running would outlive the refused launch.
    let stop = |child: &mut Child| {
        let _ = child.kill();
        let _ = child.wait();
    };
    let too_late = |child: &mut Child| {
        stop(child);
        Err(format!(
            "{} --probe did not answer within {}s",
            executor.display(),
            PROXY_ENFORCEMENT_TIMEOUT.as_secs_f32()
        ))
    };
    let stdout = match receiver
        .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
    {
        Ok(Ok(read)) => read,
        Ok(Err(error)) => {
            stop(&mut child);
            return Err(run_error(error));
        }
        Err(_) => return too_late(&mut child),
    };
    // A process that closed its output but keeps running must not hold the
    // launch either: the same deadline bounds its exit.
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() >= deadline => return too_late(&mut child),
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(10)),
            Err(error) => {
                stop(&mut child);
                return Err(run_error(error));
            }
        }
    };
    if !status.success() {
        return Err(format!("{} --probe failed ({status})", executor.display()));
    }
    let warnings = super::engine::mxc::windows_probe_allows_gateway(&stdout)?;
    if !warnings.is_empty() {
        tracing::warn!(
            executor = %executor.display(),
            warnings = %warnings.join("; "),
            "the executor accepts gateway launches but reports warnings"
        );
    }
    Ok(())
}

/// Runs the executor on a request file (`wxc-exec.exe <request.json>` on
/// Windows, `lxc-exec <request.json>` on Linux) with its output appended to
/// the launch's log file; no console window of its own.
pub struct ProcessExecutor;

/// Tells whether a launch's terminal client still runs.
type ClientAlive = Box<dyn FnMut() -> bool + Send>;

struct ProcessChild {
    child: Child,
    pid: u32,
    start_time: u64,
    /// The client whose terminal the launch runs on (its pid, and whether
    /// that process still runs). When it is gone the box is stopped: nothing
    /// can drive the program any more.
    client: Option<(u32, ClientAlive)>,
    /// Set once the box was stopped because that client is gone.
    client_gone: bool,
}

/// Whether `status` is the end `Child::kill` gives a box. On Unix that is
/// the kill signal, which a program that ended by itself does not report.
/// On Windows a terminated process has an ordinary exit code, so every end
/// after the stop counts as the daemon's.
fn stopped_by_the_daemon(status: std::process::ExitStatus) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        status.signal() == Some(libc::SIGKILL)
    }
    #[cfg(not(unix))]
    {
        let _ = status;
        true
    }
}

impl LaunchChild for ProcessChild {
    fn try_wait(&mut self) -> io::Result<Option<i32>> {
        let code = |status: std::process::ExitStatus| status.code().unwrap_or(-1);
        // A box that has ended by itself reports its own code, whatever
        // became of the client since: the two often end together.
        if !self.client_gone
            && let Some(status) = self.child.try_wait()?
        {
            return Ok(Some(code(status)));
        }
        if let Some((client, alive)) = &mut self.client
            && !alive()
        {
            // The terminal's owner is gone (interrupted, killed, or the
            // terminal closed): nothing can drive the program any more.
            tracing::info!(
                client = *client,
                "the launch's terminal client exited; stopping the box"
            );
            self.client = None;
            self.client_gone = true;
            let _ = self.child.kill();
        }
        match self.child.try_wait()? {
            // The code of a box the daemon stopped is not the program's
            // result. A box that ended by itself just before the stop
            // reached it still reports its own code.
            Some(status) if self.client_gone && stopped_by_the_daemon(status) => {
                Err(io::Error::other(super::LaunchClientGone))
            }
            exited => Ok(exited.map(code)),
        }
    }

    fn pid(&self) -> u32 {
        self.pid
    }

    fn start_time(&self) -> u64 {
        self.start_time
    }

    fn kill(&mut self) -> io::Result<()> {
        self.child.kill()
    }
}

impl Executor for ProcessExecutor {
    fn spawn(
        &self,
        _launch_id: &str,
        executor: &Path,
        request: &Path,
        log: &Path,
        console: super::plan::ConsolePlan,
    ) -> io::Result<Box<dyn LaunchChild>> {
        // Same-terminal hosting: the helper attaches to the client's console
        // and runs the executor there; the launch child is the helper.
        #[cfg(windows)]
        if let super::plan::ConsolePlan::Attach { client_pid } = console {
            // Held open for the whole launch, so the pid cannot be reused.
            let client = windows::open_client(client_pid)
                .map_err(|error| io::Error::other(format!("the terminal client: {error:#}")))?;
            let mut child =
                crate::launch::console::spawn_helper(client_pid, executor, request, log)?;
            let pid = child.id();
            let start_time = match process_start_time(&child) {
                Ok(start_time) => start_time,
                Err(error) => {
                    let _ = child.kill();
                    return Err(io::Error::other(format!(
                        "read process start time: {error:#}"
                    )));
                }
            };
            return Ok(Box::new(ProcessChild {
                child,
                pid,
                start_time,
                client: Some((client_pid, Box::new(move || client.alive()))),
                client_gone: false,
            }));
        }
        #[cfg(target_os = "linux")]
        if let super::plan::ConsolePlan::Attach { client_pid } = console {
            use super::console::{client_streams, process_start_ticks};
            let streams = client_streams(client_pid)
                .map_err(|error| io::Error::other(format!("{error:#}")))?;
            let started = process_start_ticks(client_pid)
                .ok_or_else(|| io::Error::other("the terminal client is gone"))?;
            // Kept by the resize watcher; `None` when output is no terminal.
            let terminal = streams.stdout.try_clone().ok();
            let mut command = Command::new(executor);
            command
                .arg("--log-file")
                .arg(log)
                .arg(request)
                .stdin(streams.stdin)
                .stdout(streams.stdout)
                .stderr(streams.stderr);
            let mut child = spawn_tied(command)?;
            // From here an early exit is the program's own result.
            if let Some(launch_dir) = request.parent() {
                let _ = std::fs::write(launch_dir.join(super::console::ATTACH_STARTED_MARKER), b"");
            }
            let pid = child.id();
            let start_time = match process_start_time(&child) {
                Ok(start_time) => start_time,
                Err(error) => {
                    let _ = child.kill();
                    return Err(io::Error::other(format!(
                        "read process start time: {error:#}"
                    )));
                }
            };
            if let Some(terminal) = terminal {
                super::console::watch_resize(terminal, pid);
            }
            return Ok(Box::new(ProcessChild {
                child,
                pid,
                start_time,
                client: Some((
                    client_pid,
                    Box::new(move || process_start_ticks(client_pid) == Some(started)),
                )),
                client_gone: false,
            }));
        }
        #[cfg(all(not(windows), not(target_os = "linux")))]
        let _ = console;
        // The daemon opens the log file itself (it inherits the launch
        // directory's private DACL); the executor only inherits the handle.
        let stdout = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log)?;
        let stderr = stdout.try_clone()?;
        let mut command = Command::new(executor);
        command
            .arg(request)
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(stderr);
        #[cfg(windows)]
        let mut child = {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            // The child gets its own stdio; the daemon's own standard handles
            // (a log redirect under a scheduled task) must not travel with it
            // into the box (lab F4: the box kept the daemon log open).
            windows::stop_inheriting_standard_handles();
            windows::spawn_tied(command, CREATE_NO_WINDOW)?
        };
        #[cfg(not(windows))]
        let mut child = spawn_tied(command)?;
        let pid = child.id();
        // Without its creation time the sweep could not tell this box from a
        // reused pid later; better not to start it at all.
        let start_time = match process_start_time(&child) {
            Ok(start_time) => start_time,
            Err(error) => {
                let _ = child.kill();
                return Err(io::Error::other(format!(
                    "read process start time: {error:#}"
                )));
            }
        };
        Ok(Box::new(ProcessChild {
            child,
            pid,
            start_time,
            client: None,
            client_gone: false,
        }))
    }
}

/// Starts a launch's process so that it ends when the daemon does: the
/// kernel signals it when the thread that started it ends, so all of them are
/// started from one thread that lives as long as this process. A child that
/// finds the daemon already gone does not start.
#[cfg(target_os = "linux")]
pub(crate) fn spawn_tied(mut command: Command) -> io::Result<Child> {
    use std::os::unix::process::CommandExt;
    use std::sync::{OnceLock, mpsc};

    type Job = (Command, mpsc::Sender<io::Result<Child>>);
    static SPAWNER: OnceLock<std::sync::Mutex<mpsc::Sender<Job>>> = OnceLock::new();

    // SAFETY: getpid is a plain system call.
    let daemon = unsafe { libc::getpid() };
    // SAFETY: prctl, getppid and the error path are async-signal-safe and
    // touch only the child.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != daemon {
                return Err(io::Error::other("the daemon is gone"));
            }
            Ok(())
        });
    }
    let spawner = SPAWNER.get_or_init(|| {
        let (jobs, queue) = mpsc::channel::<Job>();
        std::thread::Builder::new()
            .name("launch-spawner".to_owned())
            .spawn(move || {
                for (mut command, reply) in queue {
                    let _ = reply.send(command.spawn());
                }
            })
            .expect("start the launch spawner thread");
        std::sync::Mutex::new(jobs)
    });
    let (reply, answer) = mpsc::channel();
    spawner
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .send((command, reply))
        .map_err(|_| io::Error::other("the launch spawner thread is gone"))?;
    answer
        .recv()
        .map_err(|_| io::Error::other("the launch spawner thread is gone"))?
}

#[cfg(all(not(windows), not(target_os = "linux")))]
pub(crate) fn spawn_tied(mut command: Command) -> io::Result<Child> {
    command.spawn()
}

/// Ends a process a previous daemon left behind, with everything below it.
#[cfg(target_os = "linux")]
pub fn end_process_tree(pid: u32, start_time: u64) {
    if process_alive(pid, start_time) {
        super::console::signal_tree(pid, libc::SIGKILL);
    }
}

#[cfg(windows)]
pub fn end_process_tree(pid: u32, start_time: u64) {
    windows::end_process_tree(pid, start_time);
}

#[cfg(all(not(windows), not(target_os = "linux")))]
pub fn end_process_tree(_pid: u32, _start_time: u64) {}

#[cfg(windows)]
fn process_start_time(child: &Child) -> anyhow::Result<u64> {
    use std::os::windows::io::AsRawHandle;
    windows::creation_time(child.as_raw_handle() as _)
}

#[cfg(target_os = "linux")]
fn process_start_time(child: &Child) -> anyhow::Result<u64> {
    use anyhow::Context;
    super::console::process_start_ticks(child.id()).context("the process is already gone")
}

#[cfg(all(not(windows), not(target_os = "linux")))]
fn process_start_time(_child: &Child) -> anyhow::Result<u64> {
    Ok(0)
}

/// The gateway credential for a launch: the local API's own path, with the
/// subscription never included. The pre-flight is interactive by design.
pub struct GatewayCredentialSource {
    pub app: api::AppState,
}

#[async_trait]
impl CredentialSource for GatewayCredentialSource {
    async fn credential(
        &self,
        client_id: &str,
        interactive: bool,
    ) -> Result<LlmGatewayCredential, (StatusCode, String)> {
        let effective =
            api::load_effective_config(&self.app.config, &self.app.state_dir).map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("read applied configuration: {error:#}"),
                )
            })?;
        // The configuration is re-checked for the launching program (its
        // client ID); the egress rule was applied by the launch handler
        // against the startup setting, so it is not repeated here.
        program_preconditions(
            &effective,
            client_id,
            agentdesktop_core::config::ContainmentEgress::Deny,
        )
        .map_err(|message| (StatusCode::CONFLICT, message))?;
        let effective = if interactive {
            effective
        } else {
            api::non_interactive(effective)
        };
        // `include_subscription` stays false whatever the configuration says:
        // no subscription token enters the box.
        let app = self.app.clone();
        let client_id = client_id.to_owned();
        tokio::spawn(
            async move { api::gateway_credential(&app, &effective, &client_id, false).await },
        )
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("join gateway credential task: {error:#}"),
            )
        })?
    }
}

/// `HKLM\SOFTWARE\Policies\GitHubCopilot`'s subkey path (also read under
/// `HKCU`).
#[cfg(windows)]
const COPILOT_POLICY_KEY: &str = r"SOFTWARE\Policies\GitHubCopilot";

/// Copilot CLI's local managed-policy documents, each parsed: the machine
/// and per-user policy keys (see [`registry_policy_document`]) and
/// `%ProgramFiles%\GitHubCopilot\managed-settings.json`. An absent source is
/// skipped; an unreadable or invalid file is logged and skipped (Copilot
/// would not apply it either).
#[cfg(windows)]
pub(crate) fn copilot_policies() -> Vec<serde_json::Value> {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    let mut policies = Vec::new();
    for hive in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
        let document = registry_policy_document(
            [
                (COPILOT_POLICY_KEY.to_owned(), None),
                (format!(r"{COPILOT_POLICY_KEY}\sandbox"), Some("sandbox")),
            ]
            .into_iter()
            .flat_map(|(subkey, prefix)| {
                windows::policy_values(hive, &subkey)
                    .into_iter()
                    .map(move |(name, value)| (prefix, name, value))
            }),
        );
        if !document.is_empty() {
            policies.push(serde_json::Value::Object(document));
        }
    }
    if let Some(program_files) = std::env::var_os("ProgramFiles") {
        let path = PathBuf::from(program_files)
            .join("GitHubCopilot")
            .join("managed-settings.json");
        match std::fs::read_to_string(&path) {
            Ok(text) => match serde_json::from_str(&text) {
                Ok(document) => policies.push(document),
                Err(error) => {
                    tracing::warn!(path = %path.display(), %error, "Copilot managed settings are not valid JSON; ignored by the launch pre-flight");
                }
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                tracing::warn!(path = %path.display(), %error, "Copilot managed settings unreadable; ignored by the launch pre-flight");
            }
        }
    }
    policies
}

/// Copilot CLI's managed settings on Linux.
#[cfg(target_os = "linux")]
const COPILOT_MANAGED_SETTINGS: &str = "/etc/github-copilot/managed-settings.json";

/// Copilot CLI's local managed-policy document on Linux, parsed: an absent
/// file is skipped; an unreadable or invalid one is logged and skipped.
#[cfg(target_os = "linux")]
pub(crate) fn copilot_policies() -> Vec<serde_json::Value> {
    match std::fs::read_to_string(COPILOT_MANAGED_SETTINGS) {
        Ok(text) => match serde_json::from_str(&text) {
            Ok(document) => vec![document],
            Err(error) => {
                tracing::warn!(path = COPILOT_MANAGED_SETTINGS, %error, "Copilot managed settings are not valid JSON; ignored by the launch pre-flight");
                Vec::new()
            }
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(error) => {
            tracing::warn!(path = COPILOT_MANAGED_SETTINGS, %error, "Copilot managed settings unreadable; ignored by the launch pre-flight");
            Vec::new()
        }
    }
}

#[cfg(all(not(windows), not(target_os = "linux")))]
pub(crate) fn copilot_policies() -> Vec<serde_json::Value> {
    Vec::new()
}

/// One hive's policy-key values as a document: a value named `a.b` lands at
/// `a.b`, a value of the `sandbox` subkey (`prefix`) under `sandbox`.
/// Registry value names are case-insensitive, so names are lowercased
/// (`Sandbox.Enabled` reads as `sandbox.enabled`); the JSON policy file keeps
/// its case.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn registry_policy_document(
    values: impl IntoIterator<Item = (Option<&'static str>, String, serde_json::Value)>,
) -> serde_json::Map<String, serde_json::Value> {
    let mut document = serde_json::Map::new();
    for (prefix, name, value) in values {
        let name = match prefix {
            Some(prefix) => format!("{prefix}.{name}"),
            None => name,
        };
        insert_dotted(&mut document, &name.to_lowercase(), value);
    }
    document
}

/// Inserts `value` at the dotted `name` (`sandbox.enabled`) of `document`.
#[cfg_attr(not(windows), allow(dead_code))]
fn insert_dotted(
    document: &mut serde_json::Map<String, serde_json::Value>,
    name: &str,
    value: serde_json::Value,
) {
    match name.split_once('.') {
        Some((head, rest)) if !head.is_empty() && !rest.is_empty() => {
            let child = document
                .entry(head.to_owned())
                .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
            if !child.is_object() {
                *child = serde_json::Value::Object(serde_json::Map::new());
            }
            if let Some(child) = child.as_object_mut() {
                insert_dotted(child, rest, value);
            }
        }
        _ => {
            document.insert(name.to_owned(), value);
        }
    }
}

/// The PE product version of `executable` from its version resource
/// (`VS_FIXEDFILEINFO`), formatted `a.b.c.d`; the file is read, never run.
#[cfg(windows)]
pub(crate) fn product_version(executable: &Path) -> Option<String> {
    windows::product_version(executable)
}

#[cfg(not(windows))]
pub(crate) fn product_version(_executable: &Path) -> Option<String> {
    None
}

/// Whether the process `pid` with creation time `start_time` is still alive:
/// the pid alone is not an identity, Windows reuses it.
#[cfg(windows)]
pub fn process_alive(pid: u32, start_time: u64) -> bool {
    windows::process_alive(pid, start_time)
}

/// Whether the process `pid` that started at `start_time` (clock ticks since
/// boot) is still alive: the pid alone is not an identity.
#[cfg(target_os = "linux")]
pub fn process_alive(pid: u32, start_time: u64) -> bool {
    super::console::process_start_ticks(pid) == Some(start_time)
}

#[cfg(windows)]
pub use windows::peer_identity;

/// Opens the client processes of launches in WSL distros. On Windows a
/// process is held by a handle for the whole launch, so its pid cannot be
/// reused under the daemon; a process of another user is refused. Elsewhere
/// there are no such launches.
pub(crate) struct OsClientProcesses;

#[cfg(windows)]
impl super::ClientProcesses for OsClientProcesses {
    fn open(&self, pid: u32) -> Result<std::sync::Arc<dyn super::ClientProcess>, String> {
        windows::open_client(pid).map_err(|error| format!("{error:#}"))
    }
}

#[cfg(not(windows))]
impl super::ClientProcesses for OsClientProcesses {
    fn open(&self, _pid: u32) -> Result<std::sync::Arc<dyn super::ClientProcess>, String> {
        Err("launches in WSL distros need the Windows daemon".to_owned())
    }
}

#[cfg(windows)]
pub(crate) mod windows {
    use std::ffi::c_void;

    use anyhow::{Context, bail};
    use windows_sys::Win32::{
        Foundation::{
            CloseHandle, FILETIME, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, LocalFree,
            STILL_ACTIVE, SetHandleInformation, WAIT_TIMEOUT,
        },
        Security::{
            Authorization::ConvertSidToStringSidW, GetTokenInformation,
            TOKEN_APPCONTAINER_INFORMATION, TOKEN_QUERY, TOKEN_USER, TokenAppContainerSid,
            TokenIsAppContainer, TokenUser,
        },
        System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE},
        System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        },
        System::Threading::{
            GetExitCodeProcess, GetProcessTimes, OpenProcess, OpenProcessToken,
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
            QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
        },
    };

    use super::super::PipePeer;
    use super::super::wrap::{ProcessFact, WrapEntry};

    /// Clears the inherit flag on the daemon's standard handles, so a child
    /// started with explicit stdio cannot receive them.
    pub(super) fn stop_inheriting_standard_handles() {
        for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            // SAFETY: plain system calls; a missing handle is skipped.
            unsafe {
                let handle = GetStdHandle(which);
                if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                    continue;
                }
                if SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) == 0 {
                    tracing::debug!("SetHandleInformation failed for handle {which:?}");
                }
            }
        }
    }

    /// The job every launch of this daemon is put into. Its only handle is
    /// this process's and is never closed, so Windows ends every process in
    /// the job when the daemon process ends, however it ends.
    fn daemon_job() -> std::io::Result<HANDLE> {
        use windows_sys::Win32::System::JobObjects::{
            CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        };
        static JOB: std::sync::OnceLock<Result<usize, i32>> = std::sync::OnceLock::new();
        let job = JOB.get_or_init(|| {
            // SAFETY: no attributes and no name.
            let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if job.is_null() {
                return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0));
            }
            // SAFETY: plain data, zero is a valid value for every field.
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: the info struct is valid for the documented size.
            let configured = unsafe {
                SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast::<c_void>(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if configured == 0 {
                let error = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                // SAFETY: the handle was just created and is closed once.
                unsafe { CloseHandle(job) };
                return Err(error);
            }
            Ok(job as usize)
        });
        match job {
            Ok(job) => Ok(*job as HANDLE),
            Err(code) => Err(std::io::Error::from_raw_os_error(*code)),
        }
    }

    /// Starts a launch's process so that it ends when the daemon does: it is
    /// created suspended, put into [`daemon_job`] and only then let run, so
    /// nothing it starts can be outside the job. A process that cannot be put
    /// into the job is not started.
    pub(crate) fn spawn_tied(
        mut command: std::process::Command,
        creation_flags: u32,
    ) -> std::io::Result<std::process::Child> {
        use std::os::windows::io::AsRawHandle;
        use std::os::windows::process::CommandExt;
        const CREATE_SUSPENDED: u32 = 0x0000_0004;

        command.creation_flags(creation_flags | CREATE_SUSPENDED);
        let mut child = command.spawn()?;
        let started = tie_suspended(child.as_raw_handle() as HANDLE, child.id());
        if let Err(error) = started {
            let _ = child.kill();
            return Err(std::io::Error::other(format!(
                "tie the launch to the daemon: {error}"
            )));
        }
        Ok(child)
    }

    /// Puts `process` (pid `pid`), created suspended (`CREATE_SUSPENDED`),
    /// into [`daemon_job`] and only then lets it run, so that it and all it
    /// starts end when the daemon ends. On an error the process is still
    /// suspended and the caller ends it.
    pub(crate) fn tie_suspended(process: HANDLE, pid: u32) -> std::io::Result<()> {
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;

        let job = daemon_job()?;
        // SAFETY: both handles are open.
        if unsafe { AssignProcessToJobObject(job, process) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        resume_process(pid)
    }

    /// Lets a process that was created suspended run: resumes its threads.
    /// Every thread found must resume, so a process is never left half
    /// suspended and reported as started.
    fn resume_process(pid: u32) -> std::io::Result<()> {
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
        };
        use windows_sys::Win32::System::Threading::{
            OpenThread, ResumeThread, THREAD_SUSPEND_RESUME,
        };
        // SAFETY: plain system call.
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }
        let snapshot = Handle(snapshot);
        // SAFETY: THREADENTRY32 is plain data; dwSize is set as documented.
        let mut entry: THREADENTRY32 = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        let mut resumed = 0;
        let mut failed = 0;
        // SAFETY: valid snapshot handle and entry buffer.
        if unsafe { Thread32First(snapshot.0, &mut entry) } != 0 {
            loop {
                if entry.th32OwnerProcessID == pid {
                    // SAFETY: plain system call with a thread id from the snapshot.
                    let thread =
                        unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID) };
                    let thread = (!thread.is_null()).then(|| Handle(thread));
                    // SAFETY: the handle is open with the right to resume.
                    match thread {
                        Some(thread) if unsafe { ResumeThread(thread.0) } != u32::MAX => {
                            resumed += 1;
                        }
                        _ => failed += 1,
                    }
                }
                // SAFETY: valid snapshot handle and entry buffer.
                if unsafe { Thread32Next(snapshot.0, &mut entry) } == 0 {
                    break;
                }
            }
        }
        if resumed == 0 || failed > 0 {
            return Err(std::io::Error::other(format!(
                "process {pid} could not be resumed ({resumed} threads resumed, {failed} not)"
            )));
        }
        Ok(())
    }

    /// Every process as `(pid, parent pid)`.
    fn process_list() -> anyhow::Result<Vec<(u32, u32)>> {
        // SAFETY: plain system call.
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error()).context("snapshot the process list");
        }
        let snapshot = Handle(snapshot);
        // SAFETY: PROCESSENTRY32W is plain data; dwSize is set as documented.
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut processes: Vec<(u32, u32)> = Vec::new();
        // SAFETY: valid snapshot handle and entry buffer.
        if unsafe { Process32FirstW(snapshot.0, &mut entry) } != 0 {
            loop {
                processes.push((entry.th32ProcessID, entry.th32ParentProcessID));
                // SAFETY: valid snapshot handle and entry buffer.
                if unsafe { Process32NextW(snapshot.0, &mut entry) } == 0 {
                    break;
                }
            }
        }
        Ok(processes)
    }

    /// Ends the process `pid` that started at `start_time`, and every
    /// process below it that was created after it (a parent pid is not
    /// updated when a parent exits, so an older process can name a reused
    /// pid). The tree is ended from the root down, so nothing restarts a
    /// child that was just ended.
    pub(super) fn end_process_tree(pid: u32, start_time: u64) {
        if !process_alive(pid, start_time) {
            return;
        }
        let processes = process_list().unwrap_or_default();
        // Each with its creation time: a child is younger than its parent.
        let mut tree = vec![(pid, start_time)];
        let mut next = 0;
        while next < tree.len() {
            let (parent, parent_created) = tree[next];
            next += 1;
            for (child, parent_pid) in &processes {
                if *parent_pid != parent || tree.iter().any(|(pid, _)| pid == child) {
                    continue;
                }
                let created = open_process(*child).and_then(|process| creation_time(process.0));
                if let Ok(created) = created
                    && created >= parent_created
                {
                    tree.push((*child, created));
                }
            }
        }
        for (pid, _) in tree {
            // SAFETY: plain system call with valid arguments.
            let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
            if handle.is_null() {
                continue;
            }
            let handle = Handle(handle);
            // SAFETY: the handle is open with the right to terminate.
            unsafe { TerminateProcess(handle.0, 1) };
        }
    }

    /// A handle closed on drop.
    struct Handle(HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle was returned by an Open* call and is closed once.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    /// A client process of a WSL launch, held open.
    struct ClientHandle {
        pid: u32,
        handle: HANDLE,
    }

    // SAFETY: a process handle may be used from any thread.
    unsafe impl Send for ClientHandle {}
    // SAFETY: the calls made on the handle (wait, terminate) are thread-safe.
    unsafe impl Sync for ClientHandle {}

    impl Drop for ClientHandle {
        fn drop(&mut self) {
            // SAFETY: the handle was opened by `open_client` and is closed once.
            unsafe { CloseHandle(self.handle) };
        }
    }

    impl crate::launch::ClientProcess for ClientHandle {
        fn pid(&self) -> u32 {
            self.pid
        }

        fn alive(&self) -> bool {
            // SAFETY: the handle is open and was opened with SYNCHRONIZE.
            unsafe { WaitForSingleObject(self.handle, 0) == WAIT_TIMEOUT }
        }

        fn kill(&self) {
            // SAFETY: the handle is open and was opened with PROCESS_TERMINATE.
            unsafe { TerminateProcess(self.handle, 1) };
        }
    }

    /// Opens `pid` for the length of a launch. The process must run as the
    /// daemon's user and outside an AppContainer.
    pub(crate) fn open_client(
        pid: u32,
    ) -> anyhow::Result<std::sync::Arc<dyn crate::launch::ClientProcess>> {
        let daemon = peer_identity(std::process::id()).context("read the daemon's identity")?;
        let client =
            peer_identity(pid).with_context(|| format!("read process {pid}'s identity"))?;
        if daemon.user_sid.is_none() || daemon.user_sid != client.user_sid {
            bail!("process {pid} runs as another user");
        }
        if client.app_container {
            bail!("process {pid} runs in an AppContainer");
        }
        // SAFETY: plain system call with valid arguments.
        let handle = unsafe {
            OpenProcess(
                PROCESS_SYNCHRONIZE | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid,
            )
        };
        if handle.is_null() {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("open process {pid}"));
        }
        Ok(std::sync::Arc::new(ClientHandle { pid, handle }))
    }

    fn open_process(pid: u32) -> anyhow::Result<Handle> {
        // SAFETY: plain system call with valid arguments.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("open process {pid}"));
        }
        Ok(Handle(handle))
    }

    fn filetime(time: FILETIME) -> u64 {
        (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
    }

    /// The creation FILETIME of an open process handle.
    pub(crate) fn creation_time(handle: HANDLE) -> anyhow::Result<u64> {
        let empty = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let (mut creation, mut exit, mut kernel, mut user) = (empty, empty, empty, empty);
        // SAFETY: the out-parameters are valid for writes for the call's duration.
        let ok =
            unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error()).context("GetProcessTimes");
        }
        Ok(filetime(creation))
    }

    /// When the process `pid` was created.
    pub(crate) fn process_created_at(pid: u32) -> anyhow::Result<std::time::SystemTime> {
        // FILETIME counts 100 ns intervals from 1601-01-01.
        const UNIX_EPOCH_AS_FILETIME: u64 = 116_444_736_000_000_000;
        let process = open_process(pid)?;
        let created = creation_time(process.0)?;
        let since_epoch = created
            .checked_sub(UNIX_EPOCH_AS_FILETIME)
            .context("process creation time before 1970")?;
        Ok(
            std::time::UNIX_EPOCH
                + std::time::Duration::from_nanos(since_epoch.saturating_mul(100)),
        )
    }

    pub(super) fn process_alive(pid: u32, start_time: u64) -> bool {
        let Ok(process) = open_process(pid) else {
            return false;
        };
        if creation_time(process.0).ok() != Some(start_time) {
            return false;
        }
        let mut code = 0u32;
        // SAFETY: valid handle and out-parameter.
        let ok = unsafe { GetExitCodeProcess(process.0, &mut code) };
        ok != 0 && code == STILL_ACTIVE as u32
    }

    /// The string form of a SID pointer (`ConvertSidToStringSidW`).
    ///
    /// # Safety
    /// `sid` must point at a valid SID that outlives the call.
    unsafe fn sid_string(sid: *mut c_void) -> anyhow::Result<String> {
        let mut text: *mut u16 = std::ptr::null_mut();
        // SAFETY: the caller guarantees `sid`; `text` is a valid out-parameter.
        if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
            return Err(std::io::Error::last_os_error()).context("convert SID to string");
        }
        // SAFETY: a null-terminated UTF-16 string allocated by the system.
        Ok(unsafe {
            let mut len = 0usize;
            while *text.add(len) != 0 {
                len += 1;
            }
            let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
            LocalFree(text.cast::<c_void>());
            sid
        })
    }

    /// The process token of `pid`, opened for query.
    fn open_process_token(pid: u32) -> anyhow::Result<Handle> {
        let process = open_process(pid)?;
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: valid process handle and out-parameter.
        if unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut token) } == 0 {
            return Err(std::io::Error::last_os_error()).context("open process token");
        }
        Ok(Handle(token))
    }

    /// Whether a token reports `TokenIsAppContainer`.
    fn token_is_app_container(token: &Handle) -> anyhow::Result<bool> {
        let mut app_container = 0u32;
        let mut returned = 0u32;
        // SAFETY: a u32 out-parameter of the documented size.
        let ok = unsafe {
            GetTokenInformation(
                token.0,
                TokenIsAppContainer,
                (&mut app_container as *mut u32).cast::<c_void>(),
                std::mem::size_of::<u32>() as u32,
                &mut returned,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error()).context("read token AppContainer flag");
        }
        Ok(app_container != 0)
    }

    /// Reads the identity of process `pid` (`TokenUser`, `TokenIsAppContainer`).
    pub fn peer_identity(pid: u32) -> anyhow::Result<PipePeer> {
        let token = open_process_token(pid)?;

        let mut length = 0u32;
        // SAFETY: a size query; the null buffer is allowed with length 0.
        unsafe {
            GetTokenInformation(token.0, TokenUser, std::ptr::null_mut(), 0, &mut length);
        }
        if length == 0 {
            bail!("TokenUser size query failed");
        }
        let mut buffer = vec![0u8; length as usize];
        // SAFETY: the buffer is `length` bytes, as the size query asked for.
        let ok = unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                buffer.as_mut_ptr().cast::<c_void>(),
                length,
                &mut length,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error()).context("read token user");
        }
        // SAFETY: GetTokenInformation(TokenUser) fills a TOKEN_USER at the buffer
        // start; the SID it names points into `buffer`, which outlives the call.
        let user_sid = unsafe { sid_string((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid)? };

        Ok(PipePeer {
            user_sid: Some(user_sid),
            app_container: token_is_app_container(&token)?,
            pid: Some(pid),
        })
    }

    /// The AppContainer SID of process `pid`'s token, `None` for a process
    /// outside an AppContainer (AC 3: the pipe DACL and the pipe-client
    /// check are scoped to the box's per-launch SID).
    pub(crate) fn app_container_sid(pid: u32) -> anyhow::Result<Option<String>> {
        let token = open_process_token(pid)?;
        if !token_is_app_container(&token)? {
            return Ok(None);
        }
        let mut length = 0u32;
        // SAFETY: a size query; the null buffer is allowed with length 0.
        unsafe {
            GetTokenInformation(
                token.0,
                TokenAppContainerSid,
                std::ptr::null_mut(),
                0,
                &mut length,
            );
        }
        if length == 0 {
            bail!("TokenAppContainerSid size query failed");
        }
        let mut buffer = vec![0u8; length as usize];
        // SAFETY: the buffer is `length` bytes, as the size query asked for.
        let ok = unsafe {
            GetTokenInformation(
                token.0,
                TokenAppContainerSid,
                buffer.as_mut_ptr().cast::<c_void>(),
                length,
                &mut length,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error()).context("read token AppContainer SID");
        }
        // SAFETY: GetTokenInformation(TokenAppContainerSid) fills a
        // TOKEN_APPCONTAINER_INFORMATION at the buffer start; the SID points
        // into `buffer`, which outlives the call.
        let sid = unsafe {
            sid_string(
                (*buffer.as_ptr().cast::<TOKEN_APPCONTAINER_INFORMATION>()).TokenAppContainer,
            )?
        };
        Ok(Some(sid))
    }

    /// The IPv4 TCP connections of the machine with their owning pids
    /// (`GetExtendedTcpTable`, `TCP_TABLE_OWNER_PID_CONNECTIONS`).
    pub(crate) fn tcp_table() -> anyhow::Result<Vec<crate::llm_proxy::peer::TcpRow>> {
        use windows_sys::Win32::{
            Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
            NetworkManagement::IpHelper::{
                GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
            },
            Networking::WinSock::AF_INET,
        };
        // The table can grow between the size query and the read: retry a
        // few times with the size the last call asked for.
        let mut length = 0u32;
        let mut buffer: Vec<u32> = Vec::new();
        for _ in 0..4 {
            // SAFETY: the buffer holds `length` bytes (a null buffer with
            // length 0 is a size query); `length` is a valid in/out pointer.
            let result = unsafe {
                GetExtendedTcpTable(
                    if buffer.is_empty() {
                        std::ptr::null_mut()
                    } else {
                        buffer.as_mut_ptr().cast::<c_void>()
                    },
                    &mut length,
                    0,
                    u32::from(AF_INET),
                    TCP_TABLE_OWNER_PID_CONNECTIONS,
                    0,
                )
            };
            if result == ERROR_INSUFFICIENT_BUFFER {
                // `u32` elements keep the table's alignment.
                buffer = vec![0u32; (length as usize).div_ceil(4) + 1];
                length = (buffer.len() * 4) as u32;
                continue;
            }
            if result != NO_ERROR {
                bail!("GetExtendedTcpTable failed with {result}");
            }
            if buffer.is_empty() {
                return Ok(Vec::new());
            }
            let header = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
            let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
            // SAFETY: the call succeeded, so the buffer starts with a
            // MIB_TCPTABLE_OWNER_PID; the u32 buffer is aligned for it.
            let entries =
                unsafe { (*buffer.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>()).dwNumEntries };
            let entries = entries as usize;
            if header + entries * row_size > buffer.len() * 4 {
                bail!("GetExtendedTcpTable returned more rows than its buffer holds");
            }
            // SAFETY: `entries` rows follow the header inside the buffer
            // (checked above), aligned as the table's own field.
            let rows = unsafe {
                std::slice::from_raw_parts(
                    buffer
                        .as_ptr()
                        .cast::<u8>()
                        .add(header)
                        .cast::<MIB_TCPROW_OWNER_PID>(),
                    entries,
                )
            };
            return Ok(rows
                .iter()
                .map(|row| crate::llm_proxy::peer::TcpRow {
                    local_addr: row.dwLocalAddr,
                    local_port: row.dwLocalPort,
                    remote_addr: row.dwRemoteAddr,
                    remote_port: row.dwRemotePort,
                    owning_pid: row.dwOwningPid,
                })
                .collect());
        }
        bail!("GetExtendedTcpTable: the table kept growing")
    }

    /// The AppContainer SID of the first AppContainer descendant of `root`:
    /// one process snapshot, depth-first over the parent-pid tree;
    /// descendants whose token cannot be read are
    /// skipped. `None` when no descendant is in an AppContainer yet.
    /// A candidate created before `root_start_time` (the executor's creation
    /// FILETIME) is never a descendant: the snapshot's parent pid is not
    /// updated when a parent exits, so after pid reuse an older process can
    /// name the executor's pid.
    pub(crate) fn app_container_descendant_sid(
        root: u32,
        root_start_time: u64,
    ) -> anyhow::Result<Option<String>> {
        // SAFETY: plain system call.
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error()).context("snapshot the process list");
        }
        let snapshot = Handle(snapshot);
        // SAFETY: PROCESSENTRY32W is plain data; dwSize is set as documented.
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut processes: Vec<(u32, u32)> = Vec::new();
        // SAFETY: valid snapshot handle and entry buffer.
        if unsafe { Process32FirstW(snapshot.0, &mut entry) } != 0 {
            loop {
                processes.push((entry.th32ProcessID, entry.th32ParentProcessID));
                // SAFETY: valid snapshot handle and entry buffer.
                if unsafe { Process32NextW(snapshot.0, &mut entry) } == 0 {
                    break;
                }
            }
        }
        let mut frontier = vec![root];
        let mut seen = std::collections::BTreeSet::new();
        while let Some(parent) = frontier.pop() {
            for (pid, parent_pid) in &processes {
                if *parent_pid != parent || *pid == root || !seen.insert(*pid) {
                    continue;
                }
                let created = open_process(*pid).and_then(|process| creation_time(process.0));
                if !created.is_ok_and(|created| created >= root_start_time) {
                    continue;
                }
                if let Ok(Some(sid)) = app_container_sid(*pid) {
                    return Ok(Some(sid));
                }
                frontier.push(*pid);
            }
        }
        Ok(None)
    }

    /// One fact per running process whose Toolhelp image name matches a wrap
    /// entry's executable file name (prefilter; the detector matches the full
    /// canonical image path). A process that cannot be opened is skipped (it
    /// cannot be the daemon user's); one whose token cannot be read is
    /// reported with `user_sid: None` and never counts as a violation.
    pub(crate) fn wrap_process_snapshot(wrap: &[WrapEntry]) -> Result<Vec<ProcessFact>, String> {
        let names: Vec<String> = wrap
            .iter()
            .filter_map(|entry| {
                let text = entry.executable.to_string_lossy().replace('/', "\\");
                text.rsplit('\\').next().map(str::to_lowercase)
            })
            .collect();
        // SAFETY: plain system call.
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(format!(
                "snapshot the process list: {}",
                std::io::Error::last_os_error()
            ));
        }
        let snapshot = Handle(snapshot);
        // SAFETY: PROCESSENTRY32W is plain data; dwSize is set as documented.
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut facts = Vec::new();
        // SAFETY: valid snapshot handle and entry buffer.
        if unsafe { Process32FirstW(snapshot.0, &mut entry) } != 0 {
            loop {
                let exe_file: Vec<u16> = entry
                    .szExeFile
                    .iter()
                    .copied()
                    .take_while(|unit| *unit != 0)
                    .collect();
                let exe_file = String::from_utf16_lossy(&exe_file).to_lowercase();
                if names.contains(&exe_file)
                    && let Some(fact) = wrap_process_fact(entry.th32ProcessID)
                {
                    facts.push(fact);
                }
                // SAFETY: valid snapshot handle and entry buffer.
                if unsafe { Process32NextW(snapshot.0, &mut entry) } == 0 {
                    break;
                }
            }
        }
        Ok(facts)
    }

    /// The scanner's facts about one process: full image path, creation time,
    /// and token identity. `None` when the process cannot be opened or
    /// queried (it exited, or belongs to a user the daemon cannot read).
    fn wrap_process_fact(pid: u32) -> Option<ProcessFact> {
        let process = open_process(pid).ok()?;
        let start_time = creation_time(process.0).ok()?;
        let mut buffer = vec![0u16; 32_768];
        let mut length = buffer.len() as u32;
        // SAFETY: the buffer is valid for `length` UTF-16 units.
        let ok =
            unsafe { QueryFullProcessImageNameW(process.0, 0, buffer.as_mut_ptr(), &mut length) };
        if ok == 0 {
            return None;
        }
        let image = std::path::PathBuf::from(String::from_utf16_lossy(&buffer[..length as usize]));
        let (app_container, user_sid) = match peer_identity(pid) {
            Ok(peer) => (peer.app_container, peer.user_sid),
            // Fail closed: an unreadable identity never counts.
            Err(_) => (false, None),
        };
        Some(ProcessFact {
            pid,
            start_time,
            image,
            app_container,
            user_sid,
        })
    }

    /// The values of the registry key `subkey` under `hive`: `REG_SZ` and
    /// `REG_EXPAND_SZ` as strings, `REG_DWORD` as numbers; other types are
    /// skipped. A missing or unreadable key yields nothing.
    pub(crate) fn policy_values(
        hive: windows_sys::Win32::System::Registry::HKEY,
        subkey: &str,
    ) -> Vec<(String, serde_json::Value)> {
        use std::{ffi::OsStr, os::windows::ffi::OsStrExt};
        use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
        use windows_sys::Win32::System::Registry::{
            HKEY, KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_SZ, RegCloseKey, RegEnumValueW,
            RegOpenKeyExW,
        };

        let path: Vec<u16> = OsStr::new(subkey)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut key: HKEY = std::ptr::null_mut();
        // SAFETY: `path` is null-terminated; `key` receives the handle.
        if unsafe { RegOpenKeyExW(hive, path.as_ptr(), 0, KEY_READ, &mut key) } != ERROR_SUCCESS {
            return Vec::new();
        }
        let mut values = Vec::new();
        let mut data = vec![0u8; 1024];
        let mut index = 0u32;
        loop {
            // Value names are at most 16,383 characters.
            let mut name = vec![0u16; 16_384];
            let mut name_len = name.len() as u32;
            let mut kind = 0u32;
            let mut data_len = data.len() as u32;
            // SAFETY: every buffer is valid for the length passed with it.
            let status = unsafe {
                RegEnumValueW(
                    key,
                    index,
                    name.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null(),
                    &mut kind,
                    data.as_mut_ptr(),
                    &mut data_len,
                )
            };
            if status == ERROR_MORE_DATA {
                data.resize(data_len as usize, 0);
                continue;
            }
            if status != ERROR_SUCCESS {
                break;
            }
            index += 1;
            let name = String::from_utf16_lossy(&name[..name_len as usize]);
            let bytes = &data[..data_len as usize];
            let value = match kind {
                REG_SZ | REG_EXPAND_SZ => {
                    let wide: Vec<u16> = bytes
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|pair| u16::from_le_bytes(*pair))
                        .take_while(|unit| *unit != 0)
                        .collect();
                    serde_json::Value::String(String::from_utf16_lossy(&wide))
                }
                REG_DWORD if bytes.len() >= 4 => serde_json::Value::from(u32::from_le_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3],
                ])),
                _ => continue,
            };
            values.push((name, value));
        }
        // SAFETY: `key` was opened above.
        unsafe { RegCloseKey(key) };
        values
    }

    /// The `VS_FIXEDFILEINFO` product version of `executable`, `a.b.c.d`.
    pub(crate) fn product_version(executable: &std::path::Path) -> Option<String> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileVersionInfoSizeW, GetFileVersionInfoW, VS_FIXEDFILEINFO, VerQueryValueW,
        };

        let path: Vec<u16> = executable
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut handle = 0u32;
        // SAFETY: `path` is null-terminated.
        let size = unsafe { GetFileVersionInfoSizeW(path.as_ptr(), &mut handle) };
        if size == 0 {
            return None;
        }
        let mut block = vec![0u8; size as usize];
        // SAFETY: `block` holds `size` bytes.
        if unsafe { GetFileVersionInfoW(path.as_ptr(), 0, size, block.as_mut_ptr().cast()) } == 0 {
            return None;
        }
        let root = [u16::from(b'\\'), 0];
        let mut info: *mut c_void = std::ptr::null_mut();
        let mut info_len = 0u32;
        // SAFETY: `block` is the version block filled above; `info` points
        // into it on success.
        if unsafe {
            VerQueryValueW(
                block.as_ptr().cast(),
                root.as_ptr(),
                &mut info,
                &mut info_len,
            )
        } == 0
            || info.is_null()
            || (info_len as usize) < std::mem::size_of::<VS_FIXEDFILEINFO>()
        {
            return None;
        }
        // SAFETY: `info` points at a VS_FIXEDFILEINFO inside `block`, which
        // outlives this read; the read is unaligned-safe.
        let fixed = unsafe { std::ptr::read_unaligned(info.cast::<VS_FIXEDFILEINFO>()) };
        if fixed.dwSignature != 0xFEEF_04BD {
            return None;
        }
        Some(format!(
            "{}.{}.{}.{}",
            fixed.dwProductVersionMS >> 16,
            fixed.dwProductVersionMS & 0xffff,
            fixed.dwProductVersionLS >> 16,
            fixed.dwProductVersionLS & 0xffff
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_the_executable_name_and_directory_from_the_path() {
        let env = HostEnvironment::new(
            PathBuf::from("/home/user"),
            PathBuf::from("/var/lib/agentdesktop"),
            Path::new("/opt/x/agentdesktop-windows-x64.exe"),
        );
        assert_eq!(env.client_exe_name(), "agentdesktop-windows-x64");
        assert_eq!(env.client_exe_dir(), PathBuf::from("/opt/x"));
    }

    fn long_running() -> Command {
        let mut command = if cfg!(windows) {
            let mut command = Command::new("ping");
            command.args(["-n", "300", "127.0.0.1"]);
            command
        } else {
            let mut command = Command::new("sleep");
            command.arg("300");
            command
        };
        command.stdin(Stdio::null()).stdout(Stdio::null());
        command
    }

    fn wait_for_exit(child: &mut ProcessChild) -> Option<i32> {
        for _ in 0..100 {
            if let Ok(Some(code)) = child.try_wait() {
                return Some(code);
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        None
    }

    #[test]
    fn a_launch_runs_while_its_terminal_client_does_and_is_stopped_when_it_is_gone() {
        let alive = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let seen = alive.clone();
        let child = long_running().spawn().expect("spawn");
        let pid = child.id();
        let mut child = ProcessChild {
            child,
            pid,
            start_time: 0,
            client: Some((
                4242,
                Box::new(move || seen.load(std::sync::atomic::Ordering::SeqCst)),
            )),
            client_gone: false,
        };
        for _ in 0..5 {
            assert_eq!(child.try_wait().unwrap(), None);
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        alive.store(false, std::sync::atomic::Ordering::SeqCst);
        // The stopped box reports no exit code of its own, on every system.
        let mut ended = None;
        for _ in 0..100 {
            match child.try_wait() {
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(50)),
                other => {
                    ended = Some(other);
                    break;
                }
            }
        }
        let error = ended
            .expect("the box is stopped")
            .expect_err("no exit code");
        assert!(
            error
                .get_ref()
                .is_some_and(|inner| inner.is::<crate::launch::LaunchClientGone>())
        );
    }

    #[test]
    fn a_box_that_ended_by_itself_reports_its_code_when_its_client_is_gone_too() {
        let mut command = if cfg!(windows) {
            let mut command = Command::new("cmd");
            command.args(["/c", "exit 7"]);
            command
        } else {
            let mut command = Command::new("sh");
            command.args(["-c", "exit 7"]);
            command
        };
        let mut child = command.stdin(Stdio::null()).spawn().expect("spawn");
        let pid = child.id();
        // The program has ended before the daemon looks, and so has the client.
        child.wait().expect("wait");
        let mut child = ProcessChild {
            child,
            pid,
            start_time: 0,
            client: Some((4242, Box::new(|| false))),
            client_gone: false,
        };
        assert_eq!(child.try_wait().unwrap(), Some(7));
        assert_eq!(child.try_wait().unwrap(), Some(7));
    }

    #[cfg(unix)]
    #[test]
    fn a_box_that_ends_by_itself_as_its_client_goes_reports_its_code() {
        // The client is seen gone while the box still runs, and the box ends
        // by itself before the stop reaches it: the stop finds a box that
        // has already ended.
        let mut command = Command::new("sh");
        command.args(["-c", "exit 7"]);
        let child = command.stdin(Stdio::null()).spawn().expect("spawn");
        let pid = child.id();
        let mut looks = 0;
        let mut child = ProcessChild {
            child,
            pid,
            start_time: 0,
            client: None,
            client_gone: false,
        };
        // Wait for the end without reaping it, then let the daemon look
        // with a client that is gone.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let waited =
            unsafe { libc::waitid(libc::P_PID, pid, &mut info, libc::WEXITED | libc::WNOWAIT) };
        assert_eq!(waited, 0);
        child.client_gone = true;
        while looks < 3 {
            assert_eq!(child.try_wait().unwrap(), Some(7));
            looks += 1;
        }
    }

    #[cfg(unix)]
    #[test]
    fn only_the_kill_signal_counts_as_a_stop_by_the_daemon() {
        let mut own = Command::new("sh");
        own.args(["-c", "exit 1"]);
        let status = own.status().expect("status");
        assert!(!stopped_by_the_daemon(status));
        let mut interrupted = Command::new("sh");
        interrupted.args(["-c", "kill -INT $$"]);
        let status = interrupted.status().expect("status");
        assert!(!stopped_by_the_daemon(status));
        let mut child = long_running().spawn().expect("spawn");
        child.kill().expect("kill");
        let status = child.wait().expect("wait");
        assert!(stopped_by_the_daemon(status));
    }

    #[test]
    fn a_launch_without_a_terminal_client_is_not_stopped() {
        let child = long_running().spawn().expect("spawn");
        let pid = child.id();
        let mut child = ProcessChild {
            child,
            pid,
            start_time: 0,
            client: None,
            client_gone: false,
        };
        for _ in 0..5 {
            assert_eq!(child.try_wait().unwrap(), None);
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        child.kill().unwrap();
        assert!(wait_for_exit(&mut child).is_some());
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn kill_stops_the_process_and_returns_ok_when_already_exited() {
        let child = Command::new("ping")
            .args(["-n", "300", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .expect("spawn ping");
        let pid = child.id();
        let mut process_child = ProcessChild {
            child,
            pid,
            start_time: 0,
            client: None,
            client_gone: false,
        };

        process_child.kill().expect("kill the process");

        let mut exit_code = None;
        for _ in 0..100 {
            if let Ok(Some(code)) = process_child.try_wait() {
                exit_code = Some(code);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert_eq!(exit_code, Some(1), "process exited with code 1");

        let result = process_child.kill();
        assert!(result.is_ok(), "second kill returns Ok");
    }
}
