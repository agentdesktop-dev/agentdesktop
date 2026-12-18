use std::{
    env, fs,
    future::Future,
    io::ErrorKind,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

#[cfg(target_os = "macos")]
use std::{ffi::OsString, io::Write, os::unix::fs::OpenOptionsExt, path::Path, process::Stdio};

use agentdesktop_agent::{
    cli::{self, ClientCommand},
    daemon::{self, DaemonArgs},
    secure_fs,
};
use agentdesktop_client as client;
use agentdesktop_core::{
    DEFAULT_SOCKET_PATH, VERSION, client_socket_path,
    config::DaemonConfig,
    model::{
        ControllerConnectionStatus, DaemonInfo, DaemonScope, DeviceUsage, Discovery,
        EnrollmentStatus, Health, ProgramChoice, ProgramManagement,
    },
};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use tauri::{
    AppHandle, Manager,
    image::Image,
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::TrayIconBuilder,
};

const OPEN_MENU_ID: &str = "open";
const QUIT_MENU_ID: &str = "quit";
const STATUS_POLL_INTERVAL: Duration = Duration::from_secs(5);
const ENROLLMENT_URL_POLL_INTERVAL: Duration = Duration::from_millis(100);
const ENROLLMENT_URL_WAIT_TIMEOUT: Duration = Duration::from_secs(15);
#[cfg(target_os = "macos")]
const SYSTEM_LAUNCH_DAEMON_PATH: &str = "/Library/LaunchDaemons/dev.agentdesktop.daemon.plist";
#[cfg(target_os = "macos")]
const USER_LAUNCH_AGENT_LABEL: &str = "dev.agentdesktop.daemon.user";
const TRAY_READY_ICON: &[u8] = include_bytes!("../../../frontend/desktop/assets/tray-icon@2x.png");
const TRAY_ATTENTION_ICON: &[u8] =
    include_bytes!("../../../frontend/desktop/assets/tray-icon-attention.png");
const TRAY_OFFLINE_ICON: &[u8] =
    include_bytes!("../../../frontend/desktop/assets/tray-icon-offline.png");

#[derive(Parser)]
#[command(about = "Agent Desktop UI, daemon, and command-line tools", version = VERSION)]
struct Args {
    /// Override the local endpoint exposed by the daemon (Unix socket or Windows named pipe).
    #[arg(long, global = true)]
    socket: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the device daemon.
    Daemon(Box<DaemonArgs>),

    #[command(flatten)]
    Client(ClientCommand),
}

fn tray_icon(state: &str) -> tauri::Result<Image<'static>> {
    let bytes = match state {
        "ready" => TRAY_READY_ICON,
        "attention" => TRAY_ATTENTION_ICON,
        _ => TRAY_OFFLINE_ICON,
    };
    Image::from_bytes(bytes)
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum ColorMode {
    Light,
    Dark,
    #[default]
    #[serde(other)]
    System,
}

impl ColorMode {
    fn native_theme(self) -> Option<tauri::Theme> {
        match self {
            Self::System => None,
            Self::Light => Some(tauri::Theme::Light),
            Self::Dark => Some(tauri::Theme::Dark),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
struct Settings {
    open_on_startup: bool,
    color_mode: ColorMode,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            open_on_startup: true,
            color_mode: ColorMode::default(),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Bootstrap {
    settings: Settings,
    version: String,
    /// Full commit sha, or empty when the build had no git.
    commit: &'static str,
    /// Commit date as `YYYY-MM-DD`, or empty when the build had no git.
    commit_date: &'static str,
    platform: &'static str,
}

/// Build info embedded by build.rs; `unknown` counts as missing.
fn build_info(value: &'static str) -> &'static str {
    if value.eq_ignore_ascii_case("unknown") {
        ""
    } else {
        value
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PlatformCapabilities {
    os: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConnectorRuntime {
    mode: &'static str,
    gateway: &'static str,
    platform: PlatformCapabilities,
    daemon: DaemonInfo,
    /// The daemon's own live connection to the controller, independent of
    /// local process health. `None` for a standalone (unmanaged) daemon,
    /// which has no controller to connect to.
    controller: Option<ControllerConnectionStatus>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConnectorSnapshot {
    state: &'static str,
    detail: Option<String>,
    runtime: Option<ConnectorRuntime>,
}

impl ConnectorSnapshot {
    fn offline(detail: impl Into<String>) -> Self {
        Self {
            state: "offline",
            detail: Some(detail.into()),
            runtime: None,
        }
    }

    fn tray_text(&self) -> &'static str {
        match self.state {
            "ready" => "Status: ready",
            "attention" => "Status: attention required",
            _ => "Status: daemon offline",
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ManagedDeviceSnapshot {
    configured: bool,
    organization_name: Option<String>,
    enrollment: &'static str,
    detail: Option<String>,
    /// On a device enrolled with an enrollment token, whether a user is
    /// signed in (`EnrollmentStatus::user`); `None` on any other device.
    user: Option<String>,
    /// The code the user confirms when signing in with device authorization.
    user_code: Option<String>,
}

#[cfg(target_os = "macos")]
struct UserDaemonPaths {
    config: PathBuf,
    socket: PathBuf,
    launch_agent: PathBuf,
    log: PathBuf,
}

#[cfg(target_os = "macos")]
#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct UserLaunchAgent {
    label: &'static str,
    program_arguments: Vec<String>,
    run_at_load: bool,
    keep_alive: bool,
    process_type: &'static str,
    standard_out_path: String,
    standard_error_path: String,
}

#[cfg(target_os = "macos")]
fn user_daemon_paths() -> anyhow::Result<UserDaemonPaths> {
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("cannot start user daemon without HOME"))?;
    let config_home = env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".config"));
    let state_home = env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".local/state"));
    let state_directory = state_home.join("agentdesktop");
    let socket = env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| state_directory.clone())
        .join("agentdesktop.sock");

    Ok(UserDaemonPaths {
        config: config_home.join("agentdesktop/config.yaml"),
        socket,
        launch_agent: home
            .join("Library/LaunchAgents")
            .join(format!("{USER_LAUNCH_AGENT_LABEL}.plist")),
        log: home.join("Library/Logs/Agentdesktop/daemon.log"),
    })
}

#[cfg(target_os = "macos")]
fn path_string(path: &Path) -> anyhow::Result<String> {
    path.to_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| anyhow::anyhow!("path is not valid UTF-8: {}", path.display()))
}

#[cfg(target_os = "macos")]
fn user_launch_agent(
    paths: &UserDaemonPaths,
    executable: &Path,
) -> anyhow::Result<UserLaunchAgent> {
    let log = path_string(&paths.log)?;
    Ok(UserLaunchAgent {
        label: USER_LAUNCH_AGENT_LABEL,
        program_arguments: vec![
            path_string(executable)?,
            "daemon".to_owned(),
            "--user".to_owned(),
            "--config".to_owned(),
            path_string(&paths.config)?,
        ],
        run_at_load: true,
        keep_alive: true,
        process_type: "Background",
        standard_out_path: log.clone(),
        standard_error_path: log,
    })
}

#[cfg(target_os = "macos")]
fn ensure_user_daemon_files(paths: &UserDaemonPaths) -> anyhow::Result<()> {
    let config_directory = paths
        .config
        .parent()
        .ok_or_else(|| anyhow::anyhow!("user daemon config has no parent directory"))?;
    secure_fs::ensure_private_dir(config_directory)?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    match options.open(&paths.config) {
        Ok(mut file) => {
            file.write_all(b"{}\n")?;
            file.sync_all()?;
        }
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }

    let launch_agent_directory = paths
        .launch_agent
        .parent()
        .ok_or_else(|| anyhow::anyhow!("user LaunchAgent has no parent directory"))?;
    fs::create_dir_all(launch_agent_directory)?;
    let log_directory = paths
        .log
        .parent()
        .ok_or_else(|| anyhow::anyhow!("user daemon log has no parent directory"))?;
    secure_fs::ensure_private_dir(log_directory)?;

    let executable = env::current_exe()?;
    let launch_agent = user_launch_agent(paths, &executable)?;
    let mut contents = Vec::new();
    plist::to_writer_xml(&mut contents, &launch_agent)?;
    secure_fs::atomic_write(&paths.launch_agent, &contents, 0o600)
}

#[cfg(target_os = "macos")]
async fn run_launchctl(arguments: Vec<OsString>) -> anyhow::Result<()> {
    let output = tokio::process::Command::new("/bin/launchctl")
        .args(&arguments)
        .stdin(Stdio::null())
        .output()
        .await?;
    if !output.status.success() {
        anyhow::bail!(
            "launchctl {} failed: {}",
            arguments
                .first()
                .map(|argument| argument.to_string_lossy())
                .unwrap_or_default(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
async fn remove_user_launch_agent(paths: &UserDaemonPaths) {
    let uid = unsafe { libc::getuid() };
    let target = format!("gui/{uid}/{USER_LAUNCH_AGENT_LABEL}");
    let _ = tokio::process::Command::new("/bin/launchctl")
        .args(["bootout", &target])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
    if let Err(error) = fs::remove_file(&paths.launch_agent)
        && error.kind() != ErrorKind::NotFound
    {
        eprintln!("could not remove user LaunchAgent: {error}");
    }
}

#[cfg(target_os = "macos")]
async fn ensure_desktop_daemon() -> anyhow::Result<()> {
    if env::var_os("AGENTDESKTOP_SOCKET").is_some() {
        return Ok(());
    }

    let paths = user_daemon_paths()?;
    if Path::new(SYSTEM_LAUNCH_DAEMON_PATH).exists() {
        remove_user_launch_agent(&paths).await;
        return Ok(());
    }
    if client::get::<Health>(&client_socket_path(), "/v1/health")
        .await
        .is_ok()
    {
        return Ok(());
    }

    ensure_user_daemon_files(&paths)?;
    let uid = unsafe { libc::getuid() };
    let domain = format!("gui/{uid}");
    let target = format!("{domain}/{USER_LAUNCH_AGENT_LABEL}");
    let _ = tokio::process::Command::new("/bin/launchctl")
        .args(["bootout", &target])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
    run_launchctl(vec!["enable".into(), target.clone().into()]).await?;
    run_launchctl(vec![
        "bootstrap".into(),
        domain.into(),
        paths.launch_agent.clone().into_os_string(),
    ])
    .await?;
    run_launchctl(vec!["kickstart".into(), target.into()]).await?;

    for _ in 0..25 {
        if client::get::<Health>(&paths.socket, "/v1/health")
            .await
            .is_ok()
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    anyhow::bail!("user daemon did not become ready")
}

fn settings_path(app: &AppHandle) -> Result<PathBuf, String> {
    let directory = app
        .path()
        .app_config_dir()
        .map_err(|error| format!("cannot resolve settings directory: {error}"))?;
    fs::create_dir_all(&directory)
        .map_err(|error| format!("cannot create settings directory: {error}"))?;
    Ok(directory.join("settings.json"))
}

fn load_settings(app: &AppHandle) -> Result<Settings, String> {
    match fs::read_to_string(settings_path(app)?) {
        Ok(contents) => serde_json::from_str(&contents)
            .map_err(|error| format!("cannot parse settings: {error}")),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(Settings::default()),
        Err(error) => Err(format!("cannot read settings: {error}")),
    }
}

async fn daemon_config() -> Result<DaemonConfig, String> {
    client::get(&client_socket_path(), "/v1/config")
        .await
        .map_err(|error| format!("{error:#}"))
}

async fn enrollment_status() -> Result<EnrollmentStatus, String> {
    client::get(&client_socket_path(), "/v1/enrollment")
        .await
        .map_err(|error| format!("{error:#}"))
}

async fn read_connector_status() -> ConnectorSnapshot {
    let endpoint = client_socket_path();
    read_connector_status_at(&endpoint).await
}

async fn read_connector_status_at(endpoint: &std::path::Path) -> ConnectorSnapshot {
    let health = match client::get::<Health>(endpoint, "/v1/health").await {
        Ok(health) => health,
        Err(error) => {
            return ConnectorSnapshot::offline(format!(
                "The agentdesktop daemon is unavailable: {error}"
            ));
        }
    };
    let (config, effective_config, daemon) = match tokio::try_join!(
        client::get::<DaemonConfig>(endpoint, "/v1/config"),
        client::get::<DaemonConfig>(endpoint, "/v1/effective-config"),
        client::get::<DaemonInfo>(endpoint, "/v1/daemon-info"),
    ) {
        Ok(configs) => configs,
        Err(error) => {
            return ConnectorSnapshot::offline(format!("Cannot read daemon state: {error}"));
        }
    };
    let managed = config.controller.is_some();
    let enrollment = client::get::<EnrollmentStatus>(endpoint, "/v1/enrollment")
        .await
        .ok();
    let organization_access_ready =
        !managed || enrollment.is_some_and(|value| value.status == EnrollmentStatus::ENROLLED);
    let gateway = if effective_config.llm_gateway.is_some() {
        "configured"
    } else {
        "not-configured"
    };
    let state = if organization_access_ready {
        "ready"
    } else {
        "attention"
    };
    ConnectorSnapshot {
        state,
        detail: None,
        runtime: Some(ConnectorRuntime {
            mode: if managed { "managed" } else { "standalone" },
            gateway,
            platform: PlatformCapabilities {
                os: env::consts::OS,
            },
            daemon,
            controller: health.controller,
        }),
    }
}

fn managed_snapshot(configured: bool, status: Option<&EnrollmentStatus>) -> ManagedDeviceSnapshot {
    let raw = status
        .map(|value| value.status.as_str())
        .unwrap_or("unavailable");
    let (enrollment, detail) = match raw {
        EnrollmentStatus::ENROLLED => ("approved", None),
        EnrollmentStatus::AWAITING_AUTHENTICATION => ("not-enrolled", None),
        EnrollmentStatus::ENROLLING => ("issuing", None),
        EnrollmentStatus::STARTING => ("not-enrolled", None),
        EnrollmentStatus::NOT_CONFIGURED => ("not-configured", None),
        EnrollmentStatus::FAILED => ("unavailable", Some("Device enrollment failed.".to_owned())),
        _ => (
            "unavailable",
            Some("Enrollment state is unavailable.".to_owned()),
        ),
    };
    ManagedDeviceSnapshot {
        configured,
        organization_name: configured.then(|| "Managed organization".to_owned()),
        enrollment,
        detail,
        user: status.and_then(|value| value.user.clone()),
        user_code: status
            .filter(|value| value.user.is_some())
            .and_then(|value| value.user_code.clone()),
    }
}

async fn read_managed_device_status() -> Result<ManagedDeviceSnapshot, String> {
    let config = daemon_config().await?;
    let status = enrollment_status().await.ok();
    Ok(managed_snapshot(
        config.controller.is_some(),
        status.as_ref(),
    ))
}

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

struct StartupWindow(AtomicBool);

impl StartupWindow {
    fn take_open_request(&self) -> bool {
        self.0.swap(false, Ordering::Relaxed)
    }
}

#[tauri::command]
fn desktop_ready(app: AppHandle, startup: tauri::State<'_, StartupWindow>) {
    // StrictMode, reloads, and later preference changes must not reopen a hidden window.
    if startup.take_open_request() {
        show_main_window(&app);
    }
}

#[tauri::command]
fn get_bootstrap(app: AppHandle) -> Result<Bootstrap, String> {
    Ok(Bootstrap {
        settings: load_settings(&app)?,
        version: build_info(env!("AGENTDESKTOP_BUILD_VERSION")).to_owned(),
        commit: build_info(env!("AGENTDESKTOP_GIT_COMMIT")),
        commit_date: build_info(env!("AGENTDESKTOP_COMMIT_DATE")),
        platform: match env::consts::OS {
            "macos" => "macOS",
            "windows" => "Windows",
            "linux" => "Linux",
            other => other,
        },
    })
}

#[tauri::command]
fn save_settings(app: AppHandle, settings: Settings) -> Result<Settings, String> {
    let serialized = serde_json::to_string_pretty(&settings)
        .map_err(|error| format!("cannot serialize settings: {error}"))?;
    secure_fs::atomic_write(
        &settings_path(&app)?,
        format!("{serialized}\n").as_bytes(),
        0o600,
    )
    .map_err(|error| format!("cannot save settings: {error}"))?;
    app.set_theme(settings.color_mode.native_theme());
    Ok(settings)
}

#[tauri::command]
async fn get_connector_status() -> ConnectorSnapshot {
    read_connector_status().await
}

#[tauri::command]
async fn get_managed_device_status() -> Result<ManagedDeviceSnapshot, String> {
    read_managed_device_status().await
}

#[tauri::command]
async fn get_discovery() -> Result<Discovery, String> {
    client::get(&client_socket_path(), "/v1/discovery")
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn get_device_usage(range: String, utc_offset_minutes: i32) -> Result<DeviceUsage, String> {
    if !matches!(range.as_str(), "24h" | "7d" | "30d") {
        return Err(format!("unknown usage range {range}"));
    }
    client::get(
        &client_socket_path(),
        &format!("/v1/usage?range={range}&utcOffsetMinutes={utc_offset_minutes}"),
    )
    .await
    .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn logout_managed_device() -> Result<(), String> {
    client::post_json(&client_socket_path(), "/v1/logout", &())
        .await
        .map_err(|error| format!("{error:#}"))
}

/// Starts the sign-in of a user on a device enrolled with an enrollment
/// token, and opens the sign-in page unless the daemon does.
#[tauri::command]
async fn sign_in_managed_device() -> Result<ManagedDeviceSnapshot, String> {
    let endpoint = client_socket_path();
    let config = daemon_config().await?;
    let status: EnrollmentStatus = client::post(&endpoint, "/v1/login")
        .await
        .map_err(|error| format!("{error:#}"))?;
    if let Some(url) = status.authorization_url.as_deref() {
        // A user-mode daemon opens its own sign-in page for the browser flow.
        // A system-mode daemon cannot, and device authorization opens nothing.
        let daemon_opens_browser = status.user_code.is_none()
            && client::get::<DaemonInfo>(&endpoint, "/v1/daemon-info")
                .await
                .is_ok_and(|info| info.scope == DaemonScope::User);
        if !daemon_opens_browser {
            open::that(url).map_err(|error| format!("could not open sign-in URL: {error}"))?;
        }
    }
    Ok(managed_snapshot(config.controller.is_some(), Some(&status)))
}

#[tauri::command]
async fn get_program_management() -> Result<ProgramManagement, String> {
    client::get(&client_socket_path(), "/v1/programs")
        .await
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn set_program_choice(choice: ProgramChoice) -> Result<ProgramManagement, String> {
    client::post_json_decode(&client_socket_path(), "/v1/programs/choice", &choice)
        .await
        .map_err(|error| format!("{error:#}"))
}

async fn open_enrollment_url<GetStatus, StatusFuture, OpenUrl>(
    mut get_status: GetStatus,
    mut open_url: OpenUrl,
) -> Result<EnrollmentStatus, String>
where
    GetStatus: FnMut() -> StatusFuture,
    StatusFuture: Future<Output = Result<EnrollmentStatus, String>>,
    OpenUrl: FnMut(&str) -> Result<(), String>,
{
    tokio::time::timeout(ENROLLMENT_URL_WAIT_TIMEOUT, async {
        loop {
            let status = get_status().await?;
            if let Some(url) = status.authorization_url.as_deref() {
                open_url(url)?;
                return Ok(status);
            }
            if status.status != EnrollmentStatus::STARTING {
                return Ok(status);
            }
            tokio::time::sleep(ENROLLMENT_URL_POLL_INTERVAL).await;
        }
    })
    .await
    .map_err(|_| "timed out waiting for the enrollment sign-in URL".to_owned())?
}

#[tauri::command]
async fn setup_managed_device() -> Result<ManagedDeviceSnapshot, String> {
    let config = daemon_config().await?;
    let status = open_enrollment_url(enrollment_status, |url| {
        open::that(url).map_err(|error| format!("could not open enrollment URL: {error}"))
    })
    .await?;
    Ok(managed_snapshot(config.controller.is_some(), Some(&status)))
}

fn run_desktop() -> anyhow::Result<()> {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            show_main_window(app);
        }))
        .setup(|app| {
            let settings = load_settings(app.handle())?;
            app.manage(StartupWindow(AtomicBool::new(settings.open_on_startup)));
            app.handle().set_theme(settings.color_mode.native_theme());

            #[cfg(target_os = "macos")]
            app.set_activation_policy(tauri::ActivationPolicy::Accessory);

            #[cfg(target_os = "macos")]
            tauri::async_runtime::spawn(async {
                if let Err(error) = ensure_desktop_daemon().await {
                    eprintln!("could not start Agent Desktop daemon: {error:#}");
                }
            });

            let open =
                MenuItem::with_id(app, OPEN_MENU_ID, "Open agentdesktop", true, None::<&str>)?;
            let separator = PredefinedMenuItem::separator(app)?;
            let status = MenuItem::with_id(app, "status", "Checking daemon…", false, None::<&str>)?;
            let quit = MenuItem::with_id(app, QUIT_MENU_ID, "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open, &separator, &status, &quit])?;
            let tray = TrayIconBuilder::with_id("main")
                .tooltip("Agent Desktop")
                .icon(tray_icon("offline")?)
                .menu(&menu)
                .show_menu_on_left_click(true)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    OPEN_MENU_ID => show_main_window(app),
                    QUIT_MENU_ID => app.exit(0),
                    _ => {}
                });
            #[cfg(target_os = "macos")]
            let tray = tray.icon_as_template(true);
            let tray = tray.build(app)?;

            tauri::async_runtime::spawn(async move {
                let mut previous_state = "";
                loop {
                    let snapshot = read_connector_status().await;
                    let _ = status.set_text(snapshot.tray_text());
                    if snapshot.state != previous_state {
                        if let Ok(icon) = tray_icon(snapshot.state) {
                            let _ = if cfg!(target_os = "macos") {
                                tray.set_icon_templated(Some(icon))
                            } else {
                                tray.set_icon(Some(icon))
                            };
                        }
                        let _ = tray.set_tooltip(Some(match snapshot.state {
                            "ready" => "Agent Desktop — ready",
                            "attention" => "Agent Desktop — attention required",
                            _ => "Agent Desktop — daemon offline",
                        }));
                        previous_state = snapshot.state;
                    }
                    tokio::time::sleep(STATUS_POLL_INTERVAL).await;
                }
            });

            // The frontend calls desktop_ready after applying the saved appearance.
            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() == "main"
                && let tauri::WindowEvent::CloseRequested { api, .. } = event
            {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            desktop_ready,
            get_bootstrap,
            save_settings,
            get_connector_status,
            get_managed_device_status,
            get_discovery,
            get_device_usage,
            logout_managed_device,
            sign_in_managed_device,
            get_program_management,
            set_program_choice,
            setup_managed_device
        ])
        .run(tauri::generate_context!())?;
    Ok(())
}

fn run_command(command: Command, socket: Option<PathBuf>) -> anyhow::Result<()> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async move {
            match command {
                Command::Daemon(args) => {
                    let socket = socket.unwrap_or_else(|| DEFAULT_SOCKET_PATH.into());
                    daemon::run(*args, socket).await
                }
                Command::Client(command) => {
                    let socket = socket.unwrap_or_else(client_socket_path);
                    cli::run(command, socket).await
                }
            }
        })
}

#[cfg(windows)]
fn prepare_desktop_process() {
    // This is a console-subsystem executable so the CLI behaves normally on
    // Windows. Detach that console only when launching the graphical mode.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn FreeConsole() -> i32;
    }
    unsafe {
        FreeConsole();
    }
}

#[cfg(not(windows))]
fn prepare_desktop_process() {}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    match args.command {
        Some(command) => run_command(command, args.socket),
        None => {
            prepare_desktop_process();
            run_desktop()
        }
    }
}

#[cfg(all(test, unix))]
mod connector_tests {
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::UnixListener,
    };

    use super::{ConnectorSnapshot, Duration, read_connector_status_at};

    async fn snapshot_with_daemon_info(
        status: &'static str,
        body: &'static str,
    ) -> ConnectorSnapshot {
        let directory = tempfile::tempdir().unwrap();
        let endpoint = directory.path().join("daemon.sock");
        let listener = UnixListener::bind(&endpoint).unwrap();
        let server = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut request = String::new();
                if stream.read_line(&mut request).await.unwrap() == 0 {
                    continue;
                }
                let (status, body) = match request.split_whitespace().nth(1).unwrap() {
                    "/v1/health" => ("200 OK", r#"{"status":"ok"}"#),
                    "/v1/config" | "/v1/effective-config" => ("200 OK", "{}"),
                    "/v1/enrollment" => ("200 OK", r#"{"status":"notConfigured"}"#),
                    "/v1/daemon-info" => (status, body),
                    other => panic!("unexpected endpoint: {other}"),
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                // A failed required request can cancel the other in-flight reads.
                let _ = stream.get_mut().write_all(response.as_bytes()).await;
            }
        });
        let snapshot =
            tokio::time::timeout(Duration::from_secs(5), read_connector_status_at(&endpoint)).await;
        server.abort();
        let _ = server.await;
        snapshot.expect("connector status should finish")
    }

    #[tokio::test]
    async fn reads_required_daemon_information() {
        let snapshot = snapshot_with_daemon_info(
            "200 OK",
            r#"{"version":"0.1.1","scope":"user","configPath":"/tmp/config.yaml","stateDirectory":"/tmp/state","inventoryInterval":"15m","controller":null}"#,
        )
        .await;

        assert_eq!(snapshot.state, "ready");
        assert!(snapshot.detail.is_none());
        let json = serde_json::to_value(snapshot).unwrap();
        assert_eq!(json["runtime"]["daemon"]["version"], "0.1.1");
    }

    #[tokio::test]
    async fn rejects_missing_or_malformed_daemon_information() {
        for (status, body) in [("404 Not Found", ""), ("200 OK", "{}"), ("200 OK", "null")] {
            let snapshot = snapshot_with_daemon_info(status, body).await;

            assert_eq!(snapshot.state, "offline", "{status}: {body}");
            assert!(snapshot.runtime.is_none());
            assert!(
                snapshot
                    .detail
                    .as_deref()
                    .unwrap()
                    .starts_with("Cannot read daemon state:")
            );
        }
    }
}

#[cfg(test)]
mod build_info_tests {
    use super::build_info;

    #[test]
    fn embeds_well_formed_build_info() {
        let commit = build_info(env!("AGENTDESKTOP_GIT_COMMIT"));
        let date = build_info(env!("AGENTDESKTOP_COMMIT_DATE"));
        let version = build_info(env!("AGENTDESKTOP_BUILD_VERSION"));
        println!("version={version} commit={commit} commit_date={date}");

        assert!(!version.is_empty());
        assert!(!version.contains('+'));
        assert!(commit.is_empty() || commit.len() == 40);
        assert!(commit.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(date.is_empty() || (date.len() == 10 && date.as_bytes()[4] == b'-'));
    }

    #[test]
    fn treats_unknown_as_missing() {
        assert_eq!(build_info("unknown"), "");
        assert_eq!(build_info("abc1234"), "abc1234");
    }
}

#[cfg(test)]
mod settings_tests {
    use super::{AtomicBool, ColorMode, Settings, StartupWindow};

    #[test]
    fn ready_frontend_opens_startup_window_only_once() {
        let startup = StartupWindow(AtomicBool::new(true));
        assert!(startup.take_open_request());
        assert!(!startup.take_open_request());
        assert!(!startup.take_open_request());
    }

    #[test]
    fn ready_frontend_preserves_hidden_startup() {
        let startup = StartupWindow(AtomicBool::new(false));
        assert!(!startup.take_open_request());
        assert!(!startup.take_open_request());
    }

    #[test]
    fn settings_default_to_system_color_mode() {
        assert_eq!(ColorMode::default(), ColorMode::System);
        for settings in [Settings::default(), serde_json::from_str("{}").unwrap()] {
            assert!(settings.open_on_startup);
            assert_eq!(settings.color_mode, ColorMode::System);
        }
    }

    #[test]
    fn legacy_settings_preserve_disabled_open_on_startup() {
        let settings: Settings = serde_json::from_str(r#"{"openOnStartup":false}"#).unwrap();

        assert!(!settings.open_on_startup);
        assert_eq!(settings.color_mode, ColorMode::System);
    }

    #[test]
    fn unknown_color_mode_falls_back_to_system() {
        let json = r#"{"openOnStartup":false,"colorMode":"future-mode"}"#;
        let settings: Settings = serde_json::from_str(json).unwrap();

        assert!(!settings.open_on_startup);
        assert_eq!(settings.color_mode, ColorMode::System);
    }

    #[test]
    fn all_color_modes_round_trip() {
        for (color_mode, serialized_mode) in [
            (ColorMode::System, "system"),
            (ColorMode::Light, "light"),
            (ColorMode::Dark, "dark"),
        ] {
            for open_on_startup in [true, false] {
                let settings = Settings {
                    open_on_startup,
                    color_mode,
                };
                let serialized = serde_json::to_value(&settings).unwrap();
                assert_eq!(
                    serialized,
                    serde_json::json!({
                        "openOnStartup": open_on_startup,
                        "colorMode": serialized_mode,
                    })
                );

                let restored: Settings = serde_json::from_value(serialized).unwrap();
                assert_eq!(restored.open_on_startup, open_on_startup);
                assert_eq!(restored.color_mode, color_mode);
            }
        }
    }

    #[test]
    fn explicit_color_modes_map_to_native_themes() {
        assert_eq!(ColorMode::Light.native_theme(), Some(tauri::Theme::Light));
        assert_eq!(ColorMode::Dark.native_theme(), Some(tauri::Theme::Dark));
    }

    #[test]
    fn system_color_mode_clears_the_native_theme_override() {
        assert_eq!(ColorMode::System.native_theme(), None);
    }
}

#[cfg(test)]
mod enrollment_tests {
    use std::{collections::VecDeque, future::ready};

    use agentdesktop_core::model::EnrollmentStatus;

    use super::open_enrollment_url;

    #[tokio::test]
    async fn waits_for_authorization_url_before_opening_browser() {
        let mut statuses = VecDeque::from([
            EnrollmentStatus {
                status: "starting".to_owned(),
                authorization_url: None,
                user_code: None,
                user: None,
            },
            EnrollmentStatus {
                status: "awaitingAuthentication".to_owned(),
                authorization_url: Some("https://login.example/authorize".to_owned()),
                user_code: None,
                user: None,
            },
        ]);
        let mut opened = Vec::new();

        let status = open_enrollment_url(
            || ready(Ok(statuses.pop_front().expect("next enrollment status"))),
            |url| {
                opened.push(url.to_owned());
                Ok(())
            },
        )
        .await
        .unwrap();

        assert_eq!(status.status, "awaitingAuthentication");
        assert_eq!(opened, ["https://login.example/authorize"]);
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use std::path::Path;

    use super::{USER_LAUNCH_AGENT_LABEL, UserDaemonPaths, user_launch_agent};

    #[test]
    fn user_launch_agent_runs_the_bundled_daemon_in_user_mode() {
        let paths = UserDaemonPaths {
            config: "/Users/test/.config/agentdesktop/config.yaml".into(),
            socket: "/Users/test/.local/state/agentdesktop/agentdesktop.sock".into(),
            launch_agent: "/Users/test/Library/LaunchAgents/dev.agentdesktop.daemon.user.plist"
                .into(),
            log: "/Users/test/Library/Logs/Agentdesktop/daemon.log".into(),
        };
        let launch_agent = user_launch_agent(
            &paths,
            Path::new("/Applications/agentdesktop.app/Contents/MacOS/agentdesktop"),
        )
        .unwrap();

        assert_eq!(launch_agent.label, USER_LAUNCH_AGENT_LABEL);
        assert!(launch_agent.run_at_load);
        assert!(launch_agent.keep_alive);
        assert_eq!(
            launch_agent.program_arguments,
            [
                "/Applications/agentdesktop.app/Contents/MacOS/agentdesktop",
                "daemon",
                "--user",
                "--config",
                "/Users/test/.config/agentdesktop/config.yaml",
            ]
        );
    }
}
