use std::path::Path;

use anyhow::{Context, bail};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full};
use hyper::{Request, client::conn::http1};
use hyper_util::rt::TokioIo;
use serde::Serialize;
use serde::de::DeserializeOwned;
#[cfg(unix)]
use tokio::net::UnixStream;
#[cfg(windows)]
use tokio::net::windows::named_pipe::NamedPipeClient;

#[cfg(unix)]
type LocalStream = UnixStream;
#[cfg(windows)]
type LocalStream = NamedPipeClient;

fn connect_error(endpoint: &Path) -> String {
    format!(
        "connect to {}\nCheck that the Agentdesktop daemon is running.",
        endpoint.display()
    )
}

#[cfg(unix)]
async fn connect(endpoint: &Path) -> anyhow::Result<LocalStream> {
    let stream = UnixStream::connect(endpoint)
        .await
        .with_context(|| connect_error(endpoint))?;
    let server = stream
        .peer_cred()
        .with_context(|| format!("identify the server of {}", endpoint.display()))?
        .uid();
    // SAFETY: geteuid has no preconditions.
    if !trusted_server(server, unsafe { libc::geteuid() }) {
        bail!(
            "refusing {}: it is served by user {server}, not by root or this account; another program may be posing as the daemon",
            endpoint.display()
        );
    }
    Ok(stream)
}

/// Whether a socket served by `server_uid` is the daemon's: a system daemon
/// runs as root, a user-mode daemon as the account using it. Any other
/// account could otherwise collect what clients send.
#[cfg(unix)]
fn trusted_server(server_uid: u32, own_uid: u32) -> bool {
    server_uid == 0 || server_uid == own_uid
}

#[cfg(windows)]
async fn connect(endpoint: &Path) -> anyhow::Result<LocalStream> {
    // CreateFile returns ERROR_PIPE_BUSY when all server instances are in use.
    // A fresh instance should become available as soon as the daemon accepts
    // one of them, so follow the retry pattern recommended by Tokio.
    const ERROR_PIPE_BUSY: i32 = 231;
    loop {
        match open_pipe(endpoint) {
            Ok(client) => {
                verify_pipe_server(&client, endpoint)?;
                return Ok(client);
            }
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            Err(error) => {
                return Err(error).with_context(|| connect_error(endpoint));
            }
        }
    }
}

/// Opens the pipe for reading and writing data only: `GENERIC_WRITE` would
/// also ask for `FILE_CREATE_PIPE_INSTANCE`, which the daemon grants no
/// client.
#[cfg(windows)]
fn open_pipe(endpoint: &Path) -> std::io::Result<NamedPipeClient> {
    use std::os::windows::{fs::OpenOptionsExt, io::IntoRawHandle};

    // FILE_GENERIC_READ | FILE_WRITE_DATA.
    const ACCESS: u32 = 0x0012_008b;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    // Lets the daemon identify the client, but not act as it.
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

    let pipe = std::fs::OpenOptions::new()
        .access_mode(ACCESS)
        .custom_flags(FILE_FLAG_OVERLAPPED)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(endpoint)?;
    // SAFETY: pipe is an open, overlapped named pipe handle whose ownership
    // passes to the client.
    unsafe { NamedPipeClient::from_raw_handle(pipe.into_raw_handle()) }
}

/// Refuses a pipe that the daemon did not create: one owned by neither
/// SYSTEM (the Windows service) nor this account (a user-mode daemon).
/// Another account could otherwise serve the pipe and collect what clients
/// send.
#[cfg(windows)]
fn verify_pipe_server(pipe: &NamedPipeClient, endpoint: &Path) -> anyhow::Result<()> {
    use std::os::windows::io::AsRawHandle;

    use agentdesktop_core::windows::{SYSTEM_SID, current_user_sid, sid_string};
    use windows_sys::Win32::{
        Foundation::{ERROR_SUCCESS, LocalFree},
        Security::{
            Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
            OWNER_SECURITY_INFORMATION,
        },
    };

    let mut owner = std::ptr::null_mut();
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: pipe is an open handle with READ_CONTROL; on success owner
    // points into descriptor, which is LocalAlloc memory released below.
    let status = unsafe {
        GetSecurityInfo(
            pipe.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(std::io::Error::from_raw_os_error(status as i32))
            .with_context(|| format!("read the owner of {}", endpoint.display()));
    }
    // SAFETY: owner points into descriptor, released right after.
    let owner = unsafe { sid_string(owner) };
    // SAFETY: descriptor was allocated by GetSecurityInfo.
    unsafe { LocalFree(descriptor) };
    let owner = owner.with_context(|| format!("read the owner of {}", endpoint.display()))?;
    if owner == SYSTEM_SID || owner == current_user_sid().context("read this account")? {
        return Ok(());
    }
    bail!(
        "refusing {}: it is owned by {owner}, not by the Agentdesktop service or this account; another program may be posing as the daemon",
        endpoint.display()
    )
}

pub async fn get<T>(endpoint: &Path, path: &str) -> anyhow::Result<T>
where
    T: DeserializeOwned,
{
    request(endpoint, "GET", path).await
}

/// Sends a POST without a request body and decodes the JSON response.
pub async fn post<T>(endpoint: &Path, path: &str) -> anyhow::Result<T>
where
    T: DeserializeOwned,
{
    request(endpoint, "POST", path).await
}

async fn request<T>(endpoint: &Path, method: &str, path: &str) -> anyhow::Result<T>
where
    T: DeserializeOwned,
{
    let stream = connect(endpoint).await?;
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
        .await
        .context("start HTTP connection")?;

    tokio::spawn(async move {
        if let Err(error) = connection.await {
            tracing::debug!(%error, "local HTTP connection failed");
        }
    });

    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "localhost")
        .body(Empty::<Bytes>::new())?;
    let response = sender.send_request(request).await.context("send request")?;
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .context("read response")?
        .to_bytes();

    check_status(status, &body)?;

    serde_json::from_slice(&body).context("decode daemon response")
}

/// Fails on an unsuccessful response. A refusal (403) is the daemon's
/// message alone, which tells the user why.
fn check_status(status: hyper::StatusCode, body: &[u8]) -> anyhow::Result<()> {
    let message = String::from_utf8_lossy(body);
    if status == hyper::StatusCode::FORBIDDEN && !message.is_empty() {
        bail!("{message}");
    }
    if !status.is_success() {
        bail!("daemon returned {status}: {message}");
    }
    Ok(())
}

pub async fn post_json<T>(endpoint: &Path, path: &str, value: &T) -> anyhow::Result<()>
where
    T: Serialize,
{
    send_json(endpoint, path, value).await.map(drop)
}

/// Sends a POST with a JSON request body and decodes the JSON response.
pub async fn post_json_decode<T, R>(endpoint: &Path, path: &str, value: &T) -> anyhow::Result<R>
where
    T: Serialize,
    R: DeserializeOwned,
{
    let body = send_json(endpoint, path, value).await?;
    serde_json::from_slice(&body).context("decode daemon response")
}

async fn send_json<T>(endpoint: &Path, path: &str, value: &T) -> anyhow::Result<Bytes>
where
    T: Serialize,
{
    let stream = connect(endpoint).await?;
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
        .await
        .context("start HTTP connection")?;

    tokio::spawn(async move {
        if let Err(error) = connection.await {
            tracing::debug!(%error, "local HTTP connection failed");
        }
    });

    let body = serde_json::to_vec(value).context("encode request body")?;
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header("host", "localhost")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))?;
    let response = sender.send_request(request).await.context("send request")?;
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .context("read response")?
        .to_bytes();
    check_status(status, &body)?;
    Ok(body)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::connect_error;

    #[cfg(unix)]
    #[test]
    fn only_a_daemon_of_root_or_this_account_is_trusted() {
        use super::trusted_server;

        assert!(trusted_server(0, 1000));
        assert!(trusted_server(1000, 1000));
        assert!(!trusted_server(1001, 1000));
        assert!(trusted_server(0, 0));
        assert!(!trusted_server(1000, 0), "root trusts only root's daemon");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_socket_served_by_this_account_is_accepted() {
        let directory = std::env::temp_dir().join(format!(
            "agentdesktop-client-{}-{}",
            std::process::id(),
            std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let socket = directory.join("s");
        let _listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let result = super::connect(&socket).await;
        std::fs::remove_dir_all(&directory).unwrap();
        result.unwrap();
    }

    #[test]
    fn a_refusal_is_the_daemons_message() {
        use hyper::StatusCode;

        let error = super::check_status(StatusCode::FORBIDDEN, b"signed in elsewhere").unwrap_err();
        assert_eq!(error.to_string(), "signed in elsewhere");
        let error = super::check_status(StatusCode::BAD_GATEWAY, b"down").unwrap_err();
        assert_eq!(error.to_string(), "daemon returned 502 Bad Gateway: down");
        super::check_status(StatusCode::OK, b"").unwrap();
    }

    #[test]
    fn connection_error_suggests_checking_the_daemon() {
        let endpoint = Path::new("/tmp/agentdesktop.sock");

        assert_eq!(
            connect_error(endpoint),
            "connect to /tmp/agentdesktop.sock\nCheck that the Agentdesktop daemon is running."
        );
    }
}
