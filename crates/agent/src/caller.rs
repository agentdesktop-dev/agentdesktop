//! Who is at the other end of a local API connection.

/// The local account a local API request comes from, read from the operating
/// system when the connection is accepted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Caller {
    /// A Unix user ID, or a Windows SID such as `S-1-5-21-...`.
    pub account: String,
    /// Whether the caller administers this machine: Unix root, or on Windows
    /// SYSTEM or an elevated member of Administrators.
    pub admin: bool,
}

impl Caller {
    /// The caller on a Unix socket whose peer runs as `uid`. Only root is an
    /// administrator: membership in an admin group (`sudo`, `admin`) without
    /// elevating is not.
    #[cfg(unix)]
    pub fn from_uid(uid: u32) -> Self {
        Self {
            account: uid.to_string(),
            admin: uid == 0,
        }
    }

    /// The account at the client end of a connected named pipe. Blocks and
    /// briefly impersonates the client on the calling thread: call it on a
    /// blocking thread, never on an async runtime worker.
    #[cfg(windows)]
    pub fn of_pipe_client(
        pipe: &tokio::net::windows::named_pipe::NamedPipeServer,
    ) -> anyhow::Result<Self> {
        use std::os::windows::io::AsRawHandle;

        let (account, admin) = crate::windows_security::pipe_client(pipe.as_raw_handle())?;
        Ok(Self { account, admin })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::Caller;

    #[test]
    fn only_root_is_an_administrator() {
        assert_eq!(
            Caller::from_uid(0),
            Caller {
                account: "0".to_owned(),
                admin: true
            }
        );
        assert!(!Caller::from_uid(501).admin);
        assert_eq!(Caller::from_uid(1000).account, "1000");
    }
}
