//! The box-side helper of a contained launch in a WSL distro: the pure parts
//! (the grant line from the Windows client and the Windows-drive checks).

use std::path::{Path, PathBuf};

use agentdesktop_core::model::WslLaunchGrant;

/// Reads the one line the Windows client prints: a grant, or
/// `{"error":{"status":..,"message":..}}` (answered as that message).
#[allow(dead_code)]
pub(crate) fn parse_grant_line(_line: &str) -> Result<WslLaunchGrant, String> {
    todo!("grant line, error object or garbage")
}

/// Whether `path` lies on a Windows drive mount: the longest mount point in
/// `mountinfo` (the text of `/proc/self/mountinfo`) that is a prefix of
/// `path`, by path components, has filesystem type `9p` or `drvfs`.
#[allow(dead_code)]
pub(crate) fn on_windows_drive(_mountinfo: &str, _path: &Path) -> bool {
    todo!("longest mount point decides")
}

/// `dirs` without the entries that lie on a Windows drive mount, in order.
#[allow(dead_code)]
pub(crate) fn drop_windows_path_dirs(_mountinfo: &str, _dirs: Vec<PathBuf>) -> Vec<PathBuf> {
    todo!("filter with on_windows_drive")
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{drop_windows_path_dirs, on_windows_drive, parse_grant_line};
    use agentdesktop_core::{config::ContainmentEgress, model::WslLaunchGrant};

    const MOUNTINFO: &str = "\
22 1 8:16 / / rw,relatime - ext4 /dev/sdb rw,discard,errors=remount-ro
23 22 0:5 / /dev rw,nosuid,relatime - devtmpfs none rw
31 22 0:30 / /mnt/wsl rw,relatime shared:2 - tmpfs tmpfs rw
40 22 0:38 C:\\ /mnt/c rw,noatime - 9p C:\\ rw,dirsync,aname=drvfs;path=C:\\;uid=1000;gid=1000
41 22 0:39 D:\\ /mnt/d rw,noatime - drvfs D:\\ rw,uid=1000
";

    const NESTED_MOUNTINFO: &str = "\
22 1 8:16 / / rw,relatime - ext4 /dev/sdb rw
40 22 0:38 C:\\ /mnt/c rw,noatime - 9p C:\\ rw,dirsync
50 40 8:32 / /mnt/c/linux rw,relatime - ext4 /dev/sdc rw
";

    fn grant_json() -> serde_json::Value {
        serde_json::json!({
            "launchId": "0123456789abcdef",
            "sessionId": "fedcba9876543210",
            "pairing": "pairing-secret",
            "relay": "127.0.0.1:45123",
            "egress": "deny",
            "gitAllow": ["https://git.example.com/team/"],
            "model": "claude-sonnet",
            "linuxExecutable": "/opt/anthropic/claude",
            "executor": "/opt/mxc/lxc-exec",
            "program": "claude-code",
        })
    }

    #[test]
    fn a_grant_line_parses_to_the_grant() {
        let line = serde_json::to_string(&grant_json()).unwrap();
        let grant: WslLaunchGrant = parse_grant_line(&line).unwrap();
        assert_eq!(grant.launch_id, "0123456789abcdef");
        assert_eq!(grant.session_id, "fedcba9876543210");
        assert_eq!(grant.pairing, "pairing-secret");
        assert_eq!(grant.relay, "127.0.0.1:45123");
        assert_eq!(grant.egress, ContainmentEgress::Deny);
        assert_eq!(grant.git_allow, vec!["https://git.example.com/team/"]);
        assert_eq!(grant.model.as_deref(), Some("claude-sonnet"));
        assert_eq!(
            grant.linux_executable.as_deref(),
            Some("/opt/anthropic/claude")
        );
        assert_eq!(grant.executor, "/opt/mxc/lxc-exec");
        assert_eq!(grant.program, "claude-code");
    }

    #[test]
    fn a_grant_line_may_end_with_a_newline() {
        let line = format!("{}\n", serde_json::to_string(&grant_json()).unwrap());
        assert!(parse_grant_line(&line).is_ok());
    }

    #[test]
    fn an_error_object_is_answered_as_its_message() {
        let line = r#"{"error":{"status":409,"message":"egress: allow is not available for WSL launches"}}"#;
        assert_eq!(
            parse_grant_line(line).unwrap_err(),
            "egress: allow is not available for WSL launches"
        );
    }

    #[test]
    fn garbage_is_an_error_that_does_not_echo_a_grant() {
        for line in [
            "",
            "not json",
            "{",
            "[]",
            "null",
            r#"{"foo":1}"#,
            r#"{"error":5}"#,
        ] {
            let error = parse_grant_line(line).unwrap_err();
            assert!(!error.is_empty(), "{line:?}");
        }
    }

    #[test]
    fn a_path_on_a_9p_or_drvfs_mount_is_on_a_windows_drive() {
        for path in ["/mnt/c", "/mnt/c/Users/dev/app", "/mnt/d", "/mnt/d/src"] {
            assert!(on_windows_drive(MOUNTINFO, Path::new(path)), "{path}");
        }
    }

    #[test]
    fn a_path_elsewhere_is_not_on_a_windows_drive() {
        for path in [
            "/",
            "/home/dev/app",
            "/mnt/wsl",
            "/mnt/wsl/instances/x",
            "/mnt",
            "/mnt/cc/app",
            "/mnt/c2",
            "/usr/bin",
        ] {
            assert!(!on_windows_drive(MOUNTINFO, Path::new(path)), "{path}");
        }
    }

    #[test]
    fn the_longest_mount_point_decides() {
        assert!(on_windows_drive(
            NESTED_MOUNTINFO,
            Path::new("/mnt/c/Users/dev")
        ));
        assert!(!on_windows_drive(
            NESTED_MOUNTINFO,
            Path::new("/mnt/c/linux/work")
        ));
        assert!(!on_windows_drive(
            NESTED_MOUNTINFO,
            Path::new("/mnt/c/linux")
        ));
    }

    #[test]
    fn no_mountinfo_means_no_windows_drive() {
        assert!(!on_windows_drive("", Path::new("/mnt/c/app")));
    }

    #[test]
    fn path_directories_on_windows_drives_are_dropped_in_order() {
        let dirs: Vec<PathBuf> = [
            "/usr/local/bin",
            "/mnt/c/Windows/System32",
            "/home/dev/bin",
            "/mnt/d/tools",
            "/mnt/wsl/bin",
            "/usr/bin",
        ]
        .iter()
        .map(PathBuf::from)
        .collect();
        assert_eq!(
            drop_windows_path_dirs(MOUNTINFO, dirs),
            vec![
                PathBuf::from("/usr/local/bin"),
                PathBuf::from("/home/dev/bin"),
                PathBuf::from("/mnt/wsl/bin"),
                PathBuf::from("/usr/bin"),
            ]
        );
    }

    #[test]
    fn dropping_from_no_directories_gives_none() {
        assert!(drop_windows_path_dirs(MOUNTINFO, Vec::new()).is_empty());
    }
}
