use std::{fs, io::Write, path::Path};

use anyhow::{Context, bail};

/// Creates a daemon state directory and restricts it to its owner.
///
/// On Windows an existing directory owned by anyone but SYSTEM,
/// Administrators, or the account this process runs as is refused: its owner
/// could have planted files in it or could change its ACL back.
pub fn ensure_private_dir(path: &Path) -> anyhow::Result<()> {
    #[cfg(not(windows))]
    fs::create_dir_all(path)
        .with_context(|| format!("create private directory {}", path.display()))?;
    #[cfg(windows)]
    let user =
        agentdesktop_core::windows::current_user_sid().context("read the process token user")?;
    #[cfg(windows)]
    let sddl = private_directory_sddl(&user);
    #[cfg(windows)]
    create_windows_directory(path, &sddl)?;
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspect private directory {}", path.display()))?;
    if !metadata.file_type().is_dir() {
        bail!(
            "private directory path is not a directory: {}",
            path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("restrict private directory {}", path.display()))?;
    }
    #[cfg(windows)]
    {
        ensure_not_reparse_point(path, &metadata)?;
        let security = crate::windows_security::object_security(path)?;
        if !trusted_owner(&security.owner, &user) {
            bail!(
                "refusing private directory {}: it is owned by {}, not by this account or an administrator",
                path.display(),
                security.owner
            );
        }
        restrict_windows_directory(path, &sddl)?;
        verify_system_trusted(path, TrustedUse::Deployed)?;
    }
    Ok(())
}

/// SIDs of the principals a SYSTEM process trusts with what it reads and
/// writes: SYSTEM, Administrators, and TrustedInstaller.
#[cfg(any(windows, test))]
const TRUSTED_SIDS: [&str; 3] = [
    "S-1-5-18",
    "S-1-5-32-544",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
];

/// CREATOR OWNER, CREATOR GROUP, and OWNER RIGHTS: placeholders that grant
/// nobody but the (already checked) owner anything on the object itself.
#[cfg(any(windows, test))]
const PLACEHOLDER_SIDS: [&str; 3] = ["S-1-3-0", "S-1-3-1", "S-1-3-4"];

#[cfg(any(windows, test))]
const INHERIT_ONLY_ACE: u8 = 0x08;

/// Rights that let a principal replace, rename, or re-ACL an object or the
/// entries of a directory.
#[cfg(any(windows, test))]
const REPLACE_RIGHTS: u32 = 0x40 // FILE_DELETE_CHILD
    | 0x1_0000 // DELETE
    | 0x4_0000 // WRITE_DAC
    | 0x8_0000 // WRITE_OWNER
    | 0x1000_0000; // GENERIC_ALL

/// [`REPLACE_RIGHTS`] plus the rights to change a file's contents.
#[cfg(any(windows, test))]
const MODIFY_RIGHTS: u32 = REPLACE_RIGHTS
    | 0x2 // FILE_WRITE_DATA
    | 0x4 // FILE_APPEND_DATA
    | 0x4000_0000; // GENERIC_WRITE

/// One access-allowed ACE of a DACL, with its SID in string form.
#[cfg(any(windows, test))]
pub(crate) struct AllowedAce {
    pub sid: String,
    pub mask: u32,
    pub flags: u8,
}

/// The owner and DACL of a file or directory.
#[cfg(any(windows, test))]
pub(crate) struct ObjectSecurity {
    pub owner: String,
    /// `None` is a NULL DACL, which grants everyone full access.
    pub allowed: Option<Vec<AllowedAce>>,
}

#[cfg(any(windows, test))]
fn trusted_owner(owner: &str, user: &str) -> bool {
    owner == user || TRUSTED_SIDS.contains(&owner)
}

/// What a file SYSTEM relies on is for, which decides the advice in the
/// error when it is not protected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustedUse {
    /// Put in place by an administrator, the installer, or a device
    /// management system, or created by the daemon for itself: its
    /// configuration and state.
    Deployed,
    /// A machine-wide file the reconciler writes for other programs, such as
    /// `%ProgramData%\Cursor\hooks.json`.
    MachinePolicy,
}

/// Why an object is not protected from non-administrators.
#[cfg(any(windows, test))]
#[derive(Debug)]
enum Untrusted {
    /// Owned by an account that is not trusted.
    Owner(String),
    /// An account that is not trusted may modify it.
    Writer(String),
    /// A NULL DACL: everyone may do anything.
    NoAccessControlList,
}

/// Why `security` lets someone other than SYSTEM, Administrators, or
/// TrustedInstaller own the object or use any of `rights` on it, if it does.
///
/// Only those exact SIDs are trusted. An individual administrator's account
/// is not: deciding whether an account belongs to Administrators, possibly
/// through domain groups, needs lookups that can be slow or fail, and an
/// elevated administrator's files are owned by Administrators anyway.
#[cfg(any(windows, test))]
fn untrusted_access(security: &ObjectSecurity, rights: u32) -> Option<Untrusted> {
    if !TRUSTED_SIDS.contains(&security.owner.as_str()) {
        return Some(Untrusted::Owner(security.owner.clone()));
    }
    let Some(allowed) = &security.allowed else {
        return Some(Untrusted::NoAccessControlList);
    };
    allowed
        .iter()
        .filter(|ace| ace.flags & INHERIT_ONLY_ACE == 0)
        .filter(|ace| ace.mask & rights != 0)
        .filter(|ace| !PLACEHOLDER_SIDS.contains(&ace.sid.as_str()))
        .find(|ace| !TRUSTED_SIDS.contains(&ace.sid.as_str()))
        .map(|ace| Untrusted::Writer(ace.sid.clone()))
}

/// The error for `path`, refused because `object` (the path itself or an
/// ancestor) is not protected, with what to do about it. `name` turns a SID
/// into a readable account name, if it can.
#[cfg(any(windows, test))]
fn untrusted_message(
    path: &Path,
    object: &Path,
    reason: &Untrusted,
    usage: TrustedUse,
    name: &dyn Fn(&str) -> Option<String>,
) -> String {
    let account = |sid: &str| match name(sid) {
        Some(name) => format!("{name} ({sid})"),
        None => sid.to_owned(),
    };
    let object = object.display();
    const NOT_TRUSTED: &str = "which is not SYSTEM, Administrators, or TrustedInstaller";
    let set_owner = format!("icacls \"{object}\" /setowner *S-1-5-32-544");
    let remove_grant = |sid: &str| {
        format!(
            "icacls \"{object}\" /remove:g *{sid} (if the access is inherited, remove it where it is granted)"
        )
    };
    let (problem, fix) = match reason {
        Untrusted::Owner(sid) => (
            format!("{object} is owned by {}, {NOT_TRUSTED}", account(sid)),
            format!("make Administrators its owner: {set_owner}"),
        ),
        Untrusted::Writer(sid) => (
            format!("{} may modify {object}, {NOT_TRUSTED}", account(sid)),
            format!("remove that access: {}", remove_grant(sid)),
        ),
        Untrusted::NoAccessControlList => (
            format!("{object} has no access control list, so anyone may modify it"),
            "give it one that lets only SYSTEM and Administrators modify it".to_owned(),
        ),
    };
    let path = path.display();
    match usage {
        TrustedUse::Deployed => format!(
            "{path} is not protected from non-administrators: {problem}. If an administrator put it there, {fix}"
        ),
        TrustedUse::MachinePolicy => format!(
            "refusing to change {path}: {problem}. A standard user who controls this location can redirect the service's writes and removals to other files, so this may be an attack rather than a mistake. \
             If nobody expected {object}, delete it and the daemon recreates it protected; otherwise {fix}"
        ),
    }
}

/// When this process runs as SYSTEM on Windows, refuses `path` unless it (if
/// it exists) and every existing ancestor is owned by SYSTEM, Administrators,
/// or TrustedInstaller, is not a reparse point, and lets nobody else modify,
/// replace, or re-ACL it. Elsewhere this does nothing.
///
/// A standard user can create folders under `%ProgramData%` and owns them, so
/// anything SYSTEM reads from or writes to there must be checked before it is
/// trusted.
pub fn verify_system_trusted(path: &Path, usage: TrustedUse) -> anyhow::Result<()> {
    verify_system_path(path, usage, true)
}

/// Like [`verify_system_trusted`], but checks only that neither `path` nor an
/// ancestor is a symbolic link or junction, not who owns or may modify them.
/// For the configuration file when an administrator turned its owner check
/// off (see [`untrusted_config_owner_allowed`]).
pub fn verify_system_no_links(path: &Path, usage: TrustedUse) -> anyhow::Result<()> {
    verify_system_path(path, usage, false)
}

/// Whether an administrator turned off the owner and writer check on the
/// SYSTEM service's configuration file, with the DWORD
/// `HKLM\SOFTWARE\AgentDesktop\AllowUntrustedConfigOwner` = 1. Always
/// `Ok(false)` unless this process runs as SYSTEM on Windows. An error means
/// the value could not be read, and callers keep the check on.
///
/// Only the registry, which standard users cannot write there, turns it off:
/// the configuration file cannot vouch for itself.
pub fn untrusted_config_owner_allowed() -> std::io::Result<bool> {
    #[cfg(windows)]
    if running_as_system() {
        return crate::windows_security::untrusted_config_owner_allowed();
    }
    Ok(false)
}

fn verify_system_path(_path: &Path, _usage: TrustedUse, _check_access: bool) -> anyhow::Result<()> {
    #[cfg(windows)]
    if running_as_system() {
        return check_trusted_path(_path, _usage, _check_access);
    }
    Ok(())
}

/// The check behind [`verify_system_trusted`] and [`verify_system_no_links`],
/// whoever runs it.
#[cfg(windows)]
fn check_trusted_path(path: &Path, usage: TrustedUse, check_access: bool) -> anyhow::Result<()> {
    let path = std::path::absolute(path).with_context(|| format!("resolve {}", path.display()))?;
    for (index, candidate) in path.ancestors().enumerate() {
        let metadata = match fs::symlink_metadata(candidate) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("inspect {}", candidate.display()));
            }
        };
        if let Err(error) = ensure_not_reparse_point(candidate, &metadata) {
            return Err(match usage {
                TrustedUse::Deployed => error,
                TrustedUse::MachinePolicy => error.context(format!(
                    "refusing to change {}: a link there could redirect the daemon's writes; if nobody expected it, delete it",
                    path.display()
                )),
            });
        }
        if !check_access {
            continue;
        }
        let rights = if index == 0 && !metadata.is_dir() {
            MODIFY_RIGHTS
        } else {
            REPLACE_RIGHTS
        };
        let security = crate::windows_security::object_security(candidate)?;
        if let Some(reason) = untrusted_access(&security, rights) {
            bail!(
                "{}",
                untrusted_message(
                    &path,
                    candidate,
                    &reason,
                    usage,
                    &crate::windows_security::account_name
                )
            );
        }
    }
    Ok(())
}

/// Creates `dir` and its missing ancestors to hold a file this process
/// writes for other programs to read.
///
/// When this process runs as SYSTEM on Windows, every directory it creates
/// gets a protected ACL (SYSTEM and Administrators full control, Users read
/// and execute) from the moment it exists instead of inheriting the
/// `%ProgramData%` default, under which any user may add files to it.
pub fn create_shared_dir_all(dir: &Path) -> anyhow::Result<()> {
    #[cfg(windows)]
    if running_as_system() {
        return create_protected_dir_all(dir);
    }
    fs::create_dir_all(dir).with_context(|| format!("create directory {}", dir.display()))
}

/// SYSTEM and Administrators full control, Users read and execute.
#[cfg(windows)]
const SHARED_DIRECTORY_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

/// Creates `dir` and its missing ancestors, each with
/// [`SHARED_DIRECTORY_SDDL`] from the moment it exists.
#[cfg(windows)]
fn create_protected_dir_all(dir: &Path) -> anyhow::Result<()> {
    let missing = dir
        .ancestors()
        .take_while(|ancestor| {
            !ancestor.as_os_str().is_empty() && fs::symlink_metadata(ancestor).is_err()
        })
        .collect::<Vec<_>>();
    for ancestor in missing.into_iter().rev() {
        create_windows_directory(ancestor, SHARED_DIRECTORY_SDDL)?;
    }
    Ok(())
}

/// Whether this process runs as LocalSystem.
#[cfg(windows)]
pub(crate) fn running_as_system() -> bool {
    static SYSTEM: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SYSTEM.get_or_init(|| {
        agentdesktop_core::windows::current_user_sid().is_ok_and(|sid| sid == TRUSTED_SIDS[0])
    })
}

#[cfg(windows)]
fn ensure_not_reparse_point(path: &Path, metadata: &fs::Metadata) -> anyhow::Result<()> {
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        bail!(
            "refusing {}: it is a symbolic link or junction",
            path.display()
        );
    }
    Ok(())
}

/// Full access for SYSTEM, Administrators, and `user`, inherited by
/// everything created inside. Naming the account rather than granting OWNER
/// keeps the ACL meaningful whoever owns the directory.
#[cfg(windows)]
fn private_directory_sddl(user: &str) -> String {
    format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user})")
}

/// Creates `path` (and missing ancestors) with `sddl` applied to `path` from
/// the moment it exists. An existing directory is left alone.
#[cfg(windows)]
fn create_windows_directory(path: &Path, sddl: &str) -> anyhow::Result<()> {
    use std::{ffi::OsStr, os::windows::ffi::OsStrExt};

    use windows_sys::Win32::{
        Foundation::ERROR_ALREADY_EXISTS, Security::SECURITY_ATTRIBUTES,
        Storage::FileSystem::CreateDirectoryW,
    };

    use crate::windows_security::SecurityDescriptor;

    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("create directory {}", parent.display()))?;
    }
    let descriptor = SecurityDescriptor::from_sddl(sddl)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.as_ptr(),
        bInheritHandle: 0,
    };
    let wide = OsStr::new(path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    // SAFETY: wide is null-terminated; attributes and its descriptor outlive
    // the call.
    if unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) } == 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
            return Err(error).with_context(|| format!("create directory {}", path.display()));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn restrict_windows_directory(path: &Path, sddl: &str) -> anyhow::Result<()> {
    use std::{ffi::OsStr, os::windows::ffi::OsStrExt};

    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, SetFileSecurityW,
    };

    use crate::windows_security::SecurityDescriptor;

    let descriptor = SecurityDescriptor::from_sddl(sddl)?;
    let path = OsStr::new(path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    // SAFETY: path is null-terminated and descriptor remains valid for the
    // duration of SetFileSecurityW.
    let secured = unsafe {
        SetFileSecurityW(
            path.as_ptr(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            descriptor.as_ptr(),
        )
    };
    if secured == 0 {
        return Err(std::io::Error::last_os_error()).context("restrict private Windows directory");
    }
    Ok(())
}

/// Atomically replaces a file using a uniquely-created sibling temporary file.
pub fn atomic_write(path: &Path, contents: &[u8], _mode: u32) -> anyhow::Result<()> {
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("managed path has no UTF-8 file name")?;

    for _ in 0..16 {
        let temporary = directory.join(format!(
            ".{file_name}.agentdesktop.{:016x}.tmp",
            rand::random::<u64>()
        ));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(_mode);
        }
        let mut file = match options.open(&temporary) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("create temporary file {}", temporary.display()));
            }
        };

        let result = (|| {
            file.write_all(contents)
                .with_context(|| format!("write temporary file {}", temporary.display()))?;
            file.sync_all()
                .with_context(|| format!("sync temporary file {}", temporary.display()))?;
            drop(file);
            fs::rename(&temporary, path)
                .with_context(|| format!("install managed file at {}", path.display()))
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        return result;
    }

    bail!(
        "could not allocate a unique temporary file for {}",
        path.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const USERS: &str = "S-1-5-32-545";
    const SYSTEM: &str = "S-1-5-18";

    fn security(owner: &str, aces: &[(&str, u32, u8)]) -> ObjectSecurity {
        ObjectSecurity {
            owner: owner.to_owned(),
            allowed: Some(
                aces.iter()
                    .map(|&(sid, mask, flags)| AllowedAce {
                        sid: sid.to_owned(),
                        mask,
                        flags,
                    })
                    .collect(),
            ),
        }
    }

    const NAMED_ADMIN: &str = "S-1-5-21-1-2-3-500";
    const STANDARD_USER: &str = "S-1-5-21-1-2-3-1001";

    fn check(security: &ObjectSecurity, rights: u32) -> Option<Untrusted> {
        untrusted_access(security, rights)
    }

    #[test]
    fn untrusted_owner_is_refused() {
        let attacker = security(STANDARD_USER, &[(SYSTEM, 0x1f01ff, 0)]);
        assert!(matches!(
            check(&attacker, REPLACE_RIGHTS),
            Some(Untrusted::Owner(sid)) if sid == STANDARD_USER
        ));
    }

    #[test]
    fn only_system_administrators_and_trusted_installer_are_trusted() {
        for owner in TRUSTED_SIDS {
            let owned = security(owner, &[(SYSTEM, 0x1f01ff, 0), (owner, 0x1f01ff, 0)]);
            assert!(check(&owned, MODIFY_RIGHTS).is_none(), "{owner}");
        }
        // An individual administrator's account is not looked up.
        let by_named_admin = security(NAMED_ADMIN, &[(SYSTEM, 0x1f01ff, 0)]);
        assert!(matches!(
            check(&by_named_admin, REPLACE_RIGHTS),
            Some(Untrusted::Owner(sid)) if sid == NAMED_ADMIN
        ));
        let writable_by_named_admin = security(SYSTEM, &[(NAMED_ADMIN, 0x2, 0)]);
        assert!(matches!(
            check(&writable_by_named_admin, MODIFY_RIGHTS),
            Some(Untrusted::Writer(sid)) if sid == NAMED_ADMIN
        ));
    }

    #[test]
    fn null_dacl_is_refused() {
        let open = ObjectSecurity {
            owner: SYSTEM.to_owned(),
            allowed: None,
        };
        assert!(matches!(
            check(&open, REPLACE_RIGHTS),
            Some(Untrusted::NoAccessControlList)
        ));
    }

    #[test]
    fn program_data_like_acl_is_trusted_as_an_ancestor() {
        // %ProgramData%: Users may add entries but not delete or re-ACL them;
        // CREATOR OWNER full control is inherit-only.
        let program_data = security(
            SYSTEM,
            &[
                (SYSTEM, 0x1f01ff, 0x3),
                ("S-1-5-32-544", 0x1f01ff, 0x3),
                ("S-1-3-0", 0x1000_0000, 0xb),
                (USERS, 0x1200a9, 0x3),
                (USERS, 0x116, 0x2),
            ],
        );
        assert!(check(&program_data, REPLACE_RIGHTS).is_none());
    }

    #[test]
    fn users_write_or_delete_is_refused() {
        let writable = security(SYSTEM, &[(USERS, 0x2, 0)]);
        assert!(check(&writable, MODIFY_RIGHTS).is_some());
        assert!(check(&writable, REPLACE_RIGHTS).is_none());
        let deletable = security(SYSTEM, &[(USERS, 0x40, 0x3)]);
        assert!(check(&deletable, REPLACE_RIGHTS).is_some());
        let inherit_only = security(SYSTEM, &[(USERS, 0x1f01ff, 0xb)]);
        assert!(check(&inherit_only, MODIFY_RIGHTS).is_none());
    }

    fn name(sid: &str) -> Option<String> {
        (sid == STANDARD_USER).then(|| "DESKTOP\\alice".to_owned())
    }

    #[test]
    fn configuration_error_names_the_owner_and_the_fix() {
        let message = untrusted_message(
            Path::new(r"C:\ProgramData\AgentDesktop\config.yaml"),
            Path::new(r"C:\ProgramData\AgentDesktop"),
            &Untrusted::Owner(STANDARD_USER.to_owned()),
            TrustedUse::Deployed,
            &name,
        );
        assert!(
            message.contains(r"C:\ProgramData\AgentDesktop\config.yaml"),
            "{message}"
        );
        assert!(
            message.contains(r"is owned by DESKTOP\alice (S-1-5-21-1-2-3-1001)"),
            "{message}"
        );
        assert!(
            message.contains(r#"icacls "C:\ProgramData\AgentDesktop" /setowner *S-1-5-32-544"#),
            "{message}"
        );
        assert!(!message.contains("member"), "{message}");
    }

    #[test]
    fn policy_error_names_the_writer_and_warns_of_an_attack() {
        let message = untrusted_message(
            Path::new(r"C:\ProgramData\Cursor\hooks.json"),
            Path::new(r"C:\ProgramData\Cursor"),
            &Untrusted::Writer(USERS.to_owned()),
            TrustedUse::MachinePolicy,
            &name,
        );
        assert!(
            message.contains(r"refusing to change C:\ProgramData\Cursor\hooks.json"),
            "{message}"
        );
        assert!(message.contains("S-1-5-32-545 may modify"), "{message}");
        assert!(message.contains("attack"), "{message}");
        assert!(
            message.contains(r"If nobody expected C:\ProgramData\Cursor, delete it"),
            "{message}"
        );
        assert!(
            message.contains(r#"icacls "C:\ProgramData\Cursor" /remove:g *S-1-5-32-545"#),
            "{message}"
        );
    }

    #[test]
    fn owner_check_accepts_the_current_account() {
        assert!(trusted_owner(STANDARD_USER, STANDARD_USER));
        assert!(trusted_owner("S-1-5-32-544", "S-1-5-21-1-2-3-1001"));
        assert!(!trusted_owner("S-1-5-21-1-2-3-1002", "S-1-5-21-1-2-3-1001"));
    }
}

/// The checks SYSTEM runs, against real folders. The tests run as the
/// current account, so they call the checks directly instead of through the
/// `running_as_system` gate.
#[cfg(all(test, windows))]
mod windows_tests {
    use std::path::{Path, PathBuf};

    use super::*;

    /// A folder under `%ProgramData%` owned by Administrators that only
    /// SYSTEM and Administrators may modify, removed when dropped.
    struct TrustedRoot(PathBuf);

    impl TrustedRoot {
        /// `None` when this process may not make Administrators the owner,
        /// which needs an elevated administrator. CI runs elevated, so there
        /// it fails instead.
        fn new() -> Option<Self> {
            let program_data =
                std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
            let path = Path::new(&program_data)
                .join(format!("agentdesktop-test-{:016x}", rand::random::<u64>()));
            let sddl = format!("O:BA{SHARED_DIRECTORY_SDDL}");
            match create_windows_directory(&path, &sddl) {
                Ok(()) => Some(Self(path)),
                Err(error) if std::env::var_os("CI").is_none() => {
                    eprintln!("skipping: run elevated to test against real folders: {error:#}");
                    None
                }
                Err(error) => panic!("create {}: {error:#}", path.display()),
            }
        }

        fn join(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TrustedRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn refusal(path: &Path, usage: TrustedUse) -> String {
        format!(
            "{:#}",
            check_trusted_path(path, usage, true).expect_err("expected a refusal")
        )
    }

    #[test]
    fn trusted_sids_are_the_accounts_they_claim_to_be() {
        let names = TRUSTED_SIDS.map(crate::windows_security::account_name);
        let expected = [
            r"NT AUTHORITY\SYSTEM",
            r"BUILTIN\Administrators",
            r"NT SERVICE\TrustedInstaller",
        ];
        for (name, expected) in names.iter().zip(expected) {
            assert!(
                name.as_deref()
                    .is_some_and(|name| name.eq_ignore_ascii_case(expected)),
                "{name:?} is not {expected}"
            );
        }
        // TrustedInstaller owns the system drive's root, an ancestor of
        // everything the service reads and writes.
        let system_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_owned());
        let root =
            crate::windows_security::object_security(Path::new(&format!(r"{system_drive}\")))
                .unwrap();
        assert!(
            TRUSTED_SIDS.contains(&root.owner.as_str()),
            "{system_drive}\\ is owned by {}",
            root.owner
        );
    }

    #[test]
    fn protected_folder_and_its_files_are_trusted() {
        let Some(root) = TrustedRoot::new() else {
            return;
        };
        check_trusted_path(&root.0, TrustedUse::Deployed, true).unwrap();
        // An elevated administrator's files are owned by Administrators, as
        // the owner check assumes.
        let file = root.join("config.yaml");
        atomic_write(&file, b"{}", 0o600).unwrap();
        check_trusted_path(&file, TrustedUse::Deployed, true).unwrap();
        // A file that does not exist yet is checked through its folders.
        check_trusted_path(
            &root.join("later/hooks.json"),
            TrustedUse::MachinePolicy,
            true,
        )
        .unwrap();
    }

    #[test]
    fn folder_users_may_modify_is_refused() {
        let Some(root) = TrustedRoot::new() else {
            return;
        };
        let folder = root.join("Cursor");
        create_windows_directory(
            &folder,
            "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)",
        )
        .unwrap();
        let message = refusal(&folder.join("hooks.json"), TrustedUse::MachinePolicy);
        assert!(message.contains("S-1-5-32-545"), "{message}");
        assert!(message.contains("may modify"), "{message}");
        assert!(message.contains("/remove:g *S-1-5-32-545"), "{message}");
    }

    #[test]
    fn folder_owned_by_this_account_is_refused() {
        let Some(root) = TrustedRoot::new() else {
            return;
        };
        let user = agentdesktop_core::windows::current_user_sid().unwrap();
        let folder = root.join("AgentDesktop");
        create_windows_directory(
            &folder,
            &format!("O:{user}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
        )
        .unwrap();
        let message = refusal(&folder.join("config.yaml"), TrustedUse::Deployed);
        assert!(message.contains("is owned by"), "{message}");
        assert!(message.contains(&user), "{message}");
        assert!(message.contains("/setowner *S-1-5-32-544"), "{message}");
    }

    #[test]
    fn junction_is_refused_even_without_the_access_check() {
        let Some(root) = TrustedRoot::new() else {
            return;
        };
        let target = root.join("target");
        create_protected_dir_all(&target).unwrap();
        let link = root.join("Cursor");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");
        let file = link.join("hooks.json");
        for check_access in [true, false] {
            let error = check_trusted_path(&file, TrustedUse::MachinePolicy, check_access)
                .expect_err("a junction must be refused");
            let message = format!("{error:#}");
            assert!(message.contains("symbolic link or junction"), "{message}");
            assert!(message.contains("redirect"), "{message}");
        }
    }

    #[test]
    fn folders_created_for_shared_files_are_protected() {
        let Some(root) = TrustedRoot::new() else {
            return;
        };
        let nested = root.join(r"Vendor\Product\policies");
        create_protected_dir_all(&nested).unwrap();
        for folder in [
            root.join("Vendor"),
            root.join(r"Vendor\Product"),
            nested.clone(),
        ] {
            let security = crate::windows_security::object_security(&folder).unwrap();
            assert!(
                untrusted_access(&security, MODIFY_RIGHTS).is_none(),
                "{} is not protected",
                folder.display()
            );
        }
        check_trusted_path(&nested.join("policy.json"), TrustedUse::MachinePolicy, true).unwrap();
    }

    #[test]
    fn private_directory_is_restricted_to_this_account() {
        let Some(root) = TrustedRoot::new() else {
            return;
        };
        let state = root.join("state");
        ensure_private_dir(&state).unwrap();
        let user = agentdesktop_core::windows::current_user_sid().unwrap();
        let security = crate::windows_security::object_security(&state).unwrap();
        let grantees = security
            .allowed
            .unwrap()
            .into_iter()
            .map(|ace| ace.sid)
            .collect::<Vec<_>>();
        for sid in &grantees {
            assert!(
                TRUSTED_SIDS.contains(&sid.as_str()) || *sid == user,
                "{sid} has access to {}",
                state.display()
            );
        }
    }
}
