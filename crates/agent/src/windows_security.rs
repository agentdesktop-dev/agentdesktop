use std::{ffi::OsStr, os::windows::ffi::OsStrExt};

use anyhow::{Context, bail};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        PSECURITY_DESCRIPTOR,
    },
};

pub struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl SecurityDescriptor {
    pub fn from_sddl(sddl: &str) -> anyhow::Result<Self> {
        let descriptor_text = OsStr::new(sddl)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let mut descriptor = std::ptr::null_mut();
        // SAFETY: descriptor_text is null-terminated and Windows initializes
        // descriptor with LocalAlloc memory on success.
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                descriptor_text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        };
        if converted == 0 {
            return Err(std::io::Error::last_os_error())
                .context("create Windows security descriptor");
        }
        Ok(Self(descriptor))
    }

    pub fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: the descriptor was allocated by
        // ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe {
            LocalFree(self.0);
        }
    }
}

/// Reads the owner and the access-allowed ACEs of `path`.
pub fn object_security(path: &std::path::Path) -> anyhow::Result<crate::secure_fs::ObjectSecurity> {
    use crate::secure_fs::{AllowedAce, ObjectSecurity};
    use windows_sys::Win32::{
        Foundation::ERROR_SUCCESS,
        Security::{
            ACCESS_ALLOWED_ACE, ACL, Authorization::GetNamedSecurityInfoW,
            Authorization::SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, GetAce,
            OWNER_SECURITY_INFORMATION,
        },
    };

    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_ALLOWED_OBJECT_ACE_TYPE: u8 = 5;
    const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 9;
    const ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE: u8 = 11;

    let wide = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut owner = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: wide is null-terminated; on success Windows points owner and
    // dacl into descriptor, which is LocalAlloc memory released below.
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(std::io::Error::from_raw_os_error(status as i32))
            .with_context(|| format!("read the security descriptor of {}", path.display()));
    }
    let descriptor = SecurityDescriptor(descriptor);
    let owner = sid_string(owner)?;
    if dacl.is_null() {
        return Ok(ObjectSecurity {
            owner,
            allowed: None,
        });
    }
    let mut allowed = Vec::new();
    // SAFETY: dacl points into descriptor, which outlives this loop; GetAce
    // returns pointers into the same ACL.
    unsafe {
        for index in 0..u32::from((*dacl).AceCount) {
            let mut ace = std::ptr::null_mut();
            if GetAce(dacl, index, &mut ace) == 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("read an ACE of {}", path.display()));
            }
            let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
            match (*ace).Header.AceType {
                ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE => {
                    allowed.push(AllowedAce {
                        sid: sid_string(std::ptr::addr_of_mut!((*ace).SidStart).cast())?,
                        mask: (*ace).Mask,
                        flags: (*ace).Header.AceFlags,
                    });
                }
                ACCESS_ALLOWED_OBJECT_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE => {
                    anyhow::bail!(
                        "{} has an object ACE, which file system objects do not use",
                        path.display()
                    );
                }
                // Deny, audit, and label ACEs grant nothing.
                _ => {}
            }
        }
    }
    drop(descriptor);
    Ok(ObjectSecurity {
        owner,
        allowed: Some(allowed),
    })
}

/// The string SID (`S-1-5-18`, ...) of the account this process runs as.
pub fn current_user_sid() -> anyhow::Result<String> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo-handle that need not be
    // closed; token receives a handle closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(std::io::Error::last_os_error()).context("open the process token");
    }
    let mut buffer = vec![0u64; 64];
    let mut length = 0;
    // SAFETY: buffer is 8-byte aligned, large enough for a TOKEN_USER and its
    // SID, and its length is passed in bytes.
    let queried = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            (buffer.len() * std::mem::size_of::<u64>()) as u32,
            &mut length,
        )
    };
    let error = std::io::Error::last_os_error();
    // SAFETY: token was opened above.
    unsafe { CloseHandle(token) };
    if queried == 0 {
        return Err(error).context("read the process token user");
    }
    // SAFETY: GetTokenInformation filled buffer with a TOKEN_USER whose SID
    // points into buffer.
    sid_string(unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid })
}
/// The account at the client end of the connected named pipe `pipe`, and
/// whether it administers this machine: it is SYSTEM, or its token is
/// elevated with Administrators enabled. A filtered (not elevated)
/// administrator's token holds Administrators for deny only.
///
/// This reads the identity the client opened the pipe with, by impersonating
/// it on the calling thread just long enough to open its token, so it reads
/// neither a reused process ID nor a process's identity when one of its
/// threads impersonates someone else. It blocks, and for a moment the
/// calling thread runs as the client: call it on a blocking thread
/// (`spawn_blocking`), never on an async runtime worker. Clients that
/// connect anonymously are refused; identification level is enough.
pub fn pipe_client(pipe: std::os::windows::io::RawHandle) -> anyhow::Result<(String, bool)> {
    use windows_sys::Win32::Security::{
        IsWellKnownSid, TOKEN_USER, TokenUser, WinAnonymousSid, WinLocalSystemSid,
    };

    let token = {
        let _impersonating = Impersonation::of_pipe_client(pipe)?;
        Token::of_current_thread()
        // Reverted here, before anything else runs on this thread.
    }?;
    let user = token.information(TokenUser)?;
    // SAFETY: GetTokenInformation filled user with a TOKEN_USER whose SID
    // points into user, which outlives these calls.
    let (sid, anonymous, system) = unsafe {
        let sid = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        (
            sid_string(sid)?,
            IsWellKnownSid(sid, WinAnonymousSid) != 0,
            IsWellKnownSid(sid, WinLocalSystemSid) != 0,
        )
    };
    if anonymous {
        bail!("the pipe client connected anonymously");
    }
    let admin = system || token.administrators_enabled()?;
    Ok((sid, admin))
}

/// The calling thread impersonating a named pipe's client. Dropping it
/// reverts the thread to the process's own identity, on every path,
/// including a panic.
///
/// Not `Send`: impersonation belongs to the OS thread that started it.
struct Impersonation(std::marker::PhantomData<*const ()>);

impl Impersonation {
    fn of_pipe_client(pipe: std::os::windows::io::RawHandle) -> anyhow::Result<Self> {
        use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;

        // SAFETY: pipe is a connected named pipe handle for the duration of
        // the call. On failure the thread does not impersonate.
        if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
            return Err(std::io::Error::last_os_error()).context("impersonate the pipe client");
        }
        Ok(Self(std::marker::PhantomData))
    }
}

impl Drop for Impersonation {
    fn drop(&mut self) {
        use windows_sys::Win32::Security::RevertToSelf;

        // SAFETY: RevertToSelf has no preconditions.
        if unsafe { RevertToSelf() } == 0 {
            // The thread would go on running as the client, for whatever
            // runs on it next. Nothing is safe to do but stop.
            eprintln!(
                "agentdesktop: could not stop impersonating a local API client ({}); aborting",
                std::io::Error::last_os_error()
            );
            std::process::abort();
        }
    }
}

/// An access token opened for query, closed on drop.
struct Token(windows_sys::Win32::Foundation::HANDLE);

impl Token {
    /// The impersonation token of the calling thread, opened with the
    /// process's own identity (`OpenAsSelf`): an identification-level
    /// token cannot be used to open itself.
    fn of_current_thread() -> anyhow::Result<Self> {
        use windows_sys::Win32::{
            Security::TOKEN_QUERY,
            System::Threading::{GetCurrentThread, OpenThreadToken},
        };

        let mut token = std::ptr::null_mut();
        // SAFETY: GetCurrentThread returns a pseudo-handle that need not be
        // closed; token receives a handle closed on drop.
        if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } == 0 {
            return Err(std::io::Error::last_os_error()).context("open the pipe client's token");
        }
        Ok(Self(token))
    }

    /// The token information of class `class`, in an 8-byte aligned buffer.
    fn information(
        &self,
        class: windows_sys::Win32::Security::TOKEN_INFORMATION_CLASS,
    ) -> anyhow::Result<Vec<u64>> {
        use windows_sys::Win32::Security::GetTokenInformation;

        let mut length = 0;
        // SAFETY: a null buffer of length 0 only queries the needed length.
        unsafe { GetTokenInformation(self.0, class, std::ptr::null_mut(), 0, &mut length) };
        let mut buffer = vec![0u64; (length as usize).div_ceil(8).max(1)];
        // SAFETY: buffer is 8-byte aligned and its length is passed in bytes.
        let queried = unsafe {
            GetTokenInformation(
                self.0,
                class,
                buffer.as_mut_ptr().cast(),
                (buffer.len() * std::mem::size_of::<u64>()) as u32,
                &mut length,
            )
        };
        if queried == 0 {
            return Err(std::io::Error::last_os_error()).context("read the pipe client's token");
        }
        Ok(buffer)
    }

    /// Whether the token has the Administrators group enabled, which only an
    /// elevated administrator's token has.
    fn administrators_enabled(&self) -> anyhow::Result<bool> {
        use windows_sys::Win32::Security::{
            IsWellKnownSid, TOKEN_GROUPS, TokenGroups, WinBuiltinAdministratorsSid,
        };
        const SE_GROUP_ENABLED: u32 = 0x4;
        const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x10;

        let buffer = self.information(TokenGroups)?;
        // SAFETY: GetTokenInformation filled buffer with a TOKEN_GROUPS of
        // GroupCount entries whose SIDs point into buffer.
        let groups = unsafe {
            let groups = buffer.as_ptr().cast::<TOKEN_GROUPS>();
            std::slice::from_raw_parts(
                std::ptr::addr_of!((*groups).Groups)
                    .cast::<windows_sys::Win32::Security::SID_AND_ATTRIBUTES>(),
                (*groups).GroupCount as usize,
            )
        };
        Ok(groups.iter().any(|group| {
            group.Attributes & SE_GROUP_ENABLED != 0
                && group.Attributes & SE_GROUP_USE_FOR_DENY_ONLY == 0
                // SAFETY: group.Sid points into buffer, which outlives this.
                && unsafe { IsWellKnownSid(group.Sid, WinBuiltinAdministratorsSid) } != 0
        }))
    }
}

impl Drop for Token {
    fn drop(&mut self) {
        // SAFETY: the token was opened by OpenThreadToken.
        unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
    }
}

fn sid_string(sid: windows_sys::Win32::Security::PSID) -> anyhow::Result<String> {
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;

    let mut text = std::ptr::null_mut();
    // SAFETY: sid is a valid SID; on success text is LocalAlloc memory
    // released below.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(std::io::Error::last_os_error()).context("format a SID");
    }
    // SAFETY: text is a null-terminated UTF-16 string.
    let value = unsafe {
        let length = (0..).take_while(|&index| *text.add(index) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(text, length))
    };
    // SAFETY: text was allocated by ConvertSidToStringSidW.
    unsafe { LocalFree(text.cast()) };
    Ok(value)
}

/// A binary SID parsed from its string form, freed on drop.
struct OwnedSid(windows_sys::Win32::Security::PSID);

impl OwnedSid {
    fn parse(sid: &str) -> anyhow::Result<Self> {
        use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;

        let text = OsStr::new(sid)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let mut parsed = std::ptr::null_mut();
        // SAFETY: text is null-terminated; on success parsed is LocalAlloc
        // memory released on drop.
        if unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut parsed) } == 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("parse SID {sid}"));
        }
        Ok(Self(parsed))
    }
}

impl Drop for OwnedSid {
    fn drop(&mut self) {
        // SAFETY: the SID was allocated by ConvertStringSidToSidW.
        unsafe { LocalFree(self.0) };
    }
}

/// The domain and name of the account `sid` names.
fn lookup_account(sid: windows_sys::Win32::Security::PSID) -> std::io::Result<(String, String)> {
    use windows_sys::Win32::Security::LookupAccountSidW;

    let mut name_length = 0u32;
    let mut domain_length = 0u32;
    let mut kind = 0;
    // SAFETY: a first call with null buffers only reports the sizes needed.
    unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            sid,
            std::ptr::null_mut(),
            &mut name_length,
            std::ptr::null_mut(),
            &mut domain_length,
            &mut kind,
        )
    };
    if name_length == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut name = vec![0u16; name_length as usize];
    let mut domain = vec![0u16; domain_length.max(1) as usize];
    // SAFETY: the buffers hold the number of characters passed with them.
    let found = unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            sid,
            name.as_mut_ptr(),
            &mut name_length,
            domain.as_mut_ptr(),
            &mut domain_length,
            &mut kind,
        )
    };
    if found == 0 {
        return Err(std::io::Error::last_os_error());
    }
    // On success the lengths exclude the terminating null.
    Ok((
        String::from_utf16_lossy(&domain[..domain_length as usize]),
        String::from_utf16_lossy(&name[..name_length as usize]),
    ))
}

/// `DOMAIN\name` of the account `sid` names, if Windows can look it up.
pub fn account_name(sid: &str) -> Option<String> {
    let parsed = OwnedSid::parse(sid).ok()?;
    let (domain, name) = lookup_account(parsed.0).ok()?;
    Some(if domain.is_empty() {
        name
    } else {
        format!("{domain}\\{name}")
    })
}

/// The registry key and DWORD value with which an administrator turns off
/// the owner and writer check on the SYSTEM service's configuration file.
pub const ALLOW_UNTRUSTED_CONFIG_OWNER_KEY: &str = r"SOFTWARE\AgentDesktop";
pub const ALLOW_UNTRUSTED_CONFIG_OWNER_VALUE: &str = "AllowUntrustedConfigOwner";

/// Whether `HKLM\SOFTWARE\AgentDesktop\AllowUntrustedConfigOwner` is a DWORD
/// set to 1. Only administrators can write under `HKLM\SOFTWARE`. A missing
/// key or value is `Ok(false)`; a value of another type, or any other failure
/// to read it, is an error, which callers treat as no.
pub fn untrusted_config_owner_allowed() -> std::io::Result<bool> {
    use windows_sys::Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS},
        System::Registry::{
            HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_SUBKEY_WOW6464KEY, RegGetValueW,
        },
    };

    let key = OsStr::new(ALLOW_UNTRUSTED_CONFIG_OWNER_KEY)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let value = OsStr::new(ALLOW_UNTRUSTED_CONFIG_OWNER_VALUE)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut data = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    // SAFETY: key and value are null-terminated; data holds the `size` bytes
    // a REG_DWORD needs, and RRF_RT_REG_DWORD rejects any other type.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY,
            std::ptr::null_mut(),
            std::ptr::addr_of_mut!(data).cast(),
            &mut size,
        )
    };
    match status {
        ERROR_SUCCESS => Ok(data == 1),
        ERROR_FILE_NOT_FOUND => Ok(false),
        status => Err(std::io::Error::from_raw_os_error(status as i32)),
    }
}
