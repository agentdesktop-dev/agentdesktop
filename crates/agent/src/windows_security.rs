use std::{ffi::OsStr, os::windows::ffi::OsStrExt};

use anyhow::Context;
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
