//! Windows account helpers shared by the daemon and its clients.

use std::io;

use windows_sys::Win32::{Foundation::LocalFree, Security::PSID};

/// The SID of the LocalSystem account, which the Windows service runs as.
pub const SYSTEM_SID: &str = "S-1-5-18";

/// The string SID (`S-1-5-18`, ...) of the account this process runs as.
pub fn current_user_sid() -> io::Result<String> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo-handle that need not be
    // closed; token receives a handle closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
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
    let error = io::Error::last_os_error();
    // SAFETY: token was opened above.
    unsafe { CloseHandle(token) };
    if queried == 0 {
        return Err(error);
    }
    // SAFETY: GetTokenInformation filled buffer with a TOKEN_USER whose SID
    // points into buffer.
    unsafe { sid_string((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid) }
}

/// The string form of `sid`.
///
/// # Safety
///
/// `sid` must point to a valid SID.
pub unsafe fn sid_string(sid: PSID) -> io::Result<String> {
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;

    let mut text = std::ptr::null_mut();
    // SAFETY: sid is a valid SID; on success text is LocalAlloc memory
    // released below.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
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
