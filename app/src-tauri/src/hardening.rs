//! Process hardening for the core (SPEC §4.4, §4.5).

use std::ptr::null_mut;

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{GetSecurityDescriptorDacl, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION};
use windows_sys::Win32::System::Diagnostics::Debug::{SetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX};
use windows_sys::Win32::System::ErrorReporting::WerAddExcludedApplication;
use windows_sys::Win32::System::Threading::GetCurrentProcess;

pub fn apply() {
    unsafe { SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX) };
    exclude_from_error_reporting();
    if let Err(code) = restrict_process_dacl() {
        eprintln!("[core] process DACL not applied (error {code})");
    }
}

fn exclude_from_error_reporting() {
    let Ok(exe) = std::env::current_exe() else { return };
    let wide = wide(&exe.to_string_lossy());
    unsafe { WerAddExcludedApplication(wide.as_ptr(), 0) };
}

/// SYSTEM and Administrators keep full access. The owner (via the OWNER RIGHTS entry) may only
/// terminate, query (limited) and wait, so other processes of the same user cannot read memory.
fn restrict_process_dacl() -> Result<(), u32> {
    let sddl = wide("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x101001;;;OW)");
    unsafe {
        let mut sd = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) == 0 {
            return Err(windows_sys::Win32::Foundation::GetLastError());
        }
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl = null_mut();
        let result = if GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) == 0 || present == 0 {
            Err(windows_sys::Win32::Foundation::GetLastError())
        } else {
            match SetSecurityInfo(
                GetCurrentProcess(),
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            ) {
                0 => Ok(()),
                e => Err(e),
            }
        };
        LocalFree(sd as _);
        result
    }
}

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
