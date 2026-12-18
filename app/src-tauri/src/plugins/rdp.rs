//! Remote Desktop plugin (SPEC §7.7): a temporary TERMSRV credential, then mstsc.

use std::process::Command;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM};
use windows_sys::Win32::Security::Credentials::{
    CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_SESSION, CRED_TYPE_DOMAIN_PASSWORD,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{EnumWindows, GetClassNameW, GetWindowThreadProcessId, IsWindowVisible};
use zeroize::Zeroizing;

use super::{fetch, matchers, RecordView};
use crate::{CmdError, CmdResult, Core};

const CRED_WAIT: Duration = Duration::from_secs(30);
const AFTER_WINDOW: Duration = Duration::from_secs(10);

pub async fn connect(core: &Core, view: &RecordView, target: Option<&str>, admin: bool, multimon: bool) -> CmdResult<Value> {
    let target = target
        .map(String::from)
        .or_else(|| view.values_of("host").into_iter().next())
        .ok_or_else(|| CmdError::new("rdp", "No host to connect to."))?;
    let host = matchers::host_of(&target);
    let login = fetch(core, view, "login").await?;
    let mut fields = vec![];
    let mut note = None;
    let mut cred_written = false;
    let cred_target = wide(&format!("TERMSRV/{host}"));

    if let Some(user) = login.as_ref().filter(|u| !u.is_empty()) {
        fields.push("login");
        if credential_exists(&cred_target) {
            note = Some(format!("A saved Windows credential for {host} exists and is used instead."));
        } else if let Some(password) = fetch(core, view, "password").await? {
            fields.push("password");
            write_credential(&cred_target, user, &password)?;
            cred_written = true;
        }
    }

    let mut cmd = Command::new("mstsc.exe");
    cmd.arg(format!("/v:{target}"));
    if admin {
        cmd.arg("/admin");
    }
    if multimon {
        cmd.arg("/multimon");
    }
    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            if cred_written {
                delete_credential(&cred_target);
            }
            return Err(CmdError::new("rdp", format!("Cannot start mstsc: {e}")));
        }
    };

    if cred_written {
        let pid = child.id();
        std::thread::spawn(move || {
            // Remove the credential once mstsc has its connection window (it reads it then),
            // or after 30 s at the latest.
            let start = Instant::now();
            while start.elapsed() < CRED_WAIT && !has_rdp_window(pid) {
                std::thread::sleep(Duration::from_millis(250));
            }
            std::thread::sleep(AFTER_WINDOW.min(CRED_WAIT.saturating_sub(start.elapsed())));
            delete_credential(&cred_target);
        });
    }

    Ok(json!({ "message": note, "_fields": fields }))
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn credential_exists(target: &[u16]) -> bool {
    let mut cred: *mut CREDENTIALW = std::ptr::null_mut();
    unsafe {
        if CredReadW(target.as_ptr(), CRED_TYPE_DOMAIN_PASSWORD, 0, &mut cred) != 0 {
            CredFree(cred as _);
            return true;
        }
    }
    false
}

fn write_credential(target: &[u16], user: &str, password: &str) -> CmdResult<()> {
    let mut user_w = wide(user);
    let mut blob: Zeroizing<Vec<u8>> = Zeroizing::new(password.encode_utf16().flat_map(|u| u.to_le_bytes()).collect());
    let mut target_w = target.to_vec();
    let cred = CREDENTIALW {
        Flags: 0,
        Type: CRED_TYPE_DOMAIN_PASSWORD,
        TargetName: target_w.as_mut_ptr(),
        Comment: std::ptr::null_mut(),
        LastWritten: unsafe { std::mem::zeroed() },
        CredentialBlobSize: blob.len() as u32,
        CredentialBlob: blob.as_mut_ptr(),
        Persist: CRED_PERSIST_SESSION,
        AttributeCount: 0,
        Attributes: std::ptr::null_mut(),
        TargetAlias: std::ptr::null_mut(),
        UserName: user_w.as_mut_ptr(),
    };
    let ok = unsafe { CredWriteW(&cred, 0) } != 0;
    user_w.fill(0);
    if ok {
        Ok(())
    } else {
        Err(CmdError::new("rdp", format!("Cannot store the Remote Desktop credential: {}", std::io::Error::last_os_error())))
    }
}

fn delete_credential(target: &[u16]) {
    unsafe {
        CredDeleteW(target.as_ptr(), CRED_TYPE_DOMAIN_PASSWORD, 0);
    }
}

/// Whether process `pid` shows its connection window (TscShellContainerClass).
fn has_rdp_window(pid: u32) -> bool {
    struct Search {
        pid: u32,
        found: bool,
    }
    unsafe extern "system" fn each(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let s = &mut *(lparam as *mut Search);
        let mut owner = 0u32;
        GetWindowThreadProcessId(hwnd, &mut owner);
        if owner == s.pid && IsWindowVisible(hwnd) != 0 {
            let mut buf = [0u16; 64];
            let n = GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
            if String::from_utf16_lossy(&buf[..n.max(0) as usize]) == "TscShellContainerClass" {
                s.found = true;
                return 0;
            }
        }
        1
    }
    let mut s = Search { pid, found: false };
    unsafe {
        EnumWindows(Some(each), &mut s as *mut Search as LPARAM);
    }
    s.found
}
