//! The agent's named pipe, open to the current user only.

use std::fs::File;
use std::io::{Read, Write};
use std::os::windows::io::FromRawHandle;
use std::ptr::null_mut;
use std::sync::Arc;
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use zeroize::Zeroizing;

use crate::agent::Agent;

pub const PIPE: &str = r"\\.\pipe\openssh-ssh-agent";
const MAX_MESSAGE: usize = 256 * 1024;

const CONFLICT: &str = "Another SSH agent owns the agent pipe, most likely the Windows \"OpenSSH Authentication Agent\" \
service. Stop and disable it in an admin PowerShell: Stop-Service ssh-agent; Set-Service ssh-agent -StartupType Disabled";

/// Serves the pipe until the process ends; retries while another agent owns it.
pub fn serve(agent: Arc<Agent>, name: &str) {
    loop {
        let mut pipe = match create_instance(name, true) {
            Ok(h) => h,
            Err(code) => {
                let msg = if code == ERROR_ACCESS_DENIED || code == ERROR_PIPE_BUSY {
                    ("conflict", Some(CONFLICT.to_string()))
                } else {
                    ("error", Some(format!("Cannot open the agent pipe (error {code}).")))
                };
                *agent.pipe_state.lock().unwrap() = msg;
                std::thread::sleep(Duration::from_secs(3));
                continue;
            }
        };
        *agent.pipe_state.lock().unwrap() = ("listening", None);
        loop {
            let connected = unsafe { ConnectNamedPipe(pipe, null_mut()) } != 0 || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
            // Another instance first, so the pipe name stays ours while this client is served.
            let next = loop {
                match create_instance(name, false) {
                    Ok(h) => break h,
                    Err(_) => std::thread::sleep(Duration::from_millis(200)),
                }
            };
            if connected {
                let file = unsafe { File::from_raw_handle(pipe as _) };
                let agent = agent.clone();
                std::thread::Builder::new().name("client".into()).spawn(move || serve_client(&agent, file)).ok();
            } else {
                unsafe { CloseHandle(pipe) };
            }
            pipe = next;
        }
    }
}

pub fn serve_client(agent: &Agent, mut pipe: File) {
    loop {
        let mut len = [0u8; 4];
        if pipe.read_exact(&mut len).is_err() {
            return;
        }
        let len = u32::from_be_bytes(len) as usize;
        if len == 0 || len > MAX_MESSAGE {
            return;
        }
        let mut msg = Zeroizing::new(vec![0u8; len]);
        if pipe.read_exact(&mut msg).is_err() {
            return;
        }
        let reply = agent.respond(&msg);
        let mut frame = Vec::with_capacity(reply.len() + 4);
        frame.extend_from_slice(&(reply.len() as u32).to_be_bytes());
        frame.extend_from_slice(&reply);
        if pipe.write_all(&frame).is_err() {
            return;
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn create_instance(pipe_name: &str, first: bool) -> Result<HANDLE, u32> {
    let sddl = wide(&pipe_sddl().ok_or_else(|| unsafe { GetLastError() })?);
    unsafe {
        let mut sd = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) == 0 {
            return Err(GetLastError());
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let name = wide(pipe_name);
        let h = CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 },
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            64 * 1024,
            64 * 1024,
            0,
            &sa,
        );
        let code = GetLastError();
        LocalFree(sd as _);
        if h == INVALID_HANDLE_VALUE {
            return Err(code);
        }
        Ok(h)
    }
}

/// Full access for SYSTEM and the current user, nobody else.
fn pipe_sddl() -> Option<String> {
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let mut buf = vec![0u8; 256];
        let mut len = 0u32;
        let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr() as _, buf.len() as u32, &mut len);
        CloseHandle(token);
        if ok == 0 {
            return None;
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut sid_str = null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut sid_str) == 0 {
            return None;
        }
        let mut n = 0;
        while *sid_str.add(n) != 0 {
            n += 1;
        }
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(sid_str, n));
        LocalFree(sid_str as _);
        Some(format!("D:P(A;;GA;;;SY)(A;;GA;;;{sid})"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::tests::agent_with;
    use std::process::Command;

    /// The real OpenSSH client against the pipe: `ssh-add -l` lists the key, `ssh-add` of a file
    /// is refused. Needs Windows OpenSSH; run with `cargo test -- --ignored`.
    #[test]
    #[ignore]
    fn openssh_client_talks_to_pipe() {
        let name = r"\\.\pipe\keeperpass-agent-test";
        let agent = Arc::new(agent_with(include_str!("../testdata/test_ed.key")));
        {
            let agent = agent.clone();
            std::thread::spawn(move || serve(agent, name));
        }
        std::thread::sleep(Duration::from_millis(300));
        let ssh_add = std::path::Path::new(&std::env::var("SystemRoot").unwrap()).join(r"System32\OpenSSH\ssh-add.exe");
        let out = Command::new(&ssh_add).arg("-l").env("SSH_AUTH_SOCK", name).output().expect("ssh-add");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{text} {}", String::from_utf8_lossy(&out.stderr));
        assert!(text.contains(&agent.keys.lock().unwrap()[0].fingerprint), "{text}");
        assert!(text.contains("KeeperPass: Test"));

        let key = std::env::temp_dir().join("kp-agent-test.key");
        std::fs::write(&key, include_str!("../testdata/test_ec.key")).unwrap();
        let out = Command::new(&ssh_add).arg(&key).env("SSH_AUTH_SOCK", name).output().expect("ssh-add");
        let _ = std::fs::remove_file(&key);
        assert!(!out.status.success());
        assert_eq!(agent.keys.lock().unwrap().len(), 1);
    }
}
