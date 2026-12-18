//! Watches for events that must lock the vault: Windows session lock, sleep, and user idle time.
//! A hidden top-level window receives WTS session and power broadcasts; it also owns the clipboard.

use std::sync::mpsc;
use std::sync::OnceLock;
use std::thread;
use std::time::Duration;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::RemoteDesktop::{WTSRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION};
use windows_sys::Win32::System::SystemInformation::GetTickCount;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassW, TranslateMessage, MSG,
    PBT_APMSUSPEND, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WNDCLASSW, WS_OVERLAPPED, WTS_SESSION_LOCK,
};

use crate::hardening::wide;

#[derive(Debug, Clone, Copy)]
pub enum LockReason {
    SessionLocked,
    Suspend,
}

type Handler = Box<dyn Fn(LockReason) + Send + Sync>;
static HANDLER: OnceLock<Handler> = OnceLock::new();

/// Starts the watcher thread and returns the hidden window handle (as isize).
pub fn start(on_lock: impl Fn(LockReason) + Send + Sync + 'static) -> isize {
    let _ = HANDLER.set(Box::new(on_lock));
    let (tx, rx) = mpsc::channel();
    thread::Builder::new()
        .name("session-watcher".into())
        .spawn(move || unsafe {
            let class = wide("KeeperPassSessionWatcher");
            let instance = GetModuleHandleW(std::ptr::null());
            let wc = WNDCLASSW {
                lpfnWndProc: Some(wnd_proc),
                hInstance: instance,
                lpszClassName: class.as_ptr(),
                ..std::mem::zeroed()
            };
            RegisterClassW(&wc);
            let title = wide("KeeperPass");
            // Never shown. Top-level (not message-only) so it also receives power broadcasts.
            let hwnd = CreateWindowExW(
                0,
                class.as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPED,
                0,
                0,
                0,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                instance,
                std::ptr::null(),
            );
            WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);
            let _ = tx.send(hwnd as isize);

            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        })
        .expect("spawn session watcher");
    rx.recv().unwrap_or(0)
}

/// Polls system-wide idle time and calls `on_idle` once each time it exceeds `limit()`.
pub fn start_idle_watch(limit: impl Fn() -> Option<Duration> + Send + 'static, on_idle: impl Fn() + Send + 'static) {
    thread::Builder::new()
        .name("idle-watcher".into())
        .spawn(move || {
            let mut fired = false;
            loop {
                thread::sleep(Duration::from_secs(5));
                let Some(limit) = limit() else {
                    fired = false;
                    continue;
                };
                let idle = idle_time();
                if idle >= limit {
                    if !fired {
                        fired = true;
                        on_idle();
                    }
                } else {
                    fired = false;
                }
            }
        })
        .expect("spawn idle watcher");
}

fn idle_time() -> Duration {
    let mut info = LASTINPUTINFO { cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32, dwTime: 0 };
    if unsafe { GetLastInputInfo(&mut info) } == 0 {
        return Duration::ZERO;
    }
    let now = unsafe { GetTickCount() };
    Duration::from_millis(now.wrapping_sub(info.dwTime) as u64)
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let reason = match msg {
        WM_WTSSESSION_CHANGE if wparam as u32 == WTS_SESSION_LOCK => Some(LockReason::SessionLocked),
        WM_POWERBROADCAST if wparam as u32 == PBT_APMSUSPEND => Some(LockReason::Suspend),
        _ => None,
    };
    if let (Some(reason), Some(handler)) = (reason, HANDLER.get()) {
        handler(reason);
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}
