//! Clipboard writes that stay out of clipboard history, cloud clipboard and clipboard monitors
//! (SPEC §4.6). The webview never touches secret clipboard content.

use std::ptr::copy_nonoverlapping;
use std::thread;
use std::time::Duration;

use windows_sys::Win32::Foundation::{GlobalFree, HWND};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardSequenceNumber, OpenClipboard, RegisterClipboardFormatW,
    SetClipboardData,
};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
use zeroize::Zeroizing;

use crate::hardening::wide;

#[derive(Debug, thiserror::Error)]
pub enum ClipboardError {
    #[error("the clipboard is in use by another program")]
    Busy,
    #[error("could not write to the clipboard")]
    Write,
}

/// Writes `text` (UTF-8) as Unicode text, marked as excluded from history, cloud sync and
/// monitoring. Returns the clipboard sequence number after the write.
pub fn set_text(owner: HWND, text: &[u8]) -> Result<u32, ClipboardError> {
    let utf8 = std::str::from_utf8(text).map_err(|_| ClipboardError::Write)?;
    let utf16: Zeroizing<Vec<u16>> = Zeroizing::new(utf8.encode_utf16().chain(std::iter::once(0)).collect());

    let _guard = open(owner)?;
    unsafe {
        if EmptyClipboard() == 0 {
            return Err(ClipboardError::Write);
        }
        put(CF_UNICODETEXT as u32, bytemuck_u16(&utf16))?;
        put_dword(register("ExcludeClipboardContentFromMonitorProcessing"), 0);
        put_dword(register("CanIncludeInClipboardHistory"), 0);
        put_dword(register("CanUploadToCloudClipboard"), 0);
    }
    drop(_guard);
    Ok(unsafe { GetClipboardSequenceNumber() })
}

/// Empties the clipboard if it still holds the content written at `sequence`.
pub fn clear_if_unchanged(owner: HWND, sequence: u32) -> bool {
    if unsafe { GetClipboardSequenceNumber() } != sequence {
        return false;
    }
    match open(owner) {
        Ok(_guard) => unsafe { EmptyClipboard() != 0 },
        Err(_) => false,
    }
}

struct OpenGuard;

impl Drop for OpenGuard {
    fn drop(&mut self) {
        unsafe { CloseClipboard() };
    }
}

fn open(owner: HWND) -> Result<OpenGuard, ClipboardError> {
    for _ in 0..20 {
        if unsafe { OpenClipboard(owner) } != 0 {
            return Ok(OpenGuard);
        }
        thread::sleep(Duration::from_millis(25));
    }
    Err(ClipboardError::Busy)
}

fn register(name: &str) -> u32 {
    let w = wide(name);
    unsafe { RegisterClipboardFormatW(w.as_ptr()) }
}

unsafe fn put(format: u32, bytes: &[u8]) -> Result<(), ClipboardError> {
    let handle = GlobalAlloc(GMEM_MOVEABLE, bytes.len());
    if handle.is_null() {
        return Err(ClipboardError::Write);
    }
    let ptr = GlobalLock(handle) as *mut u8;
    if ptr.is_null() {
        GlobalFree(handle);
        return Err(ClipboardError::Write);
    }
    copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
    GlobalUnlock(handle);
    if SetClipboardData(format, handle).is_null() {
        GlobalFree(handle);
        return Err(ClipboardError::Write);
    }
    Ok(())
}

unsafe fn put_dword(format: u32, value: u32) {
    if format != 0 {
        let _ = put(format, &value.to_le_bytes());
    }
}

fn bytemuck_u16(v: &[u16]) -> &[u8] {
    unsafe { std::slice::from_raw_parts(v.as_ptr().cast(), std::mem::size_of_val(v)) }
}
