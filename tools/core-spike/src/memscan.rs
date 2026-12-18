//! Scans another process's committed memory for a marker string (UTF-8 and UTF-16LE).

use std::ffi::c_void;
use std::mem::{size_of, MaybeUninit};

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE, PAGE_GUARD,
    PAGE_NOACCESS,
};
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

pub struct Hit {
    pub address: usize,
    pub encoding: &'static str,
    pub region: &'static str,
}

pub struct ScanReport {
    pub hits: Vec<Hit>,
    pub bytes_scanned: u64,
    pub regions: u32,
}

pub fn scan(process: HANDLE, marker: &str) -> ScanReport {
    let utf8 = marker.as_bytes().to_vec();
    let utf16: Vec<u8> = marker.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let patterns: [(&'static str, &[u8]); 2] = [("utf8", &utf8), ("utf16", &utf16)];
    let overlap = utf16.len();

    let mut report = ScanReport { hits: Vec::new(), bytes_scanned: 0, regions: 0 };
    let mut address: usize = 0;
    const CHUNK: usize = 1 << 20;
    let mut buf = vec![0u8; CHUNK + overlap];

    loop {
        let mut info = MaybeUninit::<MEMORY_BASIC_INFORMATION>::zeroed();
        let n = unsafe {
            VirtualQueryEx(process, address as *const c_void, info.as_mut_ptr(), size_of::<MEMORY_BASIC_INFORMATION>())
        };
        if n == 0 {
            break;
        }
        let info = unsafe { info.assume_init() };
        let base = info.BaseAddress as usize;
        let size = info.RegionSize;

        let readable = info.State == MEM_COMMIT && info.Protect & (PAGE_NOACCESS | PAGE_GUARD) == 0 && info.Protect != 0;
        if readable {
            report.regions += 1;
            let region = match info.Type {
                MEM_PRIVATE => "private",
                MEM_IMAGE => "image",
                MEM_MAPPED => "mapped",
                _ => "other",
            };

            let mut offset = 0usize;
            while offset < size {
                let len = (size - offset).min(CHUNK + overlap);
                let mut read = 0usize;
                let ok = unsafe {
                    ReadProcessMemory(
                        process,
                        (base + offset) as *const c_void,
                        buf.as_mut_ptr().cast(),
                        len,
                        &mut read,
                    )
                };
                if ok != 0 && read > 0 {
                    report.bytes_scanned += read as u64;
                    let window = &buf[..read];
                    for (encoding, pattern) in patterns {
                        for pos in find_all(window, pattern) {
                            // Hits inside the overlap tail are reported by the next chunk.
                            if pos < CHUNK || offset + CHUNK >= size {
                                report.hits.push(Hit { address: base + offset + pos, encoding, region });
                            }
                        }
                    }
                }
                offset += CHUNK;
            }
        }

        match base.checked_add(size) {
            Some(next) if next > address => address = next,
            _ => break,
        }
    }

    report
}

fn find_all(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return Vec::new();
    }
    haystack
        .windows(needle.len())
        .enumerate()
        .filter(|(_, w)| *w == needle)
        .map(|(i, _)| i)
        .collect()
}

/// Tries to open the process for memory reading with a fresh handle, the way another
/// program running as the same user would. Returns the Win32 error on failure.
pub fn try_open_for_read(pid: u32) -> Result<(), u32> {
    let handle = unsafe { OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, 0, pid) };
    if handle.is_null() {
        return Err(unsafe { GetLastError() });
    }
    unsafe { CloseHandle(handle) };
    Ok(())
}
