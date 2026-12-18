//! Windows Hello user verification (SPEC §3.2). Blocking; call from a worker thread.

use windows::core::{factory, HSTRING};
use windows_future::IAsyncOperation;
use windows::Security::Credentials::UI::{
    UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
};
use windows::Win32::Foundation::HWND;
use windows::Win32::System::Com::{CoInitializeEx, COINIT_MULTITHREADED};
use windows::Win32::System::WinRT::IUserConsentVerifierInterop;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HelloResult {
    Verified,
    Canceled,
    Unavailable,
    Failed,
}

fn ensure_com() {
    let _ = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
}

pub fn available() -> bool {
    ensure_com();
    UserConsentVerifier::CheckAvailabilityAsync()
        .and_then(|op| op.get())
        .map(|a| a == UserConsentVerifierAvailability::Available)
        .unwrap_or(false)
}

pub fn verify(window: isize, message: &str) -> HelloResult {
    ensure_com();
    if !available() {
        return HelloResult::Unavailable;
    }
    let result = (|| -> windows::core::Result<UserConsentVerificationResult> {
        let interop = factory::<UserConsentVerifier, IUserConsentVerifierInterop>()?;
        let op: IAsyncOperation<UserConsentVerificationResult> =
            unsafe { interop.RequestVerificationForWindowAsync(HWND(window as _), &HSTRING::from(message))? };
        op.get()
    })();

    match result {
        Ok(UserConsentVerificationResult::Verified) => HelloResult::Verified,
        Ok(UserConsentVerificationResult::Canceled) => HelloResult::Canceled,
        Ok(UserConsentVerificationResult::DeviceNotPresent)
        | Ok(UserConsentVerificationResult::NotConfiguredForUser)
        | Ok(UserConsentVerificationResult::DisabledByPolicy) => HelloResult::Unavailable,
        _ => HelloResult::Failed,
    }
}
