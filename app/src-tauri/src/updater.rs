//! Automatic updates. Checks a signed `latest.json` feed, downloads in the background, and
//! installs when the user restarts. Every package is verified against the public key in
//! tauri.conf.json before it runs.

use std::sync::Mutex;
use std::time::Duration;

use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_updater::{Update, UpdaterExt};

const FIRST_CHECK: Duration = Duration::from_secs(20);
const INTERVAL: Duration = Duration::from_secs(6 * 3600);

#[derive(Default)]
pub struct UpdateState {
    /// Update that has been downloaded and verified.
    ready: Mutex<Option<(Update, Vec<u8>)>>,
    available: Mutex<Option<Value>>,
    busy: Mutex<bool>,
}

/// The newest GitHub release's feed. KEEPERPASS_UPDATE_URL overrides it, at run time (testing)
/// or at build time.
const DEFAULT_FEED: &str = "https://github.com/YannickFuereder/KeeperPass/releases/latest/download/latest.json";

pub fn endpoint() -> Option<String> {
    let url = std::env::var("KEEPERPASS_UPDATE_URL")
        .ok()
        .or(option_env!("KEEPERPASS_UPDATE_URL").map(String::from))
        .unwrap_or_else(|| DEFAULT_FEED.to_string());
    (!url.trim().is_empty()).then_some(url)
}

fn info(u: &Update) -> Value {
    json!({
        "version": u.version,
        "current_version": u.current_version,
        "notes": u.body,
        "date": u.date.map(|d| d.to_string()),
    })
}

pub fn status(app: &AppHandle) -> Value {
    let state = app.state::<UpdateState>();
    json!({
        "configured": endpoint().is_some(),
        "current_version": app.package_info().version.to_string(),
        "available": *state.available.lock().unwrap(),
        "ready": state.ready.lock().unwrap().is_some(),
    })
}

/// Checks the feed; when there is a newer version, downloads it. Returns the new version's
/// info, or null when up to date.
pub async fn check(app: &AppHandle) -> Result<Value, String> {
    let url = endpoint().ok_or("Updates are not set up in this build.")?;
    let state = app.state::<UpdateState>();
    {
        let mut busy = state.busy.lock().unwrap();
        if *busy {
            return Ok(state.available.lock().unwrap().clone().unwrap_or(Value::Null));
        }
        *busy = true;
    }
    let result = check_inner(app, &url).await;
    *state.busy.lock().unwrap() = false;
    result
}

async fn check_inner(app: &AppHandle, url: &str) -> Result<Value, String> {
    let state = app.state::<UpdateState>();
    let url = url.parse().map_err(|e| format!("Invalid update URL: {e}"))?;
    let updater = app.updater_builder().endpoints(vec![url]).map_err(|e| e.to_string())?.build().map_err(|e| e.to_string())?;
    let Some(update) = updater.check().await.map_err(|e| e.to_string())? else {
        *state.available.lock().unwrap() = None;
        return Ok(Value::Null);
    };
    let meta = info(&update);
    if let Some((ready, _)) = state.ready.lock().unwrap().as_ref() {
        if ready.version == update.version {
            return Ok(meta);
        }
    }
    *state.available.lock().unwrap() = Some(meta.clone());
    let _ = app.emit("update-available", meta.clone());

    let progress = app.clone();
    let mut downloaded = 0usize;
    let bytes = update
        .download(
            move |chunk, total| {
                downloaded += chunk;
                let _ = progress.emit("update-progress", json!({ "downloaded": downloaded, "total": total }));
            },
            || {},
        )
        .await
        .map_err(|e| e.to_string())?;
    *state.ready.lock().unwrap() = Some((update, bytes));
    let _ = app.emit("update-ready", meta.clone());
    Ok(meta)
}

/// Clears secrets, then hands over to the installer, which restarts KeeperPass.
pub fn install(app: &AppHandle) -> Result<(), String> {
    let (update, bytes) = app.state::<UpdateState>().ready.lock().unwrap().take().ok_or("No update has been downloaded.")?;
    crate::before_exit(app);
    if let Err(e) = update.install(bytes) {
        return Err(e.to_string());
    }
    app.restart();
}

/// Checks shortly after start and then every few hours, if enabled in settings.
pub fn start(app: AppHandle) {
    if endpoint().is_none() {
        return;
    }
    tauri::async_runtime::spawn(async move {
        tokio_sleep(FIRST_CHECK).await;
        loop {
            let enabled = app.state::<crate::Core>().settings.lock().unwrap().auto_update;
            if enabled {
                if let Err(e) = check(&app).await {
                    eprintln!("[update] {e}");
                }
            }
            tokio_sleep(INTERVAL).await;
        }
    });
}

async fn tokio_sleep(d: Duration) {
    let _ = tauri::async_runtime::spawn_blocking(move || std::thread::sleep(d)).await;
}
