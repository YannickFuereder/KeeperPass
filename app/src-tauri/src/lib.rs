mod autotype;
mod clipboard;
mod engine;
mod hardening;
mod hello;
mod plugins;
mod session;
mod updater;

use std::sync::atomic::{AtomicIsize, AtomicU32, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use kp_ipc::{RpcError, Zeroizing};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WebviewWindow, WindowEvent};
use tauri_plugin_global_shortcut::{GlobalShortcutExt, Shortcut, ShortcutState};

use engine::Engine;

const LOCK_SHORTCUT: &str = "ctrl+alt+l";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Starting,
    Login,
    Locked,
    Unlocked,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
struct Settings {
    idle_lock_secs: u64,
    clipboard_clear_secs: u64,
    autotype_hotkey: String,
    quick_hotkey: String,
    autotype_sequence: String,
    /// What Enter does in quick search: "autotype", "copy-password" or "open-url".
    quick_action: String,
    /// Allows approved user scripts (process plugins) to run.
    trusted_scripts: bool,
    /// Built-in plugins the user turned on. All are off until then.
    enabled_plugins: Vec<String>,
    /// Values of the plugins' own options, by plugin id. Changed only through plugin_setting_set.
    plugin_settings: std::collections::BTreeMap<String, serde_json::Map<String, Value>>,
    /// Checks for updates and downloads them in the background.
    auto_update: bool,
    /// What closing the main window does: "tray" (hide), "minimize" (taskbar) or "quit".
    close_action: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            idle_lock_secs: 600,
            clipboard_clear_secs: 15,
            autotype_hotkey: "ctrl+alt+a".into(),
            quick_hotkey: "ctrl+alt+space".into(),
            autotype_sequence: autotype::DEFAULT_SEQUENCE.into(),
            quick_action: "autotype".into(),
            trusted_scripts: false,
            enabled_plugins: Vec::new(),
            plugin_settings: Default::default(),
            auto_update: true,
            close_action: "tray".into(),
        }
    }
}

impl Settings {
    fn path() -> Option<std::path::PathBuf> {
        std::env::var_os("LOCALAPPDATA").map(|d| std::path::Path::new(&d).join("KeeperPass").join("settings.json"))
    }

    fn load() -> Self {
        Self::path()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice::<Settings>(&b).ok())
            .map(Settings::clamped)
            .unwrap_or_default()
    }

    fn save(&self) -> std::io::Result<()> {
        let path = Self::path().ok_or_else(|| std::io::Error::other("LOCALAPPDATA is not set"))?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(path, serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?)
    }

    fn clamped(mut self) -> Self {
        self.idle_lock_secs = self.idle_lock_secs.clamp(60, 24 * 3600);
        self.clipboard_clear_secs = self.clipboard_clear_secs.clamp(5, 300);
        if autotype::parse(&self.autotype_sequence).is_err() || self.autotype_sequence.trim().is_empty() {
            self.autotype_sequence = autotype::DEFAULT_SEQUENCE.into();
        }
        if !["autotype", "copy-password", "open-url"].contains(&self.quick_action.as_str()) {
            self.quick_action = "autotype".into();
        }
        if !["tray", "minimize", "quit"].contains(&self.close_action.as_str()) {
            self.close_action = "tray".into();
        }
        self
    }
}

#[derive(Default, Clone)]
struct LastUser {
    username: Option<String>,
    server: Option<String>,
}

struct Core {
    /// The window that was in front when quick search or global Auto-Type was invoked.
    quick_target: AtomicIsize,
    engine: Engine,
    phase: Mutex<Phase>,
    last: Mutex<LastUser>,
    settings: Mutex<Settings>,
    clipboard_owner: AtomicIsize,
    clipboard_seq: AtomicU32,
}

impl Core {
    fn phase(&self) -> Phase {
        *self.phase.lock().unwrap()
    }

    fn set_phase(&self, phase: Phase) {
        *self.phase.lock().unwrap() = phase;
    }

    fn require_unlocked(&self) -> Result<(), CmdError> {
        if self.phase() == Phase::Unlocked {
            Ok(())
        } else {
            Err(CmdError::new("locked", "The vault is locked."))
        }
    }
}

#[derive(Debug, Serialize)]
struct CmdError {
    code: String,
    message: String,
}

impl CmdError {
    fn new(code: &str, message: impl Into<String>) -> Self {
        Self { code: code.into(), message: message.into() }
    }
}

impl From<RpcError> for CmdError {
    fn from(e: RpcError) -> Self {
        match e {
            RpcError::Remote { code, message } => Self::new(&format!("engine_{code}"), message),
            RpcError::Closed => Self::new("engine_closed", "The engine stopped. Lock and unlock to restart it."),
            RpcError::Timeout => Self::new("engine_timeout", "The engine did not respond."),
            other => Self::new("engine_io", other.to_string()),
        }
    }
}

impl From<clipboard::ClipboardError> for CmdError {
    fn from(e: clipboard::ClipboardError) -> Self {
        Self::new("clipboard", e.to_string())
    }
}

type CmdResult<T> = Result<T, CmdError>;

/// Called for every login step, whether returned from a command or pushed by the engine.
fn on_auth_step(app: &AppHandle, step: &Value) {
    if step["state"] == "connected" {
        let core = app.state::<Core>();
        core.set_phase(Phase::Unlocked);
    }
    let _ = app.emit("auth-step", step.clone());
}

fn after_step(app: &AppHandle, step: Value) -> Value {
    if step["state"] == "connected" {
        app.state::<Core>().set_phase(Phase::Unlocked);
        sync_services(app, None);
    }
    step
}

fn lock_vault(app: &AppHandle, reason: &'static str) {
    let app = app.clone();
    thread::spawn(move || {
        let core = app.state::<Core>();
        if core.phase() == Phase::Starting {
            return;
        }
        let has_user = core.last.lock().unwrap().username.is_some();
        core.set_phase(if has_user { Phase::Locked } else { Phase::Login });
        clear_clipboard_now(&core);
        // Service plugins hold secrets in their own memory; they run only while unlocked.
        app.state::<plugins::service::Services>().stop_all();
        if let Err(e) = core.engine.restart(&app) {
            let _ = app.emit("engine-error", e.to_string());
        }
        let _ = app.emit("locked", reason);
    });
}

/// Starts and stops service plugins to match the vault state and the user's approvals;
/// `restart` restarts one service (its options changed, or the user asked).
fn sync_services(app: &AppHandle, restart: Option<String>) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move { plugins::service::sync(&app, restart.as_deref()).await });
}

fn clear_clipboard_now(core: &Core) {
    let seq = core.clipboard_seq.swap(0, Ordering::SeqCst);
    if seq != 0 {
        clipboard::clear_if_unchanged(core.clipboard_owner.load(Ordering::SeqCst) as _, seq);
    }
}

fn write_clipboard(app: &AppHandle, text: &[u8]) -> CmdResult<Value> {
    let core = app.state::<Core>();
    let owner = core.clipboard_owner.load(Ordering::SeqCst);
    let seq = clipboard::set_text(owner as _, text)?;
    core.clipboard_seq.store(seq, Ordering::SeqCst);

    let secs = core.settings.lock().unwrap().clipboard_clear_secs;
    let app = app.clone();
    thread::spawn(move || {
        thread::sleep(Duration::from_secs(secs));
        let core = app.state::<Core>();
        if core.clipboard_seq.compare_exchange(seq, 0, Ordering::SeqCst, Ordering::SeqCst).is_ok()
            && clipboard::clear_if_unchanged(owner as _, seq)
        {
            let _ = app.emit("clipboard-cleared", ());
        }
    });
    Ok(json!({ "clear_after_secs": secs }))
}

async fn refresh_last_user(core: &Core) -> LastUser {
    let last = match core.engine.call("auth.last", Value::Null).await {
        Ok(v) => LastUser {
            username: v["username"].as_str().filter(|s| !s.is_empty()).map(str::to_owned),
            server: v["server"].as_str().filter(|s| !s.is_empty()).map(str::to_owned),
        },
        Err(_) => core.last.lock().unwrap().clone(),
    };
    *core.last.lock().unwrap() = last.clone();
    last
}

// ---------------------------------------------------------------------------------------------
// Commands

#[tauri::command]
fn set_settings(app: AppHandle, core: State<'_, Core>, settings: Settings) -> CmdResult<Value> {
    let mut settings = settings.clamped();
    if let Err(e) = autotype::parse(&settings.autotype_sequence) {
        return Err(CmdError::new("settings", e));
    }
    let old = core.settings.lock().unwrap().clone();
    let scripts_changed = old.trusted_scripts != settings.trusted_scripts;
    // Changed only through plugin_set_enabled.
    settings.enabled_plugins = old.enabled_plugins.clone();
    settings.plugin_settings = old.plugin_settings.clone();
    if let Err(e) = register_hotkeys(&app, &settings, Some(&old)) {
        let _ = register_hotkeys(&app, &old, Some(&settings));
        return Err(CmdError::new("settings", e));
    }
    settings.save().map_err(|e| CmdError::new("settings", e.to_string()))?;
    *core.settings.lock().unwrap() = settings.clone();
    if scripts_changed {
        sync_services(&app, None);
    }
    Ok(json!(settings))
}

// ---------------------------------------------------------------------------------------------
// Global hotkeys, quick search and Auto-Type (M3)

fn shortcut(s: &str) -> Result<Shortcut, String> {
    s.parse::<Shortcut>().map_err(|e| format!("Invalid hotkey '{s}': {e}"))
}

/// Registers the configurable hotkeys, replacing those of `previous`.
fn register_hotkeys(app: &AppHandle, settings: &Settings, previous: Option<&Settings>) -> Result<(), String> {
    let gs = app.global_shortcut();
    let auto = shortcut(&settings.autotype_hotkey)?;
    let quick = shortcut(&settings.quick_hotkey)?;
    let lock = shortcut(LOCK_SHORTCUT)?;
    if auto == quick || auto == lock || quick == lock {
        return Err("Each hotkey must be different.".into());
    }
    if let Some(prev) = previous {
        for s in [&prev.autotype_hotkey, &prev.quick_hotkey] {
            if let Ok(sc) = shortcut(s) {
                let _ = gs.unregister(sc);
            }
        }
    }
    gs.register(auto).map_err(|e| format!("Cannot register {}: {e}", settings.autotype_hotkey))?;
    gs.register(quick).map_err(|e| format!("Cannot register {}: {e}", settings.quick_hotkey))?;
    Ok(())
}

fn on_hotkey(app: &AppHandle, pressed: &Shortcut) {
    let core = app.state::<Core>();
    let (auto, quick) = {
        let s = core.settings.lock().unwrap();
        (shortcut(&s.autotype_hotkey).ok(), shortcut(&s.quick_hotkey).ok())
    };
    if shortcut(LOCK_SHORTCUT).ok().as_ref() == Some(pressed) {
        lock_vault(app, "shortcut");
    } else if quick.as_ref() == Some(pressed) {
        remember_target(app);
        open_quick(app, json!({ "mode": "search" }));
    } else if auto.as_ref() == Some(pressed) {
        let app = app.clone();
        tauri::async_runtime::spawn(async move { global_autotype(&app).await });
    }
}

fn is_own_window(app: &AppHandle, hwnd: isize) -> bool {
    app.webview_windows().values().any(|w| w.hwnd().map(|h| h.0 as isize == hwnd).unwrap_or(false))
}

fn remember_target(app: &AppHandle) {
    let hwnd = autotype::foreground() as isize;
    if hwnd != 0 && !is_own_window(app, hwnd) {
        app.state::<Core>().quick_target.store(hwnd, Ordering::SeqCst);
    }
}

fn open_quick(app: &AppHandle, payload: Value) {
    let Some(w) = app.get_webview_window("quick") else { return };
    *app.state::<QuickState>().0.lock().unwrap() = payload.clone();
    let _ = app.emit_to("quick", "quick-open", payload);
    let _ = w.center();
    let _ = w.show();
    let _ = w.set_focus();
}

fn hide_quick(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("quick") {
        let _ = w.hide();
    }
}

/// Global Auto-Type: match the foreground window; type at once if exactly one entry fits,
/// otherwise let the user pick in quick search.
async fn global_autotype(app: &AppHandle) {
    let target = autotype::foreground() as isize;
    if target == 0 || is_own_window(app, target) {
        return;
    }
    let core = app.state::<Core>();
    core.quick_target.store(target, Ordering::SeqCst);
    let title = autotype::window_title(target as _);
    if core.phase() != Phase::Unlocked {
        open_quick(app, json!({ "mode": "autotype", "window_title": title, "candidates": [] }));
        return;
    }
    let matches = match core.engine.call("vault.tree", Value::Null).await {
        Ok(tree) => autotype::matching_records(&tree, &title),
        Err(e) => {
            let _ = app.emit("engine-error", e.to_string());
            return;
        }
    };
    if matches.len() == 1 {
        if let Err(e) = autotype_into(app, &matches[0], target).await {
            let _ = app.emit("autotype-error", e.message);
        }
    } else {
        open_quick(app, json!({ "mode": "autotype", "window_title": title, "candidates": matches }));
    }
}

fn str_values(field: &Value) -> Vec<String> {
    field["values"]
        .as_array()
        .map(|vs| {
            vs.iter()
                .filter_map(|v| match v {
                    Value::String(s) => Some(s.clone()),
                    Value::Object(o) => Some(
                        o.values().filter_map(|x| x.as_str()).filter(|x| !x.is_empty()).collect::<Vec<_>>().join(":"),
                    ),
                    Value::Null => None,
                    other => Some(other.to_string()),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Resolves the entry's sequence into typed steps, fetching each secret just in time.
async fn resolve_autotype(core: &Core, uid: &str) -> CmdResult<Vec<autotype::Act>> {
    use autotype::{Act, Field, Token};
    let meta = core.engine.call("record.meta", json!({ "uid": uid })).await?;
    let empty = Vec::new();
    let fields = meta["fields"].as_array().unwrap_or(&empty);
    let secrets = meta["secrets"].as_array().unwrap_or(&empty);
    let label_is = |f: &Value, l: &str| f["label"].as_str().is_some_and(|x| x.eq_ignore_ascii_case(l));

    let sequence = fields
        .iter()
        .find(|f| label_is(f, autotype::SEQUENCE_FIELD))
        .and_then(|f| str_values(f).into_iter().next())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| core.settings.lock().unwrap().autotype_sequence.clone());
    let tokens = autotype::parse(&sequence).map_err(|e| CmdError::new("autotype", e))?;

    let public = |pred: &dyn Fn(&Value) -> bool| -> Option<String> {
        fields.iter().filter(|f| pred(f)).flat_map(str_values).find(|v| !v.is_empty())
    };
    let secret_ref = |pred: &dyn Fn(&Value) -> bool| -> Option<String> {
        secrets.iter().find(|s| pred(s)).and_then(|s| s["ref"].as_str().map(String::from))
    };

    let mut acts = Vec::with_capacity(tokens.len());
    for t in tokens {
        let act = match t {
            Token::Text(s) => Act::Text(Zeroizing::new(s)),
            Token::Char { ch, mods } => Act::Char { ch, mods },
            Token::Key { vk, count, mods } => Act::Key { vk, count, mods },
            Token::Delay(ms) => Act::Delay(ms),
            Token::KeyDelay(ms) => Act::KeyDelay(ms),
            Token::ClearField => {
                acts.push(Act::Char { ch: 'a', mods: autotype::Mods { ctrl: true, ..Default::default() } });
                Act::Key { vk: 0x2E, count: 1, mods: Default::default() }
            }
            Token::Field(field) => {
                let value: Zeroizing<String> = match field {
                    Field::Title => Zeroizing::new(meta["title"].as_str().unwrap_or("").to_string()),
                    Field::Username => Zeroizing::new(
                        public(&|f| f["type"] == "login" && f["custom"] != true)
                            .or_else(|| public(&|f| f["type"] == "login" || f["type"] == "email"))
                            .unwrap_or_default(),
                    ),
                    Field::Url => Zeroizing::new(public(&|f| f["type"] == "url").unwrap_or_default()),
                    Field::Password => secret_text(core, uid, secret_ref(&|s| s["type"] == "password")).await?,
                    Field::Notes => secret_text(core, uid, secret_ref(&|s| s["type"] == "note")).await?,
                    Field::Totp => match secret_ref(&|s| s["type"] == "oneTimeCode" || s["type"] == "otp") {
                        Some(r) => {
                            let code = core.engine.call("totp.code", json!({ "uid": uid, "ref": r })).await?;
                            Zeroizing::new(code["code"].as_str().unwrap_or("").to_string())
                        }
                        None => Zeroizing::new(String::new()),
                    },
                    Field::Custom(label) => match public(&|f| label_is(f, &label)) {
                        Some(v) => Zeroizing::new(v),
                        None => secret_text(core, uid, secret_ref(&|s| label_is(s, &label))).await?,
                    },
                };
                Act::Text(value)
            }
        };
        acts.push(act);
    }
    Ok(acts)
}

async fn secret_text(core: &Core, uid: &str, reference: Option<String>) -> CmdResult<Zeroizing<String>> {
    let Some(reference) = reference else { return Ok(Zeroizing::new(String::new())) };
    let bytes = core.engine.get_secret(uid.to_string(), reference).await?;
    let text = std::str::from_utf8(&bytes).map_err(|_| CmdError::new("encoding", "Value is not text."))?;
    Ok(Zeroizing::new(text.to_string()))
}

async fn autotype_into(app: &AppHandle, uid: &str, target: isize) -> CmdResult<()> {
    let core = app.state::<Core>();
    core.require_unlocked()?;
    let acts = resolve_autotype(&core, uid).await?;
    tauri::async_runtime::spawn_blocking(move || autotype::run(target as _, &acts))
        .await
        .map_err(|_| CmdError::new("autotype", "Auto-Type failed."))?
        .map_err(|e| CmdError::new("autotype", e))
}

/// Ctrl+V in the main window: hide KeePass-style, then type into the window that comes to the front.
#[tauri::command]
async fn autotype_main(app: AppHandle, uid: String) -> CmdResult<()> {
    app.state::<Core>().require_unlocked()?;
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.minimize();
    }
    let mut target = 0isize;
    for _ in 0..25 {
        tokio_sleep(40).await;
        let hwnd = autotype::foreground() as isize;
        if hwnd != 0 && !is_own_window(&app, hwnd) {
            target = hwnd;
            break;
        }
    }
    if target == 0 {
        show_main(&app);
        return Err(CmdError::new("autotype", "No window to type into."));
    }
    let result = autotype_into(&app, &uid, target).await;
    if result.is_err() {
        show_main(&app);
    }
    result
}

async fn tokio_sleep(ms: u64) {
    let _ = tauri::async_runtime::spawn_blocking(move || std::thread::sleep(Duration::from_millis(ms))).await;
}

#[tauri::command]
async fn quick_autotype(app: AppHandle, uid: String) -> CmdResult<()> {
    hide_quick(&app);
    let target = app.state::<Core>().quick_target.load(Ordering::SeqCst);
    if target == 0 {
        return Err(CmdError::new("autotype", "No window to type into."));
    }
    autotype_into(&app, &uid, target).await
}

#[tauri::command]
fn quick_hide(app: AppHandle) {
    hide_quick(&app);
}

#[tauri::command]
fn quick_show_main(app: AppHandle) {
    hide_quick(&app);
    show_main(&app);
}

/// The payload of the last quick-search opening (the window may miss the first event).
#[tauri::command]
fn quick_context(state: State<'_, QuickState>) -> Value {
    state.0.lock().unwrap().clone()
}

#[derive(Default)]
struct QuickState(Mutex<Value>);

#[tauri::command]
async fn get_state(core: State<'_, Core>) -> CmdResult<Value> {
    let last = refresh_last_user(&core).await;
    if core.phase() == Phase::Starting {
        core.set_phase(if last.username.is_some() { Phase::Locked } else { Phase::Login });
    }
    let hello = tauri::async_runtime::spawn_blocking(hello::available).await.unwrap_or(false);
    Ok(json!({
        "phase": core.phase(),
        "last_username": last.username,
        "last_server": last.server,
        "hello_available": hello,
        "settings": core.settings.lock().unwrap().clone(),
        "lock_shortcut": LOCK_SHORTCUT,
    }))
}

#[tauri::command]
async fn auth_start(
    app: AppHandle,
    core: State<'_, Core>,
    username: String,
    server: Option<String>,
    persistent_login: bool,
) -> CmdResult<Value> {
    // resume=false: resuming a persistent session is only allowed after Windows Hello (unlock).
    let step = core
        .engine
        .call(
            "auth.start",
            json!({ "username": username, "server": server, "resume": false, "persistent_login": persistent_login }),
        )
        .await?;
    Ok(after_step(&app, step))
}

#[tauri::command]
async fn auth_submit(
    app: AppHandle,
    core: State<'_, Core>,
    action: String,
    params: Option<Value>,
    secret: Option<String>,
) -> CmdResult<Value> {
    let mut params = params.unwrap_or_else(|| json!({}));
    if !params.is_object() {
        return Err(CmdError::new("invalid", "params must be an object"));
    }
    params["action"] = Value::String(action.clone());
    let step = match secret {
        Some(s) => {
            let bytes = Zeroizing::new(s.into_bytes());
            core.engine.call_with_secret("auth.submit", params, action, bytes).await?
        }
        None => core.engine.call("auth.submit", params).await?,
    };
    Ok(after_step(&app, step))
}

#[tauri::command]
async fn auth_cancel(core: State<'_, Core>) -> CmdResult<()> {
    core.engine.call("auth.cancel", Value::Null).await?;
    Ok(())
}

#[tauri::command]
async fn unlock(app: AppHandle, window: WebviewWindow, core: State<'_, Core>) -> CmdResult<Value> {
    let last = core.last.lock().unwrap().clone();
    let username = last.username.ok_or_else(|| CmdError::new("no_user", "No previous login on this device."))?;
    let hwnd = window.hwnd().map(|h| h.0 as isize).unwrap_or(0);

    let result = tauri::async_runtime::spawn_blocking(move || hello::verify(hwnd, "Unlock KeeperPass"))
        .await
        .unwrap_or(hello::HelloResult::Failed);
    match result {
        hello::HelloResult::Verified => {}
        hello::HelloResult::Canceled => return Err(CmdError::new("hello_canceled", "Windows Hello was canceled.")),
        hello::HelloResult::Unavailable => {
            return Err(CmdError::new("hello_unavailable", "Windows Hello is not set up on this device."))
        }
        hello::HelloResult::Failed => return Err(CmdError::new("hello_failed", "Windows Hello verification failed.")),
    }

    let step = core
        .engine
        .call(
            "auth.start",
            json!({ "username": username, "server": last.server, "resume": true, "persistent_login": false }),
        )
        .await?;
    Ok(after_step(&app, step))
}

#[tauri::command]
fn lock(app: AppHandle) {
    lock_vault(&app, "manual");
}

#[tauri::command]
async fn logout(app: AppHandle, core: State<'_, Core>) -> CmdResult<()> {
    let _ = core.engine.call("auth.logout", Value::Null).await;
    *core.last.lock().unwrap() = LastUser::default();
    core.set_phase(Phase::Login);
    app.state::<plugins::service::Services>().stop_all();
    clear_clipboard_now(&core);
    core.engine.restart(&app)?;
    let _ = app.emit("locked", "logout");
    Ok(())
}

#[tauri::command]
async fn vault_sync(app: AppHandle, core: State<'_, Core>) -> CmdResult<Value> {
    core.require_unlocked()?;
    let result = core.engine.call("vault.sync", Value::Null).await?;
    plugins::service::refeed(&app).await;
    Ok(result)
}

/// Asks where to save an attachment, then lets the engine decrypt it straight to that file.
/// The path comes from the core's own dialog, never from the UI.
#[tauri::command]
async fn save_attachment(
    app: AppHandle,
    core: State<'_, Core>,
    uid: String,
    attachment_id: String,
    name: String,
) -> CmdResult<Value> {
    use tauri_plugin_dialog::DialogExt;
    core.require_unlocked()?;
    let mut dialog = app.dialog().file().set_title("Save attachment").set_file_name(&name);
    if let Some(w) = app.get_webview_window("main") {
        dialog = dialog.set_parent(&w);
    }
    let (tx, rx) = std::sync::mpsc::channel();
    dialog.save_file(move |p| {
        let _ = tx.send(p);
    });
    let picked = tauri::async_runtime::spawn_blocking(move || rx.recv().ok().flatten())
        .await
        .ok()
        .flatten();
    let Some(path) = picked.and_then(|p| p.into_path().ok()) else {
        return Ok(Value::Null);
    };
    core.engine
        .call_timeout(
            "record.download_attachment",
            json!({ "uid": uid, "attachment_id": attachment_id, "path": path }),
            Duration::from_secs(600),
        )
        .await?;
    Ok(json!({ "path": path }))
}

// ---- M2: editing

#[derive(serde::Deserialize, Serialize)]
struct RecordPath {
    uid: String,
    folder: Option<String>,
}

#[tauri::command]
async fn record_types(core: State<'_, Core>) -> CmdResult<Value> {
    core.require_unlocked()?;
    Ok(core.engine.call("record.types", Value::Null).await?)
}

/// The full record for the editor, including secret values (an explicit, user-initiated reveal).
#[tauri::command]
async fn record_get_full(core: State<'_, Core>, uid: String) -> CmdResult<Value> {
    core.require_unlocked()?;
    let purpose = format!("res|record.get_full|{uid}");
    let bytes = core.engine.call_decrypt("record.get_full", json!({ "uid": uid }), purpose).await?;
    serde_json::from_slice(&bytes).map_err(|_| CmdError::new("encoding", "Invalid record."))
}

#[tauri::command]
async fn record_save(core: State<'_, Core>, record: Value) -> CmdResult<Value> {
    core.require_unlocked()?;
    let bytes = Zeroizing::new(serde_json::to_vec(&record).map_err(|e| CmdError::new("encoding", e.to_string()))?);
    drop(record);
    Ok(core.engine.call_with_secret("record.save", json!({}), String::new(), bytes).await?)
}

#[tauri::command]
async fn record_delete(core: State<'_, Core>, records: Vec<RecordPath>) -> CmdResult<Value> {
    core.require_unlocked()?;
    Ok(core.engine.call("record.delete", json!({ "records": records })).await?)
}

#[tauri::command]
async fn record_move(core: State<'_, Core>, records: Vec<RecordPath>, to: Option<String>, link: bool) -> CmdResult<Value> {
    core.require_unlocked()?;
    Ok(core.engine.call("record.move", json!({ "records": records, "to": to, "link": link })).await?)
}

#[tauri::command]
async fn folder_create(core: State<'_, Core>, name: String, parent: Option<String>, shared: bool) -> CmdResult<Value> {
    core.require_unlocked()?;
    Ok(core.engine.call("folder.create", json!({ "name": name, "parent": parent, "shared": shared })).await?)
}

#[tauri::command]
async fn folder_rename(core: State<'_, Core>, uid: String, name: String) -> CmdResult<Value> {
    core.require_unlocked()?;
    Ok(core.engine.call("folder.rename", json!({ "uid": uid, "name": name })).await?)
}

#[tauri::command]
async fn folder_delete(core: State<'_, Core>, uid: String) -> CmdResult<Value> {
    core.require_unlocked()?;
    Ok(core.engine.call("folder.delete", json!({ "uid": uid })).await?)
}

/// Asks which files to attach (core-side dialog), then uploads them one by one.
#[tauri::command]
async fn attachment_upload(app: AppHandle, core: State<'_, Core>, uid: String) -> CmdResult<Value> {
    use tauri_plugin_dialog::DialogExt;
    core.require_unlocked()?;
    let mut dialog = app.dialog().file().set_title("Attach files");
    if let Some(w) = app.get_webview_window("main") {
        dialog = dialog.set_parent(&w);
    }
    let (tx, rx) = std::sync::mpsc::channel();
    dialog.pick_files(move |p| {
        let _ = tx.send(p);
    });
    let picked = tauri::async_runtime::spawn_blocking(move || rx.recv().ok().flatten())
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    let mut count = 0;
    for file in picked {
        let Ok(path) = file.into_path() else { continue };
        core.engine.call("attachment.upload", json!({ "uid": uid, "path": path })).await?;
        count += 1;
    }
    Ok(json!({ "count": count }))
}

#[tauri::command]
async fn attachment_delete(core: State<'_, Core>, uid: String, attachment_id: String) -> CmdResult<Value> {
    core.require_unlocked()?;
    Ok(core.engine.call("attachment.delete", json!({ "uid": uid, "attachment_id": attachment_id })).await?)
}

#[tauri::command]
async fn generate_password(core: State<'_, Core>, options: Value) -> CmdResult<String> {
    core.require_unlocked()?;
    let bytes = core.engine.call_decrypt("generator.generate", options, "res|generator.generate".into()).await?;
    String::from_utf8(bytes.to_vec()).map_err(|_| CmdError::new("encoding", "Invalid password."))
}

#[tauri::command]
async fn vault_tree(core: State<'_, Core>) -> CmdResult<Value> {
    core.require_unlocked()?;
    Ok(core.engine.call("vault.tree", Value::Null).await?)
}

#[tauri::command]
async fn copy_secret(app: AppHandle, core: State<'_, Core>, uid: String, field: String) -> CmdResult<Value> {
    core.require_unlocked()?;
    let secret = core.engine.get_secret(uid, field).await?;
    write_clipboard(&app, &secret)
}

#[tauri::command]
async fn copy_text(app: AppHandle, core: State<'_, Core>, text: String) -> CmdResult<Value> {
    core.require_unlocked()?;
    let bytes = Zeroizing::new(text.into_bytes());
    write_clipboard(&app, &bytes)
}

#[tauri::command]
async fn reveal_secret(core: State<'_, Core>, uid: String, field: String) -> CmdResult<String> {
    core.require_unlocked()?;
    let secret = core.engine.get_secret(uid, field).await?;
    String::from_utf8(secret.to_vec()).map_err(|_| CmdError::new("encoding", "Value is not text."))
}

#[tauri::command]
async fn totp_code(core: State<'_, Core>, uid: String, field: String) -> CmdResult<Value> {
    core.require_unlocked()?;
    Ok(core.engine.call("totp.code", json!({ "uid": uid, "ref": field })).await?)
}

#[tauri::command]
async fn copy_totp(app: AppHandle, core: State<'_, Core>, uid: String, field: String) -> CmdResult<Value> {
    core.require_unlocked()?;
    let totp = core.engine.call("totp.code", json!({ "uid": uid, "ref": field })).await?;
    let code = Zeroizing::new(totp["code"].as_str().unwrap_or_default().as_bytes().to_vec());
    write_clipboard(&app, &code)
}

// ---------------------------------------------------------------------------------------------
// Plugins

#[tauri::command]
fn plugins_list(core: State<'_, Core>, host: State<'_, plugins::PluginHost>) -> Value {
    host.list(&plugins::Policy::of(&core))
}

#[tauri::command]
fn plugins_reload(app: AppHandle, core: State<'_, Core>, host: State<'_, plugins::PluginHost>) -> Value {
    host.reload();
    sync_services(&app, None);
    host.list(&plugins::Policy::of(&core))
}

#[tauri::command]
fn plugin_approve(app: AppHandle, core: State<'_, Core>, host: State<'_, plugins::PluginHost>, id: String) -> CmdResult<Value> {
    host.reload();
    host.approve(&id).map_err(|e| CmdError::new("plugin", e))?;
    sync_services(&app, None);
    Ok(host.list(&plugins::Policy::of(&core)))
}

#[tauri::command]
fn plugin_set_enabled(
    core: State<'_, Core>,
    host: State<'_, plugins::PluginHost>,
    id: String,
    enabled: bool,
) -> CmdResult<Value> {
    let builtin = host.list(&plugins::Policy::of(&core))["plugins"]
        .as_array()
        .is_some_and(|l| l.iter().any(|p| p["id"] == id.as_str() && p["builtin"] == true));
    if !builtin {
        return Err(CmdError::new("plugin", "Only built-in plugins are turned on and off here."));
    }
    let snapshot = {
        let mut s = core.settings.lock().unwrap();
        s.enabled_plugins.retain(|x| *x != id);
        if enabled {
            s.enabled_plugins.push(id.clone());
        }
        s.clone()
    };
    snapshot.save().map_err(|e| CmdError::new("settings", e.to_string()))?;
    Ok(host.list(&plugins::Policy::of(&core)))
}

/// Sets one of a plugin's own options (declared in its manifest).
#[tauri::command]
fn plugin_setting_set(
    app: AppHandle,
    core: State<'_, Core>,
    host: State<'_, plugins::PluginHost>,
    id: String,
    key: String,
    value: Value,
) -> CmdResult<Value> {
    host.check_setting(&id, &key, &value).map_err(|e| CmdError::new("plugin", e))?;
    let snapshot = {
        let mut s = core.settings.lock().unwrap();
        s.plugin_settings.entry(id.clone()).or_default().insert(key, value);
        s.clone()
    };
    snapshot.save().map_err(|e| CmdError::new("settings", e.to_string()))?;
    sync_services(&app, Some(id));
    Ok(host.list(&plugins::Policy::of(&core)))
}

#[tauri::command]
fn plugin_revoke(core: State<'_, Core>, host: State<'_, plugins::PluginHost>, id: String) -> CmdResult<Value> {
    host.revoke(&id).map_err(|e| CmdError::new("plugin", e))?;
    Ok(host.list(&plugins::Policy::of(&core)))
}

#[tauri::command]
async fn plugin_actions(
    core: State<'_, Core>,
    host: State<'_, plugins::PluginHost>,
    services: State<'_, plugins::service::Services>,
    uid: String,
) -> CmdResult<Vec<Value>> {
    let view = plugins::load_view(&core, &uid).await?;
    Ok(host.offered(&view, &plugins::Policy::of(&core), &|plugin| services.holds(plugin, &uid)))
}

#[tauri::command]
async fn plugin_run(app: AppHandle, uid: String, plugin: String, action: String, target: Option<String>, params: Option<Value>) -> CmdResult<Value> {
    plugins::run(&app, &uid, &plugin, &action, target, params.unwrap_or(Value::Null)).await
}

#[tauri::command]
async fn open_entry_url(app: AppHandle, uid: String) -> CmdResult<Value> {
    plugins::open_entry_url(&app, &uid).await
}

#[tauri::command]
fn plugins_open_folder(app: AppHandle) -> CmdResult<()> {
    use tauri_plugin_opener::OpenerExt;
    let dir = plugins::user_plugin_dir().ok_or_else(|| CmdError::new("plugin", "APPDATA is not set."))?;
    std::fs::create_dir_all(&dir).map_err(|e| CmdError::new("plugin", e.to_string()))?;
    app.opener().open_path(dir.to_string_lossy(), None::<&str>).map_err(|e| CmdError::new("plugin", e.to_string()))
}

#[tauri::command]
fn activity_log(limit: Option<usize>) -> Vec<Value> {
    plugins::read_activity(limit.unwrap_or(200).min(2000))
}

/// What a service plugin's tab shows: its own status while it runs, otherwise why it does not.
#[tauri::command]
async fn plugin_status(app: AppHandle, id: String) -> Value {
    app.state::<plugins::service::Services>().status(&app, &id).await
}

/// Sends one of the commands a plugin's tab declares (`[[tab.button]]`).
#[tauri::command]
async fn plugin_command(app: AppHandle, host: State<'_, plugins::PluginHost>, id: String, command: String) -> CmdResult<Value> {
    if !host.has_button(&id, &command) {
        return Err(CmdError::new("plugin", "Unknown command."));
    }
    let notify = app.state::<plugins::service::Services>().command(&id, &command).await?;
    Ok(json!({ "message": notify }))
}

/// Restarts a service plugin (it gets the vault's entries again).
#[tauri::command]
async fn plugin_restart(app: AppHandle, id: String) -> Value {
    plugins::service::sync(&app, Some(&id)).await;
    app.state::<plugins::service::Services>().status(&app, &id).await
}

// ---------------------------------------------------------------------------------------------

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

/// Removes everything KeeperPass leaves outside its own memory before the process ends.
fn before_exit(app: &AppHandle) {
    let core = app.state::<Core>();
    clear_clipboard_now(&core);
    app.state::<plugins::service::Services>().stop_all();
    core.engine.stop();
}

fn quit(app: &AppHandle) {
    before_exit(app);
    app.exit(0);
}

#[tauri::command]
fn update_status(app: AppHandle) -> Value {
    updater::status(&app)
}

#[tauri::command]
async fn update_check(app: AppHandle) -> CmdResult<Value> {
    updater::check(&app).await.map_err(|e| CmdError::new("update", e))
}

#[tauri::command]
fn update_install(app: AppHandle) -> CmdResult<()> {
    updater::install(&app).map_err(|e| CmdError::new("update", e))
}

fn build_tray(app: &AppHandle) -> tauri::Result<()> {
    let show = MenuItem::with_id(app, "show", "Show KeeperPass", true, None::<&str>)?;
    let lock = MenuItem::with_id(app, "lock", "Lock", true, Some("Ctrl+Alt+L"))?;
    let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show, &lock, &quit_item])?;

    let mut builder = TrayIconBuilder::with_id("main")
        .tooltip("KeeperPass")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "show" => show_main(app),
            "lock" => lock_vault(app, "tray"),
            "quit" => quit(app),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                show_main(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

pub fn run() {
    hardening::apply();

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| show_main(app)))
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(|app, shortcut, event| {
                    if event.state() == ShortcutState::Pressed {
                        on_hotkey(app, shortcut);
                    }
                })
                .build(),
        )
        .manage(QuickState::default())
        .manage(updater::UpdateState::default())
        .manage(plugins::PluginHost::load())
        .manage(plugins::service::Services::default())
        .manage(Core {
            engine: Engine::new(),
            phase: Mutex::new(Phase::Starting),
            last: Mutex::new(LastUser::default()),
            settings: Mutex::new(Settings::load()),
            clipboard_owner: AtomicIsize::new(0),
            clipboard_seq: AtomicU32::new(0),
            quick_target: AtomicIsize::new(0),
        })
        .setup(|app| {
            let handle = app.handle().clone();

            let lock_handle = handle.clone();
            let owner = session::start(move |reason| {
                let why = match reason {
                    session::LockReason::SessionLocked => "session",
                    session::LockReason::Suspend => "suspend",
                };
                lock_vault(&lock_handle, why);
            });
            app.state::<Core>().clipboard_owner.store(owner, Ordering::SeqCst);

            let idle_handle = handle.clone();
            let limit_handle = handle.clone();
            session::start_idle_watch(
                move || {
                    let core = limit_handle.state::<Core>();
                    (core.phase() == Phase::Unlocked).then(|| Duration::from_secs(core.settings.lock().unwrap().idle_lock_secs))
                },
                move || lock_vault(&idle_handle, "idle"),
            );

            app.state::<Core>().engine.start(&handle).map_err(|e| format!("cannot start engine: {e}"))?;

            if let Err(e) = app.global_shortcut().register(LOCK_SHORTCUT) {
                eprintln!("[core] cannot register {LOCK_SHORTCUT}: {e}");
            }
            let settings = app.state::<Core>().settings.lock().unwrap().clone();
            if let Err(e) = register_hotkeys(&handle, &settings, None) {
                eprintln!("[core] {e}");
            }

            tauri::WebviewWindowBuilder::new(app, "quick", tauri::WebviewUrl::App("index.html#quick".into()))
                .title("KeeperPass Quick Search")
                .inner_size(640.0, 420.0)
                .decorations(false)
                .resizable(false)
                .always_on_top(true)
                .skip_taskbar(true)
                .visible(false)
                .center()
                .build()?;
            build_tray(&handle)?;

            updater::start(handle.clone());
            Ok(())
        })
        .on_window_event(|window, event| match event {
            WindowEvent::CloseRequested { api, .. } => {
                api.prevent_close();
                if window.label() != "main" {
                    let _ = window.hide();
                    return;
                }
                let action = window.app_handle().state::<Core>().settings.lock().unwrap().close_action.clone();
                match action.as_str() {
                    "quit" => quit(window.app_handle()),
                    "minimize" => {
                        let _ = window.minimize();
                    }
                    _ => {
                        let _ = window.hide();
                    }
                }
            }
            WindowEvent::Focused(false) if window.label() == "quick" => {
                let _ = window.hide();
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            get_state,
            set_settings,
            autotype_main,
            quick_autotype,
            quick_hide,
            quick_show_main,
            quick_context,
            auth_start,
            auth_submit,
            auth_cancel,
            unlock,
            lock,
            logout,
            vault_sync,
            vault_tree,
            save_attachment,
            record_types,
            record_get_full,
            record_save,
            record_delete,
            record_move,
            folder_create,
            folder_rename,
            folder_delete,
            attachment_upload,
            attachment_delete,
            generate_password,
            copy_secret,
            copy_text,
            reveal_secret,
            totp_code,
            copy_totp,
            plugins_list,
            plugins_reload,
            plugins_open_folder,
            plugin_approve,
            plugin_revoke,
            plugin_setting_set,
            plugin_set_enabled,
            plugin_actions,
            plugin_run,
            open_entry_url,
            activity_log,
            plugin_status,
            plugin_command,
            plugin_restart,
            update_status,
            update_check,
            update_install,
        ])
        .run(tauri::generate_context!())
        .expect("error while running KeeperPass");
}
