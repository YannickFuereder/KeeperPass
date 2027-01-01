//! Service plugins (SPEC §7.3): approved process plugins whose manifest has a `[service]` table
//! run in the background while the vault is unlocked, and are killed on lock and exit. They talk
//! JSON, one message per line, over stdin/stdout:
//!
//! To the plugin:   start {settings} · entries {entries:[{entry, secrets}]} · action {id, action,
//!                  target, params, entry, secrets} · status {id} · command {id, command}
//! From the plugin: result {id, notify | error | status} · held {uids} · log {action, uid, title}
//!
//! `entries` hands over the entries the manifest's `[service.feed]` matches (each logged).
//! `held` lists the entries the plugin keeps something of; actions match it with
//! `service_holds`. All plugin processes are in a job object, so they die with KeeperPass.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::Duration;

use serde_json::{json, Map, Value};
use tauri::{AppHandle, Manager};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use zeroize::Zeroizing;

use super::command::{entry_payload, interpreter};
use super::{log_activity, Manifest, Policy, PluginHost, RecordView};
use crate::{CmdError, CmdResult, Core};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const STDERR_LINES: usize = 20;

struct Service {
    hash: Option<String>,
    child: Mutex<Child>,
    stdin: Mutex<ChildStdin>,
    pending: Mutex<HashMap<u64, mpsc::Sender<Value>>>,
    next_id: AtomicU64,
    held: Mutex<HashSet<String>>,
    stderr: Mutex<VecDeque<String>>,
    alive: AtomicBool,
}

impl Service {
    fn send(&self, msg: &Value) -> Result<(), String> {
        let mut line = Zeroizing::new(serde_json::to_vec(msg).map_err(|e| e.to_string())?);
        line.push(b'\n');
        let mut stdin = self.stdin.lock().unwrap();
        stdin.write_all(&line).and_then(|_| stdin.flush()).map_err(|_| "The plugin stopped.".to_string())
    }

    fn request(&self, mut msg: Value) -> Result<Value, String> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        msg["id"] = json!(id);
        let (tx, rx) = mpsc::channel();
        self.pending.lock().unwrap().insert(id, tx);
        let sent = self.send(&msg);
        drop(msg);
        if let Err(e) = sent {
            self.pending.lock().unwrap().remove(&id);
            return Err(e);
        }
        let reply = rx.recv_timeout(REQUEST_TIMEOUT);
        self.pending.lock().unwrap().remove(&id);
        let reply = reply.map_err(|_| "The plugin did not answer.".to_string())?;
        match reply["error"].as_str() {
            Some(e) => Err(e.to_string()),
            None => Ok(reply),
        }
    }

    fn kill(&self) {
        self.alive.store(false, Ordering::SeqCst);
        let mut child = self.child.lock().unwrap();
        let _ = child.kill();
        let _ = child.wait();
    }

    fn last_error(&self) -> Option<String> {
        self.stderr.lock().unwrap().back().cloned()
    }
}

/// The running service plugins.
#[derive(Default)]
pub struct Services {
    running: Mutex<HashMap<String, Arc<Service>>>,
    /// Why a service is not running (it ended on its own), by plugin id.
    ended: Mutex<HashMap<String, String>>,
}

/// One job for every plugin process: closing KeeperPass (or a crash) kills them.
fn job() -> Option<isize> {
    static JOB: OnceLock<Option<isize>> = OnceLock::new();
    *JOB.get_or_init(|| unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            return None;
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &info as *const _ as _,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        (ok != 0).then_some(job as isize)
    })
}

impl Services {
    fn get(&self, id: &str) -> Option<Arc<Service>> {
        self.running.lock().unwrap().get(id).filter(|s| s.alive.load(Ordering::SeqCst)).cloned()
    }

    pub fn is_service(manifest: &Manifest) -> bool {
        manifest.service.is_some() && manifest.runtime == "process"
    }

    /// Whether the service keeps something of this entry.
    pub fn holds(&self, plugin: &str, uid: &str) -> bool {
        self.get(plugin).is_some_and(|s| s.held.lock().unwrap().contains(uid))
    }

    pub fn stop(&self, id: &str) {
        if let Some(s) = self.running.lock().unwrap().remove(id) {
            s.kill();
        }
    }

    /// Kills every service (lock, logout, exit).
    pub fn stop_all(&self) {
        let all: Vec<Arc<Service>> = self.running.lock().unwrap().drain().map(|(_, s)| s).collect();
        for s in all {
            s.kill();
        }
        self.ended.lock().unwrap().clear();
    }

    /// Sends an action to a running service.
    pub async fn action(&self, plugin: &str, msg: Value) -> CmdResult<Option<String>> {
        let s = self.get(plugin).ok_or_else(|| CmdError::new("plugin", "The plugin is not running. Unlock the vault or check it in Plugins."))?;
        let reply = tauri::async_runtime::spawn_blocking(move || s.request(msg))
            .await
            .map_err(|e| CmdError::new("plugin", e.to_string()))?
            .map_err(|e| CmdError::new("plugin", e))?;
        Ok(reply["notify"].as_str().map(String::from))
    }

    /// Status for the plugin's tab: the plugin's own status when it runs, otherwise why not.
    pub async fn status(&self, app: &AppHandle, plugin: &str) -> Value {
        if let Some(s) = self.get(plugin) {
            let reply = tauri::async_runtime::spawn_blocking(move || s.request(json!({ "type": "status" }))).await;
            return match reply {
                Ok(Ok(r)) => json!({ "running": true, "status": r["status"] }),
                Ok(Err(e)) => json!({ "running": true, "reason": e }),
                Err(e) => json!({ "running": true, "reason": e.to_string() }),
            };
        }
        let reason = if let Some(e) = self.ended.lock().unwrap().get(plugin) {
            e.clone()
        } else if app.state::<Core>().require_unlocked().is_err() {
            "Runs while the vault is unlocked.".to_string()
        } else {
            "Not running.".to_string()
        };
        json!({ "running": false, "reason": reason })
    }

    pub async fn command(&self, plugin: &str, command: &str) -> CmdResult<Option<String>> {
        self.action(plugin, json!({ "type": "command", "command": command })).await
    }
}

/// Starts the services that may run now and stops the others. Changed plugins (new hash) are
/// restarted; `restart` restarts one regardless (an option changed, or the user asked).
pub async fn sync(app: &AppHandle, restart: Option<&str>) {
    let services = app.state::<Services>();
    let core = app.state::<Core>();
    let policy = Policy::of(&core);
    let unlocked = core.require_unlocked().is_ok();
    let wanted: Vec<(Manifest, PathBuf, Option<String>)> = if unlocked { app.state::<PluginHost>().services(&policy) } else { Vec::new() };

    {
        let running = services.running.lock().unwrap();
        let stale: Vec<String> = running
            .iter()
            .filter(|(id, s)| {
                restart == Some(id.as_str())
                    || !s.alive.load(Ordering::SeqCst)
                    || !wanted.iter().any(|(m, _, h)| &m.id == *id && *h == s.hash)
            })
            .map(|(id, _)| id.clone())
            .collect();
        drop(running);
        for id in stale {
            services.stop(&id);
        }
    }
    services.ended.lock().unwrap().retain(|id, _| wanted.iter().any(|(m, _, _)| &m.id == id) && restart != Some(id.as_str()));

    for (manifest, dir, hash) in wanted {
        if services.running.lock().unwrap().contains_key(&manifest.id) || services.ended.lock().unwrap().contains_key(&manifest.id) {
            continue;
        }
        match start(app, &manifest, &dir, hash) {
            Ok(s) => {
                services.running.lock().unwrap().insert(manifest.id.clone(), s.clone());
                let settings = settings_of(&policy, app, &manifest.id);
                if s.send(&json!({ "type": "start", "settings": settings })).is_ok() {
                    feed(app, &manifest, &s, &settings).await;
                }
            }
            Err(e) => {
                services.ended.lock().unwrap().insert(manifest.id.clone(), e);
            }
        }
    }
}

/// Hands the matching entries to every running service again (after a vault sync).
pub async fn refeed(app: &AppHandle) {
    let services = app.state::<Services>();
    let policy = Policy::of(&app.state::<Core>());
    for (manifest, _, _) in app.state::<PluginHost>().services(&policy) {
        if let Some(s) = services.get(&manifest.id) {
            let settings = settings_of(&policy, app, &manifest.id);
            feed(app, &manifest, &s, &settings).await;
        }
    }
}

fn settings_of(policy: &Policy, app: &AppHandle, plugin: &str) -> Value {
    Value::Object(app.state::<PluginHost>().setting_values(policy, plugin))
}

fn start(app: &AppHandle, manifest: &Manifest, dir: &std::path::Path, hash: Option<String>) -> Result<Arc<Service>, String> {
    let entry = dir.join(manifest.entry.as_deref().ok_or("The plugin has no entry file.")?);
    if !entry.starts_with(dir) || !entry.is_file() {
        return Err("The plugin's entry file is missing.".into());
    }
    let mut cmd = interpreter(&entry);
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).creation_flags(CREATE_NO_WINDOW);
    let mut child = cmd.spawn().map_err(|e| format!("Cannot start the plugin: {e}"))?;
    if let Some(job) = job() {
        unsafe { AssignProcessToJobObject(job as _, child.as_raw_handle() as _) };
    }
    let stdin = child.stdin.take().ok_or("no stdin")?;
    let stdout = child.stdout.take().ok_or("no stdout")?;
    let stderr = child.stderr.take().ok_or("no stderr")?;
    let s = Arc::new(Service {
        hash,
        child: Mutex::new(child),
        stdin: Mutex::new(stdin),
        pending: Mutex::new(HashMap::new()),
        next_id: AtomicU64::new(1),
        held: Mutex::new(HashSet::new()),
        stderr: Mutex::new(VecDeque::new()),
        alive: AtomicBool::new(true),
    });

    let err_side = s.clone();
    std::thread::Builder::new()
        .name(format!("plugin-{}-stderr", manifest.id))
        .spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                let mut tail = err_side.stderr.lock().unwrap();
                tail.push_back(line.chars().take(500).collect());
                if tail.len() > STDERR_LINES {
                    tail.pop_front();
                }
            }
        })
        .map_err(|e| e.to_string())?;

    let out_side = s.clone();
    let plugin = manifest.id.clone();
    let app = app.clone();
    std::thread::Builder::new()
        .name(format!("plugin-{}-stdout", manifest.id))
        .spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                let Ok(msg) = serde_json::from_str::<Value>(&line) else { continue };
                match msg["type"].as_str() {
                    Some("result") => {
                        if let Some(tx) = msg["id"].as_u64().and_then(|id| out_side.pending.lock().unwrap().remove(&id)) {
                            let _ = tx.send(msg);
                        }
                    }
                    Some("held") => {
                        let uids = msg["uids"].as_array().into_iter().flatten().filter_map(|u| u.as_str().map(String::from)).collect();
                        *out_side.held.lock().unwrap() = uids;
                    }
                    Some("log") => {
                        let view = RecordView {
                            uid: msg["uid"].as_str().unwrap_or("").to_string(),
                            meta: json!({ "title": msg["title"].as_str().unwrap_or("") }),
                        };
                        let action: String = msg["action"].as_str().unwrap_or("event").chars().take(40).collect();
                        log_activity(&plugin, &action, &view, None, &[], "ok");
                    }
                    _ => {}
                }
            }
            // The process ended. Unless KeeperPass stopped it, remember why for the tab.
            if out_side.alive.swap(false, Ordering::SeqCst) {
                let _ = out_side.child.lock().unwrap().wait();
                let why = out_side.last_error().unwrap_or_else(|| "The plugin stopped.".into());
                app.state::<Services>().ended.lock().unwrap().insert(plugin.clone(), why);
            }
            out_side.pending.lock().unwrap().clear();
        })
        .map_err(|e| e.to_string())?;
    Ok(s)
}

/// Sends the entries the manifest's feed matches, with the secrets the plugin was approved for.
async fn feed(app: &AppHandle, manifest: &Manifest, s: &Service, settings: &Value) {
    let Some(f) = manifest.service.as_ref().and_then(|sv| sv.feed.as_ref()) else { return };
    let mut entries = Vec::new();
    let on = f.when_setting.as_ref().is_none_or(|k| settings[k] == Value::Bool(true));
    let core = app.state::<Core>();
    if on {
        let Ok(tree) = core.engine.call("vault.tree", Value::Null).await else { return };
        for rec in tree["records"].as_array().into_iter().flatten() {
            let Some(uid) = rec["uid"].as_str() else { continue };
            let view = RecordView { uid: uid.to_string(), meta: rec.clone() };
            let type_ok = f.record_types.is_empty() || f.record_types.iter().any(|t| t == view.record_type());
            if !type_ok || !f.has_fields.iter().all(|n| view.has(n)) {
                continue;
            }
            match entry_payload(&core, manifest, &view).await {
                Ok((public, secrets, fields)) => {
                    let names: Vec<&str> = fields.iter().map(String::as_str).collect();
                    log_activity(&manifest.id, "feed", &view, None, &names, "ok");
                    entries.push(json!({ "entry": public, "secrets": secrets }));
                }
                Err(e) => log_activity(&manifest.id, "feed", &view, None, &[], &format!("error: {}", e.message)),
            }
        }
    }
    // Locked while reading the vault: hand over nothing.
    if core.require_unlocked().is_err() {
        return;
    }
    let msg = json!({ "type": "entries", "entries": entries });
    drop(entries);
    let _ = s.send(&msg);
}

/// Builds the action message for a service: like a one-shot process run, but over the pipe.
pub async fn action_message(
    core: &Core,
    manifest: &Manifest,
    view: &RecordView,
    action: &str,
    target: Option<&str>,
    params: &Value,
) -> CmdResult<(Value, Vec<String>)> {
    let (public, secrets, fields): (Map<String, Value>, Map<String, Value>, Vec<String>) = entry_payload(core, manifest, view).await?;
    Ok((
        json!({ "type": "action", "action": action, "target": target, "params": params, "entry": public, "secrets": secrets }),
        fields,
    ))
}
