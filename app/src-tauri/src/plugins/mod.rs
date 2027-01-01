//! Plugin host (SPEC §7).
//!
//! Plugins contribute actions. Matching runs here over non-secret metadata only. A plugin acts on
//! the one entry the user chose; secret values are fetched just in time, handed over, zeroed,
//! and every handover is written to the activity log (names only, never values).
//!
//! Runtimes: `builtin` (compiled in) and `process` (the user's own scripts and programs, off
//! unless "trusted scripts" is on, each approved by hash). A process plugin with a `[service]`
//! table runs in the background while the vault is unlocked (see `service`). `wasm` is planned
//! and not loaded yet.

mod command;
pub mod matchers;
mod rdp;
pub mod service;

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Manager};
use zeroize::Zeroizing;

use crate::{CmdError, CmdResult, Core};

const BUILTIN: [&str; 2] = [include_str!("builtin/rdp.toml"), include_str!("builtin/command.toml")];

pub const URL_OVERRIDE_FIELD: &str = "keeperpass:url-override";
pub const DEFAULT_ACTION_FIELD: &str = "keeperpass:default-action";
/// Free text naming the VPN an entry needs; shown as a reminder when an action runs.
pub const VPN_FIELD: &str = "keeperpass:vpn";

// ---------------------------------------------------------------------------------------------
// Manifest

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Manifest {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default = "builtin_runtime")]
    pub runtime: String,
    pub entry: Option<String>,
    pub description: Option<String>,
    #[serde(default, rename = "action")]
    pub actions: Vec<ActionDef>,
    #[serde(default)]
    pub permissions: Permissions,
    /// A tab of its own in the Plugins dialog, shown while the plugin is on.
    pub tab: Option<TabDef>,
    /// Runs in the background while the vault is unlocked (process plugins).
    pub service: Option<ServiceDef>,
    /// Options the plugin's tab shows; values are kept per plugin in the settings.
    #[serde(default, rename = "setting")]
    pub settings: Vec<SettingDef>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TabDef {
    pub label: String,
    /// Buttons that send a `command` to the running service.
    #[serde(default, rename = "button")]
    pub buttons: Vec<TabButton>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TabButton {
    pub command: String,
    pub label: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ServiceDef {
    pub feed: Option<FeedDef>,
}

/// Entries handed to a service when it starts (and after a vault sync), with the secrets of
/// `permissions.fields`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct FeedDef {
    #[serde(default)]
    pub has_fields: Vec<String>,
    #[serde(default)]
    pub record_types: Vec<String>,
    /// Only while this bool option of the plugin is on.
    pub when_setting: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SettingDef {
    pub id: String,
    /// "bool", "number" or "string".
    #[serde(rename = "type")]
    pub kind: String,
    pub label: String,
    pub hint: Option<String>,
    pub default: Option<toml::Value>,
}

impl SettingDef {
    fn default_value(&self) -> Value {
        self.default.as_ref().map(toml_to_json).unwrap_or(match self.kind.as_str() {
            "bool" => Value::Bool(false),
            "number" => json!(0),
            _ => json!(""),
        })
    }

    fn accepts(&self, v: &Value) -> bool {
        match self.kind.as_str() {
            "bool" => v.is_boolean(),
            "number" => v.is_number(),
            "string" => v.is_string(),
            _ => false,
        }
    }
}

fn builtin_runtime() -> String {
    "builtin".into()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ActionDef {
    pub id: String,
    pub label: String,
    pub icon: Option<String>,
    #[serde(default)]
    pub default_for_schemes: Vec<String>,
    #[serde(default, rename = "match")]
    pub matcher: Match,
    #[serde(default)]
    pub params: BTreeMap<String, ParamDef>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Match {
    #[serde(default)]
    pub record_types: Vec<String>,
    #[serde(default)]
    pub url_schemes: Vec<String>,
    #[serde(default)]
    pub content: Vec<ContentMatch>,
    /// Offered when the entry has these fields (presence only; values are not read).
    #[serde(default)]
    pub has_fields: Vec<String>,
    /// Offered when keeperpass:url-override starts with this prefix.
    pub url_override_prefix: Option<String>,
    /// Targets with these ports are dropped.
    #[serde(default)]
    pub exclude_ports: Vec<u16>,
    /// For service plugins: offered only if the running service holds (true) or does not hold
    /// (false) something of this entry (its `held` list).
    pub service_holds: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ContentMatch {
    pub fields: Vec<String>,
    pub pattern: String,
    pub regex: Option<String>,
    /// Only targets with one of these ports.
    #[serde(default)]
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ParamDef {
    #[serde(rename = "type")]
    pub kind: String,
    pub default: Option<toml::Value>,
    pub label: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Permissions {
    #[serde(default)]
    pub fields: Vec<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

// ---------------------------------------------------------------------------------------------
// Loaded plugins

pub struct Plugin {
    pub manifest: Manifest,
    pub dir: Option<PathBuf>,
    pub hash: Option<String>,
    /// Content-match regexes, compiled once.
    regexes: HashMap<(usize, usize), Regex>,
}

impl Plugin {
    fn new(manifest: Manifest, dir: Option<PathBuf>, hash: Option<String>) -> Self {
        let mut regexes = HashMap::new();
        for (ai, a) in manifest.actions.iter().enumerate() {
            for (ci, c) in a.matcher.content.iter().enumerate() {
                if let Some(re) = c.regex.as_deref().and_then(|r| regex::RegexBuilder::new(r).size_limit(1 << 18).build().ok()) {
                    regexes.insert((ai, ci), re);
                }
            }
        }
        Self { manifest, dir, hash, regexes }
    }

    pub fn is_builtin(&self) -> bool {
        self.manifest.runtime == "builtin" && self.dir.is_none()
    }
}

/// What the user allowed: built-in plugins they turned on, and whether approved scripts run.
#[derive(Clone, Default)]
pub struct Policy {
    pub trusted_scripts: bool,
    pub enabled_builtins: Vec<String>,
    /// Values of the plugins' own options.
    pub plugin_settings: BTreeMap<String, serde_json::Map<String, Value>>,
}

impl Policy {
    pub fn of(core: &Core) -> Self {
        let s = core.settings.lock().unwrap();
        Self { trusted_scripts: s.trusted_scripts, enabled_builtins: s.enabled_plugins.clone(), plugin_settings: s.plugin_settings.clone() }
    }

    fn value(&self, p: &Plugin, def: &SettingDef) -> Value {
        self.plugin_settings
            .get(&p.manifest.id)
            .and_then(|m| m.get(&def.id))
            .filter(|v| def.accepts(v))
            .cloned()
            .unwrap_or_else(|| def.default_value())
    }
}



#[derive(Default)]
pub struct PluginHost {
    plugins: RwLock<Vec<Plugin>>,
    errors: Mutex<Vec<String>>,
}

#[derive(Default, Serialize, Deserialize)]
struct Approvals(BTreeMap<String, String>);

fn data_dir(env: &str) -> Option<PathBuf> {
    std::env::var_os(env).map(|d| Path::new(&d).join("KeeperPass"))
}

pub fn user_plugin_dir() -> Option<PathBuf> {
    data_dir("APPDATA").map(|d| d.join("plugins"))
}

fn approvals_path() -> Option<PathBuf> {
    data_dir("LOCALAPPDATA").map(|d| d.join("plugin-approvals.json"))
}

fn load_approvals() -> Approvals {
    approvals_path()
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_approvals(a: &Approvals) -> std::io::Result<()> {
    let p = approvals_path().ok_or_else(|| std::io::Error::other("LOCALAPPDATA is not set"))?;
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(p, serde_json::to_vec_pretty(a).map_err(std::io::Error::other)?)
}

impl PluginHost {
    pub fn load() -> Self {
        let host = Self::default();
        host.reload();
        host
    }

    /// (Re)reads built-in manifests and the user's plugin folder.
    pub fn reload(&self) {
        let mut plugins = Vec::new();
        let mut errors = Vec::new();
        for src in BUILTIN {
            match toml::from_str::<Manifest>(src) {
                Ok(m) => plugins.push(Plugin::new(m, None, None)),
                Err(e) => errors.push(format!("built-in manifest: {e}")),
            }
        }
        if let Some(root) = user_plugin_dir() {
            for dir in std::fs::read_dir(&root).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_dir()) {
                match read_user_plugin(&dir) {
                    Ok(p) if plugins.iter().any(|x: &Plugin| x.manifest.id == p.manifest.id) => {
                        errors.push(format!("{}: id '{}' is already used", dir.display(), p.manifest.id))
                    }
                    Ok(p) => plugins.push(p),
                    Err(e) => errors.push(format!("{}: {e}", dir.display())),
                }
            }
        }
        *self.plugins.write().unwrap() = plugins;
        *self.errors.lock().unwrap() = errors;
    }

    pub fn approve(&self, id: &str) -> Result<(), String> {
        let plugins = self.plugins.read().unwrap();
        let p = plugins.iter().find(|p| p.manifest.id == id).ok_or("Unknown plugin.")?;
        let hash = p.hash.clone().ok_or("Built-in plugins need no approval.")?;
        let mut a = load_approvals();
        a.0.insert(id.to_string(), hash);
        save_approvals(&a).map_err(|e| e.to_string())
    }

    pub fn revoke(&self, id: &str) -> Result<(), String> {
        let mut a = load_approvals();
        a.0.remove(id);
        save_approvals(&a).map_err(|e| e.to_string())
    }

    /// Whether a plugin may run now.
    fn status(&self, p: &Plugin, policy: &Policy, approvals: &Approvals) -> &'static str {
        if p.is_builtin() {
            return if policy.enabled_builtins.iter().any(|id| *id == p.manifest.id) { "builtin" } else { "off" };
        }
        if p.manifest.runtime != "process" {
            return "unsupported";
        }
        match approvals.0.get(&p.manifest.id) {
            None => "needs-approval",
            Some(h) if Some(h) != p.hash.as_ref() => "changed",
            Some(_) if !policy.trusted_scripts => "disabled",
            Some(_) => "enabled",
        }
    }

    pub fn list(&self, policy: &Policy) -> Value {
        let approvals = load_approvals();
        let plugins = self.plugins.read().unwrap();
        json!({
            "plugins": plugins.iter().map(|p| json!({
                "id": p.manifest.id,
                "name": p.manifest.name,
                "version": p.manifest.version,
                "runtime": p.manifest.runtime,
                "description": p.manifest.description,
                "dir": p.dir,
                "hash": p.hash,
                "builtin": p.is_builtin(),
                "status": self.status(p, policy, &approvals),
                "actions": p.manifest.actions.iter().map(|a| a.label.clone()).collect::<Vec<_>>(),
                "permissions": p.manifest.permissions,
                "tab": p.manifest.tab,
                "service": service::Services::is_service(&p.manifest),
                "feed": p.manifest.service.as_ref().and_then(|s| s.feed.clone()),
                "settings": p.manifest.settings.iter().map(|d| json!({
                    "id": d.id,
                    "type": d.kind,
                    "label": d.label,
                    "hint": d.hint,
                    "value": policy.value(p, d),
                })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "errors": *self.errors.lock().unwrap(),
            "folder": user_plugin_dir(),
        })
    }

    /// Whether the plugin's tab declares this command button.
    pub fn has_button(&self, plugin: &str, command: &str) -> bool {
        let plugins = self.plugins.read().unwrap();
        plugins.iter().any(|p| p.manifest.id == plugin && p.manifest.tab.as_ref().is_some_and(|t| t.buttons.iter().any(|b| b.command == command)))
    }

    /// Service plugins that may run now: manifest, folder and approved hash.
    pub fn services(&self, policy: &Policy) -> Vec<(Manifest, PathBuf, Option<String>)> {
        let approvals = load_approvals();
        let plugins = self.plugins.read().unwrap();
        plugins
            .iter()
            .filter(|p| service::Services::is_service(&p.manifest) && self.status(p, policy, &approvals) == "enabled")
            .filter_map(|p| p.dir.clone().map(|d| (p.manifest.clone(), d, p.hash.clone())))
            .collect()
    }

    /// Every option of a plugin with its current value.
    pub fn setting_values(&self, policy: &Policy, plugin: &str) -> serde_json::Map<String, Value> {
        let plugins = self.plugins.read().unwrap();
        plugins
            .iter()
            .find(|p| p.manifest.id == plugin)
            .map(|p| p.manifest.settings.iter().map(|d| (d.id.clone(), policy.value(p, d))).collect())
            .unwrap_or_default()
    }

    /// Checks a new value for a plugin's option.
    pub fn check_setting(&self, plugin: &str, key: &str, value: &Value) -> Result<(), String> {
        let plugins = self.plugins.read().unwrap();
        let p = plugins.iter().find(|p| p.manifest.id == plugin).ok_or("Unknown plugin.")?;
        let def = p.manifest.settings.iter().find(|d| d.id == key).ok_or("Unknown option.")?;
        if def.accepts(value) {
            Ok(())
        } else {
            Err(format!("{} expects a {} value.", def.label, def.kind))
        }
    }

    /// Actions offered for an entry, one per target.
    /// `holds(plugin)`: whether that running service plugin holds something of this entry.
    pub fn offered(&self, view: &RecordView, policy: &Policy, holds: &dyn Fn(&str) -> bool) -> Vec<Value> {
        let approvals = load_approvals();
        let pinned = view.custom(DEFAULT_ACTION_FIELD);
        let plugins = self.plugins.read().unwrap();
        let mut out = Vec::new();
        for p in plugins.iter() {
            let status = self.status(p, policy, &approvals);
            if status != "builtin" && status != "enabled" {
                continue;
            }
            for (ai, a) in p.manifest.actions.iter().enumerate() {
                let Some(targets) = evaluate(p, ai, a, view, &|| holds(&p.manifest.id)) else { continue };
                let reference = format!("plugin:{}/{}", p.manifest.id, a.id);
                let is_pinned = pinned.as_deref() == Some(reference.as_str());
                let entries: Vec<Option<String>> = if targets.is_empty() { vec![None] } else { targets.into_iter().map(Some).collect() };
                for target in entries {
                    out.push(json!({
                        "plugin": p.manifest.id,
                        "plugin_name": p.manifest.name,
                        "action": a.id,
                        "label": a.label,
                        "icon": a.icon,
                        "target": target,
                        "params": a.params.iter().map(|(k, d)| json!({
                            "name": k,
                            "type": d.kind,
                            "label": d.label.clone().unwrap_or_else(|| k.clone()),
                            "default": d.default.as_ref().map(toml_to_json).unwrap_or(Value::Null),
                        })).collect::<Vec<_>>(),
                        "pinned": is_pinned,
                        "reference": reference,
                    }));
                }
            }
        }
        // Pinned action first.
        out.sort_by_key(|v| !v["pinned"].as_bool().unwrap_or(false));
        out
    }

    /// The action that claims a URL scheme (`default_for_schemes`).
    pub fn for_scheme(&self, scheme: &str, policy: &Policy) -> Option<(String, String)> {
        let approvals = load_approvals();
        let plugins = self.plugins.read().unwrap();
        plugins.iter().filter(|p| matches!(self.status(p, policy, &approvals), "builtin" | "enabled")).find_map(|p| {
            p.manifest
                .actions
                .iter()
                .find(|a| a.default_for_schemes.iter().any(|s| s.eq_ignore_ascii_case(scheme)))
                .map(|a| (p.manifest.id.clone(), a.id.clone()))
        })
    }

    /// Manifest and run permission for a plugin action.
    pub fn resolve(&self, plugin: &str, action: &str, policy: &Policy) -> Result<(Manifest, Option<PathBuf>), String> {
        let approvals = load_approvals();
        let plugins = self.plugins.read().unwrap();
        let p = plugins.iter().find(|p| p.manifest.id == plugin).ok_or("Unknown plugin.")?;
        match self.status(p, policy, &approvals) {
            "builtin" | "enabled" => {}
            "off" => return Err(format!("The {} plugin is turned off. Turn it on in Plugins.", p.manifest.name)),
            "disabled" => return Err("Scripts are turned off. Enable trusted scripts in Plugins.".into()),
            "changed" => return Err("This plugin changed since you approved it. Review it in Plugins.".into()),
            "needs-approval" => return Err("This plugin is not approved yet. Review it in Plugins.".into()),
            _ => return Err("This plugin type is not supported yet.".into()),
        }
        if !p.manifest.actions.iter().any(|a| a.id == action) {
            return Err("Unknown action.".into());
        }
        Ok((p.manifest.clone(), p.dir.clone()))
    }
}

fn read_user_plugin(dir: &Path) -> Result<Plugin, String> {
    let manifest_bytes = std::fs::read(dir.join("plugin.toml")).map_err(|e| format!("plugin.toml: {e}"))?;
    let manifest: Manifest = toml::from_str(std::str::from_utf8(&manifest_bytes).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    hasher.update(&manifest_bytes);
    if let Some(entry) = &manifest.entry {
        let path = dir.join(entry);
        if !path.starts_with(dir) || entry.contains("..") {
            return Err("entry must be inside the plugin folder".into());
        }
        hasher.update(std::fs::read(&path).map_err(|e| format!("{entry}: {e}"))?);
    } else if manifest.runtime != "builtin" {
        return Err("entry is missing".into());
    }
    let hash = hex(&hasher.finalize());
    Ok(Plugin::new(manifest, Some(dir.to_path_buf()), Some(hash)))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn toml_to_json(v: &toml::Value) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

/// None: not offered. Some(targets): offered, with these targets (maybe none).
fn evaluate(p: &Plugin, ai: usize, a: &ActionDef, view: &RecordView, holds: &dyn Fn() -> bool) -> Option<Vec<String>> {
    let m = &a.matcher;
    let mut hit = false;
    let mut targets: Vec<String> = Vec::new();

    match m.service_holds {
        Some(want) if holds() != want => return None,
        Some(true) => hit = true,
        _ => {}
    }
    if let Some(prefix) = &m.url_override_prefix {
        if view.custom(URL_OVERRIDE_FIELD).is_some_and(|v| v.trim().to_lowercase().starts_with(&prefix.to_lowercase())) {
            hit = true;
        }
    }
    if !m.has_fields.is_empty() && m.has_fields.iter().all(|f| view.has(f)) {
        hit = true;
    }
    for scheme in &m.url_schemes {
        for url in view.values_of("url") {
            if let Some((s, authority)) = matchers::url_parts(&url) {
                if s.eq_ignore_ascii_case(scheme) {
                    hit = true;
                    targets.push(authority);
                }
            }
        }
    }
    for (ci, c) in m.content.iter().enumerate() {
        let re = p.regexes.get(&(ai, ci));
        for (name, value) in view.matchable() {
            if !c.fields.iter().any(|f| field_selected(f, &name)) {
                continue;
            }
            for t in matchers::find(&c.pattern, re, &value) {
                if c.ports.is_empty() || matchers::port_of(&t).is_some_and(|port| c.ports.contains(&port)) {
                    targets.push(t);
                }
            }
        }
    }
    let record_type_hit = m.record_types.iter().any(|t| t == view.record_type());
    if record_type_hit && targets.is_empty() {
        targets.extend(view.values_of("host"));
    }

    targets.retain(|t| matchers::port_of(t).is_none_or(|port| !m.exclude_ports.contains(&port)));
    let mut seen = std::collections::HashSet::new();
    targets.retain(|t| seen.insert(t.to_lowercase()));

    (hit || record_type_hit || !targets.is_empty()).then_some(targets)
}

fn field_selected(selector: &str, name: &str) -> bool {
    selector == name || (selector == "custom:*" && name.starts_with("custom:")) || selector == "*"
}

// ---------------------------------------------------------------------------------------------
// The entry a plugin acts on

/// Non-secret metadata of one entry (from the engine's `record.meta`) plus secret references.
pub struct RecordView {
    pub uid: String,
    pub meta: Value,
}

impl RecordView {
    pub fn title(&self) -> &str {
        self.meta["title"].as_str().unwrap_or("")
    }

    pub fn record_type(&self) -> &str {
        self.meta["type"].as_str().unwrap_or("")
    }

    fn fields(&self) -> &[Value] {
        self.meta["fields"].as_array().map(|v| v.as_slice()).unwrap_or(&[])
    }

    fn secrets(&self) -> &[Value] {
        self.meta["secrets"].as_array().map(|v| v.as_slice()).unwrap_or(&[])
    }

    /// (matcher field name, value) of every public value: "title", the field type, or "custom:<label>".
    pub fn matchable(&self) -> Vec<(String, String)> {
        let mut out = vec![("title".to_string(), self.title().to_string())];
        for f in self.fields() {
            let label = f["label"].as_str().unwrap_or("");
            if label.to_lowercase().starts_with("keeperpass:") {
                continue;
            }
            let name = if f["custom"] == true { format!("custom:{label}") } else { f["type"].as_str().unwrap_or("").to_string() };
            for v in value_strings(f) {
                out.push((name.clone(), v));
            }
        }
        out
    }

    pub fn values_of(&self, ty: &str) -> Vec<String> {
        self.fields().iter().filter(|f| f["type"] == ty).flat_map(value_strings).filter(|v| !v.is_empty()).collect()
    }

    /// A keeperpass:* (or other labelled) custom value.
    pub fn custom(&self, label: &str) -> Option<String> {
        self.fields()
            .iter()
            .filter(|f| f["label"].as_str().is_some_and(|l| l.eq_ignore_ascii_case(label)))
            .flat_map(value_strings)
            .find(|v| !v.trim().is_empty())
    }

    /// A public value by name: login, url, host, email, title, custom:<label> or a field type.
    pub fn public(&self, name: &str) -> Option<String> {
        if name == "title" {
            return Some(self.title().to_string());
        }
        if let Some(label) = name.strip_prefix("custom:") {
            return self.custom(label);
        }
        let primary = self.fields().iter().filter(|f| f["type"] == name).find(|f| f["custom"] != true);
        primary
            .map(value_strings)
            .and_then(|v| v.into_iter().find(|x| !x.is_empty()))
            .or_else(|| self.values_of(name).into_iter().next())
    }

    /// The reference of a secret by name: password, notes, totp, privateKey, publicKey,
    /// passphrase, custom:<label> or a field type.
    pub fn secret_ref(&self, name: &str) -> Option<String> {
        let label_is = |s: &Value, l: &str| s["label"].as_str().is_some_and(|x| x.eq_ignore_ascii_case(l));
        let pick = |pred: &dyn Fn(&Value) -> bool| self.secrets().iter().find(|s| pred(s)).and_then(|s| s["ref"].as_str().map(String::from));
        match name {
            "notes" => pick(&|s| s["type"] == "note"),
            "totp" => pick(&|s| s["type"] == "oneTimeCode" || s["type"] == "otp"),
            "passphrase" => pick(&|s| label_is(s, "passphrase")).or_else(|| {
                (self.record_type() == "sshKeys").then(|| pick(&|s| s["type"] == "password")).flatten()
            }),
            "password" => pick(&|s| s["type"] == "password" && !label_is(s, "passphrase")).or_else(|| pick(&|s| s["type"] == "password")),
            _ => match name.strip_prefix("custom:") {
                Some(label) => pick(&|s| label_is(s, label)),
                None => pick(&|s| s["type"] == name),
            },
        }
    }

    pub fn has(&self, name: &str) -> bool {
        self.public(name).is_some() || self.secret_ref(name).is_some()
    }
}

fn value_strings(field: &Value) -> Vec<String> {
    field["values"]
        .as_array()
        .map(|vs| {
            vs.iter()
                .filter_map(|v| match v {
                    Value::String(s) => Some(s.clone()),
                    Value::Object(o) => {
                        // host: {hostName, port}
                        let host = o.get("hostName").or_else(|| o.get("HostName")).and_then(|x| x.as_str());
                        let port = o.get("port").or_else(|| o.get("Port")).and_then(|x| x.as_str()).filter(|p| !p.is_empty());
                        match (host, port) {
                            (Some(h), Some(p)) if !h.is_empty() => Some(format!("{h}:{p}")),
                            (Some(h), _) if !h.is_empty() => Some(h.to_string()),
                            _ => Some(o.values().filter_map(|x| x.as_str()).filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" ")),
                        }
                    }
                    Value::Null => None,
                    other => Some(other.to_string()),
                })
                .collect()
        })
        .unwrap_or_default()
}

pub async fn load_view(core: &Core, uid: &str) -> CmdResult<RecordView> {
    core.require_unlocked()?;
    let meta = core.engine.call("record.meta", json!({ "uid": uid })).await?;
    Ok(RecordView { uid: uid.to_string(), meta })
}

/// Fetches one named value (public or secret) just in time.
pub async fn fetch(core: &Core, view: &RecordView, name: &str) -> CmdResult<Option<Zeroizing<String>>> {
    if let Some(v) = view.public(name) {
        return Ok(Some(Zeroizing::new(v)));
    }
    if name == "totp" {
        let Some(r) = view.secret_ref("totp") else { return Ok(None) };
        let code = core.engine.call("totp.code", json!({ "uid": view.uid, "ref": r })).await?;
        return Ok(Some(Zeroizing::new(code["code"].as_str().unwrap_or("").to_string())));
    }
    let Some(r) = view.secret_ref(name) else { return Ok(None) };
    let bytes = core.engine.get_secret(view.uid.clone(), r).await?;
    let text = std::str::from_utf8(&bytes).map_err(|_| CmdError::new("encoding", "Value is not text."))?;
    Ok(Some(Zeroizing::new(text.to_string())))
}

// ---------------------------------------------------------------------------------------------
// Activity log (SPEC §7.6): who received which fields, never the values.

fn activity_path() -> Option<PathBuf> {
    data_dir("LOCALAPPDATA").map(|d| d.join("activity.log"))
}

pub fn log_activity(plugin: &str, action: &str, view: &RecordView, target: Option<&str>, fields: &[&str], outcome: &str) {
    let Some(path) = activity_path() else { return };
    let line = json!({
        "time": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        "plugin": plugin,
        "action": action,
        "record": view.uid,
        "title": view.title(),
        "target": target,
        "fields": fields,
        "outcome": outcome,
    });
    use std::io::Write;
    if let Some(d) = path.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "{line}");
    }
}

pub fn read_activity(limit: usize) -> Vec<Value> {
    let Some(path) = activity_path() else { return Vec::new() };
    let text = std::fs::read_to_string(path).unwrap_or_default();
    text.lines().rev().take(limit).filter_map(|l| serde_json::from_str(l).ok()).collect()
}

// ---------------------------------------------------------------------------------------------
// Running actions

/// Runs a plugin action on one entry. Returns an optional message for the user.
pub async fn run(app: &AppHandle, uid: &str, plugin: &str, action: &str, target: Option<String>, params: Value) -> CmdResult<Value> {
    let core = app.state::<Core>();
    let host = app.state::<PluginHost>();
    let policy = Policy::of(&core);
    let (manifest, dir) = host.resolve(plugin, action, &policy).map_err(|e| CmdError::new("plugin", e))?;
    let view = load_view(&core, uid).await?;
    let param = |name: &str| -> Value {
        params.get(name).cloned().filter(|v| !v.is_null()).unwrap_or_else(|| {
            manifest.actions.iter().find(|a| a.id == action).and_then(|a| a.params.get(name)).and_then(|d| d.default.as_ref()).map(toml_to_json).unwrap_or(Value::Null)
        })
    };

    let result = match (manifest.runtime.as_str(), plugin, dir) {
        ("builtin", "rdp", None) => rdp::connect(&core, &view, target.as_deref(), param("admin") == true, param("multimon") == true).await,
        ("builtin", "command", None) => command::run_override(app, &core, &view).await,
        ("process", _, Some(_)) if service::Services::is_service(&manifest) => {
            let mut all = params.as_object().cloned().unwrap_or_default();
            if let Some(a) = manifest.actions.iter().find(|a| a.id == action) {
                for k in a.params.keys() {
                    all.insert(k.clone(), param(k));
                }
            }
            match service::action_message(&core, &manifest, &view, action, target.as_deref(), &Value::Object(all)).await {
                Ok((msg, fields)) => {
                    let reply = app.state::<service::Services>().action(plugin, msg).await;
                    reply.map(|notify| json!({ "message": notify, "_fields": fields }))
                }
                Err(e) => Err(e),
            }
        }
        ("process", _, Some(dir)) => command::run_process(app, &core, &manifest, &dir, action, &view, target.as_deref(), &params).await,
        _ => Err(CmdError::new("plugin", "This plugin cannot run.")),
    };

    let (fields, outcome) = match &result {
        Ok(v) => (v["_fields"].as_array().cloned().unwrap_or_default(), "ok".to_string()),
        Err(e) => (Vec::new(), format!("error: {}", e.message)),
    };
    let names: Vec<&str> = fields.iter().filter_map(|f| f.as_str()).collect();
    log_activity(plugin, action, &view, target.as_deref(), &names, &outcome);
    let vpn = view.custom(VPN_FIELD);
    result.map(|v| with_vpn_reminder(v, vpn.as_deref()))
}

/// Drops the internal `_fields` and adds "Needs VPN: …" to the result message.
fn with_vpn_reminder(mut v: Value, vpn: Option<&str>) -> Value {
    if !v.is_object() {
        v = json!({});
    }
    let o = v.as_object_mut().unwrap();
    o.remove("_fields");
    if let Some(vpn) = vpn.map(str::trim).filter(|s| !s.is_empty()) {
        let reminder = format!("Needs VPN: {vpn}.");
        let message = match o.get("message").and_then(|m| m.as_str()).filter(|m| !m.is_empty()) {
            Some(m) => format!("{m} {reminder}"),
            None => reminder,
        };
        o.insert("message".into(), Value::String(message));
    }
    v
}

/// Opens an entry's URL: per-entry override, then a plugin claiming the scheme, then Windows.
pub async fn open_entry_url(app: &AppHandle, uid: &str) -> CmdResult<Value> {
    let core = app.state::<Core>();
    let host = app.state::<PluginHost>();
    let policy = Policy::of(&core);
    let view = load_view(&core, uid).await?;

    if let Some(o) = view.custom(URL_OVERRIDE_FIELD) {
        let o = o.trim().to_string();
        if let Some(reference) = o.strip_prefix("plugin:") {
            let (plugin, action) = reference.split_once('/').ok_or_else(|| CmdError::new("plugin", "Use plugin:<id>/<action>."))?;
            let target = host.offered(&view, &policy, &|p| app.state::<service::Services>().holds(p, uid)).into_iter().find(|a| a["plugin"] == plugin && a["action"] == action).and_then(|a| a["target"].as_str().map(String::from));
            return run(app, uid, plugin, action, target, Value::Null).await;
        }
        if o.to_lowercase().starts_with("cmd://") {
            return run(app, uid, "command", "run", None, Value::Null).await;
        }
        return open_with_shell(app, &o);
    }

    let url = view.public("url").ok_or_else(|| CmdError::new("plugin", "This entry has no website."))?;
    if let Some((scheme, authority)) = matchers::url_parts(&url) {
        if let Some((plugin, action)) = host.for_scheme(&scheme, &policy) {
            return run(app, uid, &plugin, &action, Some(authority), Value::Null).await;
        }
    }
    let url = if url.contains("://") { url } else { format!("https://{url}") };
    open_with_shell(app, &url)
}

fn open_with_shell(app: &AppHandle, url: &str) -> CmdResult<Value> {
    use tauri_plugin_opener::OpenerExt;
    app.opener().open_url(url, None::<&str>).map_err(|e| CmdError::new("open", e.to_string()))?;
    Ok(Value::Null)
}

/// Process plugins need the user's approval before they can see an entry.
pub fn requested_fields(manifest: &Manifest) -> &[String] {
    &manifest.permissions.fields
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(meta: Value) -> RecordView {
        RecordView { uid: "u".into(), meta }
    }

    fn offered_labels(meta: Value) -> Vec<String> {
        let host = PluginHost::default();
        *host.plugins.write().unwrap() = BUILTIN.iter().map(|s| Plugin::new(toml::from_str(s).unwrap(), None, None)).collect();
        let policy = Policy { enabled_builtins: vec!["rdp".into(), "command".into()], ..Policy::default() };
        host.offered(&view(meta), &policy, &|_| false)
            .into_iter()
            .map(|a| format!("{}{}", a["reference"].as_str().unwrap(), a["target"].as_str().map(|t| format!(" {t}")).unwrap_or_default()))
            .collect()
    }

    #[test]
    fn builtin_manifests_parse() {
        for src in BUILTIN {
            toml::from_str::<Manifest>(src).unwrap();
        }
    }

    #[test]
    fn rdp_offered_for_bare_ip() {
        let labels = offered_labels(json!({
            "title": "Windows-User [192.168.0.82]", "type": "login",
            "fields": [{ "type": "login", "values": ["admin"] }, { "type": "url", "values": ["https://intranet.example"] }],
            "secrets": [{ "ref": "f1", "type": "password" }],
        }));
        assert_eq!(labels, vec!["plugin:rdp/connect 192.168.0.82"]);
    }

    #[test]
    fn service_holds_matcher() {
        let m: Manifest = toml::from_str(
            r#"
            id = "svc"
            name = "Svc"
            version = "1"
            runtime = "process"
            entry = "svc.exe"
            [service]
              [service.feed]
              has_fields = ["privateKey"]
            [[action]]
            id = "add"
            label = "Add"
              [action.match]
              has_fields = ["privateKey"]
              service_holds = false
            [[action]]
            id = "remove"
            label = "Remove"
              [action.match]
              service_holds = true
            "#,
        )
        .unwrap();
        assert!(service::Services::is_service(&m));
        let p = Plugin::new(m, Some(PathBuf::from("x")), Some("h".into()));
        let v = view(json!({ "title": "k", "type": "login", "fields": [], "secrets": [{ "ref": "f1", "type": "privateKey" }] }));
        let ids = |held: bool| -> Vec<String> {
            p.manifest.actions.iter().enumerate().filter(|(ai, a)| evaluate(&p, *ai, a, &v, &|| held).is_some()).map(|(_, a)| a.id.clone()).collect()
        };
        assert_eq!(ids(false), vec!["add"]);
        assert_eq!(ids(true), vec!["remove"]);
    }

    #[test]
    fn builtins_are_off_by_default() {
        let host = PluginHost::default();
        *host.plugins.write().unwrap() = BUILTIN.iter().map(|s| Plugin::new(toml::from_str(s).unwrap(), None, None)).collect();
        let v = view(json!({ "title": "srv [10.0.0.5]", "type": "login", "fields": [], "secrets": [] }));
        assert!(host.offered(&v, &Policy::default(), &|_| false).is_empty());
        assert!(host.resolve("rdp", "connect", &Policy::default()).is_err());
        assert!(host.for_scheme("rdp", &Policy::default()).is_none());
    }

    #[test]
    fn website_gets_nothing() {
        let labels = offered_labels(json!({
            "title": "GitHub", "type": "login",
            "fields": [{ "type": "url", "values": ["https://github.com"] }], "secrets": [],
        }));
        assert!(labels.is_empty());
    }

    #[test]
    fn vpn_reminder_joins_message() {
        assert_eq!(with_vpn_reminder(json!({ "message": null, "_fields": ["login"] }), Some("Office")), json!({ "message": "Needs VPN: Office." }));
        assert_eq!(with_vpn_reminder(json!({ "message": "Saved credential used." }), Some(" Office ")), json!({ "message": "Saved credential used. Needs VPN: Office." }));
        assert_eq!(with_vpn_reminder(json!({ "_fields": [] }), None), json!({}));
        assert_eq!(with_vpn_reminder(Value::Null, Some("")), json!({}));
    }

    #[test]
    fn vpn_field_is_not_matched() {
        let v = view(json!({ "title": "Box", "type": "login", "fields": [
            { "type": "text", "label": VPN_FIELD, "custom": true, "values": ["10.0.0.9"] }
        ] }));
        assert!(!v.matchable().iter().any(|(_, x)| x == "10.0.0.9"));
        assert_eq!(v.custom(VPN_FIELD).as_deref(), Some("10.0.0.9"));
    }

    #[test]
    fn rdp_url_and_override() {
        let labels = offered_labels(json!({
            "title": "x", "type": "login",
            "fields": [
                { "type": "url", "values": ["rdp://srv.example.org:3390"] },
                { "type": "text", "label": URL_OVERRIDE_FIELD, "custom": true, "values": ["cmd://notepad.exe"] }
            ], "secrets": [],
        }));
        assert!(labels.contains(&"plugin:rdp/connect srv.example.org:3390".to_string()));
        assert!(labels.contains(&"plugin:command/run".to_string()));
    }
}
