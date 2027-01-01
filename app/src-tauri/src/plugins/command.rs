//! Command plugin (`cmd://` URL overrides, KeePass style) and the `process` runtime for user
//! scripts (SPEC §7.3).

use std::io::{Read, Write};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};
use tauri::AppHandle;
use zeroize::Zeroizing;

use super::{fetch, matchers, requested_fields, Manifest, RecordView, URL_OVERRIDE_FIELD};
use crate::{CmdError, CmdResult, Core};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const PROCESS_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_OUTPUT: usize = 64 * 1024;

/// Placeholders a `cmd://` template may use, and the value they read.
const PLACEHOLDERS: &[(&str, &str)] = &[
    ("{USERNAME}", "login"),
    ("{PASSWORD}", "password"),
    ("{URL}", "url"),
    ("{TITLE}", "title"),
    ("{NOTES}", "notes"),
    ("{TOTP}", "totp"),
];

// ---------------------------------------------------------------------------------------------
// cmd://

/// Replaces placeholders, fetching only the values the template uses. Returns the command line
/// and the names of the fields it read.
async fn expand(core: &Core, view: &RecordView, template: &str) -> CmdResult<(Zeroizing<String>, Vec<String>)> {
    let mut out = Zeroizing::new(String::with_capacity(template.len()));
    let mut fields = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let tail = &rest[start..];
        let Some(end) = tail.find('}') else {
            out.push_str(tail);
            rest = "";
            break;
        };
        let token = &tail[..=end];
        let upper = token.to_uppercase();
        let name: Option<String> = if upper == "{HOST}" {
            Some("host".into())
        } else if let Some(label) = token.strip_prefix("{S:").or_else(|| token.strip_prefix("{s:")).and_then(|t| t.strip_suffix('}')) {
            Some(format!("custom:{label}"))
        } else {
            PLACEHOLDERS.iter().find(|(p, _)| *p == upper).map(|(_, n)| n.to_string())
        };
        match name {
            Some(n) if n == "host" => {
                let host = view
                    .public("host")
                    .or_else(|| view.public("url").map(|u| matchers::host_of(&matchers::url_parts(&u).map(|(_, a)| a).unwrap_or(u))))
                    .unwrap_or_default();
                out.push_str(&host);
                fields.push(n);
            }
            Some(n) => {
                if let Some(v) = fetch(core, view, &n).await? {
                    out.push_str(&v);
                }
                fields.push(n);
            }
            None => out.push_str(token),
        }
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    Ok((out, fields))
}

/// Splits a command line into the program and the raw argument string.
fn split_program(line: &str) -> (String, String) {
    let line = line.trim_start();
    if let Some(stripped) = line.strip_prefix('"') {
        if let Some(end) = stripped.find('"') {
            return (stripped[..end].to_string(), stripped[end + 1..].trim_start().to_string());
        }
        return (stripped.to_string(), String::new());
    }
    match line.find(char::is_whitespace) {
        Some(i) => (line[..i].to_string(), line[i..].trim_start().to_string()),
        None => (line.to_string(), String::new()),
    }
}

pub async fn run_override(_app: &AppHandle, core: &Core, view: &RecordView) -> CmdResult<Value> {
    let o = view.custom(URL_OVERRIDE_FIELD).ok_or_else(|| CmdError::new("command", "This entry has no URL override."))?;
    let template = o.trim();
    let template = if template.len() >= 6 && template[..6].eq_ignore_ascii_case("cmd://") { &template[6..] } else { template };
    if template.trim().is_empty() {
        return Err(CmdError::new("command", "The cmd:// override is empty."));
    }
    let (line, fields) = expand(core, view, template).await?;
    let (program, args) = split_program(&line);
    let mut cmd = Command::new(&program);
    if !args.is_empty() {
        cmd.raw_arg(&args);
    }
    drop(line);
    cmd.spawn().map_err(|e| CmdError::new("command", format!("Cannot start {program}: {e}")))?;
    Ok(json!({ "_fields": fields }))
}

// ---------------------------------------------------------------------------------------------
// Process runtime

pub(super) fn interpreter(entry: &Path) -> Command {
    let ext = entry.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
    let mut c = match ext.as_str() {
        "ps1" => {
            let mut c = Command::new("powershell.exe");
            c.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"]).arg(entry);
            c
        }
        "py" => {
            let mut c = Command::new("python");
            c.arg("-I").arg(entry);
            c
        }
        "js" | "mjs" => {
            let mut c = Command::new("node");
            c.arg(entry);
            c
        }
        "cmd" | "bat" => {
            let mut c = Command::new("cmd.exe");
            c.arg("/d").arg("/c").arg(entry);
            c
        }
        _ => Command::new(entry),
    };
    if let Some(dir) = entry.parent() {
        c.current_dir(dir);
    }
    c
}

/// What a process plugin gets of an entry: its public values (without KeeperPass metadata) and
/// the secrets its manifest asks for (`permissions.fields`, approved with the plugin). Returns
/// the names of the secrets handed over, for the activity log.
pub async fn entry_payload(core: &Core, manifest: &Manifest, view: &RecordView) -> CmdResult<(Map<String, Value>, Map<String, Value>, Vec<String>)> {
    let mut public = Map::new();
    public.insert("uid".into(), json!(view.uid));
    for (name, value) in view.matchable() {
        public.entry(name).or_insert_with(|| json!([])).as_array_mut().unwrap().push(json!(value));
    }

    let mut fields = Vec::new();
    let mut secrets = Map::new();
    for name in requested_fields(manifest) {
        let names: Vec<String> = if name == "custom:*" {
            view.matchable().into_iter().map(|(n, _)| n).filter(|n| n.starts_with("custom:")).collect()
        } else {
            vec![name.clone()]
        };
        for n in names {
            if view.public(&n).is_some() && n != "login" && n != "url" {
                continue;
            }
            if let Some(v) = fetch(core, view, &n).await? {
                secrets.insert(n.clone(), json!(v.as_str()));
                fields.push(n);
            }
        }
    }
    Ok((public, secrets, fields))
}

#[allow(clippy::too_many_arguments)]
pub async fn run_process(
    app: &AppHandle,
    core: &Core,
    manifest: &Manifest,
    dir: &Path,
    action: &str,
    view: &RecordView,
    target: Option<&str>,
    params: &Value,
) -> CmdResult<Value> {
    let entry_name = manifest.entry.as_deref().ok_or_else(|| CmdError::new("plugin", "The plugin has no entry file."))?;
    let entry = dir.join(entry_name);
    if !entry.starts_with(dir) || !entry.is_file() {
        return Err(CmdError::new("plugin", "The plugin's entry file is missing."));
    }

    let (public, secrets, fields) = entry_payload(core, manifest, view).await?;

    let input = Zeroizing::new(
        serde_json::to_vec(&json!({
            "action": action,
            "target": target,
            "params": params,
            "entry": public,
            "secrets": secrets,
        }))
        .unwrap_or_default(),
    );
    drop(secrets);

    let mut cmd = interpreter(&entry);
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).creation_flags(CREATE_NO_WINDOW);
    let mut child = cmd.spawn().map_err(|e| CmdError::new("plugin", format!("Cannot start the plugin: {e}")))?;

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();

    let output = tauri::async_runtime::spawn_blocking(move || {
        let writer = std::thread::spawn(move || {
            let _ = stdin.write_all(&input);
        });
        let err_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = (&mut stderr).take(MAX_OUTPUT as u64).read_to_end(&mut buf);
            buf
        });
        let out_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = (&mut stdout).take(MAX_OUTPUT as u64).read_to_end(&mut buf);
            buf
        });
        let started = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break Ok(s),
                Ok(None) if started.elapsed() > PROCESS_TIMEOUT => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err("The plugin did not finish within 2 minutes.".to_string());
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                Err(e) => break Err(e.to_string()),
            }
        };
        let _ = writer.join();
        let out = out_reader.join().unwrap_or_default();
        let err = err_reader.join().unwrap_or_default();
        status.map(|s| (s, out, err))
    })
    .await
    .map_err(|e| CmdError::new("plugin", e.to_string()))?
    .map_err(|e| CmdError::new("plugin", e))?;

    let (status, out, err) = output;
    if !status.success() {
        let msg = String::from_utf8_lossy(&err).lines().last().unwrap_or("").trim().to_string();
        return Err(CmdError::new("plugin", if msg.is_empty() { format!("The plugin failed ({status}).") } else { msg }));
    }

    let reply: Value = if out.iter().all(|b| b.is_ascii_whitespace()) { Value::Null } else { serde_json::from_slice(&out).unwrap_or(Value::Null) };
    let mut result = json!({ "_fields": fields });
    if let Some(n) = reply["notify"].as_str() {
        result["message"] = json!(n);
    }
    if let Some(c) = reply["clipboard"].as_str() {
        let bytes = Zeroizing::new(c.as_bytes().to_vec());
        crate::write_clipboard(app, &bytes)?;
        if result.get("message").is_none() {
            result["message"] = json!("Copied to the clipboard.");
        }
    }
    if let Some(u) = reply["open_url"].as_str() {
        let lower = u.to_lowercase();
        if lower.starts_with("https://") || lower.starts_with("http://") {
            use tauri_plugin_opener::OpenerExt;
            let _ = app.opener().open_url(u, None::<&str>);
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_program() {
        assert_eq!(split_program(r#""C:\Program Files\PuTTY\putty.exe" -ssh a@b"#), (r"C:\Program Files\PuTTY\putty.exe".into(), "-ssh a@b".into()));
        assert_eq!(split_program("putty.exe -ssh host"), ("putty.exe".into(), "-ssh host".into()));
        assert_eq!(split_program("calc"), ("calc".into(), String::new()));
    }
}
