//! KeeperPass SSH agent plugin: a service plugin (one JSON message per line on stdin/stdout).
//!
//! KeeperPass starts it when the vault unlocks and stops it on lock. It serves the OpenSSH agent
//! protocol on `\\.\pipe\openssh-ssh-agent` with the keys KeeperPass hands over: every entry with
//! a private key (option "vault_keys") and the keys the user adds from an entry. When stdin
//! closes (lock, exit, crash of KeeperPass) the process ends and its keys are gone.
//!
//! In:  start {settings} · entries {entries:[{entry, secrets}]} · action {id, action, target,
//!      params, entry, secrets} · status {id} · command {id, command}
//! Out: result {id, notify | error | status} · held {uids} · log {action, uid, title}

#![cfg(windows)]

mod agent;
mod keys;
mod pipe;

use std::io::{BufRead, Write};
use std::process::Command;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use zeroize::Zeroizing;

use agent::{now, Agent, Loaded};

static OUT: Mutex<()> = Mutex::new(());

fn send(v: Value) {
    let _guard = OUT.lock().unwrap();
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{v}");
    let _ = out.flush();
}

fn send_held(agent: &Agent) {
    send(json!({ "type": "held", "uids": agent.held() }));
}

fn first(entry: &Value, name: &str) -> Option<String> {
    entry[name].as_array().and_then(|a| a.iter().filter_map(|v| v.as_str()).find(|s| !s.is_empty())).map(String::from)
}

fn uid_title(entry: &Value) -> (String, String) {
    (entry["uid"].as_str().unwrap_or("").to_string(), first(entry, "title").unwrap_or_default())
}

/// Reads the entry's key from the secrets KeeperPass handed over.
fn key_from(entry: &Value, secrets: &Value, expires: Option<u64>, from_vault: bool) -> Result<Loaded, String> {
    let (uid, title) = uid_title(entry);
    let pem = secrets["privateKey"].as_str().ok_or("This entry has no private key.")?;
    let key = keys::parse_with(pem, secrets["passphrase"].as_str().filter(|p| !p.is_empty())).map_err(|e| e.to_string())?;
    Loaded::new(&uid, &title, key, expires, from_vault)
}

fn load_entries(agent: &Agent, msg: &Value) {
    let mut fresh = Vec::new();
    let mut errors = Vec::new();
    for e in msg["entries"].as_array().into_iter().flatten() {
        match key_from(&e["entry"], &e["secrets"], None, true) {
            Ok(k) => fresh.push(k),
            Err(err) => errors.push(format!("{}: {err}", uid_title(&e["entry"]).1)),
        }
    }
    agent.replace_vault(fresh, errors);
    send_held(agent);
}

fn action(agent: &Agent, msg: &Value) -> Result<Option<String>, String> {
    let entry = &msg["entry"];
    let secrets = &msg["secrets"];
    let (uid, _) = uid_title(entry);
    match msg["action"].as_str().unwrap_or("") {
        "add" => {
            agent.insert(key_from(entry, secrets, None, false)?);
            Ok(Some("Key added to the SSH agent until KeeperPass locks.".into()))
        }
        "add-timed" => {
            let minutes = msg["params"]["minutes"].as_u64().unwrap_or(60).clamp(1, 24 * 60);
            agent.insert(key_from(entry, secrets, Some(now() + minutes * 60), false)?);
            Ok(Some(format!("Key added to the SSH agent for {minutes} min.")))
        }
        "remove" => Ok(Some(
            if agent.remove_uid(&uid) { "Key removed from the SSH agent." } else { "No key of this entry is in the agent." }.into(),
        )),
        "session" => {
            if secrets["privateKey"].is_string() && !agent.has(&uid) {
                agent.insert(key_from(entry, secrets, None, false)?);
            }
            let target = msg["target"].as_str().map(String::from).or_else(|| first(entry, "host")).ok_or("No host to connect to.")?;
            open_session(&target, secrets["login"].as_str().filter(|l| !l.is_empty()))?;
            Ok(None)
        }
        other => Err(format!("Unknown action {other}.")),
    }
}

/// Opens `ssh user@host` in Windows Terminal (or a console window).
fn open_session(target: &str, login: Option<&str>) -> Result<(), String> {
    let (host, port) = match target.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') && p.parse::<u16>().is_ok() => (h.to_string(), p.parse::<u16>().ok()),
        _ => (target.trim_matches(['[', ']']).to_string(), None),
    };
    let mut args: Vec<String> = Vec::new();
    if let Some(p) = port.filter(|p| *p != 22) {
        args.extend(["-p".into(), p.to_string()]);
    }
    args.push(match login {
        Some(u) => format!("{u}@{host}"),
        None => host,
    });
    Command::new("wt.exe")
        .arg("ssh")
        .args(&args)
        .spawn()
        .or_else(|_| Command::new("cmd.exe").args(["/c", "start", "\"ssh\"", "ssh"]).args(&args).spawn())
        .map(|_| ())
        .map_err(|e| format!("Cannot start ssh: {e}"))
}

fn handle(agent: &Arc<Agent>, msg: &Value) {
    let id = msg["id"].clone();
    match msg["type"].as_str().unwrap_or("") {
        "start" => {
            if !agent.serving.swap(true, Ordering::SeqCst) {
                let a = agent.clone();
                std::thread::Builder::new().name("pipe".into()).spawn(move || pipe::serve(a, pipe::PIPE)).ok();
            }
        }
        "entries" => load_entries(agent, msg),
        "action" => {
            let reply = match action(agent, msg) {
                Ok(notify) => json!({ "type": "result", "id": id, "notify": notify }),
                Err(e) => json!({ "type": "result", "id": id, "error": e }),
            };
            send(reply);
            send_held(agent);
        }
        "status" => send(json!({ "type": "result", "id": id, "status": agent.status(pipe::PIPE) })),
        "command" => {
            let reply = match msg["command"].as_str() {
                Some("clear") => {
                    let n = agent.clear();
                    json!({ "type": "result", "id": id, "notify": if n > 0 { format!("{n} key(s) removed from the SSH agent.") } else { "No keys to remove.".into() } })
                }
                _ => json!({ "type": "result", "id": id, "error": "Unknown command." }),
            };
            send(reply);
            send_held(agent);
        }
        _ => {
            if !id.is_null() {
                send(json!({ "type": "result", "id": id, "error": "Unknown message." }));
            }
        }
    }
}

fn main() {
    let agent = Arc::new(Agent {
        on_sign: Some(Box::new(|uid, title| send(json!({ "type": "log", "action": "sign", "uid": uid, "title": title })))),
        ..Agent::default()
    });

    let expiring = agent.clone();
    std::thread::Builder::new()
        .name("expiry".into())
        .spawn(move || loop {
            std::thread::sleep(Duration::from_secs(20));
            if expiring.expire() {
                send_held(&expiring);
            }
        })
        .ok();

    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    loop {
        let mut line = Zeroizing::new(String::new());
        match input.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        if let Ok(msg) = serde_json::from_str::<Value>(&line) {
            handle(&agent, &msg);
        }
    }
    // KeeperPass locked, quit or crashed.
    agent.clear();
    std::process::exit(0);
}
