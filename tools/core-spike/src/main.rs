//! M0 test harness: drives the engine like the Tauri core will, and checks memory protection.
//!
//!   core-spike [--engine <path>] [--unprotected] [--no-harden]
//!
//! Commands: login <email> [server] | sync | list | secret <uid> <field> [--show]
//!           status | scan <marker> | dacl | help | quit

mod memscan;

use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use kp_ipc::{EngineClient, Notification};
use serde_json::{json, Value};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let engine = flag_value(&args, "--engine").map(PathBuf::from).unwrap_or_else(default_engine_path);
    let mut engine_args = Vec::new();
    if args.iter().any(|a| a == "--unprotected") {
        engine_args.push("--unprotected");
    }
    if args.iter().any(|a| a == "--no-harden") {
        engine_args.push("--no-harden");
    }

    println!("Starting engine: {}", engine.display());
    let started = Instant::now();
    let (client, notifications) = match EngineClient::spawn(&engine, &engine_args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Cannot start engine: {e}");
            std::process::exit(1);
        }
    };
    println!(
        "Engine pid {} ready in {} ms, protected={}, channel established",
        client.engine_pid,
        started.elapsed().as_millis(),
        client.protected
    );

    loop {
        drain(&notifications);
        let line = prompt("kp> ");
        let parts: Vec<&str> = line.split_whitespace().collect();
        let result = match parts.as_slice() {
            [] => Ok(()),
            ["login", email] => login(&client, &notifications, email, None),
            ["login", email, server] => login(&client, &notifications, email, Some(server)),
            ["sync"] => timed(|| client.call("vault.sync", Value::Null)).map(print_json),
            ["list"] => list(&client),
            ["secret", uid, field, rest @ ..] => secret(&client, uid, field, rest.contains(&"--show")),
            ["status"] => client.call("diag.status", Value::Null).map(print_json),
            ["scan", marker] => {
                scan(&client, marker);
                Ok(())
            }
            ["echo", text] => echo(&client, text),
            ["dacl"] => {
                dacl(client.engine_pid);
                Ok(())
            }
            ["help"] => {
                println!("login <email> [server] | sync | list | secret <uid> <field> [--show] | status | scan <marker> | dacl | quit");
                Ok(())
            }
            ["quit"] | ["exit"] => break,
            _ => {
                println!("Unknown command. Type 'help'.");
                Ok(())
            }
        };
        if let Err(e) = result {
            println!("Error: {e}");
        }
    }

    client.shutdown();
}

fn login(client: &EngineClient, notes: &Receiver<Notification>, email: &str, server: Option<&str>) -> Result<(), kp_ipc::RpcError> {
    let mut step = client.call(
        "auth.start",
        json!({ "username": email, "server": server, "resume": true, "persistent_login": false }),
    )?;

    loop {
        let state = step["state"].as_str().unwrap_or("unknown").to_owned();
        match state.as_str() {
            "connected" => {
                println!("Logged in as {}. Persistent login: {}", step["username"], step["persistent_login"]);
                return Ok(());
            }
            "error" | "restricted" => {
                println!("Login failed: {}", step);
                return Ok(());
            }
            "password" => {
                let pw = kp_ipc::Zeroizing::new(rpassword::prompt_password("Master password: ").unwrap_or_default());
                step = client.call_with_secret("auth.submit", json!({ "action": "password" }), "password", pw.as_bytes())?;
            }
            "two_factor" => {
                println!("Two-factor channels: {}", step["channels"]);
                let channel = step["default_channel"].as_str().unwrap_or("Authenticator").to_owned();
                let input = prompt(&format!("Code for {channel} (or 'push:<action>', 'wait'): "));
                step = if let Some(action) = input.strip_prefix("push:") {
                    client.call("auth.submit", json!({ "action": "2fa.push", "push_action": action }))?;
                    wait_for_step(client, notes, "2fa.resume")?
                } else if input == "wait" {
                    wait_for_step(client, notes, "2fa.resume")?
                } else {
                    client.call(
                        "auth.submit",
                        json!({ "action": "2fa.code", "channel": channel, "code": input, "duration": "Every30Days" }),
                    )?
                };
            }
            "device_approval" => {
                println!("Device approval needed. Channels: {}", step["channels"]);
                let channel = prompt("Channel to use [KeeperPush/Email/TwoFactorAuth]: ");
                let channel = if channel.is_empty() { "KeeperPush".to_owned() } else { channel };
                client.call("auth.submit", json!({ "action": "device.push", "channel": channel }))?;
                let code = prompt("Approve on the other device and press Enter (or enter an emailed code): ");
                step = if code.is_empty() {
                    client.call("auth.submit", json!({ "action": "device.resume" }))?
                } else {
                    client.call("auth.submit", json!({ "action": "device.code", "channel": channel, "code": code }))?
                };
            }
            "sso_token" => {
                println!("Open this URL and log in, then paste the token:\n{}", step["sso_login_url"]);
                let token = kp_ipc::Zeroizing::new(rpassword::prompt_password("SSO token: ").unwrap_or_default());
                step = client.call_with_secret("auth.submit", json!({ "action": "sso.token" }), "sso.token", token.as_bytes())?;
            }
            "sso_data_key" => {
                println!("SSO data key needed. Channels: {}", step["channels"]);
                client.call("auth.submit", json!({ "action": "datakey.request", "channel": "KeeperPush" }))?;
                prompt("Approve the request and press Enter: ");
                step = client.call("auth.submit", json!({ "action": "datakey.resume" }))?;
            }
            other => {
                println!("Unsupported login step '{other}' in M0: {step}");
                return Ok(());
            }
        }
    }
}

fn wait_for_step(client: &EngineClient, notes: &Receiver<Notification>, resume: &str) -> Result<Value, kp_ipc::RpcError> {
    println!("Waiting for approval (up to 2 min)…");
    let deadline = Instant::now() + Duration::from_secs(120);
    while Instant::now() < deadline {
        if let Ok(n) = notes.recv_timeout(Duration::from_secs(2)) {
            if n.method == "auth.step" && n.params["state"] != "two_factor" {
                return Ok(n.params);
            }
        }
    }
    client.call("auth.submit", json!({ "action": resume }))
}

fn list(client: &EngineClient) -> Result<(), kp_ipc::RpcError> {
    let tree = client.call("vault.tree", Value::Null)?;
    let records = tree["records"].as_array().cloned().unwrap_or_default();
    for r in &records {
        let public: Vec<String> = r["fields"]
            .as_array()
            .map(|fs| {
                fs.iter()
                    .filter_map(|f| {
                        let v = f.get("values").and_then(|v| v.get(0)).or_else(|| f.get("value"))?;
                        (!v.is_null()).then(|| format!("{}={}", f["type"].as_str().unwrap_or("?"), v))
                    })
                    .collect()
            })
            .unwrap_or_default();
        println!(
            "{}  {:<16} {:<32} {}  secret:{}",
            r["uid"].as_str().unwrap_or(""),
            r["type"].as_str().unwrap_or(""),
            r["title"].as_str().unwrap_or(""),
            public.join(" "),
            r["secrets"]
        );
    }
    println!("{} records, {} folders", records.len(), tree["folders"].as_array().map_or(0, Vec::len));
    Ok(())
}

fn secret(client: &EngineClient, uid: &str, field: &str, show: bool) -> Result<(), kp_ipc::RpcError> {
    let envelope = client.call("record.get_secret", json!({ "uid": uid, "ref": field }))?;
    let value = client.decrypt(&envelope, &format!("res|record.get_secret|{uid}|{field}"))?;
    if show {
        println!("{}", String::from_utf8_lossy(&value));
    } else {
        println!("Received {} bytes (decrypted in core; use --show to print).", value.len());
    }
    Ok(())
}

fn echo(client: &EngineClient, text: &str) -> Result<(), kp_ipc::RpcError> {
    let envelope = client.call_with_secret("diag.echo", json!({}), "echo", text.as_bytes())?;
    let back = client.decrypt(&envelope, "res|diag.echo|echo")?;
    if back.as_slice() == text.as_bytes() {
        println!("OK: encrypted round trip core → engine → core matches ({} bytes).", back.len());
    } else {
        println!("FAIL: round trip returned different bytes.");
    }
    Ok(())
}

fn scan(client: &EngineClient, marker: &str) {
    if marker.len() < 8 {
        println!("Use a marker of at least 8 characters to avoid false hits.");
        return;
    }
    let started = Instant::now();
    let report = memscan::scan(client.raw_handle() as _, marker);
    println!(
        "Scanned {:.1} MiB in {} regions ({} ms): {} hit(s)",
        report.bytes_scanned as f64 / 1048576.0,
        report.regions,
        started.elapsed().as_millis(),
        report.hits.len()
    );
    for h in report.hits.iter().take(20) {
        println!("  0x{:016x}  {:<6} {}", h.address, h.encoding, h.region);
    }
}

fn dacl(pid: u32) {
    match memscan::try_open_for_read(pid) {
        Ok(()) => println!("FAIL: a fresh handle with PROCESS_VM_READ was granted (DACL not effective, or running elevated)."),
        Err(5) => println!("OK: PROCESS_VM_READ denied (ERROR_ACCESS_DENIED)."),
        Err(e) => println!("OpenProcess failed with Win32 error {e}."),
    }
}

fn timed<T>(f: impl FnOnce() -> T) -> T {
    let t = Instant::now();
    let r = f();
    println!("({} ms)", t.elapsed().as_millis());
    r
}

fn drain(notes: &Receiver<Notification>) {
    while let Ok(n) = notes.try_recv() {
        println!("[{}] {}", n.method, n.params);
    }
}

fn print_json(v: Value) {
    println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
}

fn prompt(text: &str) -> String {
    print!("{text}");
    let _ = io::stdout().flush();
    let mut s = String::new();
    let _ = io::stdin().read_line(&mut s);
    s.trim().to_owned()
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn default_engine_path() -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join("..");
    root.join("engine/KeeperPass.Engine/bin/Debug/net10.0-windows/keeperpass-engine.exe")
}
