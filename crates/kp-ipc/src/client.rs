use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::os::windows::io::{AsRawHandle, RawHandle};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::channel::{PendingChannel, SecureChannel};

#[derive(Debug, thiserror::Error)]
pub enum RpcError {
    #[error("engine i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("engine exited")]
    Closed,
    #[error("engine did not answer in time")]
    Timeout,
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("engine error {code}: {message}")]
    Remote { code: i64, message: String },
}

#[derive(Debug, Clone)]
pub struct Notification {
    pub method: String,
    pub params: Value,
}

type Pending = Arc<Mutex<HashMap<u64, Sender<Result<Value, RpcError>>>>>;

/// A running engine process. Dropping it kills the process.
pub struct EngineClient {
    child: Mutex<Child>,
    stdin: Mutex<ChildStdin>,
    pending: Pending,
    next_id: AtomicU64,
    channel: SecureChannel,
    pub engine_pid: u32,
    pub protected: bool,
}

impl EngineClient {
    /// Spawns the engine, performs the key exchange, and returns the client plus a
    /// receiver for engine notifications (e.g. `auth.step`).
    pub fn spawn(exe: &Path, args: &[&str]) -> Result<(Self, Receiver<Notification>), RpcError> {
        // The engine is a console exe: without CREATE_NO_WINDOW Windows opens a console for it.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut child = Command::new(exe)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()?;

        let stdin = child.stdin.take().ok_or(RpcError::Closed)?;
        let stdout = child.stdout.take().ok_or(RpcError::Closed)?;
        let pending: Pending = Arc::default();
        let (notify_tx, notify_rx) = mpsc::channel();

        let reader_pending = pending.clone();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                let Ok(msg) = serde_json::from_str::<Value>(&line) else { continue };
                if let Some(id) = msg.get("id").and_then(Value::as_u64) {
                    let result = match msg.get("error") {
                        Some(err) => Err(RpcError::Remote {
                            code: err.get("code").and_then(Value::as_i64).unwrap_or(0),
                            message: err.get("message").and_then(Value::as_str).unwrap_or("").to_owned(),
                        }),
                        None => Ok(msg.get("result").cloned().unwrap_or(Value::Null)),
                    };
                    if let Some(tx) = reader_pending.lock().unwrap().remove(&id) {
                        let _ = tx.send(result);
                    }
                } else if let Some(method) = msg.get("method").and_then(Value::as_str) {
                    let _ = notify_tx.send(Notification {
                        method: method.to_owned(),
                        params: msg.get("params").cloned().unwrap_or(Value::Null),
                    });
                }
            }
            for (_, tx) in reader_pending.lock().unwrap().drain() {
                let _ = tx.send(Err(RpcError::Closed));
            }
        });

        let stdin = Mutex::new(stdin);
        let next_id = AtomicU64::new(1);
        let pending_channel = PendingChannel::new();
        let init = send(
            &stdin,
            &pending,
            &next_id,
            "session.init",
            json!({ "core_pub": B64.encode(pending_channel.public_key()) }),
            Some(Duration::from_secs(20)),
        )?;

        let engine_pub = init
            .get("engine_pub")
            .and_then(Value::as_str)
            .and_then(|s| B64.decode(s).ok())
            .ok_or_else(|| RpcError::Protocol("session.init: missing engine_pub".into()))?;
        let channel = pending_channel.establish(&engine_pub)?;

        let client = Self {
            engine_pid: init.get("pid").and_then(Value::as_u64).unwrap_or(0) as u32,
            protected: init.get("protected").and_then(Value::as_bool).unwrap_or(false),
            child: Mutex::new(child),
            stdin,
            pending,
            next_id,
            channel,
        };
        Ok((client, notify_rx))
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        send(&self.stdin, &self.pending, &self.next_id, method, params, None)
    }

    pub fn call_timeout(&self, method: &str, params: Value, timeout: Duration) -> Result<Value, RpcError> {
        send(&self.stdin, &self.pending, &self.next_id, method, params, Some(timeout))
    }

    /// Sends `params` plus an encrypted `secret` field (AAD purpose `req|<method>|<suffix>`).
    pub fn call_with_secret(&self, method: &str, mut params: Value, suffix: &str, secret: &[u8]) -> Result<Value, RpcError> {
        let envelope = self.channel.encrypt(secret, &format!("req|{method}|{suffix}"));
        params["secret"] = envelope;
        self.call(method, params)
    }

    pub fn decrypt(&self, envelope: &Value, purpose: &str) -> Result<Zeroizing<Vec<u8>>, RpcError> {
        self.channel.decrypt(envelope, purpose)
    }

    /// The process handle from CreateProcess. It was opened before the engine restricted its
    /// DACL, so it keeps full access (used by the memory-scan test).
    pub fn raw_handle(&self) -> RawHandle {
        self.child.lock().unwrap().as_raw_handle()
    }

    /// Asks the engine to wipe its keys and exit; kills it if it has not exited after 3 s.
    pub fn shutdown(&self) {
        let _ = self.call_timeout("engine.shutdown", Value::Null, Duration::from_secs(2));
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.lock().unwrap().try_wait() {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        self.kill();
    }

    pub fn kill(&self) {
        let _ = self.child.lock().unwrap().kill();
    }
}

impl Drop for EngineClient {
    fn drop(&mut self) {
        if let Ok(child) = self.child.get_mut() {
            let _ = child.kill();
        }
    }
}

fn send(
    stdin: &Mutex<ChildStdin>,
    pending: &Pending,
    next_id: &AtomicU64,
    method: &str,
    params: Value,
    timeout: Option<Duration>,
) -> Result<Value, RpcError> {
    let id = next_id.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = mpsc::channel();
    pending.lock().unwrap().insert(id, tx);

    let mut line = serde_json::to_vec(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }))
        .map_err(|e| RpcError::Protocol(e.to_string()))?;
    line.push(b'\n');
    {
        let mut w = stdin.lock().unwrap();
        w.write_all(&line)?;
        w.flush()?;
    }
    match timeout {
        None => rx.recv().map_err(|_| RpcError::Closed)?,
        Some(t) => match rx.recv_timeout(t) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                pending.lock().unwrap().remove(&id);
                Err(RpcError::Timeout)
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(RpcError::Closed),
        },
    }
}
