//! Owns the engine sidecar process. Restarting it is how the vault is locked (SPEC §3.2).

use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::thread;

use kp_ipc::{EngineClient, RpcError, Zeroizing};
use serde_json::Value;
use tauri::{AppHandle, Emitter};

pub struct Engine {
    exe: PathBuf,
    client: RwLock<Option<Arc<EngineClient>>>,
}

impl Engine {
    pub fn new() -> Self {
        Self { exe: engine_path(), client: RwLock::new(None) }
    }

    /// Starts a fresh engine and forwards its notifications as Tauri events.
    pub fn start(&self, app: &AppHandle) -> Result<(), RpcError> {
        let (client, notifications) = EngineClient::spawn(&self.exe, &[])?;
        let client = Arc::new(client);
        if !client.protected {
            eprintln!("[core] WARNING: engine reports protection disabled");
        }

        let app = app.clone();
        thread::Builder::new()
            .name("engine-events".into())
            .spawn(move || {
                for n in notifications {
                    match n.method.as_str() {
                        "auth.step" => crate::on_auth_step(&app, &n.params),
                        "vault.changed" => {
                            let _ = app.emit("vault-changed", n.params);
                        }
                        _ => {}
                    }
                }
            })
            .map_err(RpcError::Io)?;

        *self.client.write().unwrap() = Some(client);
        Ok(())
    }

    /// Wipes and stops the current engine (in the background) and starts a new one.
    pub fn restart(&self, app: &AppHandle) -> Result<(), RpcError> {
        if let Some(old) = self.client.write().unwrap().take() {
            thread::spawn(move || old.shutdown());
        }
        self.start(app)
    }

    pub fn stop(&self) {
        if let Some(old) = self.client.write().unwrap().take() {
            old.shutdown();
        }
    }

    fn client(&self) -> Result<Arc<EngineClient>, RpcError> {
        self.client.read().unwrap().clone().ok_or(RpcError::Closed)
    }

    pub async fn call(&self, method: &'static str, params: Value) -> Result<Value, RpcError> {
        let client = self.client()?;
        blocking(move || client.call(method, params)).await
    }

    pub async fn call_timeout(&self, method: &'static str, params: Value, timeout: std::time::Duration) -> Result<Value, RpcError> {
        let client = self.client()?;
        blocking(move || client.call_timeout(method, params, timeout)).await
    }

    pub async fn call_with_secret(
        &self,
        method: &'static str,
        params: Value,
        suffix: String,
        secret: Zeroizing<Vec<u8>>,
    ) -> Result<Value, RpcError> {
        let client = self.client()?;
        blocking(move || client.call_with_secret(method, params, &suffix, &secret)).await
    }

    /// Calls a method whose result is an encrypted payload and decrypts it in the core.
    pub async fn call_decrypt(&self, method: &'static str, params: Value, purpose: String) -> Result<Zeroizing<Vec<u8>>, RpcError> {
        let client = self.client()?;
        blocking(move || {
            let envelope = client.call(method, params)?;
            client.decrypt(&envelope, &purpose)
        })
        .await
    }

    /// Fetches one secret field, decrypted in the core. The caller must not let it reach the UI
    /// except through an explicit reveal.
    pub async fn get_secret(&self, uid: String, reference: String) -> Result<Zeroizing<Vec<u8>>, RpcError> {
        let client = self.client()?;
        blocking(move || {
            let envelope = client.call("record.get_secret", serde_json::json!({ "uid": uid, "ref": reference }))?;
            client.decrypt(&envelope, &format!("res|record.get_secret|{uid}|{reference}"))
        })
        .await
    }
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, RpcError> + Send + 'static,
) -> Result<T, RpcError> {
    tauri::async_runtime::spawn_blocking(f).await.unwrap_or(Err(RpcError::Closed))
}

/// KEEPERPASS_ENGINE overrides; otherwise next to the app executable (installed layout), and in
/// debug builds the engine's own Debug output folder.
fn engine_path() -> PathBuf {
    if let Ok(p) = std::env::var("KEEPERPASS_ENGINE") {
        return PathBuf::from(p);
    }
    if let Ok(exe) = std::env::current_exe() {
        let beside = exe.with_file_name("keeperpass-engine.exe");
        if beside.exists() {
            return beside;
        }
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../engine/KeeperPass.Engine/bin/Debug/net10.0-windows/keeperpass-engine.exe")
}
