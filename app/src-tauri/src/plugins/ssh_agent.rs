//! SSH agent plugin (SPEC §7.7, risk R4b).
//!
//! Talks the agent protocol directly to the Windows OpenSSH agent (`\\.\pipe\openssh-ssh-agent`).
//! KeeperPass never runs an agent of its own. Because the Windows agent stores added keys in the
//! registry (they survive a reboot) and may ignore lifetimes, every key KeeperPass adds is
//! tracked by its public blob and removed explicitly on lock, exit and expiry; leftovers from a
//! crash are removed at the next start.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use ssh_key::private::{EcdsaKeypair, Ed25519Keypair, KeypairData, RsaKeypair};
use ssh_encoding::Encode;
use ssh_key::PrivateKey;
use zeroize::Zeroizing;

use super::{fetch, matchers, RecordView};
use crate::{CmdError, CmdResult, Core};

const PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENT_SUCCESS: u8 = 6;
const SSH2_AGENTC_ADD_IDENTITY: u8 = 17;
const SSH2_AGENTC_REMOVE_IDENTITY: u8 = 18;
const SSH2_AGENTC_ADD_ID_CONSTRAINED: u8 = 25;
const SSH_AGENT_CONSTRAIN_LIFETIME: u8 = 1;

const NOT_RUNNING: &str = "The Windows OpenSSH agent is not running. Start it in an admin PowerShell: \
Get-Service ssh-agent | Set-Service -StartupType Automatic; Start-Service ssh-agent";

#[derive(Clone, Serialize, Deserialize)]
struct Tracked {
    uid: String,
    /// Base64 public key blob (not secret).
    blob: String,
    comment: String,
    expires: Option<u64>,
}

/// Keys KeeperPass added, persisted so a crash cannot leave them behind.
#[derive(Default)]
pub struct AgentKeys(Mutex<Vec<Tracked>>);

fn state_path() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("KeeperPass").join("ssh-agent-keys.json"))
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl AgentKeys {
    fn save(list: &[Tracked]) {
        let Some(p) = state_path() else { return };
        if let Some(d) = p.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        let _ = std::fs::write(p, serde_json::to_vec(list).unwrap_or_default());
    }

    pub fn cleanup_leftovers(&self) {
        let leftovers: Vec<Tracked> = state_path()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        for t in &leftovers {
            let _ = remove_blob(&t.blob);
        }
        Self::save(&[]);
    }

    fn track(&self, t: Tracked) {
        let mut list = self.0.lock().unwrap();
        list.retain(|x| x.blob != t.blob);
        list.push(t);
        Self::save(&list);
    }

    pub fn has(&self, uid: &str) -> bool {
        self.0.lock().unwrap().iter().any(|t| t.uid == uid)
    }

    /// Removes every key KeeperPass added (lock, exit).
    pub fn remove_all(&self) -> usize {
        let mut list = self.0.lock().unwrap();
        let n = list.len();
        for t in list.iter() {
            let _ = remove_blob(&t.blob);
        }
        list.clear();
        Self::save(&list);
        n
    }

    /// Removes expired keys. Called periodically.
    pub fn expire(&self) {
        let mut list = self.0.lock().unwrap();
        let t = now();
        let before = list.len();
        list.retain(|k| match k.expires {
            Some(e) if e <= t => {
                let _ = remove_blob(&k.blob);
                false
            }
            _ => true,
        });
        if list.len() != before {
            Self::save(&list);
        }
    }

    pub fn list(&self) -> Value {
        json!(self.0.lock().unwrap().iter().map(|t| json!({ "uid": t.uid, "comment": t.comment, "expires": t.expires })).collect::<Vec<_>>())
    }
}

/// Runs the expiry check every 20 s.
pub fn start_expiry_timer(app: tauri::AppHandle) {
    use tauri::Manager;
    std::thread::Builder::new()
        .name("ssh-agent-expiry".into())
        .spawn(move || loop {
            std::thread::sleep(Duration::from_secs(20));
            app.state::<AgentKeys>().expire();
        })
        .ok();
}

// ---------------------------------------------------------------------------------------------
// Actions

pub async fn add_from_record(core: &Core, agent: &AgentKeys, view: &RecordView, lifetime: Option<u32>) -> CmdResult<Value> {
    let pem = fetch(core, view, "privateKey").await?.ok_or_else(|| CmdError::new("ssh", "This entry has no private key."))?;
    let key = match parse_private_key(&pem, None) {
        Ok(k) => k,
        Err(KeyError::NeedsPassphrase) => {
            let pass = fetch(core, view, "passphrase").await?.ok_or_else(|| CmdError::new("ssh", "The key is encrypted and the entry has no passphrase."))?;
            parse_private_key(&pem, Some(&pass)).map_err(|e| CmdError::new("ssh", e.to_string()))?
        }
        Err(e) => return Err(CmdError::new("ssh", e.to_string())),
    };
    drop(pem);

    let comment = format!("KeeperPass: {}", view.title());
    let blob = add_key(&key, &comment, lifetime).map_err(|e| CmdError::new("ssh", e))?;
    agent.track(Tracked {
        uid: view.uid.clone(),
        blob: base64::engine::general_purpose::STANDARD.encode(blob),
        comment: comment.clone(),
        expires: lifetime.map(|s| now() + s as u64),
    });
    let message = match lifetime {
        Some(s) => format!("Key added to the SSH agent for {} min.", s / 60),
        None => "Key added to the SSH agent until KeeperPass locks.".to_string(),
    };
    Ok(json!({ "message": message, "_fields": ["privateKey", "passphrase"] }))
}

pub fn remove_for_record(agent: &AgentKeys, uid: &str) -> CmdResult<Value> {
    let mut list = agent.0.lock().unwrap();
    let mut removed = 0;
    list.retain(|t| {
        if t.uid == uid {
            let _ = remove_blob(&t.blob);
            removed += 1;
            false
        } else {
            true
        }
    });
    AgentKeys::save(&list);
    Ok(json!({ "message": if removed > 0 { "Key removed from the SSH agent." } else { "No key of this entry is in the agent." } }))
}

/// Adds the entry's key (if any, until lock) and opens `ssh user@host` in Windows Terminal.
pub async fn open_session(core: &Core, agent: &AgentKeys, view: &RecordView, target: Option<&str>) -> CmdResult<Value> {
    let target = target
        .map(String::from)
        .or_else(|| view.values_of("host").into_iter().next())
        .ok_or_else(|| CmdError::new("ssh", "No host to connect to."))?;
    let mut fields = vec!["login"];
    if view.has("privateKey") && !agent.has(&view.uid) {
        add_from_record(core, agent, view, None).await?;
        fields.extend(["privateKey", "passphrase"]);
    }
    let host = matchers::host_of(&target);
    let port = matchers::port_of(&target);
    let login = fetch(core, view, "login").await?.filter(|l| !l.is_empty());
    let mut args: Vec<String> = Vec::new();
    if let Some(p) = port.filter(|p| *p != 22) {
        args.extend(["-p".into(), p.to_string()]);
    }
    args.push(match &login {
        Some(u) => format!("{}@{host}", u.as_str()),
        None => host,
    });

    let started = Command::new("wt.exe").arg("ssh").args(&args).spawn().or_else(|_| {
        Command::new("cmd.exe").args(["/c", "start", "\"ssh\"", "ssh"]).args(&args).spawn()
    });
    started.map_err(|e| CmdError::new("ssh", format!("Cannot start ssh: {e}")))?;
    Ok(json!({ "_fields": fields }))
}

// ---------------------------------------------------------------------------------------------
// Keys

#[derive(Debug)]
pub enum KeyError {
    NeedsPassphrase,
    Invalid(String),
}

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyError::NeedsPassphrase => write!(f, "The key is encrypted."),
            KeyError::Invalid(m) => write!(f, "{m}"),
        }
    }
}

fn invalid(e: impl std::fmt::Display) -> KeyError {
    KeyError::Invalid(format!("Unsupported or damaged private key: {e}"))
}

/// OpenSSH (optionally encrypted), PKCS#8 (optionally encrypted), PKCS#1 RSA and SEC1 EC keys.
pub fn parse_private_key(pem: &str, passphrase: Option<&str>) -> Result<PrivateKey, KeyError> {
    let text = pem.trim().replace("\r\n", "\n");
    if text.contains("BEGIN OPENSSH PRIVATE KEY") {
        let key = PrivateKey::from_openssh(&text).map_err(invalid)?;
        if !key.is_encrypted() {
            return Ok(key);
        }
        let pass = passphrase.ok_or(KeyError::NeedsPassphrase)?;
        return key.decrypt(pass).map_err(|_| KeyError::Invalid("Wrong passphrase for the private key.".into()));
    }

    let data: KeypairData = if text.contains("BEGIN ENCRYPTED PRIVATE KEY") {
        use pkcs8::der::Decode;
        let pass = passphrase.ok_or(KeyError::NeedsPassphrase)?;
        let (_, doc) = pkcs8::Document::from_pem(&text).map_err(invalid)?;
        let info = pkcs8::EncryptedPrivateKeyInfo::from_der(doc.as_bytes()).map_err(invalid)?;
        let plain = info.decrypt(pass).map_err(|_| KeyError::Invalid("Wrong passphrase for the private key.".into()))?;
        from_pkcs8_der(plain.as_bytes())?
    } else if text.contains("BEGIN PRIVATE KEY") {
        let (_, doc) = pkcs8::SecretDocument::from_pem(&text).map_err(invalid)?;
        from_pkcs8_der(doc.as_bytes())?
    } else if text.contains("BEGIN RSA PRIVATE KEY") {
        if text.contains("Proc-Type: 4,ENCRYPTED") {
            return Err(KeyError::Invalid("Legacy encrypted PEM keys are not supported; convert with ssh-keygen -p.".into()));
        }
        use rsa::pkcs1::DecodeRsaPrivateKey;
        let k = rsa::RsaPrivateKey::from_pkcs1_pem(&text).map_err(invalid)?;
        KeypairData::Rsa(RsaKeypair::try_from(k).map_err(invalid)?)
    } else if text.contains("BEGIN EC PRIVATE KEY") {
        match p256::SecretKey::from_sec1_pem(&text) {
            Ok(k) => p256_pair(k),
            Err(_) => p384_pair(p384::SecretKey::from_sec1_pem(&text).map_err(invalid)?),
        }
    } else {
        return Err(KeyError::Invalid("This is not a private key KeeperPass can read.".into()));
    };
    PrivateKey::new(data, "").map_err(invalid)
}

fn from_pkcs8_der(der: &[u8]) -> Result<KeypairData, KeyError> {
    use pkcs8::DecodePrivateKey;
    if let Ok(k) = ed25519_dalek::SigningKey::from_pkcs8_der(der) {
        return Ok(KeypairData::Ed25519(Ed25519Keypair::from(k)));
    }
    if let Ok(k) = rsa::RsaPrivateKey::from_pkcs8_der(der) {
        return Ok(KeypairData::Rsa(RsaKeypair::try_from(k).map_err(invalid)?));
    }
    if let Ok(k) = p256::SecretKey::from_pkcs8_der(der) {
        return Ok(p256_pair(k));
    }
    if let Ok(k) = p384::SecretKey::from_pkcs8_der(der) {
        return Ok(p384_pair(k));
    }
    Err(KeyError::Invalid("Unsupported key algorithm.".into()))
}

fn p256_pair(k: p256::SecretKey) -> KeypairData {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    let public = k.public_key().to_encoded_point(false);
    KeypairData::Ecdsa(EcdsaKeypair::NistP256 { public, private: k.into() })
}

fn p384_pair(k: p384::SecretKey) -> KeypairData {
    use p384::elliptic_curve::sec1::ToEncodedPoint;
    let public = k.public_key().to_encoded_point(false);
    KeypairData::Ecdsa(EcdsaKeypair::NistP384 { public, private: k.into() })
}

/// Adds a key; returns its public key blob. Falls back to an unconstrained add (with KeeperPass
/// enforcing the lifetime) if the agent rejects the lifetime constraint.
fn add_key(key: &PrivateKey, comment: &str, lifetime: Option<u32>) -> Result<Vec<u8>, String> {
    let mut body = Zeroizing::new(Vec::new());
    key.key_data().encode(&mut *body).map_err(|e| e.to_string())?;
    comment.encode(&mut *body).map_err(|e| e.to_string())?;

    let send = |kind: u8, constraint: Option<u32>| -> Result<u8, String> {
        let mut msg = Zeroizing::new(Vec::with_capacity(body.len() + 8));
        msg.push(kind);
        msg.extend_from_slice(&body);
        if let Some(secs) = constraint {
            msg.push(SSH_AGENT_CONSTRAIN_LIFETIME);
            msg.extend_from_slice(&secs.to_be_bytes());
        }
        let reply = request(&msg)?;
        Ok(reply.first().copied().unwrap_or(SSH_AGENT_FAILURE))
    };

    let status = match lifetime {
        Some(secs) => match send(SSH2_AGENTC_ADD_ID_CONSTRAINED, Some(secs))? {
            SSH_AGENT_SUCCESS => SSH_AGENT_SUCCESS,
            _ => send(SSH2_AGENTC_ADD_IDENTITY, None)?,
        },
        None => send(SSH2_AGENTC_ADD_IDENTITY, None)?,
    };
    if status != SSH_AGENT_SUCCESS {
        return Err("The SSH agent refused the key.".into());
    }
    key.public_key().to_bytes().map_err(|e| e.to_string())
}

fn remove_blob(b64: &str) -> Result<(), String> {
    let blob = base64::engine::general_purpose::STANDARD.decode(b64).map_err(|e| e.to_string())?;
    let mut msg = vec![SSH2_AGENTC_REMOVE_IDENTITY];
    msg.extend_from_slice(&(blob.len() as u32).to_be_bytes());
    msg.extend_from_slice(&blob);
    match request(&msg)?.first() {
        Some(&SSH_AGENT_SUCCESS) => Ok(()),
        _ => Err("The key was not in the agent.".into()),
    }
}

fn request(msg: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut pipe = std::fs::OpenOptions::new().read(true).write(true).open(PIPE).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => NOT_RUNNING.to_string(),
        _ => format!("Cannot reach the SSH agent: {e}"),
    })?;
    let mut frame = Zeroizing::new(Vec::with_capacity(msg.len() + 4));
    frame.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    frame.extend_from_slice(msg);
    pipe.write_all(&frame).map_err(|e| e.to_string())?;
    let mut len = [0u8; 4];
    pipe.read_exact(&mut len).map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes(len) as usize;
    if len > 256 * 1024 {
        return Err("Invalid reply from the SSH agent.".into());
    }
    let mut reply = Zeroizing::new(vec![0u8; len]);
    pipe.read_exact(&mut reply).map_err(|e| e.to_string())?;
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Throwaway keys generated for these tests only.
    fn check(key: &str, pubfile: &str, pass: Option<&str>) {
        let k = parse_private_key(key, pass).unwrap();
        let blob = base64::engine::general_purpose::STANDARD.encode(k.public_key().to_bytes().unwrap());
        assert_eq!(pubfile.split_whitespace().nth(1).unwrap(), blob);
        let mut body = Vec::new();
        k.key_data().encode(&mut body).unwrap();
        assert!(body.len() > blob.len());
    }

    #[test]
    fn openssh_ed25519() {
        check(include_str!("testdata/test_ed.key"), include_str!("testdata/test_ed.pub"), None);
    }

    #[test]
    fn openssh_encrypted() {
        let k = include_str!("testdata/test_edenc.key");
        assert!(matches!(parse_private_key(k, None), Err(KeyError::NeedsPassphrase)));
        assert!(matches!(parse_private_key(k, Some("wrong")), Err(KeyError::Invalid(_))));
        check(k, include_str!("testdata/test_edenc.pub"), Some("secret"));
    }

    #[test]
    fn pem_formats() {
        check(include_str!("testdata/test_ec.key"), include_str!("testdata/test_ec.pub"), None);
        check(include_str!("testdata/test_rsa.key"), include_str!("testdata/test_rsa.pub"), None);
        check(include_str!("testdata/test_ec8.key"), include_str!("testdata/test_ec8.pub"), None);
    }

    #[test]
    fn rejects_garbage() {
        assert!(matches!(parse_private_key("hello", None), Err(KeyError::Invalid(_))));
    }
}
