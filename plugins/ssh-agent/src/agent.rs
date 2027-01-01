//! The keys in memory and the agent protocol (draft-miller-ssh-agent).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use ssh_key::{HashAlg, PrivateKey};

use crate::keys::sign;

pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

pub struct Loaded {
    pub uid: String,
    pub title: String,
    pub comment: String,
    /// Public key blob (not secret).
    pub blob: Vec<u8>,
    pub fingerprint: String,
    pub key: PrivateKey,
    pub expires: Option<u64>,
    pub from_vault: bool,
}

impl Loaded {
    pub fn new(uid: &str, title: &str, key: PrivateKey, expires: Option<u64>, from_vault: bool) -> Result<Self, String> {
        let public = key.public_key();
        Ok(Self {
            uid: uid.to_string(),
            title: title.to_string(),
            comment: format!("KeeperPass: {title}"),
            blob: public.to_bytes().map_err(|e| e.to_string())?,
            fingerprint: public.fingerprint(HashAlg::Sha256).to_string(),
            key,
            expires,
            from_vault,
        })
    }
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Called with (uid, title) after every signature, for KeeperPass's activity log.
pub type SignHook = Box<dyn Fn(&str, &str) + Send + Sync>;

#[derive(Default)]
pub struct Agent {
    pub keys: Mutex<Vec<Loaded>>,
    /// "listening", "conflict" or "error", and a message.
    pub pipe_state: Mutex<(&'static str, Option<String>)>,
    pub load_errors: Mutex<Vec<String>>,
    pub on_sign: Option<SignHook>,
    pub serving: AtomicBool,
}

impl Agent {
    /// A manual add replaces a vault copy of the same key; the same key is offered once.
    pub fn insert(&self, k: Loaded) {
        let mut keys = self.keys.lock().unwrap();
        keys.retain(|x| x.blob != k.blob);
        keys.push(k);
    }

    /// Replaces the keys that came from the vault.
    pub fn replace_vault(&self, fresh: Vec<Loaded>, errors: Vec<String>) {
        let mut keys = self.keys.lock().unwrap();
        keys.retain(|k| !k.from_vault);
        for k in fresh {
            if !keys.iter().any(|x| x.blob == k.blob) {
                keys.push(k);
            }
        }
        *self.load_errors.lock().unwrap() = errors;
    }

    pub fn remove_uid(&self, uid: &str) -> bool {
        let mut keys = self.keys.lock().unwrap();
        let before = keys.len();
        keys.retain(|k| k.uid != uid);
        before != keys.len()
    }

    pub fn clear(&self) -> usize {
        let mut keys = self.keys.lock().unwrap();
        let n = keys.len();
        keys.clear();
        n
    }

    /// Drops expired keys; true if any were dropped.
    pub fn expire(&self) -> bool {
        let t = now();
        let mut keys = self.keys.lock().unwrap();
        let before = keys.len();
        keys.retain(|k| k.expires.is_none_or(|e| e > t));
        before != keys.len()
    }

    pub fn held(&self) -> Vec<String> {
        let mut uids: Vec<String> = self.keys.lock().unwrap().iter().map(|k| k.uid.clone()).collect();
        uids.sort();
        uids.dedup();
        uids
    }

    pub fn has(&self, uid: &str) -> bool {
        self.keys.lock().unwrap().iter().any(|k| k.uid == uid)
    }

    /// Status in KeeperPass's generic form for a plugin tab.
    pub fn status(&self, pipe: &str) -> Value {
        self.expire();
        let (state, message) = self.pipe_state.lock().unwrap().clone();
        let (state, label) = match state {
            "listening" => ("ok", "Running"),
            "conflict" => ("warning", "Blocked by another agent"),
            _ => ("error", "Not running"),
        };
        let keys = self.keys.lock().unwrap();
        json!({
            "state": state,
            "label": label,
            "detail": pipe,
            "message": message,
            "note": "ssh, git and scp find this agent on their own; the Windows ssh-agent service is not needed and must stay off. \
                     Keys are only used to sign and are dropped when KeeperPass locks. ssh-add cannot add keys to it.",
            "items_title": "Keys offered",
            "empty": "None. Add a key from an entry, or turn on \"Offer every SSH key in the vault\".",
            "items": keys.iter().map(|k| json!({
                "title": k.title,
                "detail": format!("{} · {}", k.key.algorithm().as_str(), k.fingerprint),
                "note": match (k.expires, k.from_vault) {
                    (Some(e), _) => format!("for {} min", e.saturating_sub(now()).div_ceil(60)),
                    (None, true) => "from vault".to_string(),
                    (None, false) => "until lock".to_string(),
                },
            })).collect::<Vec<_>>(),
            "errors": *self.load_errors.lock().unwrap(),
        })
    }

    fn identities(&self) -> Vec<u8> {
        self.expire();
        let keys = self.keys.lock().unwrap();
        let mut out = vec![SSH_AGENT_IDENTITIES_ANSWER];
        out.extend_from_slice(&(keys.len() as u32).to_be_bytes());
        for k in keys.iter() {
            put_string(&mut out, &k.blob);
            put_string(&mut out, k.comment.as_bytes());
        }
        out
    }

    fn sign_request(&self, body: &[u8]) -> Option<Vec<u8>> {
        let mut r = body;
        let blob = take_string(&mut r)?;
        let data = take_string(&mut r)?;
        let flags = take_u32(&mut r).unwrap_or(0);
        self.expire();
        let (sig, uid, title) = {
            let keys = self.keys.lock().unwrap();
            let k = keys.iter().find(|k| k.blob == blob)?;
            (sign(&k.key, data, flags).ok()?, k.uid.clone(), k.title.clone())
        };
        if let Some(hook) = &self.on_sign {
            hook(&uid, &title);
        }
        let mut out = vec![SSH_AGENT_SIGN_RESPONSE];
        put_string(&mut out, &sig);
        Some(out)
    }

    /// Answers one agent request.
    pub fn respond(&self, msg: &[u8]) -> Vec<u8> {
        if !self.serving.load(Ordering::SeqCst) {
            return vec![SSH_AGENT_FAILURE];
        }
        let reply = match msg.split_first() {
            Some((&SSH_AGENTC_REQUEST_IDENTITIES, _)) => Some(self.identities()),
            Some((&SSH_AGENTC_SIGN_REQUEST, body)) => self.sign_request(body),
            // Adding or removing keys from outside, locking and extensions are refused.
            _ => None,
        };
        reply.unwrap_or_else(|| vec![SSH_AGENT_FAILURE])
    }
}

pub fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

pub fn take_u32(r: &mut &[u8]) -> Option<u32> {
    let (head, rest) = r.split_first_chunk::<4>()?;
    *r = rest;
    Some(u32::from_be_bytes(*head))
}

pub fn take_string<'a>(r: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = take_u32(r)? as usize;
    if r.len() < len {
        return None;
    }
    let (s, rest) = r.split_at(len);
    *r = rest;
    Some(s)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::keys::{parse_private_key, SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512};
    use signature::Verifier;
    use ssh_key::Signature;

    pub fn agent_with(key: &str) -> Agent {
        let agent = Agent::default();
        agent.serving.store(true, Ordering::SeqCst);
        agent.insert(Loaded::new("u", "Test", parse_private_key(key, None).unwrap(), None, true).unwrap());
        agent
    }

    #[test]
    fn lists_identities() {
        let agent = agent_with(include_str!("../testdata/test_ed.key"));
        let reply = agent.respond(&[SSH_AGENTC_REQUEST_IDENTITIES]);
        let mut r = &reply[1..];
        assert_eq!(reply[0], SSH_AGENT_IDENTITIES_ANSWER);
        assert_eq!(take_u32(&mut r), Some(1));
        let blob = take_string(&mut r).unwrap();
        assert_eq!(take_string(&mut r).unwrap(), b"KeeperPass: Test");
        assert_eq!(blob, agent.keys.lock().unwrap()[0].blob.as_slice());
    }

    fn sign_and_verify(key: &str, flags: u32, alg: &str) {
        let agent = agent_with(key);
        let blob = agent.keys.lock().unwrap()[0].blob.clone();
        let mut req = vec![SSH_AGENTC_SIGN_REQUEST];
        put_string(&mut req, &blob);
        put_string(&mut req, b"session data");
        req.extend_from_slice(&flags.to_be_bytes());
        let reply = agent.respond(&req);
        assert_eq!(reply[0], SSH_AGENT_SIGN_RESPONSE);
        let mut r = &reply[1..];
        let mut sig_bytes = take_string(&mut r).unwrap();
        let sig = <Signature as ssh_encoding::Decode>::decode(&mut sig_bytes).unwrap();
        assert_eq!(sig.algorithm().as_str(), alg);
        let public = agent.keys.lock().unwrap()[0].key.public_key().clone();
        public.key_data().verify(b"session data", &sig).unwrap();
    }

    #[test]
    fn signs_ed25519_ecdsa_rsa() {
        sign_and_verify(include_str!("../testdata/test_ed.key"), 0, "ssh-ed25519");
        sign_and_verify(include_str!("../testdata/test_ec.key"), 0, "ecdsa-sha2-nistp256");
        sign_and_verify(include_str!("../testdata/test_rsa.key"), SSH_AGENT_RSA_SHA2_256, "rsa-sha2-256");
        sign_and_verify(include_str!("../testdata/test_rsa.key"), SSH_AGENT_RSA_SHA2_512, "rsa-sha2-512");
    }

    #[test]
    fn refuses_unknown_key_and_external_adds() {
        let agent = agent_with(include_str!("../testdata/test_ed.key"));
        let mut req = vec![SSH_AGENTC_SIGN_REQUEST];
        put_string(&mut req, b"not a key");
        put_string(&mut req, b"x");
        assert_eq!(agent.respond(&req), vec![SSH_AGENT_FAILURE]);
        assert_eq!(agent.respond(&[17, 0, 0, 0, 0]), vec![SSH_AGENT_FAILURE]);
    }

    #[test]
    fn vault_reload_keeps_manual_keys() {
        let agent = agent_with(include_str!("../testdata/test_ed.key"));
        let manual = parse_private_key(include_str!("../testdata/test_ec.key"), None).unwrap();
        agent.insert(Loaded::new("m", "Manual", manual, None, false).unwrap());
        agent.replace_vault(Vec::new(), Vec::new());
        assert_eq!(agent.held(), vec!["m".to_string()]);
    }
}
