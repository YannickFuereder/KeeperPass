use aes_gcm::aead::{Aead, KeyInit, OsRng, Payload};
use aes_gcm::{AeadCore, Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use hkdf::Hkdf;
use p256::ecdh::EphemeralSecret;
use p256::{EncodedPoint, PublicKey};
use serde_json::{json, Value};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::RpcError;

const INFO: &[u8] = b"keeperpass-ipc-v1";

/// Must match `KeeperPass.Engine.Ipc.SecureChannel`:
/// ECDH P-256 → HKDF-SHA256(salt = engine_pub || core_pub, info) → AES-256-GCM,
/// envelope `{ "n": b64 nonce, "c": b64 ciphertext||tag }`, AAD `"kp1|" + purpose`.
pub struct SecureChannel {
    key: Zeroizing<[u8; 32]>,
}

pub struct PendingChannel {
    secret: EphemeralSecret,
    public: Vec<u8>,
}

impl PendingChannel {
    pub fn new() -> Self {
        let secret = EphemeralSecret::random(&mut OsRng);
        let public = EncodedPoint::from(secret.public_key()).as_bytes().to_vec();
        Self { secret, public }
    }

    /// Uncompressed SEC1 point (65 bytes).
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    pub fn establish(self, engine_pub: &[u8]) -> Result<SecureChannel, RpcError> {
        let peer = PublicKey::from_sec1_bytes(engine_pub)
            .map_err(|_| RpcError::Protocol("invalid engine public key".into()))?;
        let shared = self.secret.diffie_hellman(&peer);

        let mut salt = Vec::with_capacity(130);
        salt.extend_from_slice(engine_pub);
        salt.extend_from_slice(&self.public);

        let hk = Hkdf::<Sha256>::new(Some(&salt), &shared.raw_secret_bytes()[..]);
        let mut key = Zeroizing::new([0u8; 32]);
        hk.expand(INFO, key.as_mut())
            .map_err(|_| RpcError::Protocol("hkdf expand failed".into()))?;
        Ok(SecureChannel { key })
    }
}

impl Default for PendingChannel {
    fn default() -> Self {
        Self::new()
    }
}

impl SecureChannel {
    pub fn encrypt(&self, plaintext: &[u8], purpose: &str) -> Value {
        let cipher = Aes256Gcm::new_from_slice(self.key.as_ref()).expect("32-byte key");
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let aad = format!("kp1|{purpose}");
        let ct = cipher
            .encrypt(&nonce, Payload { msg: plaintext, aad: aad.as_bytes() })
            .expect("aes-gcm encrypt");
        json!({ "n": B64.encode(nonce), "c": B64.encode(ct) })
    }

    pub fn decrypt(&self, envelope: &Value, purpose: &str) -> Result<Zeroizing<Vec<u8>>, RpcError> {
        let field = |name: &str| -> Result<Vec<u8>, RpcError> {
            let s = envelope
                .get(name)
                .and_then(Value::as_str)
                .ok_or_else(|| RpcError::Protocol(format!("envelope missing '{name}'")))?;
            B64.decode(s).map_err(|_| RpcError::Protocol(format!("envelope '{name}' not base64")))
        };
        let nonce = field("n")?;
        let ct = field("c")?;
        let nonce: [u8; 12] = nonce
            .try_into()
            .map_err(|_| RpcError::Protocol("bad nonce length".into()))?;

        let cipher = Aes256Gcm::new_from_slice(self.key.as_ref()).expect("32-byte key");
        let aad = format!("kp1|{purpose}");
        cipher
            .decrypt(&Nonce::from(nonce), Payload { msg: &ct, aad: aad.as_bytes() })
            .map(Zeroizing::new)
            .map_err(|_| RpcError::Protocol("envelope failed authentication".into()))
    }
}
