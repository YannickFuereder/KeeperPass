//! Reading private keys and signing.

use signature::Signer;
use ssh_encoding::Encode;
use ssh_key::private::{EcdsaKeypair, Ed25519Keypair, KeypairData, RsaKeypair};
use ssh_key::{Algorithm, HashAlg, PrivateKey, Signature};

pub const SSH_AGENT_RSA_SHA2_256: u32 = 2;
pub const SSH_AGENT_RSA_SHA2_512: u32 = 4;

#[derive(Debug)]
pub enum KeyError {
    NeedsPassphrase,
    Invalid(String),
}

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyError::NeedsPassphrase => write!(f, "The key is encrypted and the entry has no passphrase."),
            KeyError::Invalid(m) => write!(f, "{m}"),
        }
    }
}

fn invalid(e: impl std::fmt::Display) -> KeyError {
    KeyError::Invalid(format!("Unsupported or damaged private key: {e}"))
}

/// Parses a key, trying without the passphrase first.
pub fn parse_with(pem: &str, passphrase: Option<&str>) -> Result<PrivateKey, KeyError> {
    match parse_private_key(pem, None) {
        Err(KeyError::NeedsPassphrase) if passphrase.is_some() => parse_private_key(pem, passphrase),
        other => other,
    }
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
        return Err(KeyError::Invalid("This is not a private key the SSH agent can read.".into()));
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

/// The `rsa` crate's key. (ssh-key 0.6's own conversion passes p twice instead of p and q.)
fn rsa_private(pair: &RsaKeypair) -> Result<rsa::RsaPrivateKey, String> {
    let big = |m: &ssh_key::Mpint| rsa::BigUint::try_from(m).map_err(|e| e.to_string());
    rsa::RsaPrivateKey::from_components(
        big(&pair.public.n)?,
        big(&pair.public.e)?,
        big(&pair.private.d)?,
        vec![big(&pair.private.p)?, big(&pair.private.q)?],
    )
    .map_err(|e| e.to_string())
}

/// Signs as the client asked and returns the encoded signature: RSA with SHA-512 or SHA-256 by
/// flag (legacy SHA-1 `ssh-rsa` is refused), everything else natively.
pub fn sign(key: &PrivateKey, data: &[u8], flags: u32) -> Result<Vec<u8>, String> {
    let sig = match key.key_data() {
        KeypairData::Rsa(pair) => {
            use rsa::signature::SignatureEncoding;
            let private = rsa_private(pair)?;
            let (hash, bytes) = if flags & SSH_AGENT_RSA_SHA2_512 != 0 {
                (HashAlg::Sha512, rsa::pkcs1v15::SigningKey::<sha2::Sha512>::new(private).try_sign(data).map(|s| s.to_vec()))
            } else if flags & SSH_AGENT_RSA_SHA2_256 != 0 {
                (HashAlg::Sha256, rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(private).try_sign(data).map(|s| s.to_vec()))
            } else {
                return Err("ssh-rsa (SHA-1) signatures are not supported.".into());
            };
            Signature::new(Algorithm::Rsa { hash: Some(hash) }, bytes.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?
        }
        _ => key.try_sign(data).map_err(|e| e.to_string())?,
    };
    let mut out = Vec::new();
    sig.encode(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Throwaway keys generated for these tests only.
    fn check(key: &str, pubfile: &str, pass: Option<&str>) {
        use base64::Engine as _;
        let k = parse_private_key(key, pass).unwrap();
        let blob = base64::engine::general_purpose::STANDARD.encode(k.public_key().to_bytes().unwrap());
        assert_eq!(pubfile.split_whitespace().nth(1).unwrap(), blob);
    }

    #[test]
    fn openssh_ed25519() {
        check(include_str!("../testdata/test_ed.key"), include_str!("../testdata/test_ed.pub"), None);
    }

    #[test]
    fn openssh_encrypted() {
        let k = include_str!("../testdata/test_edenc.key");
        assert!(matches!(parse_private_key(k, None), Err(KeyError::NeedsPassphrase)));
        assert!(matches!(parse_private_key(k, Some("wrong")), Err(KeyError::Invalid(_))));
        check(k, include_str!("../testdata/test_edenc.pub"), Some("secret"));
        assert!(parse_with(k, Some("secret")).is_ok());
    }

    #[test]
    fn pem_formats() {
        check(include_str!("../testdata/test_ec.key"), include_str!("../testdata/test_ec.pub"), None);
        check(include_str!("../testdata/test_rsa.key"), include_str!("../testdata/test_rsa.pub"), None);
        check(include_str!("../testdata/test_ec8.key"), include_str!("../testdata/test_ec8.pub"), None);
    }

    #[test]
    fn rejects_garbage() {
        assert!(matches!(parse_private_key("hello", None), Err(KeyError::Invalid(_))));
    }

    #[test]
    fn refuses_sha1_rsa() {
        let k = parse_private_key(include_str!("../testdata/test_rsa.key"), None).unwrap();
        assert!(sign(&k, b"x", 0).is_err());
        assert!(sign(&k, b"x", SSH_AGENT_RSA_SHA2_256).is_ok());
    }
}
