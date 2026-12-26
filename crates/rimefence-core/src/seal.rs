//! Signing for frozen profiles: ed25519 over the exact file bytes.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

const HEADER: &str = "rimefence-sig 1";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SealError {
    #[error("key is not 32 bytes of hex")]
    BadKey,
    #[error("signature file is malformed")]
    Malformed,
    #[error("signed by a key that is not trusted")]
    UntrustedKey,
    #[error("signature does not match the file")]
    BadSignature,
}

/// A secret key and its public key, both hex.
pub struct KeyPair {
    pub secret_hex: String,
    pub public_hex: String,
}

/// Builds a key pair from 32 random bytes the caller supplies.
pub fn keypair_from_seed(seed: [u8; 32]) -> KeyPair {
    let sk = SigningKey::from_bytes(&seed);
    KeyPair {
        secret_hex: hex::encode(sk.to_bytes()),
        public_hex: hex::encode(sk.verifying_key().to_bytes()),
    }
}

fn bytes32(hex_text: &str) -> Result<[u8; 32], SealError> {
    let raw = hex::decode(hex_text.trim()).map_err(|_| SealError::BadKey)?;
    raw.try_into().map_err(|_| SealError::BadKey)
}

/// Signs `msg`; returns the text of the `.sig` file.
pub fn sign(secret_hex: &str, msg: &[u8]) -> Result<String, SealError> {
    let sk = SigningKey::from_bytes(&bytes32(secret_hex)?);
    let sig = sk.sign(msg);
    let public = hex::encode(sk.verifying_key().to_bytes());
    Ok(format!(
        "{HEADER}\nkey {public}\nsig {}\n",
        hex::encode(sig.to_bytes())
    ))
}

/// Verifies `msg` against a `.sig` file and the one trusted public key.
pub fn verify(trusted_public_hex: &str, msg: &[u8], sig_text: &str) -> Result<(), SealError> {
    let mut lines = sig_text.lines();
    if lines.next() != Some(HEADER) {
        return Err(SealError::Malformed);
    }
    let key = field(lines.next(), "key ")?;
    let sig = field(lines.next(), "sig ")?;
    if key != trusted_public_hex.trim() {
        return Err(SealError::UntrustedKey);
    }
    let vk = VerifyingKey::from_bytes(&bytes32(key)?).map_err(|_| SealError::BadKey)?;
    let raw = hex::decode(sig).map_err(|_| SealError::Malformed)?;
    let sig = Signature::from_slice(&raw).map_err(|_| SealError::Malformed)?;
    vk.verify(msg, &sig).map_err(|_| SealError::BadSignature)
}

fn field<'a>(line: Option<&'a str>, prefix: &str) -> Result<&'a str, SealError> {
    line.and_then(|l| l.strip_prefix(prefix))
        .ok_or(SealError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> KeyPair {
        keypair_from_seed([7u8; 32])
    }

    #[test]
    fn sign_then_verify() {
        let kp = pair();
        let sig = sign(&kp.secret_hex, b"profile").expect("sign");
        assert_eq!(verify(&kp.public_hex, b"profile", &sig), Ok(()));
    }

    #[test]
    fn one_byte_change_is_rejected() {
        let kp = pair();
        let sig = sign(&kp.secret_hex, b"profile").expect("sign");
        assert_eq!(
            verify(&kp.public_hex, b"profilf", &sig),
            Err(SealError::BadSignature)
        );
    }

    #[test]
    fn other_key_is_rejected() {
        let kp = pair();
        let other = keypair_from_seed([9u8; 32]);
        let sig = sign(&other.secret_hex, b"p").expect("sign");
        assert_eq!(
            verify(&kp.public_hex, b"p", &sig),
            Err(SealError::UntrustedKey)
        );
    }

    #[test]
    fn malformed_sig_is_rejected() {
        assert_eq!(
            verify(&pair().public_hex, b"p", "nope"),
            Err(SealError::Malformed)
        );
        assert_eq!(sign("zz", b"p"), Err(SealError::BadKey));
    }
}
