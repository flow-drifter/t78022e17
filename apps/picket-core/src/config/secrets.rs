//! Provider secrets at rest: stored in `core.db` `secrets(name, value_enc)`,
//! encrypted with AES-256-GCM-SIV under `secrets.key` (0600) when it exists, never returned
//! by the UI API (write-only), never in logs, exports or change diffs.
//!
//! `value_enc` layout: a format byte, then
//! - `0x01`: 12-byte random nonce ‖ ciphertext+tag, with the secret's name as associated data
//!   (a row copied under another name doesn't decrypt);
//! - `0x00`: the UTF-8 value (no `secrets.key`).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use aws_lc_rs::aead::{AES_256_GCM_SIV, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};

pub const SECRETS_KEY_FILE: &str = "secrets.key";
const FORMAT_PLAIN: u8 = 0x00;
const FORMAT_AES_GCM_SIV: u8 = 0x01;
/// Secret values are small (API keys, tokens).
pub const MAX_SECRET_LEN: usize = 16 * 1024;

/// The key in `secrets.key`.
pub struct SecretsKey {
    cipher: RandomizedNonceKey,
}

impl std::fmt::Debug for SecretsKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretsKey(..)")
    }
}

pub fn key_path(data_dir: &Path) -> PathBuf {
    data_dir.join(SECRETS_KEY_FILE)
}

impl SecretsKey {
    /// Writes a new random 32-byte key (0600). `init` creates one, so secrets are encrypted at
    /// rest by default. Refuses to replace an existing key, which would make every stored
    /// secret unreadable.
    pub fn create(data_dir: &Path) -> Result<Self> {
        let key = crate::util::random_bytes::<32>();
        let p = key_path(data_dir);
        crate::util::write_private_new(&p, &key)
            .with_context(|| format!("{} must not exist yet", p.display()))?;
        crate::util::fsync_dir(data_dir)?;
        Self::from_bytes(&key)
    }

    /// Loads `secrets.key` when it exists.
    pub fn load(data_dir: &Path) -> Result<Option<Self>> {
        let p = key_path(data_dir);
        match std::fs::read(&p) {
            Ok(bytes) => Self::from_bytes(&bytes).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("read {}", p.display())),
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 32 {
            bail!("secrets.key must hold 32 bytes");
        }
        let cipher =
            RandomizedNonceKey::new(&AES_256_GCM_SIV, bytes).map_err(|_| anyhow!("bad secrets.key"))?;
        Ok(Self { cipher })
    }
}

fn aad(name: &str) -> Vec<u8> {
    format!("picket-secret:{name}").into_bytes()
}

/// The associated data of a feed provider's own secret: bound to the provider and the name, and
/// apart from the administrator's secrets, so a row copied to another provider, another name or
/// the `secrets` table doesn't decrypt. A provider secret's name has no `:`, so the pair is
/// unambiguous.
fn provider_aad(provider: &str, name: &str) -> Vec<u8> {
    format!("picket-provider-secret:{provider}:{name}").into_bytes()
}

/// Encodes a value for storage.
pub fn seal(key: Option<&SecretsKey>, name: &str, value: &str) -> Result<Vec<u8>> {
    seal_with(key, aad(name), value)
}

/// Encodes a feed provider's own secret for storage (`provider_secrets`).
pub fn seal_provider(key: Option<&SecretsKey>, provider: &str, name: &str, value: &str) -> Result<Vec<u8>> {
    seal_with(key, provider_aad(provider, name), value)
}

/// Decodes a feed provider's own secret.
pub fn open_provider(key: Option<&SecretsKey>, provider: &str, name: &str, stored: &[u8]) -> Result<String> {
    open_with(key, name, provider_aad(provider, name), stored)
}

fn seal_with(key: Option<&SecretsKey>, aad: Vec<u8>, value: &str) -> Result<Vec<u8>> {
    if value.len() > MAX_SECRET_LEN {
        bail!("a secret value is at most {MAX_SECRET_LEN} bytes");
    }
    match key {
        None => {
            let mut out = vec![FORMAT_PLAIN];
            out.extend_from_slice(value.as_bytes());
            Ok(out)
        }
        Some(k) => {
            let mut ct = Vec::with_capacity(value.len() + AES_256_GCM_SIV.tag_len());
            ct.extend_from_slice(value.as_bytes());
            let nonce = k
                .cipher
                .seal_in_place_append_tag(Aad::from(aad), &mut ct)
                .map_err(|_| anyhow!("secret encryption failed"))?;
            let mut out = Vec::with_capacity(1 + NONCE_LEN + ct.len());
            out.push(FORMAT_AES_GCM_SIV);
            out.extend_from_slice(nonce.as_ref());
            out.extend_from_slice(&ct);
            Ok(out)
        }
    }
}

/// Decodes a stored value.
pub fn open(key: Option<&SecretsKey>, name: &str, stored: &[u8]) -> Result<String> {
    open_with(key, name, aad(name), stored)
}

fn open_with(key: Option<&SecretsKey>, name: &str, aad: Vec<u8>, stored: &[u8]) -> Result<String> {
    match stored.split_first() {
        Some((&FORMAT_PLAIN, rest)) => Ok(String::from_utf8(rest.to_vec())?),
        Some((&FORMAT_AES_GCM_SIV, rest)) => {
            let k = key.ok_or_else(|| anyhow!("secret {name:?} is encrypted but secrets.key is missing"))?;
            if rest.len() < NONCE_LEN + AES_256_GCM_SIV.tag_len() {
                bail!("secret {name:?} is truncated");
            }
            let (nonce_bytes, ct) = rest.split_at(NONCE_LEN);
            let nonce = Nonce::try_assume_unique_for_key(nonce_bytes).map_err(|_| anyhow!("nonce size"))?;
            let mut buf = ct.to_vec();
            let pt = k
                .cipher
                .open_in_place(nonce, Aad::from(aad), &mut buf)
                .map_err(|_| anyhow!("secret {name:?} doesn't decrypt with secrets.key"))?;
            Ok(String::from_utf8(pt.to_vec())?)
        }
        _ => bail!("secret {name:?} has an unknown format"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key that can't be read isn't a missing one: Core must not go on as if it had none.
    #[test]
    fn only_a_missing_key_file_is_no_key() {
        let d = tempfile::tempdir().unwrap();
        assert!(SecretsKey::load(d.path()).unwrap().is_none());
        std::fs::create_dir(key_path(d.path())).unwrap();
        assert!(SecretsKey::load(d.path()).is_err());
    }

    #[test]
    fn roundtrip_encrypted_and_plain() {
        let d = tempfile::tempdir().unwrap();
        let k = SecretsKey::create(d.path()).unwrap();
        let sealed = seal(Some(&k), "am_rt", "token-123").unwrap();
        assert_eq!(sealed[0], FORMAT_AES_GCM_SIV);
        assert!(!sealed.windows(9).any(|w| w == b"token-123"));
        assert_eq!(open(Some(&k), "am_rt", &sealed).unwrap(), "token-123");
        // Bound to the name.
        assert!(open(Some(&k), "other", &sealed).is_err());
        // Without the key it can't be read.
        assert!(open(None, "am_rt", &sealed).is_err());
        let plain = seal(None, "x", "v").unwrap();
        assert_eq!(open(Some(&k), "x", &plain).unwrap(), "v");
        let loaded = SecretsKey::load(d.path()).unwrap().unwrap();
        assert_eq!(open(Some(&loaded), "am_rt", &sealed).unwrap(), "token-123");
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(key_path(d.path()))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        // Another key can't read it.
        let other = SecretsKey::from_bytes(&[9u8; 32]).unwrap();
        assert!(open(Some(&other), "am_rt", &sealed).is_err());
    }

    /// A provider's own secret decrypts only for its provider and name, never as an
    /// administrator's secret.
    #[test]
    fn a_provider_secret_is_bound_to_its_provider_and_name() {
        let k = SecretsKey::from_bytes(&[7u8; 32]).unwrap();
        let sealed = seal_provider(Some(&k), "lists", "refresh", "token-123").unwrap();
        assert!(!sealed.windows(9).any(|w| w == b"token-123"));
        assert_eq!(
            open_provider(Some(&k), "lists", "refresh", &sealed).unwrap(),
            "token-123"
        );
        assert!(open_provider(Some(&k), "other", "refresh", &sealed).is_err());
        assert!(open_provider(Some(&k), "lists", "access", &sealed).is_err());
        assert!(open(Some(&k), "refresh", &sealed).is_err());
        assert!(open(Some(&k), "picket-provider-secret:lists:refresh", &sealed).is_err());
    }

    #[test]
    fn an_existing_key_is_never_replaced() {
        // Replacing secrets.key would make every stored secret unreadable.
        let d = tempfile::tempdir().unwrap();
        SecretsKey::create(d.path()).unwrap();
        let before = std::fs::read(key_path(d.path())).unwrap();
        assert!(SecretsKey::create(d.path()).is_err());
        assert_eq!(std::fs::read(key_path(d.path())).unwrap(), before);
    }
}
