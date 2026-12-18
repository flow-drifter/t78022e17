//! The secrets envelope (decision record 0131): the secret values one edge needs, sealed by core
//! to that edge's own hybrid encryption key, so that nothing but the edge can read them.
//!
//! Each edge holds a hybrid X25519 + ML-KEM-768 key pair (`<data_dir>/identity/secrets.key`,
//! 0600) and reports both public keys in `have.secrets_key` over its authenticated session, so
//! the key core seals to is one the approved edge identity sent. An envelope is sealed for one
//! key:
//!
//! - an ephemeral X25519 agreement and an ML-KEM-768 encapsulation produce two 32-byte shared
//!   secrets; both shared secrets go through HKDF-SHA256 (salt [`KDF_SALT`], info = ephemeral
//!   X25519 public ‖ recipient X25519 public ‖ ML-KEM-768 ciphertext ‖ recipient ML-KEM-768
//!   encapsulation key) to a ChaCha20-Poly1305 key used once, so the envelope stays confidential
//!   if either primitive holds;
//! - the plaintext is the canonical JSON of `{name: value}`; the associated data is the
//!   canonical JSON of every other field ([`Envelope`] without `ct`), so the edge id, the key id,
//!   both ciphertexts and the revisions can't be changed without the edge noticing;
//! - the document is canonical JSON, and its id (the name it is served and stored under) is the
//!   BLAKE3 of its bytes, like every other object.
//!
//! The header ([`Envelope::header`]) is readable without the key: which key it is for, the edge,
//! and each secret's revision. Revisions say which version of a secret a party holds without the
//! value (#169): core gives a secret a new revision each time its value is set.
//!
//! What it protects: the values in a stored or copied configuration, a support bundle, a backup
//! of the edge's data directory without its key, and core's database. It doesn't protect values
//! from a compromised running edge, which holds them in memory to use them, or from anyone who
//! also has the edge's private key.

use std::collections::BTreeMap;

use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::encoding::{AsBigEndian, Curve25519SeedBin};
use aws_lc_rs::hkdf;
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use serde::{Deserialize, Serialize};

use crate::session::EdgeSecretsKey;

/// The envelope format version.
pub const VERSION: u32 = 2;
/// The on-disk `identity/secrets.key` file format version.
pub const KEY_FILE_VERSION: u32 = 2;
/// The hybrid key encapsulation and derivation, as named in an envelope.
pub const KEM: &str = "x25519-mlkem768-hkdf-sha256";
/// The cipher, as named in an envelope.
pub const AEAD: &str = "chacha20-poly1305";
/// HKDF salt: binds the derived key to this format version and use.
pub const KDF_SALT: &[u8] = b"picket secrets envelope v2";
/// Raw X25519 public key length (bytes).
pub const X25519_PUBLIC_LEN: usize = 32;
/// Raw X25519 private seed length (bytes).
pub const X25519_SEED_LEN: usize = 32;
/// Raw ML-KEM-768 encapsulation (public) key length (bytes).
pub const ML_KEM_768_PUBLIC_LEN: usize = 1184;
/// Raw ML-KEM-768 decapsulation (private) key length (bytes).
pub const ML_KEM_768_SECRET_LEN: usize = 2400;
/// Raw ML-KEM-768 ciphertext length (bytes).
pub const ML_KEM_768_CIPHERTEXT_LEN: usize = 1088;
/// Largest envelope an edge reads: far above what the secrets one edge needs take (each value is
/// at most 16 KiB, and an edge needs a handful).
pub const MAX_ENVELOPE: u64 = 1 << 20;
/// Most secrets one envelope carries.
pub const MAX_SECRETS: usize = 256;

/// Why an envelope can't be sealed or opened. Never carries a secret value.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeError {
    #[error("the envelope isn't one this release reads: {0}")]
    Malformed(String),
    #[error("the envelope is for another edge")]
    OtherEdge,
    #[error("the envelope is sealed to key {0}, which this edge doesn't hold")]
    UnknownKey(String),
    #[error("the envelope doesn't open with this edge's key (damaged, or not sealed by core for it)")]
    Unopened,
    #[error("the encryption key is unusable")]
    BadKey,
    #[error("too many secrets for one envelope")]
    TooMany,
}

/// An envelope as served (`secrets/<fp>/<id>.json`). Every field but `ct` is the associated
/// data.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Envelope {
    pub v: u32,
    /// The edge it is sealed for (`EdgeConfig.edge.id`).
    pub edge: String,
    /// The recipient key's id ([`key_id`]).
    pub key: String,
    pub kem: String,
    pub aead: String,
    /// The ephemeral X25519 public key (32 bytes), base64 without padding.
    pub epk: String,
    /// The ML-KEM-768 ciphertext (1,088 bytes), base64 without padding.
    pub kem_ct: String,
    /// The cipher's nonce (12 bytes), base64 without padding.
    pub nonce: String,
    /// Each secret's revision: which version of its value this envelope holds.
    pub revisions: BTreeMap<String, String>,
    /// The ciphertext with its tag, base64 without padding.
    pub ct: String,
}

/// At most 32 characters of a name from an envelope, for an error message.
fn cut(s: &str) -> String {
    s.chars().take(32).collect()
}

/// What an envelope says without its key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Header {
    pub edge: String,
    pub key: String,
    pub revisions: BTreeMap<String, String>,
}

/// An opened envelope.
#[derive(Clone, PartialEq, Eq)]
pub struct Opened {
    /// The key it opened with.
    pub key: String,
    pub revisions: BTreeMap<String, String>,
    pub values: BTreeMap<String, String>,
}

impl std::fmt::Debug for Opened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Opened")
            .field("key", &self.key)
            .field("revisions", &self.revisions)
            .finish_non_exhaustive()
    }
}

impl Envelope {
    /// Parses an envelope's bytes (bounded by [`MAX_ENVELOPE`]) and checks its form.
    pub fn parse(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_ENVELOPE {
            return Err(EnvelopeError::Malformed("over the size limit".into()));
        }
        let e: Self = serde_json::from_slice(bytes)
            .map_err(|_| EnvelopeError::Malformed("not an envelope document".into()))?;
        if e.v != VERSION || e.kem != KEM || e.aead != AEAD {
            return Err(EnvelopeError::Malformed(format!(
                "format {} ({}, {})",
                e.v,
                cut(&e.kem),
                cut(&e.aead)
            )));
        }
        if e.revisions.len() > MAX_SECRETS {
            return Err(EnvelopeError::TooMany);
        }
        Ok(e)
    }

    pub fn header(&self) -> Header {
        Header {
            edge: self.edge.clone(),
            key: self.key.clone(),
            revisions: self.revisions.clone(),
        }
    }

    /// The canonical bytes: what is served, stored, and named by its BLAKE3.
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_value(self)
            .map(|v| crate::ids::canonical_json(&v))
            .unwrap_or_default()
    }

    fn aad(&self) -> Vec<u8> {
        let mut h = self.clone();
        h.ct = String::new();
        serde_json::to_value(&h)
            .map(|mut v| {
                if let Some(m) = v.as_object_mut() {
                    m.remove("ct");
                }
                crate::ids::canonical_json(&v)
            })
            .unwrap_or_default()
    }
}

/// An edge's hybrid secrets public key: X25519 (32 bytes) + ML-KEM-768 (1,184 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    pub x25519: [u8; X25519_PUBLIC_LEN],
    pub mlkem768: Box<[u8; ML_KEM_768_PUBLIC_LEN]>,
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublicKey")
            .field("id", &key_id(self))
            .finish_non_exhaustive()
    }
}

impl PublicKey {
    /// Builds a public key from raw X25519 and ML-KEM-768 public bytes.
    pub fn new(x25519: [u8; X25519_PUBLIC_LEN], mlkem768: [u8; ML_KEM_768_PUBLIC_LEN]) -> Self {
        Self {
            x25519,
            mlkem768: Box::new(mlkem768),
        }
    }

    /// Formats this public key as reported in `have.secrets_key`.
    pub fn to_report(&self) -> EdgeSecretsKey {
        EdgeSecretsKey {
            id: key_id(self),
            x25519: STANDARD_NO_PAD.encode(self.x25519),
            mlkem768: STANDARD_NO_PAD.encode(self.mlkem768.as_ref()),
        }
    }
}

/// On-disk JSON representation of `<data_dir>/identity/secrets.key` (mode 0600).
///
/// Both the ML-KEM-768 decapsulation key and encapsulation key are stored because
/// `aws_lc_rs::kem::DecapsulationKey::new` does not recover the encapsulation key from raw
/// secret-key bytes.
#[derive(Serialize, Deserialize)]
struct StoredKey {
    v: u32,
    x25519: String,
    mlkem768_sk: String,
    mlkem768_pk: String,
}

/// An edge's hybrid secrets key pair (X25519 + ML-KEM-768). Private halves never appear in
/// `Debug` output.
pub struct KeyPair {
    x25519_private: PrivateKey,
    mlkem_private: DecapsulationKey,
    public: PublicKey,
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyPair")
            .field("id", &self.id())
            .finish_non_exhaustive()
    }
}

impl KeyPair {
    /// A new random hybrid X25519 + ML-KEM-768 key pair.
    pub fn generate() -> Result<Self, EnvelopeError> {
        let x25519_private = PrivateKey::generate(&X25519).map_err(|_| EnvelopeError::BadKey)?;
        let x25519_pk = x25519_private
            .compute_public_key()
            .map_err(|_| EnvelopeError::BadKey)?;
        let x25519: [u8; X25519_PUBLIC_LEN] =
            x25519_pk.as_ref().try_into().map_err(|_| EnvelopeError::BadKey)?;

        let mlkem_private = DecapsulationKey::generate(&ML_KEM_768).map_err(|_| EnvelopeError::BadKey)?;
        let mlkem_ek = mlkem_private
            .encapsulation_key()
            .map_err(|_| EnvelopeError::BadKey)?;
        let mlkem_ek_bytes = mlkem_ek.key_bytes().map_err(|_| EnvelopeError::BadKey)?;
        let mlkem768: Box<[u8; ML_KEM_768_PUBLIC_LEN]> = mlkem_ek_bytes
            .as_ref()
            .to_vec()
            .into_boxed_slice()
            .try_into()
            .map_err(|_| EnvelopeError::BadKey)?;

        Ok(Self {
            x25519_private,
            mlkem_private,
            public: PublicKey { x25519, mlkem768 },
        })
    }

    /// Serializes this key pair for `<data_dir>/identity/secrets.key` (0600).
    pub fn to_bytes(&self) -> Result<Vec<u8>, EnvelopeError> {
        let x25519_seed: Curve25519SeedBin<'static> = self
            .x25519_private
            .as_be_bytes()
            .map_err(|_| EnvelopeError::BadKey)?;
        let mlkem_sk = self
            .mlkem_private
            .key_bytes()
            .map_err(|_| EnvelopeError::BadKey)?;
        let stored = StoredKey {
            v: KEY_FILE_VERSION,
            x25519: STANDARD_NO_PAD.encode(x25519_seed.as_ref()),
            mlkem768_sk: STANDARD_NO_PAD.encode(mlkem_sk.as_ref()),
            mlkem768_pk: STANDARD_NO_PAD.encode(self.public.mlkem768.as_ref()),
        };
        serde_json::to_vec(&stored).map_err(|_| EnvelopeError::BadKey)
    }

    /// Loads a key pair from bytes previously produced by [`Self::to_bytes`], checking both
    /// components and verifying pairwise ML-KEM-768 consistency.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        let stored: StoredKey = serde_json::from_slice(bytes).map_err(|_| EnvelopeError::BadKey)?;
        if stored.v != KEY_FILE_VERSION {
            return Err(EnvelopeError::BadKey);
        }
        let x25519_seed: [u8; X25519_SEED_LEN] = STANDARD_NO_PAD
            .decode(&stored.x25519)
            .map_err(|_| EnvelopeError::BadKey)?
            .try_into()
            .map_err(|_| EnvelopeError::BadKey)?;
        let x25519_private =
            PrivateKey::from_private_key(&X25519, &x25519_seed).map_err(|_| EnvelopeError::BadKey)?;
        let x25519_pk = x25519_private
            .compute_public_key()
            .map_err(|_| EnvelopeError::BadKey)?;
        let x25519: [u8; X25519_PUBLIC_LEN] =
            x25519_pk.as_ref().try_into().map_err(|_| EnvelopeError::BadKey)?;

        let mut mlkem_sk_raw = STANDARD_NO_PAD
            .decode(&stored.mlkem768_sk)
            .map_err(|_| EnvelopeError::BadKey)?;
        let mlkem_private =
            DecapsulationKey::new(&ML_KEM_768, &mlkem_sk_raw).map_err(|_| EnvelopeError::BadKey);
        mlkem_sk_raw.fill(0);
        std::hint::black_box(&mlkem_sk_raw);
        let mlkem_private = mlkem_private?;

        let mlkem768: Box<[u8; ML_KEM_768_PUBLIC_LEN]> = STANDARD_NO_PAD
            .decode(&stored.mlkem768_pk)
            .map_err(|_| EnvelopeError::BadKey)?
            .into_boxed_slice()
            .try_into()
            .map_err(|_| EnvelopeError::BadKey)?;
        let mlkem_ek =
            EncapsulationKey::new(&ML_KEM_768, mlkem768.as_ref()).map_err(|_| EnvelopeError::BadKey)?;

        // DecapsulationKey::new only checks length, not key integrity or pairing with ek.
        // A single encapsulate/decapsulate round-trip catches corrupted or mismatched files on load.
        let (check_ct, check_ss) = mlkem_ek.encapsulate().map_err(|_| EnvelopeError::BadKey)?;
        let decap_ss = mlkem_private
            .decapsulate(check_ct)
            .map_err(|_| EnvelopeError::BadKey)?;
        verify_slices_are_equal(check_ss.as_ref(), decap_ss.as_ref()).map_err(|_| EnvelopeError::BadKey)?;

        Ok(Self {
            x25519_private,
            mlkem_private,
            public: PublicKey { x25519, mlkem768 },
        })
    }

    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// [`key_id`] of the public half.
    pub fn id(&self) -> String {
        key_id(&self.public)
    }

    /// What the edge reports in `have.secrets_key`.
    pub fn report(&self) -> EdgeSecretsKey {
        self.public.to_report()
    }
}

/// A key's id: the BLAKE3 of its X25519 (32 B) and ML-KEM-768 (1,184 B) public bytes, as an
/// object id.
pub fn key_id(public: &PublicKey) -> String {
    let mut h = blake3::Hasher::new();
    h.update(&public.x25519);
    h.update(public.mlkem768.as_ref());
    h.finalize().to_hex().to_string()
}

/// The hybrid public key a report names, checked: 32-byte X25519 and 1,184-byte ML-KEM-768
/// public keys (strict base64 without padding) whose combined id is the reported one.
pub fn reported_public(k: &EdgeSecretsKey) -> Option<PublicKey> {
    let x25519: [u8; X25519_PUBLIC_LEN] = STANDARD_NO_PAD.decode(&k.x25519).ok()?.try_into().ok()?;
    let mlkem768: Box<[u8; ML_KEM_768_PUBLIC_LEN]> = STANDARD_NO_PAD
        .decode(&k.mlkem768)
        .ok()?
        .into_boxed_slice()
        .try_into()
        .ok()?;
    let public = PublicKey { x25519, mlkem768 };
    (key_id(&public) == k.id).then_some(public)
}

fn derive(
    x25519_shared: &[u8],
    mlkem_shared: &[u8],
    epk: &[u8],
    recipient_x25519: &[u8],
    kem_ct: &[u8],
    recipient_mlkem768: &[u8],
) -> Result<LessSafeKey, EnvelopeError> {
    const SHARED_LEN: usize = 32;
    if x25519_shared.len() != SHARED_LEN
        || mlkem_shared.len() != SHARED_LEN
        || epk.len() != X25519_PUBLIC_LEN
        || recipient_x25519.len() != X25519_PUBLIC_LEN
        || kem_ct.len() != ML_KEM_768_CIPHERTEXT_LEN
        || recipient_mlkem768.len() != ML_KEM_768_PUBLIC_LEN
    {
        return Err(EnvelopeError::BadKey);
    }
    let mut ikm = [0u8; SHARED_LEN * 2];
    ikm[..SHARED_LEN].copy_from_slice(x25519_shared);
    ikm[SHARED_LEN..].copy_from_slice(mlkem_shared);
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, KDF_SALT);
    let prk = salt.extract(&ikm);
    ikm.fill(0);
    std::hint::black_box(&ikm);
    let info = [epk, recipient_x25519, kem_ct, recipient_mlkem768];
    let okm = prk
        .expand(&info, &CHACHA20_POLY1305)
        .map_err(|_| EnvelopeError::BadKey)?;
    Ok(LessSafeKey::new(UnboundKey::from(okm)))
}

/// Seals `values` (with their `revisions`; the two name the same secrets) for `edge` under the
/// recipient's hybrid public key. Returns the envelope; its id is the BLAKE3 of
/// [`Envelope::to_bytes`].
pub fn seal(
    edge: &str,
    recipient: &PublicKey,
    revisions: &BTreeMap<String, String>,
    values: &BTreeMap<String, String>,
) -> Result<Envelope, EnvelopeError> {
    if values.len() > MAX_SECRETS {
        return Err(EnvelopeError::TooMany);
    }
    if !values.keys().eq(revisions.keys()) {
        return Err(EnvelopeError::Malformed(
            "revisions and values name different secrets".into(),
        ));
    }
    let mlkem_ek =
        EncapsulationKey::new(&ML_KEM_768, recipient.mlkem768.as_ref()).map_err(|_| EnvelopeError::BadKey)?;
    let (kem_ct, mlkem_ss) = mlkem_ek.encapsulate().map_err(|_| EnvelopeError::BadKey)?;
    let eph = PrivateKey::generate(&X25519).map_err(|_| EnvelopeError::BadKey)?;
    let epk = eph.compute_public_key().map_err(|_| EnvelopeError::BadKey)?;
    let key = agreement::agree(
        &eph,
        UnparsedPublicKey::new(&X25519, &recipient.x25519),
        EnvelopeError::BadKey,
        |x25519_ss| {
            derive(
                x25519_ss,
                mlkem_ss.as_ref(),
                epk.as_ref(),
                &recipient.x25519,
                kem_ct.as_ref(),
                recipient.mlkem768.as_ref(),
            )
        },
    )?;
    let mut nonce = [0u8; NONCE_LEN];
    aws_lc_rs::rand::fill(&mut nonce).map_err(|_| EnvelopeError::BadKey)?;
    let mut env = Envelope {
        v: VERSION,
        edge: edge.to_owned(),
        key: key_id(recipient),
        kem: KEM.into(),
        aead: AEAD.into(),
        epk: STANDARD_NO_PAD.encode(epk.as_ref()),
        kem_ct: STANDARD_NO_PAD.encode(kem_ct.as_ref()),
        nonce: STANDARD_NO_PAD.encode(nonce),
        revisions: revisions.clone(),
        ct: String::new(),
    };
    let plain = serde_json::to_value(values)
        .map(|v| crate::ids::canonical_json(&v))
        .map_err(|_| EnvelopeError::Malformed("values".into()))?;
    let mut buf = plain;
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(env.aad()),
        &mut buf,
    )
    .map_err(|_| EnvelopeError::BadKey)?;
    env.ct = STANDARD_NO_PAD.encode(&buf);
    Ok(env)
}

/// Opens `env` for `edge` with whichever of `keys` it was sealed to.
pub fn open(env: &Envelope, edge: &str, keys: &[&KeyPair]) -> Result<Opened, EnvelopeError> {
    if env.edge != edge {
        return Err(EnvelopeError::OtherEdge);
    }
    let kp = keys
        .iter()
        .find(|k| k.id() == env.key)
        .ok_or_else(|| EnvelopeError::UnknownKey(crate::ids::short_id(&env.key).to_owned()))?;
    let b64 = |s: &str| STANDARD_NO_PAD.decode(s).map_err(|_| EnvelopeError::Unopened);
    let epk: [u8; X25519_PUBLIC_LEN] = b64(&env.epk)?.try_into().map_err(|_| EnvelopeError::Unopened)?;
    let kem_ct = b64(&env.kem_ct)?;
    if kem_ct.len() != ML_KEM_768_CIPHERTEXT_LEN {
        return Err(EnvelopeError::Unopened);
    }
    let nonce: [u8; NONCE_LEN] = b64(&env.nonce)?.try_into().map_err(|_| EnvelopeError::Unopened)?;
    let mut buf = b64(&env.ct)?;
    let mlkem_ss = kp
        .mlkem_private
        .decapsulate(Ciphertext::from(kem_ct.as_slice()))
        .map_err(|_| EnvelopeError::Unopened)?;
    let key = agreement::agree(
        &kp.x25519_private,
        UnparsedPublicKey::new(&X25519, &epk),
        EnvelopeError::Unopened,
        |x25519_ss| {
            derive(
                x25519_ss,
                mlkem_ss.as_ref(),
                &epk,
                &kp.public.x25519,
                &kem_ct,
                kp.public.mlkem768.as_ref(),
            )
            .map_err(|_| EnvelopeError::Unopened)
        },
    )?;
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(env.aad()),
            &mut buf,
        )
        .map_err(|_| EnvelopeError::Unopened)?;
    let values: BTreeMap<String, String> =
        serde_json::from_slice(plain).map_err(|_| EnvelopeError::Unopened)?;
    if !values.keys().eq(env.revisions.keys()) {
        return Err(EnvelopeError::Malformed(
            "revisions and values name different secrets".into(),
        ));
    }
    Ok(Opened {
        key: env.key.clone(),
        revisions: env.revisions.clone(),
        values,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn seals_for_one_key_and_one_edge() {
        let k = KeyPair::generate().unwrap();
        let other = KeyPair::generate().unwrap();
        let revs = map(&[("am_rt", "r1"), ("dns_tok", "r7")]);
        let vals = map(&[("am_rt", "token-123"), ("dns_tok", "s3cr3t")]);
        let env = seal("e-01", k.public(), &revs, &vals).unwrap();
        let bytes = env.to_bytes();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(!text.contains("token-123") && !text.contains("s3cr3t"), "{text}");
        // The header is readable without the key.
        let parsed = Envelope::parse(&bytes).unwrap();
        assert_eq!(parsed, env);
        assert_eq!(parsed.v, VERSION);
        assert_eq!(parsed.kem, KEM);
        assert_eq!(parsed.header().revisions, revs);
        assert_eq!(parsed.header().key, k.id());
        let opened = open(&parsed, "e-01", &[&other, &k]).unwrap();
        assert_eq!(opened.values, vals);
        assert_eq!(opened.key, k.id());
        assert!(!format!("{opened:?}").contains("token-123"));
        let stored_text = String::from_utf8(k.to_bytes().unwrap()).unwrap();
        assert!(!format!("{k:?}").contains(&stored_text[..24]));
        // Another key, another edge: refused.
        assert!(matches!(
            open(&parsed, "e-01", &[&other]),
            Err(EnvelopeError::UnknownKey(_))
        ));
        assert_eq!(open(&parsed, "e-02", &[&k]), Err(EnvelopeError::OtherEdge));
        // Sealing again gives another envelope (new ephemeral key, KEM ciphertext and nonce),
        // same contents.
        let again = seal("e-01", k.public(), &revs, &vals).unwrap();
        assert_ne!(again.to_bytes(), bytes);
        assert_ne!(again.epk, env.epk);
        assert_ne!(again.kem_ct, env.kem_ct);
        assert_eq!(open(&again, "e-01", &[&k]).unwrap().values, vals);
    }

    #[test]
    fn every_header_field_and_both_ciphertexts_are_authenticated() {
        let k = KeyPair::generate().unwrap();
        let env = seal("e-01", k.public(), &map(&[("a", "1")]), &map(&[("a", "v")])).unwrap();
        let mut revs = env.clone();
        revs.revisions.insert("a".into(), "2".into());
        assert_eq!(open(&revs, "e-01", &[&k]), Err(EnvelopeError::Unopened));
        let mut edge = env.clone();
        edge.edge = "e-02".into();
        assert_eq!(open(&edge, "e-02", &[&k]), Err(EnvelopeError::Unopened));
        let mut ct = env.clone();
        let mut raw = STANDARD_NO_PAD.decode(&ct.ct).unwrap();
        raw[0] ^= 1;
        ct.ct = STANDARD_NO_PAD.encode(raw);
        assert_eq!(open(&ct, "e-01", &[&k]), Err(EnvelopeError::Unopened));
        // Flipping a bit in the ephemeral X25519 key fails opening.
        let mut bad_epk = env.clone();
        let mut epk_raw = STANDARD_NO_PAD.decode(&bad_epk.epk).unwrap();
        epk_raw[0] ^= 1;
        bad_epk.epk = STANDARD_NO_PAD.encode(epk_raw);
        assert_eq!(open(&bad_epk, "e-01", &[&k]), Err(EnvelopeError::Unopened));
        // Flipping a bit in the ML-KEM-768 ciphertext fails opening.
        let mut bad_kem_ct = env.clone();
        let mut kem_raw = STANDARD_NO_PAD.decode(&bad_kem_ct.kem_ct).unwrap();
        kem_raw[0] ^= 1;
        bad_kem_ct.kem_ct = STANDARD_NO_PAD.encode(kem_raw);
        assert_eq!(open(&bad_kem_ct, "e-01", &[&k]), Err(EnvelopeError::Unopened));
        // Truncated ML-KEM-768 ciphertext fails opening.
        let mut short_kem_ct = env.clone();
        short_kem_ct.kem_ct = STANDARD_NO_PAD.encode([0u8; 32]);
        assert_eq!(open(&short_kem_ct, "e-01", &[&k]), Err(EnvelopeError::Unopened));
        // Revisions and values must name the same secrets.
        assert!(seal("e-01", k.public(), &map(&[("a", "1")]), &map(&[("b", "v")])).is_err());
    }

    #[test]
    fn kdf_binds_both_shared_secrets_and_all_context_inputs() {
        let base_x = [1u8; 32];
        let base_m = [2u8; 32];
        let base_epk = [3u8; X25519_PUBLIC_LEN];
        let base_rx = [4u8; X25519_PUBLIC_LEN];
        let base_ct = [5u8; ML_KEM_768_CIPHERTEXT_LEN];
        let base_rm = [6u8; ML_KEM_768_PUBLIC_LEN];

        let seal_with = |x: &[u8], m: &[u8], epk: &[u8], rx: &[u8], ct: &[u8], rm: &[u8]| {
            let key = derive(x, m, epk, rx, ct, rm).unwrap();
            let mut buf = b"probe".to_vec();
            key.seal_in_place_append_tag(
                Nonce::assume_unique_for_key([7u8; NONCE_LEN]),
                Aad::empty(),
                &mut buf,
            )
            .unwrap();
            buf
        };
        let baseline = seal_with(&base_x, &base_m, &base_epk, &base_rx, &base_ct, &base_rm);
        // Changing any single secret, ciphertext or public key yields a different AEAD key.
        let mut alt_x = base_x;
        alt_x[0] ^= 1;
        assert_ne!(
            seal_with(&alt_x, &base_m, &base_epk, &base_rx, &base_ct, &base_rm),
            baseline
        );
        let mut alt_m = base_m;
        alt_m[0] ^= 1;
        assert_ne!(
            seal_with(&base_x, &alt_m, &base_epk, &base_rx, &base_ct, &base_rm),
            baseline
        );
        let mut alt_epk = base_epk;
        alt_epk[0] ^= 1;
        assert_ne!(
            seal_with(&base_x, &base_m, &alt_epk, &base_rx, &base_ct, &base_rm),
            baseline
        );
        let mut alt_rx = base_rx;
        alt_rx[0] ^= 1;
        assert_ne!(
            seal_with(&base_x, &base_m, &base_epk, &alt_rx, &base_ct, &base_rm),
            baseline
        );
        let mut alt_ct = base_ct;
        alt_ct[0] ^= 1;
        assert_ne!(
            seal_with(&base_x, &base_m, &base_epk, &base_rx, &alt_ct, &base_rm),
            baseline
        );
        let mut alt_rm = base_rm;
        alt_rm[0] ^= 1;
        assert_ne!(
            seal_with(&base_x, &base_m, &base_epk, &base_rx, &base_ct, &alt_rm),
            baseline
        );
    }

    #[test]
    fn key_pairs_round_trip_reject_mismatch_and_reports_check_their_id() {
        let k = KeyPair::generate().unwrap();
        let bytes = k.to_bytes().unwrap();
        let again = KeyPair::from_bytes(&bytes).unwrap();
        assert_eq!(again.public(), k.public());
        assert_eq!(again.id(), k.id());
        // Sealed to original, opened with reloaded key pair (and vice versa).
        let env = seal("e-01", k.public(), &map(&[("a", "1")]), &map(&[("a", "v")])).unwrap();
        assert_eq!(open(&env, "e-01", &[&again]).unwrap().values["a"], "v");

        let r = k.report();
        assert_eq!(reported_public(&r), Some(k.public().clone()));
        let mut forged = r.clone();
        forged.id = KeyPair::generate().unwrap().id();
        assert_eq!(reported_public(&forged), None);
        let mut bad_x = r.clone();
        bad_x.x25519 = STANDARD_NO_PAD.encode([0u8; 16]);
        assert_eq!(reported_public(&bad_x), None);
        let mut bad_m = r.clone();
        bad_m.mlkem768 = STANDARD_NO_PAD.encode([0u8; 32]);
        assert_eq!(reported_public(&bad_m), None);
        // Padded base64 is rejected so an edge cannot store oversized reports.
        let mut padded_x = r.clone();
        padded_x.x25519.push('=');
        assert_eq!(reported_public(&padded_x), None);
        let mut padded_m = r.clone();
        padded_m.mlkem768.push_str("==");
        assert_eq!(reported_public(&padded_m), None);

        // Mismatched ML-KEM-768 public/private halves in stored key file are rejected on load.
        let other = KeyPair::generate().unwrap();
        let mut mismatched: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        mismatched["mlkem768_pk"] = serde_json::Value::String(other.report().mlkem768);
        assert!(KeyPair::from_bytes(&serde_json::to_vec(&mismatched).unwrap()).is_err());

        // Zeroed ML-KEM-768 private key bytes are rejected on load.
        let mut zero_sk: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        zero_sk["mlkem768_sk"] =
            serde_json::Value::String(STANDARD_NO_PAD.encode([0u8; ML_KEM_768_SECRET_LEN]));
        assert!(KeyPair::from_bytes(&serde_json::to_vec(&zero_sk).unwrap()).is_err());

        // Wrong version and raw v1 base64 are rejected.
        let mut wrong_v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        wrong_v["v"] = serde_json::json!(1);
        assert!(KeyPair::from_bytes(&serde_json::to_vec(&wrong_v).unwrap()).is_err());
        assert!(KeyPair::from_bytes(STANDARD_NO_PAD.encode([1u8; 32]).as_bytes()).is_err());
        assert!(KeyPair::from_bytes(&[1, 2, 3]).is_err());
    }

    #[test]
    fn seal_rejects_invalid_x25519_or_mlkem_public_keys() {
        let valid = KeyPair::generate().unwrap();
        let revs = map(&[("a", "1")]);
        let vals = map(&[("a", "v")]);
        // Low-order (all-zero) X25519 key fails sealing.
        let bad_x25519 = PublicKey::new([0u8; X25519_PUBLIC_LEN], *valid.public().mlkem768);
        assert_eq!(
            seal("e-01", &bad_x25519, &revs, &vals),
            Err(EnvelopeError::BadKey)
        );
        // Out-of-modulus ML-KEM-768 encapsulation key (0xff bytes violate q = 3329) fails sealing.
        let bad_mlkem = PublicKey::new(valid.public().x25519, [0xffu8; ML_KEM_768_PUBLIC_LEN]);
        assert_eq!(seal("e-01", &bad_mlkem, &revs, &vals), Err(EnvelopeError::BadKey));
    }

    #[test]
    fn malformed_envelopes_are_refused_before_any_crypto() {
        assert!(Envelope::parse(b"[]").is_err());
        // v1 X25519-only envelopes are refused outright.
        assert!(
            Envelope::parse(br#"{"v": 1, "kem": "x25519-hkdf-sha256", "aead": "chacha20-poly1305"}"#)
                .is_err()
        );
        assert!(
            Envelope::parse(
                br#"{"v": 3, "kem": "x25519-mlkem768-hkdf-sha256", "aead": "chacha20-poly1305"}"#
            )
            .is_err()
        );
        let big = vec![b' '; usize::try_from(MAX_ENVELOPE + 1).unwrap()];
        assert!(Envelope::parse(&big).is_err());
    }
}
