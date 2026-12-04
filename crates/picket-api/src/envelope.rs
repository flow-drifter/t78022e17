//! The secrets envelope (decision record 0131): the secret values one edge needs, sealed by core
//! to that edge's own encryption key, so that nothing but the edge can read them.
//!
//! Each edge holds an X25519 key pair of its own (`<data_dir>/identity/secrets.key`, 0600)
//! and reports the public half in `have.secrets_key` over its authenticated session, so the key
//! core seals to is one the approved edge identity sent. An envelope is sealed for one key:
//!
//! - an ephemeral X25519 key pair; the shared secret with the edge's public key goes through
//!   HKDF-SHA256 (salt [`KDF_SALT`], info = ephemeral public ‖ recipient public) to a
//!   ChaCha20-Poly1305 key used once;
//! - the plaintext is the canonical JSON of `{name: value}`; the associated data is the
//!   canonical JSON of every other field ([`Envelope`] without `ct`), so the edge id, the key id
//!   and the revisions can't be changed without the edge noticing;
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
use aws_lc_rs::encoding::{AsBigEndian, Curve25519SeedBin};
use aws_lc_rs::hkdf;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use serde::{Deserialize, Serialize};

use crate::session::EdgeSecretsKey;

/// The envelope format.
pub const VERSION: u32 = 1;
/// The key agreement and derivation, as named in an envelope.
pub const KEM: &str = "x25519-hkdf-sha256";
/// The cipher, as named in an envelope.
pub const AEAD: &str = "chacha20-poly1305";
/// HKDF salt: binds the derived key to this use.
pub const KDF_SALT: &[u8] = b"picket secrets envelope v1";
/// Largest envelope an edge reads (README §2 Bounded): far above what the secrets one edge
/// needs take (each value is at most 16 KiB, and an edge needs a handful).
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
    /// The ephemeral public key, base64 without padding.
    pub epk: String,
    /// The cipher's nonce, base64 without padding.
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

/// An edge's secrets key pair. The private half never appears in `Debug` output.
pub struct KeyPair {
    private: PrivateKey,
    public: [u8; 32],
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyPair")
            .field("id", &self.id())
            .finish_non_exhaustive()
    }
}

impl KeyPair {
    /// A new random key pair.
    pub fn generate() -> Result<Self, EnvelopeError> {
        let private = PrivateKey::generate(&X25519).map_err(|_| EnvelopeError::BadKey)?;
        Self::from_private(private)
    }

    /// The key pair whose private half is the 32-byte X25519 `seed`.
    pub fn from_seed(seed: &[u8]) -> Result<Self, EnvelopeError> {
        let private = PrivateKey::from_private_key(&X25519, seed).map_err(|_| EnvelopeError::BadKey)?;
        Self::from_private(private)
    }

    fn from_private(private: PrivateKey) -> Result<Self, EnvelopeError> {
        let pk = private.compute_public_key().map_err(|_| EnvelopeError::BadKey)?;
        let public: [u8; 32] = pk.as_ref().try_into().map_err(|_| EnvelopeError::BadKey)?;
        Ok(Self { private, public })
    }

    /// The private half as its 32-byte seed, for the key file.
    pub fn seed(&self) -> Result<Vec<u8>, EnvelopeError> {
        let seed: Curve25519SeedBin<'static> =
            self.private.as_be_bytes().map_err(|_| EnvelopeError::BadKey)?;
        Ok(seed.as_ref().to_vec())
    }

    pub fn public(&self) -> &[u8; 32] {
        &self.public
    }

    /// [`key_id`] of the public half.
    pub fn id(&self) -> String {
        key_id(&self.public)
    }

    /// What the edge reports in `have.secrets_key`.
    pub fn report(&self) -> EdgeSecretsKey {
        EdgeSecretsKey {
            id: self.id(),
            public: STANDARD_NO_PAD.encode(self.public),
        }
    }
}

/// A key's id: the BLAKE3 of its 32 public bytes, as an object id.
pub fn key_id(public: &[u8; 32]) -> String {
    crate::ids::object_id(public)
}

/// The public key a report names, checked: 32 bytes whose id is the reported one.
pub fn reported_public(k: &EdgeSecretsKey) -> Option<[u8; 32]> {
    let bytes = STANDARD_NO_PAD.decode(k.public.trim_end_matches('=')).ok()?;
    let public: [u8; 32] = bytes.try_into().ok()?;
    (key_id(&public) == k.id).then_some(public)
}

fn derive(shared: &[u8], epk: &[u8], recipient: &[u8]) -> Result<LessSafeKey, EnvelopeError> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, KDF_SALT);
    let prk = salt.extract(shared);
    let info = [epk, recipient];
    let okm = prk
        .expand(&info, &CHACHA20_POLY1305)
        .map_err(|_| EnvelopeError::BadKey)?;
    Ok(LessSafeKey::new(UnboundKey::from(okm)))
}

/// Seals `values` (with their `revisions`; the two name the same secrets) for `edge` under the
/// recipient's public key. Returns the envelope; its id is the BLAKE3 of [`Envelope::to_bytes`].
pub fn seal(
    edge: &str,
    recipient: &[u8; 32],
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
    let eph = PrivateKey::generate(&X25519).map_err(|_| EnvelopeError::BadKey)?;
    let epk = eph.compute_public_key().map_err(|_| EnvelopeError::BadKey)?;
    let key = agreement::agree(
        &eph,
        UnparsedPublicKey::new(&X25519, recipient),
        EnvelopeError::BadKey,
        |shared| derive(shared, epk.as_ref(), recipient),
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
    let epk = b64(&env.epk)?;
    let nonce: [u8; NONCE_LEN] = b64(&env.nonce)?.try_into().map_err(|_| EnvelopeError::Unopened)?;
    let mut buf = b64(&env.ct)?;
    let key = agreement::agree(
        &kp.private,
        UnparsedPublicKey::new(&X25519, &epk),
        EnvelopeError::Unopened,
        |shared| derive(shared, &epk, &kp.public),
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
        assert_eq!(parsed.header().revisions, revs);
        assert_eq!(parsed.header().key, k.id());
        let opened = open(&parsed, "e-01", &[&other, &k]).unwrap();
        assert_eq!(opened.values, vals);
        assert_eq!(opened.key, k.id());
        assert!(!format!("{opened:?}").contains("token-123"));
        assert!(!format!("{k:?}").contains(&format!("{:?}", k.seed().unwrap())));
        // Another key, another edge: refused.
        assert!(matches!(
            open(&parsed, "e-01", &[&other]),
            Err(EnvelopeError::UnknownKey(_))
        ));
        assert_eq!(open(&parsed, "e-02", &[&k]), Err(EnvelopeError::OtherEdge));
        // Sealing again gives another envelope (new ephemeral key and nonce), same contents.
        let again = seal("e-01", k.public(), &revs, &vals).unwrap();
        assert_ne!(again.to_bytes(), bytes);
        assert_eq!(open(&again, "e-01", &[&k]).unwrap().values, vals);
    }

    #[test]
    fn every_header_field_is_authenticated() {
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
        // Revisions and values must name the same secrets.
        assert!(seal("e-01", k.public(), &map(&[("a", "1")]), &map(&[("b", "v")])).is_err());
    }

    #[test]
    fn key_pairs_round_trip_and_reports_check_their_id() {
        let k = KeyPair::generate().unwrap();
        let again = KeyPair::from_seed(&k.seed().unwrap()).unwrap();
        assert_eq!(again.public(), k.public());
        let r = k.report();
        assert_eq!(reported_public(&r), Some(*k.public()));
        let mut forged = r.clone();
        forged.id = KeyPair::generate().unwrap().id();
        assert_eq!(reported_public(&forged), None);
        assert!(KeyPair::from_seed(&[1, 2, 3]).is_err());
    }

    #[test]
    fn malformed_envelopes_are_refused_before_any_crypto() {
        assert!(Envelope::parse(b"[]").is_err());
        assert!(
            Envelope::parse(br#"{"v": 2, "kem": "x25519-hkdf-sha256", "aead": "chacha20-poly1305"}"#)
                .is_err()
        );
        let big = vec![b' '; usize::try_from(MAX_ENVELOPE + 1).unwrap()];
        assert!(Envelope::parse(&big).is_err());
    }
}
