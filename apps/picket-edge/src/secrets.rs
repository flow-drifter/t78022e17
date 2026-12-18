//! The edge's secrets (#122; decision record 0131): the key core seals them to, the envelope
//! that carries them, and the values the lookup clients use.
//!
//! - **Key:** a hybrid X25519 + ML-KEM-768 key pair in `identity/secrets.key`, made at first
//!   start ([`crate::identity`]).
//!   The edge reports both public keys over its authenticated session (`have.secrets_key`); core
//!   seals the edge's envelopes to it and to nothing else. `picket-edge secrets-key rotate` makes
//!   a new one and keeps the one before, so the envelope core sent before it learns the new key
//!   still opens.
//! - **A key that can't be read** is never replaced on its own: the edge reports no key and holds
//!   `secrets_unavailable` (`key_unreadable`) until it is fixed or rotated. **A lost key**
//!   (`secrets.key` gone while an envelope is stored) is made anew and reported; the stored
//!   envelope can't be opened, so the edge holds `secrets_unavailable` (`key_lost`) until core
//!   seals one to the new key, which it does as soon as it hears of it.
//! - **Envelope:** fetched by id, verified (its BLAKE3 is its id, it names this edge), opened in
//!   memory, and its values handed to the lookup clients, apart from any config activation
//!   (#154). It is stored as it came (`secrets/<id>.json`: sealed, 0600) so a start without core
//!   opens it again. A value is never written to disk, logged or shown; one the edge can't open
//!   leaves the values it has in use.
//! - The envelopes protect the config files and what is copied from them; they don't protect
//!   secrets from someone who runs code on the edge or also holds its key.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Result, anyhow};
use arc_swap::{ArcSwap, ArcSwapOption};

use picket_api::envelope::{self, Envelope, KeyPair};
use picket_api::session::{EdgeSecretsKey, condition_kind};

use crate::conditions::Conditions;
use crate::fsutil::{self, WriteOpts};
use crate::identity::SecretsKeys;
use crate::paths::DataLayout;

/// Envelopes kept on disk: the one in use and the one before it.
pub const KEEP_ENVELOPES: usize = 2;

/// Why the edge can't use the secrets core sent (`secrets_unavailable`'s `reason`).
pub mod reason {
    /// `secrets.key` was gone at start; a new one was made and the stored envelope can't open.
    pub const KEY_LOST: &str = "key_lost";
    /// `secrets.key` exists but can't be read.
    pub const KEY_UNREADABLE: &str = "key_unreadable";
    /// The envelope doesn't open with the edge's keys, or doesn't verify.
    pub const UNOPENED: &str = "unopened";
    /// The envelope can't be fetched.
    pub const FETCH: &str = "fetch";
}

/// The values in use, and the envelope they came from. The values never show in `Debug`.
#[derive(Clone, Default)]
pub struct Held {
    pub envelope: Option<String>,
    pub revisions: BTreeMap<String, String>,
    pub values: Arc<BTreeMap<String, String>>,
}

impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Held")
            .field("envelope", &self.envelope)
            .field("revisions", &self.revisions)
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
struct Keys {
    current: Option<Arc<KeyPair>>,
    previous: Option<Arc<KeyPair>>,
    unreadable: bool,
}

/// The edge's secrets state.
pub struct EdgeSecrets {
    keys: ArcSwap<Keys>,
    held: ArcSwap<Held>,
    /// The envelope being fetched and opened (`have.in_progress.secrets`).
    in_progress: ArcSwapOption<String>,
    conditions: Arc<Conditions>,
}

impl EdgeSecrets {
    /// From the keys read at start. `stored_envelope`: `state.json` names an envelope, so a key
    /// made now means the one it was sealed to is lost.
    pub fn new(keys: SecretsKeys, stored_envelope: bool, conditions: Arc<Conditions>) -> Arc<Self> {
        let s = Arc::new(Self {
            keys: ArcSwap::from_pointee(Keys::default()),
            held: ArcSwap::from_pointee(Held::default()),
            in_progress: ArcSwapOption::empty(),
            conditions,
        });
        if keys.created && stored_envelope {
            tracing::warn!("the secrets key was lost; a new one was made and core is told of it");
            s.unavailable(reason::KEY_LOST);
        }
        s.set_keys(keys);
        s
    }

    /// Installs the keys in force (at start, after a rotation).
    pub fn set_keys(&self, keys: SecretsKeys) {
        if let Some(why) = &keys.unreadable {
            tracing::warn!("the secrets key can't be read: {why}");
            self.unavailable(reason::KEY_UNREADABLE);
        } else if self.reason().as_deref() == Some(reason::KEY_UNREADABLE) {
            self.conditions.clear(condition_kind::SECRETS_UNAVAILABLE, None);
        }
        self.keys.store(Arc::new(Keys {
            unreadable: keys.unreadable.is_some(),
            current: keys.current.map(Arc::new),
            previous: keys.previous.map(Arc::new),
        }));
    }

    /// `have.secrets_key`: the current key's public half; none while it can't be read.
    pub fn report(&self) -> Option<EdgeSecretsKey> {
        self.keys.load().current.as_ref().map(|k| k.report())
    }

    /// `have.secrets`: the envelope whose values are in use.
    pub fn have(&self) -> Vec<String> {
        self.held.load().envelope.iter().cloned().collect()
    }

    pub fn in_progress(&self) -> Option<String> {
        self.in_progress.load_full().map(|s| (*s).clone())
    }

    pub fn set_in_progress(&self, id: Option<&str>) {
        self.in_progress.store(id.map(|i| Arc::new(i.to_owned())));
    }

    pub fn held(&self) -> Arc<Held> {
        self.held.load_full()
    }

    /// Why the edge can't use its secrets now, if it can't.
    pub fn reason(&self) -> Option<String> {
        self.conditions
            .snapshot()
            .into_iter()
            .find(|c| c.kind == condition_kind::SECRETS_UNAVAILABLE)
            .and_then(|c| c.detail.and_then(|d| d["reason"].as_str().map(str::to_owned)))
    }

    /// Holds `secrets_unavailable` with `why` (the values in use stay).
    pub fn unavailable(&self, why: &str) {
        if self.reason().as_deref() != Some(why) {
            self.conditions.set(
                condition_kind::SECRETS_UNAVAILABLE,
                None,
                Some(serde_json::json!({ "reason": why })),
            );
        }
    }

    /// Verifies and opens envelope `bytes` named `id` for edge `edge` (`None`: the envelope's own,
    /// for one the edge stored itself) with the current or previous key.
    pub fn open(&self, id: &str, bytes: &[u8], edge: Option<&str>) -> Result<Held> {
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > envelope::MAX_ENVELOPE {
            return Err(anyhow!(
                "the secrets envelope is over {} bytes",
                envelope::MAX_ENVELOPE
            ));
        }
        if picket_api::ids::object_id(bytes) != id {
            return Err(anyhow!("the secrets envelope isn't the one named"));
        }
        let env = Envelope::parse(bytes).map_err(|e| anyhow!("the secrets envelope: {e}"))?;
        let keys = self.keys.load();
        let ks: Vec<&KeyPair> = keys
            .current
            .iter()
            .chain(keys.previous.iter())
            .map(|k| &**k)
            .collect();
        if ks.is_empty() {
            return Err(anyhow!("no secrets key to open it with"));
        }
        let opened = envelope::open(&env, edge.unwrap_or(&env.edge), &ks).map_err(|e| anyhow!("{e}"))?;
        Ok(Held {
            envelope: Some(id.to_owned()),
            revisions: opened.revisions,
            values: Arc::new(opened.values),
        })
    }

    /// Puts `held` in use and clears `secrets_unavailable`.
    pub fn install(&self, held: Held) {
        self.held.store(Arc::new(held));
        if !self.keys.load().unreadable {
            self.conditions.clear(condition_kind::SECRETS_UNAVAILABLE, None);
        }
    }

    /// No secrets needed: none in use, and nothing to say about them.
    pub fn clear(&self) {
        if self.held.load().envelope.is_some() {
            self.held.store(Arc::new(Held::default()));
        }
        if !self.keys.load().unreadable {
            self.conditions.clear(condition_kind::SECRETS_UNAVAILABLE, None);
        }
    }
}

/// `secrets/` under the data directory.
pub fn dir(layout: &DataLayout) -> std::path::PathBuf {
    layout.root.join("secrets")
}

/// Stores envelope `id` as it came (sealed), 0600, if it isn't there.
pub fn store(layout: &DataLayout, id: &str, bytes: &[u8]) -> Result<()> {
    let d = dir(layout);
    fsutil::create_dir_all_mode(&d, 0o700)?;
    let path = d.join(format!("{id}.json"));
    if let Ok(b) = fsutil::read_nofollow_bounded(&path, envelope::MAX_ENVELOPE)
        && picket_api::ids::object_id(&b) == id
    {
        return Ok(());
    }
    fsutil::atomic_write(&path, bytes, WriteOpts::mode(0o600))?;
    Ok(())
}

/// Reads stored envelope `id`, verified (`None` when it's gone or fails its BLAKE3).
pub fn load(layout: &DataLayout, id: &str) -> Option<Vec<u8>> {
    if !picket_api::ids::is_object_id(id) {
        return None;
    }
    let b = fsutil::read_nofollow_bounded(&dir(layout).join(format!("{id}.json")), envelope::MAX_ENVELOPE)
        .ok()?;
    (picket_api::ids::object_id(&b) == id).then_some(b)
}

/// Deletes stored envelopes `keep` doesn't name.
pub fn prune(layout: &DataLayout, keep: &[String]) {
    let Ok(rd) = std::fs::read_dir(dir(layout)) else {
        return;
    };
    for e in rd.flatten() {
        let name = e.file_name();
        let Some(id) = name.to_str().and_then(|n| n.strip_suffix(".json")) else {
            continue;
        };
        if !keep.iter().any(|k| k == id) {
            #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
            let _ = std::fs::remove_file(e.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(k: KeyPair) -> SecretsKeys {
        SecretsKeys {
            current: Some(k),
            ..SecretsKeys::default()
        }
    }

    #[test]
    fn opens_only_its_own_envelopes_and_never_shows_values() {
        let (logs, _rx) = crate::logs::LogProducer::new("b".into(), Default::default());
        let k = KeyPair::generate().unwrap();
        let public = k.public().clone();
        let s = EdgeSecrets::new(keys(k), false, Conditions::new(logs));
        let revs = BTreeMap::from([("tok".to_string(), "r1".to_string())]);
        let vals = BTreeMap::from([("tok".to_string(), "s3cret-value".to_string())]);
        let env = envelope::seal("e-1", &public, &revs, &vals).unwrap();
        let bytes = env.to_bytes();
        let id = picket_api::ids::object_id(&bytes);
        let held = s.open(&id, &bytes, Some("e-1")).unwrap();
        assert_eq!(held.values["tok"], "s3cret-value");
        assert!(!format!("{held:?}").contains("s3cret"));
        // Another edge's, a wrong id, another key.
        assert!(s.open(&id, &bytes, Some("e-2")).is_err());
        assert!(s.open(&"0".repeat(64), &bytes, Some("e-1")).is_err());
        let other = envelope::seal("e-1", KeyPair::generate().unwrap().public(), &revs, &vals).unwrap();
        let ob = other.to_bytes();
        let e = s
            .open(&picket_api::ids::object_id(&ob), &ob, Some("e-1"))
            .unwrap_err();
        assert!(!format!("{e:#}").contains("s3cret"));
        s.install(held);
        assert_eq!(s.have(), vec![id]);
    }

    #[test]
    fn a_rotated_key_still_opens_what_was_sealed_to_the_one_before() {
        let (logs, _rx) = crate::logs::LogProducer::new("b".into(), Default::default());
        let old = KeyPair::generate().unwrap();
        let old_public = old.public().clone();
        let s = EdgeSecrets::new(keys(KeyPair::generate().unwrap()), false, Conditions::new(logs));
        s.set_keys(SecretsKeys {
            current: Some(KeyPair::generate().unwrap()),
            previous: Some(old),
            ..SecretsKeys::default()
        });
        let revs = BTreeMap::from([("tok".to_string(), "r1".to_string())]);
        let vals = BTreeMap::from([("tok".to_string(), "v".to_string())]);
        let b = envelope::seal("e-1", &old_public, &revs, &vals)
            .unwrap()
            .to_bytes();
        assert!(s.open(&picket_api::ids::object_id(&b), &b, None).is_ok());
    }

    #[test]
    fn a_lost_or_unreadable_key_is_said() {
        let (logs, _rx) = crate::logs::LogProducer::new("b".into(), Default::default());
        let c = Conditions::new(logs);
        let lost = SecretsKeys {
            current: Some(KeyPair::generate().unwrap()),
            created: true,
            ..SecretsKeys::default()
        };
        let s = EdgeSecrets::new(lost, true, Arc::clone(&c));
        assert_eq!(s.reason().as_deref(), Some(reason::KEY_LOST));
        assert!(s.report().is_some(), "the new key is reported");
        let s2 = EdgeSecrets::new(
            SecretsKeys {
                unreadable: Some("permission denied".into()),
                ..SecretsKeys::default()
            },
            true,
            Arc::clone(&c),
        );
        assert_eq!(s2.reason().as_deref(), Some(reason::KEY_UNREADABLE));
        assert!(s2.report().is_none(), "no key is reported while it can't be read");
    }
}
