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
//! - **A config that waits:** core seals what the newest config names. A value that only the config
//!   still running names is kept, with its envelope, until that config is replaced
//!   ([`Held::keeping`]).
//! - The envelopes protect the config files and what is copied from them; they don't protect
//!   secrets from someone who runs code on the edge or also holds its key.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use anyhow::{Result, anyhow};
use arc_swap::{ArcSwap, ArcSwapOption};

use picket_api::envelope::{self, Envelope, KeyPair};
use picket_api::session::{EdgeSecretsKey, condition_kind};

use crate::conditions::Conditions;
use crate::fsutil::{self, WriteOpts};
use crate::identity::SecretsKeys;
use crate::paths::DataLayout;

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

/// A stored envelope with values in use.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StoredEnvelope {
    pub id: String,
    /// The names an older envelope is kept for: a newer one replaced or dropped its other values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub names: Option<BTreeSet<String>>,
}

/// The values in use, and the envelopes they came from. The values never show in `Debug`.
#[derive(Clone, Default)]
pub struct Held {
    /// The newest envelope: what the manifest names.
    pub envelope: Option<String>,
    pub revisions: BTreeMap<String, String>,
    pub values: Arc<BTreeMap<String, String>>,
    /// Older envelopes, newest first, each with the names whose values come from it.
    pub kept: Vec<(String, BTreeSet<String>)>,
}

impl Held {
    /// Every envelope with values in use, newest first, as `state.json` keeps them.
    pub fn stored(&self) -> Vec<StoredEnvelope> {
        let newest = self.envelope.iter().map(|id| (id, None));
        let kept = self.kept.iter().map(|(id, names)| (id, Some(names)));
        let envelope = |(id, names): (&String, Option<&BTreeSet<String>>)| StoredEnvelope {
            id: id.clone(),
            names: names.cloned(),
        };
        newest.chain(kept).map(envelope).collect()
    }

    /// A stored envelope as it was in use: one kept for `names` has no other value, and isn't core's
    /// current one (`None`: it is).
    pub fn as_stored(mut self, names: Option<&BTreeSet<String>>) -> Self {
        if let Some(names) = names {
            self.revisions.retain(|n, _| names.contains(n));
            Arc::make_mut(&mut self.values).retain(|n, _| names.contains(n));
            let left = self.values.keys().cloned().collect();
            self.kept = self.envelope.take().map(|id| (id, left)).into_iter().collect();
        }
        self
    }

    /// Without the values of older envelopes.
    pub fn alone(&self) -> Self {
        let older: BTreeSet<&String> = self.kept.iter().flat_map(|(_, names)| names).collect();
        let mut revisions = self.revisions.clone();
        revisions.retain(|n, _| !older.contains(n));
        let mut values = BTreeMap::clone(&self.values);
        values.retain(|n, _| !older.contains(n));
        Self {
            envelope: self.envelope.clone(),
            revisions,
            values: Arc::new(values),
            kept: Vec::new(),
        }
    }

    /// These values, and `old`'s for each of `names` (`None`: for any name) this has none for.
    pub fn keeping(mut self, old: &Self, names: Option<&BTreeSet<String>>) -> Self {
        let mut values = BTreeMap::clone(&self.values);
        let newest = old
            .envelope
            .iter()
            .map(|id| (id.clone(), old.alone().values.keys().cloned().collect()));
        for (id, mut from) in newest.chain(old.kept.iter().cloned()) {
            from.retain(|n| names.is_none_or(|names| names.contains(n)) && !values.contains_key(n));
            for n in &from {
                values.extend(old.values.get(n).map(|v| (n.clone(), v.clone())));
                self.revisions
                    .extend(old.revisions.get(n).map(|r| (n.clone(), r.clone())));
            }
            if !from.is_empty() {
                self.kept.push((id, from));
            }
        }
        self.values = Arc::new(values);
        self
    }
}

impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Held")
            .field("envelope", &self.envelope)
            .field("revisions", &self.revisions)
            .field("kept", &self.kept)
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
    /// Core's word on the secrets is in use: what is stored, which may lag it, doesn't replace that.
    /// Locked while the values in use change.
    pub(crate) from_core: Mutex<bool>,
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
            from_core: Mutex::new(false),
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
            kept: Vec::new(),
        })
    }

    /// Puts `held` in use and clears `secrets_unavailable`.
    pub fn install(&self, held: Held) {
        self.held.store(Arc::new(held));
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
        // An earlier write may have renamed the file and failed to sync the directory.
        fsutil::fsync_dir(&d)?;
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
    let path = dir(layout).join(format!("{id}.json"));
    let b = fsutil::read_again(|| fsutil::read_nofollow_bounded(&path, envelope::MAX_ENVELOPE)).ok()?;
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

    fn ids(held: &Held) -> Vec<String> {
        held.stored().into_iter().map(|s| s.id).collect()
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

    /// #2517: each name keeps its newest value, and an envelope that gives none any more goes.
    #[test]
    fn older_envelopes_give_only_what_the_running_config_names() {
        let held = |id: &str, values: &[(&str, &str)]| {
            let map = |f: fn(&str) -> String| values.iter().map(|(n, v)| (n.to_string(), f(v))).collect();
            Held {
                envelope: Some(id.to_owned()),
                revisions: map(|v| format!("rev-{v}")),
                values: Arc::new(map(str::to_owned)),
                kept: Vec::new(),
            }
        };
        let names = BTreeSet::from(["a".to_owned(), "b".to_owned()]);
        let first = held("e1", &[("a", "a1"), ("b", "b1")]);
        // A waiting config that shares `a` (rotated), and names `c`.
        let second = held("e2", &[("a", "a2"), ("c", "c2")]).keeping(&first, Some(&names));
        assert_eq!(ids(&second), ["e2", "e1"]);
        assert_eq!((&*second.values["a"], &*second.values["b"]), ("a2", "b1"));
        assert_eq!(second.revisions["b"], "rev-b1");
        // Another one names neither: `a` stays rotated, and `c`, which nothing runs, goes.
        let third = held("e3", &[("d", "d3")]).keeping(&second, Some(&names));
        assert_eq!(ids(&third), ["e3", "e2", "e1"]);
        assert_eq!((&*third.values["a"], &*third.values["b"]), ("a2", "b1"));
        assert!(!third.values.contains_key("c"));
        // One that names both again leaves nothing to keep.
        let both = held("e4", &[("a", "a4"), ("b", "b4")]);
        assert_eq!(ids(&both.clone().keeping(&third, Some(&names))), ["e4"]);
        // While it can't be told which config runs, every value stays.
        assert_eq!(ids(&both.keeping(&third, None)), ["e4", "e3"]);
        let alone = third.alone();
        assert_eq!(ids(&alone), ["e3"]);
        assert_eq!(*alone.values, BTreeMap::from([("d".to_owned(), "d3".to_owned())]));
        // No secret named at all: the running config's stay.
        let none = Held::default().keeping(&third, Some(&names));
        assert_eq!(ids(&none), ["e2", "e1"]);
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

    /// An envelope kept for one value comes back with that one alone, and isn't reported as core's.
    #[test]
    fn a_kept_envelope_comes_back_as_kept() {
        let map = |of: &[&str]| -> BTreeMap<String, String> {
            of.iter()
                .map(|n| ((*n).to_owned(), format!("{n}-value")))
                .collect()
        };
        let opened = Held {
            envelope: Some("e1".into()),
            revisions: map(&["a", "b"]),
            values: Arc::new(map(&["a", "b"])),
            kept: Vec::new(),
        };
        let names = BTreeSet::from(["a".to_owned()]);
        let back = opened.clone().as_stored(Some(&names));
        assert_eq!(back.envelope, None);
        assert_eq!((&*back.values, &back.revisions), (&map(&["a"]), &map(&["a"])));
        let stored = StoredEnvelope {
            id: "e1".into(),
            names: Some(names),
        };
        assert_eq!(back.stored(), [stored]);
        assert_eq!(opened.as_stored(None).envelope.as_deref(), Some("e1"));
    }
}
