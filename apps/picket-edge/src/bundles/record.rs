//! `bundles/active.json` stores the active and previous head of
//! each bundle and verdict set, whether the active one is complete, the head each active part
//! came from (the `versions` entry), and the config object the edge runs with its `bundles` and
//! `verdict_sets` maps. It sits next to the bundle files and is rewritten (tmp →
//! fsync → rename) at every activation step. While files are in memory only, nothing is written.
//!
//! The record also keeps the runtime maps of the last few configs (`configs`): the stored config's
//! file leaves those fields out (edge.md §2), so a start from disk takes them from here.
//!
//! **Restart** (#153 §3.7): a start from disk loads the heads its stored config's maps name
//! (`configs`), each whole (always consistent: no key is in neither part); a bundle whose head
//! loads from neither the store nor core serves its `active` head instead, else is left out. The
//! record keeps the stored config's maps whatever serves, so the next start tries them again.
//! Unknown fields are kept (README §2 Compatibility).
//!
//! **Retention** (#153 §3.7): `previous` stays the last complete head across a failed attempt,
//! its revert and its retries (only phase 3 writes `complete`), and `held` keeps the heads a
//! newer attempt replaced while their parts still served, until the next config swap.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use picket_api::files::MissingFile;
use picket_api::logs::BundleVersion;

use crate::fsutil::{self, WriteOpts};

/// Largest `active.json` read (many bundles, each with up to 256 shards and parts).
pub const MAX_RECORD: u64 = 4 << 20;
/// How many configs' runtime maps are kept: the stored one's, which a start from disk needs, and
/// those before it, which tell core whose heads a start serves instead (`leftover_objects`).
pub const KEEP_CONFIGS: usize = 3;
/// Most bundles and verdict sets recorded (README §2 Bounded).
pub const MAX_ENTRIES: usize = 4096;
/// Most held heads per bundle ([`BundleRecord::held`]): each attempt from a leftover adds at most
/// one, and the next config swap clears them. With the active and previous heads, `have` lists
/// at most the 8 heads per bundle core reads (its `MAX_HAVE_IDS`).
pub const MAX_HELD: usize = 6;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Record {
    pub version: u32,
    /// The config object the edge runs (its id).
    pub object: Option<String>,
    pub bundles: BTreeMap<String, String>,
    pub verdict_sets: BTreeMap<String, String>,
    /// The runtime maps of the stored config and those before it, newest first.
    pub configs: Vec<ConfigMaps>,
    pub heads: BTreeMap<String, BundleRecord>,
    pub sets: BTreeMap<String, SetRecord>,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// One stored config's runtime maps.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConfigMaps {
    /// `config/<hash>.json`'s hash.
    pub hash: String,
    pub object: String,
    pub bundles: BTreeMap<String, String>,
    pub verdict_sets: BTreeMap<String, String>,
}

/// A bundle's heads.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BundleRecord {
    /// The head being activated, or the last one activated.
    pub active: String,
    /// The head active before it (complete), kept on disk until the active one completes and
    /// then as the previous head (edge.md §2).
    pub previous: Option<String>,
    /// Every part the active head needs is active (cold parts only with a usable SSD).
    pub complete: bool,
    /// The head each active part came from, as `versions` reports it.
    pub parts: Option<BundleVersion>,
    /// Heads recorded part-way that a newer attempt replaced while their parts still served (an
    /// attempt from a leftover, #153 §3.7), oldest first: kept on disk, reported in `have` and
    /// kept by `gc` until the next config swap clears them, since a revert may reload their
    /// parts.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub held: Vec<String>,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

impl BundleRecord {
    /// Every head the record keeps: the active one, the previous one, then the held ones, each
    /// once.
    pub fn heads(&self) -> Vec<&String> {
        let mut out: Vec<&String> = Vec::new();
        for h in std::iter::once(&self.active)
            .chain(self.previous.iter())
            .chain(self.held.iter())
        {
            if !h.is_empty() && !out.contains(&h) {
                out.push(h);
            }
        }
        out
    }
}

/// A verdict set's heads.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SetRecord {
    pub active: String,
    pub previous: Option<String>,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

impl Record {
    /// Reads `active.json` in `dir`. A missing file is an empty record; one that can't be read
    /// or parsed is reported and treated as empty (every file is verified anyway, and core names
    /// the heads again: edge.md §3).
    pub fn load(dir: &Path) -> Option<Record> {
        Self::read(dir).unwrap_or_else(|e| {
            tracing::warn!("ignoring {}/active.json: {}", dir.display(), crate::diag::cap(e));
            None
        })
    }

    /// [`Self::load`] with an error for a record that is there but can't be read or parsed.
    pub fn read(dir: &Path) -> std::io::Result<Option<Record>> {
        let bytes = fsutil::read_nofollow_bounded(&dir.join("active.json"), MAX_RECORD).missing_as_none()?;
        let parsed = bytes.map(|b| Self::parse(&b)).transpose();
        parsed.map_err(std::io::Error::other)
    }

    /// Parses and checks a record: ids must be BLAKE3 ids and names path-safe (the file sits on
    /// a drive UniFi owns: untrusted, README §2).
    pub fn parse(bytes: &[u8]) -> Result<Record, String> {
        let r: Record = serde_json::from_slice(bytes).map_err(|e| crate::convergence::json_error(&e))?;
        let ok_id = |s: &str| picket_api::ids::is_object_id(s);
        if r.heads.len() > MAX_ENTRIES || r.sets.len() > MAX_ENTRIES || r.configs.len() > 64 {
            return Err("too many entries".into());
        }
        for (b, h) in &r.heads {
            if !safe_name(b)
                || !ok_id(&h.active)
                || h.previous.as_deref().is_some_and(|p| !ok_id(p))
                || h.held.len() > MAX_HELD
                || h.held.iter().any(|x| !ok_id(x))
            {
                return Err("bad bundle entry".into());
            }
        }
        for (p, s) in &r.sets {
            if !safe_name(p) || !ok_id(&s.active) || s.previous.as_deref().is_some_and(|x| !ok_id(x)) {
                return Err("bad verdict-set entry".into());
            }
        }
        for c in &r.configs {
            if c.bundles.iter().any(|(b, h)| !safe_name(b) || !ok_id(h))
                || c.verdict_sets.iter().any(|(p, h)| !safe_name(p) || !ok_id(h))
            {
                return Err("bad config maps".into());
            }
        }
        if r.bundles.iter().any(|(b, h)| !safe_name(b) || !ok_id(h))
            || r.verdict_sets.iter().any(|(p, h)| !safe_name(p) || !ok_id(h))
        {
            return Err("bad object maps".into());
        }
        Ok(r)
    }

    /// Writes `active.json` into `dir` (tmp → fsync → rename).
    pub fn save(&self, dir: &Path) -> std::io::Result<()> {
        fsutil::create_dir_all_mode(dir, 0o750)?;
        let mut bytes = serde_json::to_vec(self).map_err(std::io::Error::other)?;
        bytes.push(b'\n');
        fsutil::atomic_write(&dir.join("active.json"), &bytes, WriteOpts::mode(0o640))
    }

    /// The runtime maps stored for config `hash`, if any.
    pub fn maps_for(&self, hash: &str) -> Option<&ConfigMaps> {
        self.configs.iter().find(|c| c.hash == hash)
    }

    /// Records `maps` as the newest config's. `stored`, the config `state.json` names first, isn't
    /// dropped however many went live since: a restart runs it.
    pub fn push_config(&mut self, maps: ConfigMaps, stored: Option<&str>) {
        self.configs.retain(|c| c.hash != maps.hash);
        self.configs.insert(0, maps);
        while self.configs.len() > KEEP_CONFIGS
            && let Some(i) = self.configs.iter().rposition(|c| Some(c.hash.as_str()) != stored)
        {
            self.configs.remove(i);
        }
    }

    /// Notes that `bundle` is activating `head` (the first step). `serving`: the heads whose
    /// parts the bundle serves now; an active head recorded part-way among them moves to `held`.
    pub fn start_head(&mut self, bundle: &str, head: &str, serving: &BTreeSet<String>) {
        let e = self.heads.entry(bundle.to_owned()).or_default();
        if e.active == head {
            return;
        }
        // The previous head is the last complete one: a head left part-way is never a fallback.
        if e.complete && !e.active.is_empty() {
            e.previous = Some(std::mem::take(&mut e.active));
        } else if !e.active.is_empty()
            && serving.contains(&e.active)
            && e.previous.as_ref() != Some(&e.active)
            && !e.held.contains(&e.active)
        {
            e.held.push(std::mem::take(&mut e.active));
            if e.held.len() > MAX_HELD {
                e.held.remove(0);
            }
        }
        e.held.retain(|h| h != head);
        e.active = head.to_owned();
        e.complete = false;
    }

    /// The config swap (#153 §3.7): no head is held any more.
    pub fn clear_held(&mut self) {
        for e in self.heads.values_mut() {
            e.held.clear();
        }
    }

    /// Notes that `bundle`'s active head is complete.
    pub fn complete_head(&mut self, bundle: &str) {
        if let Some(e) = self.heads.get_mut(bundle) {
            e.complete = true;
        }
    }
}

/// A bundle or provider id usable as a path component.
pub fn safe_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(c: char) -> String {
        std::iter::repeat_n(c, 64).collect()
    }

    #[test]
    fn previous_is_the_last_complete_head() {
        let none = BTreeSet::new();
        let mut r = Record::default();
        r.start_head("b", &id('a'), &none);
        assert_eq!(r.heads["b"].previous, None);
        r.complete_head("b");
        r.start_head("b", &id('b'), &none);
        assert_eq!(r.heads["b"].previous.as_deref(), Some(id('a').as_str()));
        // `b` fails part-way; `c` replaces it: the fallback stays `a`.
        r.start_head("b", &id('c'), &none);
        assert_eq!(r.heads["b"].previous.as_deref(), Some(id('a').as_str()));
        assert!(!r.heads["b"].complete);
        assert!(r.heads["b"].held.is_empty(), "none of b's parts served");
    }

    #[test]
    fn the_stored_config_outlives_newer_ones() {
        let mut r = Record::default();
        let hashes = |r: &Record| r.configs.iter().map(|c| c.hash.clone()).collect::<Vec<_>>();
        for h in ["a", "b", "c", "d", "e"] {
            let maps = ConfigMaps {
                hash: h.into(),
                ..ConfigMaps::default()
            };
            r.push_config(maps, Some("a"));
        }
        assert_eq!(hashes(&r), ["e", "d", "a"]);
        r.push_config(r.configs[1].clone(), Some("e"));
        assert_eq!(hashes(&r), ["d", "e", "a"]);
        r.push_config(ConfigMaps::default(), Some("d"));
        assert_eq!(hashes(&r), ["", "d", "e"]);
    }

    #[test]
    fn a_replaced_head_whose_parts_serve_is_held_until_the_swap() {
        let mut r = Record::default();
        r.start_head("b", &id('a'), &BTreeSet::new());
        r.complete_head("b");
        // `b` fails part-way and its revert stops: a leftover serves parts of `a` and `b`.
        r.start_head("b", &id('b'), &BTreeSet::new());
        let serving: BTreeSet<String> = [id('a'), id('b')].into();
        // `c`, from the leftover, fails part-way too; `d` replaces it while `c` serves.
        r.start_head("b", &id('c'), &serving);
        assert_eq!(r.heads["b"].held, [id('b')]);
        assert_eq!(r.heads["b"].previous.as_deref(), Some(id('a').as_str()));
        let serving: BTreeSet<String> = [id('a'), id('b'), id('c')].into();
        r.start_head("b", &id('d'), &serving);
        assert_eq!(r.heads["b"].held, [id('b'), id('c')]);
        assert_eq!(r.heads["b"].heads(), [&id('d'), &id('a'), &id('b'), &id('c')]);
        // Going back to a held head takes it out of `held`.
        let serving: BTreeSet<String> = [id('a'), id('b'), id('c'), id('d')].into();
        r.start_head("b", &id('b'), &serving);
        assert_eq!(r.heads["b"].held, [id('c'), id('d')]);
        let back = Record::parse(&serde_json::to_vec(&r).unwrap()).unwrap();
        assert_eq!(back, r);
        r.clear_held();
        assert!(r.heads["b"].held.is_empty());
        assert!(!serde_json::to_string(&r).unwrap().contains("held"));
        for _ in 0..2 * MAX_HELD {
            let e = r.heads.get_mut("b").unwrap();
            e.held.push(id('e'));
        }
        assert!(Record::parse(&serde_json::to_vec(&r).unwrap()).is_err());
    }

    #[test]
    fn parse_refuses_unsafe_names_and_ids_and_keeps_unknown_fields() {
        let good =
            serde_json::json!({"version": 1, "heads": {"b": {"active": id('a'), "x": 1}}, "future": true});
        let r = Record::parse(good.to_string().as_bytes()).unwrap();
        assert_eq!(r.extra["future"], true);
        assert_eq!(r.heads["b"].extra["x"], 1);
        let back = serde_json::to_value(&r).unwrap();
        assert_eq!(back["future"], true);
        for bad in [
            serde_json::json!({"heads": {"../x": {"active": id('a')}}}),
            serde_json::json!({"heads": {"b": {"active": "nope"}}}),
            serde_json::json!({"sets": {"p": {"active": id('a'), "previous": "../../x"}}}),
            serde_json::json!({"bundles": {"b/c": id('a')}}),
            serde_json::json!({"heads": {"b": {"active": id('a'), "held": ["../x"]}}}),
        ] {
            assert!(Record::parse(bad.to_string().as_bytes()).is_err(), "{bad}");
        }
    }
}
