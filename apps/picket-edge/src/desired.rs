//! What core asks the edge to run (decision record 0131): the config (its policy) and the
//! targets the manifest names beside it, the bundle and verdict-set heads and the release offer.
//! They come from separate objects (`configs/<fp>/<id>.json`, the manifest) and change apart; the
//! activators take them together. Derefs to the config.

use std::collections::BTreeMap;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use picket_api::edge_config::{EdgeConfig, ReleaseOffer};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Desired {
    /// The config, by its id (the BLAKE3 of the bytes core served).
    pub policy: Arc<EdgeConfig>,
    /// Bundle id → head id.
    pub bundles: BTreeMap<String, String>,
    /// Lookup provider id → verdict-set head id.
    pub verdict_sets: BTreeMap<String, String>,
    pub release: Option<ReleaseOffer>,
}

impl Desired {
    /// A config without targets (a stored config run at start: `active.json` keeps its heads).
    pub fn from_policy(policy: EdgeConfig) -> Self {
        Self {
            policy: Arc::new(policy),
            ..Self::default()
        }
    }
}

impl Deref for Desired {
    type Target = EdgeConfig;
    fn deref(&self) -> &EdgeConfig {
        &self.policy
    }
}

impl DerefMut for Desired {
    fn deref_mut(&mut self) -> &mut EdgeConfig {
        Arc::make_mut(&mut self.policy)
    }
}
