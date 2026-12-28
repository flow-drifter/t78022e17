//! The ids Picket knows the site and its networks by.
//!
//! UniFi Network 11 gave every object a new id, and names the old one of the site and the networks as
//! `legacy_id`. Everything Picket keeps hangs on these ids: profiles, destination access, redirects, history. So
//! it goes on with the old one, the *kept* id (`docs/decisions/0350-unifi-ids-that-change.md`). This module is
//! the one place that turns the id UniFi uses now ([`LiveId`]) into the kept id and back: what the edge reads is
//! translated as it comes in, what it sends to UniFi as it goes out, and everything between has kept ids.

use std::collections::BTreeMap;

use picket_api::unifi::ControllerError;
use picket_unifi::api::{LiveId, WNetwork, WSite, is_old_id};

use super::client::code;

/// The site's and the networks' ids that differ from UniFi's own, of one read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ids(BTreeMap<LiveId, String>);

fn unclear(what: &str) -> ControllerError {
    ControllerError::new(code::INCONSISTENT, format!("UniFi's ids: {what}"))
}

impl Ids {
    /// The kept ids of `site` and `networks`. `Err` when they can't be told for certain: the read doesn't count
    /// then.
    pub fn resolve(site: &WSite, networks: &[WNetwork]) -> Result<Self, ControllerError> {
        let listed: Vec<(&LiveId, Option<&str>)> = std::iter::once((&site.id, site.legacy_id.as_deref()))
            .chain(networks.iter().map(|n| (&n.id, n.legacy_id.as_deref())))
            .map(|(live, legacy)| (live, legacy.filter(|l| is_old_id(l))))
            .collect();
        let pairs: BTreeMap<LiveId, String> = listed
            .iter()
            .filter_map(|(live, legacy)| Some(((*live).clone(), (*legacy)?.to_owned())))
            .collect();
        let ids = Self(pairs);
        let mut kept: BTreeMap<String, &LiveId> = BTreeMap::new();
        for (live, _) in &listed {
            if kept
                .insert(ids.kept(live), live)
                .is_some_and(|other| other != *live)
            {
                return Err(unclear("two objects have the same one"));
            }
            // A client or rule that names it could mean either.
            if ids.0.values().any(|k| k == live.as_live()) {
                return Err(unclear("one object's old id is another's now"));
            }
        }
        Ok(ids)
    }

    /// The id Picket keeps for the object UniFi calls `live`.
    pub fn kept(&self, live: &LiveId) -> String {
        self.0.get(live).unwrap_or(&live.0).clone()
    }

    /// What UniFi calls the object with the `kept` id now.
    pub fn live(&self, kept: &str) -> LiveId {
        let found = self.0.iter().find(|(_, k)| *k == kept);
        found.map_or_else(|| LiveId(kept.to_owned()), |(live, _)| live.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0000000000000000000000a1";
    const B: &str = "0000000000000000000000b2";

    fn new(n: u8) -> LiveId {
        LiveId(format!("00000000-0000-4000-8000-0000000000{n:02x}"))
    }

    fn network(id: &LiveId, legacy: Option<&str>) -> WNetwork {
        WNetwork {
            id: id.clone(),
            legacy_id: legacy.map(Into::into),
            ..Default::default()
        }
    }

    fn resolve(networks: &[WNetwork]) -> Result<Ids, ControllerError> {
        let site = WSite {
            id: new(0),
            ..Default::default()
        };
        Ids::resolve(&site, networks)
    }

    #[test]
    fn an_object_keeps_the_id_it_had() {
        let made_later = network(&new(3), None);
        let odd = network(&new(4), Some("not an id"));
        let ids = resolve(&[network(&new(1), Some(A)), made_later, odd]).unwrap();
        assert_eq!(ids.kept(&new(1)), A);
        assert_eq!(ids.live(A), new(1));
        for own in [new(0), new(3), new(4)] {
            assert_eq!(ids.kept(&own), own.0);
            assert_eq!(ids.live(&own.0), own);
        }
        // Before the update nothing differs.
        let before = resolve(&[network(&LiveId(A.into()), None)]).unwrap();
        assert_eq!(before, Ids::default());
    }

    /// What two objects could claim is nobody's: the read doesn't count.
    #[test]
    fn ids_that_clash_fail_the_read() {
        for networks in [
            vec![network(&new(1), Some(A)), network(&new(2), Some(A))],
            vec![network(&new(1), Some(A)), network(&LiveId(A.into()), None)],
            vec![network(&new(1), Some(A)), network(&LiveId(A.into()), Some(B))],
        ] {
            assert_eq!(resolve(&networks).unwrap_err().code, code::INCONSISTENT);
        }
    }
}
