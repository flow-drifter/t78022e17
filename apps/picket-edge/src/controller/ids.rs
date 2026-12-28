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
use serde::{Deserialize, Serialize};

use super::client::code;

/// The site's and the networks' ids that differ from UniFi's own, of one read.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Ids(BTreeMap<LiveId, String>);

/// The ids of the reads core took, in `state.json`: a later read may lack `legacy_id` or a whole network, and a
/// later UniFi may drop the field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Memory {
    /// The controller generation they were read under, and the MAC of the gateway connected then: they are of
    /// no other console.
    generation: String,
    gateway: String,
    ids: Ids,
}

fn unclear(what: &str) -> ControllerError {
    ControllerError::new(code::INCONSISTENT, format!("UniFi's ids: {what}"))
}

impl Ids {
    /// The kept ids of `site` and `networks`, read under `generation` with these `gateways` connected. `Err` when
    /// they can't be told for certain: the read doesn't count then.
    pub fn resolve(
        site: &WSite,
        networks: &[WNetwork],
        memory: Option<&Memory>,
        generation: &str,
        gateways: &[&str],
    ) -> Result<Self, ControllerError> {
        let listed: Vec<(&LiveId, Option<&str>)> = std::iter::once((&site.id, site.legacy_id.as_deref()))
            .chain(networks.iter().map(|n| (&n.id, n.legacy_id.as_deref())))
            .map(|(live, legacy)| (live, legacy.filter(|l| is_old_id(l))))
            .collect();
        // While UniFi shows no connected gateway, as during its update, nothing says it is another console.
        let known = memory
            .filter(|m| m.generation == generation)
            .filter(|m| gateways.is_empty() || gateways.contains(&m.gateway.as_str()));
        let mut pairs = BTreeMap::new();
        for (live, legacy) in &listed {
            let stored = known.and_then(|m| m.ids.0.get(*live)).map(String::as_str);
            if let (Some(l), Some(s)) = (legacy, stored)
                && *l != s
            {
                return Err(unclear("an object's old id isn't the one it had before"));
            }
            if legacy.is_some() && stored.is_none() && gateways.is_empty() {
                // A backup restored on another gateway names the same old ids.
                return Err(ControllerError::new(
                    "console_unproven",
                    "UniFi shows no connected gateway, which would tell whether it is the same console",
                ));
            }
            if let Some(kept) = legacy.or(stored).filter(|k| *k != live.as_live()) {
                pairs.insert((*live).clone(), kept.to_owned());
            }
        }
        let mut ids = Self(pairs);
        if ids.renumbered() && !ids.0.contains_key(&site.id) && !is_old_id(site.id.as_live()) {
            // Core would take the site for another console's, and every network would lose its profile.
            return Err(unclear("the networks have old ones, but the site has none"));
        }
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
        // A network this read lacks may be listed again, and its redirect still is. Only what was there before the
        // update has a pair.
        for (live, old) in known
            .filter(|_| ids.renumbered())
            .into_iter()
            .flat_map(|m| &m.ids.0)
        {
            if !kept.contains_key(old) {
                ids.0.entry(live.clone()).or_insert_with(|| old.clone());
            }
        }
        Ok(ids)
    }

    /// What to remember of these, read under `generation` with these `gateways` connected, after `memory`. Of
    /// several gateways only the remembered one tells the console.
    pub fn remember(&self, memory: Option<&Memory>, generation: &str, gateways: &[&str]) -> Option<Memory> {
        let before = memory
            .map(|m| m.gateway.as_str())
            .filter(|g| gateways.contains(g));
        let gateway = match gateways {
            [one] => Some(*one),
            _ => before,
        };
        gateway.filter(|_| self.renumbered()).map(|gateway| Memory {
            generation: generation.to_owned(),
            gateway: gateway.to_owned(),
            ids: self.clone(),
        })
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

    /// Whether UniFi gave the objects new ids.
    pub fn renumbered(&self) -> bool {
        !self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0000000000000000000000a1";
    const B: &str = "0000000000000000000000b2";
    const SITE: &str = "0000000000000000000000c3";
    const GW: &str = "f0:00:00:00:00:01";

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

    fn resolve(
        networks: &[WNetwork],
        memory: Option<&Memory>,
        gateways: &[&str],
    ) -> Result<Ids, ControllerError> {
        let site = WSite {
            id: new(0),
            legacy_id: networks
                .iter()
                .any(|n| n.legacy_id.is_some())
                .then(|| SITE.into()),
            ..Default::default()
        };
        Ids::resolve(&site, networks, memory, "g1", gateways)
    }

    #[test]
    fn an_object_keeps_the_id_it_had() {
        let made_later = network(&new(3), None);
        let odd = network(&new(4), Some("not an id"));
        let ids = resolve(&[network(&new(1), Some(A)), made_later, odd], None, &[GW]).unwrap();
        assert_eq!(ids.kept(&new(1)), A);
        assert_eq!(ids.live(A), new(1));
        assert_eq!(ids.kept(&new(0)), SITE);
        for own in [new(3), new(4)] {
            assert_eq!(ids.kept(&own), own.0);
            assert_eq!(ids.live(&own.0), own);
        }
        // Before the update nothing differs.
        let before = resolve(&[network(&LiveId(A.into()), None)], None, &[GW]).unwrap();
        assert!(!before.renumbered());
    }

    /// What two objects could claim is nobody's: the read doesn't count.
    #[test]
    fn ids_that_clash_fail_the_read() {
        for networks in [
            vec![network(&new(1), Some(A)), network(&new(2), Some(A))],
            vec![network(&new(1), Some(A)), network(&LiveId(A.into()), None)],
            vec![network(&new(1), Some(A)), network(&LiveId(A.into()), Some(B))],
        ] {
            assert_eq!(
                resolve(&networks, None, &[GW]).unwrap_err().code,
                code::INCONSISTENT
            );
        }
        let memory = resolve(&[network(&new(1), Some(A))], None, &[GW]).unwrap();
        let memory = memory.remember(None, "g1", &[GW]).unwrap();
        let other = resolve(&[network(&new(1), Some(B))], Some(&memory), &[GW]);
        assert_eq!(other.unwrap_err().code, code::INCONSISTENT);
    }

    /// UniFi names the old ids of the networks, but not the site's: core would take it for another console. A console
    /// set up anew names none.
    #[test]
    fn a_site_without_its_old_id_fails_the_read() {
        let site = WSite {
            id: new(0),
            ..Default::default()
        };
        let resolve = |legacy| Ids::resolve(&site, &[network(&new(1), legacy)], None, "g1", &[GW]);
        assert_eq!(resolve(Some(A)).unwrap_err().code, code::INCONSISTENT);
        assert!(!resolve(None).unwrap().renumbered());
    }

    /// The remembered ids stand in for old ids UniFi no longer names, on the console they were read from alone.
    #[test]
    fn remembered_ids_are_of_one_console() {
        const OTHER: &str = "f0:00:00:00:00:02";
        let named = [network(&new(1), Some(A))];
        let first = resolve(&named, None, &[GW]).unwrap();
        let memory = first.remember(None, "g1", &[GW]).unwrap();
        let unnamed = [network(&new(1), None)];
        let with = |generation: &str, gateways: &[&str]| {
            let site = WSite {
                id: new(0),
                ..Default::default()
            };
            Ids::resolve(&site, &unnamed, Some(&memory), generation, gateways).map(|i| i.kept(&new(1)))
        };
        assert_eq!(with("g1", &[GW]), Ok(A.into()));
        assert_eq!(with("g1", &[OTHER, GW]), Ok(A.into()));
        assert_eq!(with("g1", &[OTHER]), Ok(new(1).0));
        assert_eq!(with("g2", &[GW]), Ok(new(1).0));
        // While UniFi shows no connected gateway, as during its own update, the ids known already hold on. A
        // new one can't be told from that of a copy on another console.
        assert_eq!(with("g1", &[]), Ok(A.into()));
        assert_eq!(resolve(&named, Some(&memory), &[]).unwrap(), first);
        assert_eq!(resolve(&named, None, &[]).unwrap_err().code, "console_unproven");
        let more = [network(&new(1), Some(A)), network(&new(2), Some(B))];
        assert_eq!(
            resolve(&more, Some(&memory), &[]).unwrap_err().code,
            "console_unproven"
        );
        let other = [network(&new(1), Some(B))];
        assert_eq!(
            resolve(&other, Some(&memory), &[]).unwrap_err().code,
            code::INCONSISTENT
        );

        // A read that lacks a network doesn't forget its old id, but for one that another network has now.
        let both = resolve(&more, None, &[GW]).unwrap();
        let memory_of_both = both.remember(None, "g1", &[GW]).unwrap();
        assert_eq!(resolve(&unnamed, Some(&memory_of_both), &[GW]).unwrap(), both);
        let moved = resolve(&[network(&new(3), Some(B))], Some(&memory_of_both), &[GW]).unwrap();
        assert_eq!(
            [1, 2, 3].map(|n| moved.kept(&new(n))),
            [A.into(), new(2).0, B.into()]
        );

        // Of several gateways, only one that was the only one before is remembered.
        assert_eq!(first.remember(None, "g1", &[GW, OTHER]), None);
        assert_eq!(
            first.remember(Some(&memory), "g1", &[OTHER, GW]),
            Some(memory.clone())
        );
        let gone = resolve(&[], None, &[GW]).unwrap();
        assert_eq!(gone.remember(Some(&memory), "g1", &[GW]), None);
    }
}
