//! How many settings each object overrides (decision record 0220 "Live defaults"), for the lists
//! of every kind that inherits: what `GET …/{id}/resolved` reports as `override`, counted as the
//! settings an admin sees. A module setting counts once however many of its parts are set, and so
//! does an object a kind replaces whole (a profile's `ttl`, a feed's `modes.dns`).

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::Serialize;

use super::layers::Source;
use super::live::View;
use super::model::Model;
use super::{edge_live, feed_live, live, net_live, profile_live};

/// Objects by id, each with how many settings it overrides; one that overrides none is left out,
/// and so is one whose stored intent can't be read.
type Counts = BTreeMap<String, usize>;

/// How many settings each object overrides, by kind.
#[derive(Clone, Debug, Default, PartialEq, Serialize, JsonSchema)]
pub struct OverrideCounts {
    pub edges: Counts,
    pub feed_providers: Counts,
    pub feeds: Counts,
    pub lookup_providers: Counts,
    pub profiles: Counts,
    pub upstream_groups: Counts,
    /// An upstream a group's preset builds (`owner`) overrides nothing.
    pub upstreams: Counts,
}

/// The overridden settings of a view. `own` are those that are the object's own choice, which
/// nothing gives it.
fn overridden(v: &View, own: &[&str]) -> usize {
    v.provenance
        .iter()
        .filter(|(_, p)| p.source == Source::Override)
        .map(|(path, _)| match path.strip_prefix("config.") {
            Some(rest) => &path[.."config.".len() + rest.find('.').unwrap_or(rest.len())],
            None => path.as_str(),
        })
        .filter(|setting| !own.contains(setting))
        .collect::<BTreeSet<_>>()
        .len()
}

fn count<'a, T: 'a>(
    items: impl IntoIterator<Item = (&'a String, &'a T)>,
    overridden: impl Fn(&T) -> usize,
) -> Counts {
    items
        .into_iter()
        .map(|(id, x)| (id.clone(), overridden(x)))
        .filter(|(_, n)| *n > 0)
        .collect()
}

pub fn counts(m: &Model) -> OverrideCounts {
    let readable =
        |stored: &Option<serde_json::Value>| stored.as_ref().is_none_or(serde_json::Value::is_object);
    OverrideCounts {
        edges: count(m.edges.iter().filter(|(_, e)| readable(&e.stored)), |e| {
            overridden(
                &edge_live::view(&edge_live::managed_of(e), &edge_live::stored_of(e)),
                &[],
            )
        }),
        feed_providers: count(&m.feed_providers, |p| {
            let (managed, stored) = (
                feed_live::managed_of_provider(p),
                feed_live::stored_of_provider(p),
            );
            overridden(&feed_live::provider_view(&m.modules, &managed, &stored), &[])
        }),
        feeds: count(&m.feeds, |f| {
            overridden(
                &feed_live::feed_view(&feed_live::managed_of_feed(f), &feed_live::stored_of_feed(f)),
                &[],
            )
        }),
        lookup_providers: count(&m.lookup_providers, |p| {
            // A `dns` provider's servers are the upstream group it names: no preset gives one.
            overridden(
                &live::view(&m.modules, &live::managed_of(p), &live::stored_of(p)),
                &["config.servers"],
            )
        }),
        profiles: count(m.profiles.iter().filter(|(_, p)| readable(&p.stored)), |p| {
            overridden(
                &profile_live::view(&profile_live::managed_of(p), &profile_live::stored_of(p)),
                &[],
            )
        }),
        upstream_groups: count(&m.upstream_groups, |g| {
            // Which members it leaves out and which upstreams it adds are said beside its members.
            let (managed, stored) = (net_live::managed_of_group(g), net_live::stored_of_group(g));
            overridden(
                &net_live::view(net_live::Kind::Group, &managed, &stored),
                &["upstreams", "exclude"],
            )
        }),
        upstreams: count(m.upstreams.iter().filter(|(_, u)| u.owner.is_none()), |u| {
            let (managed, stored) = (net_live::managed_of_upstream(u), net_live::stored_of_upstream(u));
            overridden(&net_live::view(net_live::Kind::Upstream, &managed, &stored), &[])
        }),
    }
}
