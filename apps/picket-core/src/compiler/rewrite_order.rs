//! The order a published version answers its `$dnsrewrite` rules in, for readers that hold one
//! value's rules only (Explain, replay). It depends on every network rule of the bundle
//! ([`picket_rules::order`]), so it is read from the version's `rich.json`, where the build stored
//! it, and never computed from part of a bundle.

use std::collections::HashMap;

use anyhow::{Context, Result};
use picket_rules::order::MatchOrder;
use rusqlite::Connection;

use super::build::MAX_WIDE_RULES;
use super::source::{OrderKey, Row, View};
use crate::entries::Entries;
use crate::logs::replay::VersionInfo;

/// Each `$dnsrewrite` rule's stored order in one version, by its member's position and its entry.
#[derive(Debug, Default)]
pub struct RewriteOrders(HashMap<(u32, i64), MatchOrder>);

impl RewriteOrders {
    /// The orders of version `v` for the rows of `view`, which reads what `v` was compiled from;
    /// rules with conditions are cut at `cut`. `None` when core no longer has the version's
    /// `rich.json`, or can't read it. A build of reordered members can keep the version, so the
    /// view's member positions needn't be those of `v.spec`.
    ///
    /// A stored order's `seq` is the rule's rank among the version's rewrites in bundle order
    /// ([`picket_rules::order::ranked`]), so listing those rewrites tells whose it is.
    pub fn of(
        c: &Connection,
        entries: &Entries,
        view: &View<'_>,
        v: &VersionInfo,
        cut: Option<&OrderKey>,
    ) -> Result<Option<RewriteOrders>> {
        let stored = match stored(c, entries, v) {
            Ok(stored) => stored,
            Err(e) => {
                tracing::warn!(bundle = %v.bundle, head = %v.head_id, "can't read the order of a version's rewrites: {e:#}");
                return Ok(None);
            }
        };
        let mut by_rank: HashMap<usize, MatchOrder> = HashMap::new();
        for o in stored {
            by_rank.insert(usize::try_from(o.seq)?, o);
        }
        let Ok(rewrites) = view.rewrites(c, cut, MAX_WIDE_RULES, &mut 0)? else {
            return Ok(None);
        };
        // A rewrite without a stored order is one the version doesn't hold: a `$badfilter` rule
        // removed it, or its entities didn't fit.
        let orders = rewrites
            .iter()
            .enumerate()
            .filter_map(|(rank, r)| Some((id(r), *by_rank.get(&rank)?)))
            .collect();
        Ok(Some(RewriteOrders(orders)))
    }

    /// The stored order of `row`, a rule read at the version.
    pub fn get(&self, row: &Row) -> Option<MatchOrder> {
        self.0.get(&id(row)).copied()
    }

    /// Approximate bytes it takes.
    pub fn weight(&self) -> usize {
        self.0
            .capacity()
            .saturating_mul(std::mem::size_of::<((u32, i64), MatchOrder)>() + 1)
    }
}

fn id(row: &Row) -> (u32, i64) {
    (row.order.position, row.entry_id)
}

/// The orders in the `rich.json` of `v`.
fn stored(c: &Connection, entries: &Entries, v: &VersionInfo) -> Result<Vec<MatchOrder>> {
    let id = v
        .head
        .segment(picket_bundle::head::RICH)
        .context("the head names no rich.json")?;
    let bytes = crate::blobs::read(c, entries.registry().root(), id)?.context("its rich.json is gone")?;
    Ok(picket_bundle::rich::stored_orders(&bytes)?)
}
