//! Core's client for the encrypted upstream groups it asks itself (#72): the DNSSEC audit's
//! chain and fallback queries (`dnssec.group`, [`super::resolver`]) and the cross-check's
//! (`crosscheck.group`, [`super::crosscheck`]). One client for both, so they share member
//! selection and what a member's failure teaches:
//!
//! - **Transport:** core's `DnsServerClient` (`lookups::clients::CoreDns`), the one `dns` lookup
//!   providers use: each member by IP, over DoT or DoH, with its own TLS name, path and trust
//!   (`config::shared::core_group`). Nothing else is ever connected to: never core's resolver,
//!   never an edge, never the host's resolver, and never a direct connection when a group's
//!   route fails (every group is direct until #66 gives groups a route; [`CoreMember::route`]).
//! - **Order:** members are asked in the group's order. One that failed is passed over for
//!   [`SKIP_FAILED`] while another hasn't failed; with every member failed, the group's order
//!   applies again. Failures are kept by member as it is reached (its group, its upstream id and
//!   its server: address, TLS name, path, trust and route), so one the audit found down is passed
//!   over by the cross-check too when both ask the same group, and an edit of a member's
//!   endpoint, trust or route asks it again at once. Another group's member is its own, even at
//!   the same address through the same proxy (#66). A reset forgets them all
//!   ([`GroupClient::reset`]), and what a request sent before it learnt is ignored
//!   ([`GroupClient::asking`]).
//! - **Connections by group** ([`GroupClient::client_for`]): each group has its own transport,
//!   so its routed sessions are its own; within a group they are reused while its route's
//!   revision holds (`lookups::clients::CoreDns`).
//! - **Two kinds of failure** ([`Failure`]): a member that couldn't be reached (a connect or TLS
//!   failure, or connecting that timed out) and one that was reached and failed the request (a
//!   timeout after connecting, an HTTP or transport error, a bad answer, REFUSED). Both are passed
//!   over; only a group whose every member couldn't be reached counts as unreachable
//!   ([`GroupClient::all_unreachable`]), so a member that refuses core is retried with backoff, never
//!   waited on for ever.
//! - **Answers are the caller's only:** nothing here caches an answer, and core's resolver (feed,
//!   SQS and lookup-provider names) never sees one.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use picket_lookup::{DnsServer, DnsServerClient};
use tokio::time::Instant;

use crate::config::shared::{CoreGroup, CoreMember};

/// How long a member that failed is passed over while another hasn't failed.
pub const SKIP_FAILED: Duration = Duration::from_secs(30);

/// How a member failed (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// It couldn't be reached: connecting or the TLS handshake failed or timed out.
    Unreachable,
    /// It was reached and the request failed.
    Request,
}

/// A member as it is reached: its group, upstream id and server.
type Key = (String, String, DnsServer);

/// A proxy's revision as core last read it (`config::routes`): a failure through a proxy is
/// noted against its revision then, and a member whose proxy moved on since (an edit, a
/// rotation) is asked again at once (#66).
pub type RouteRevisions = Arc<dyn Fn(&str) -> u64 + Send + Sync>;

/// A number that moves on whenever any proxy's revision does (`config::routes`): an outcome
/// through a proxy of an attempt that started before is stale (#66).
pub type RouteChanges = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Until when a failed member is passed over, how it failed, and its route's revision then.
type Failed = (Instant, Failure, u64);

fn key(m: &CoreMember) -> Key {
    (m.group.clone(), m.upstream.clone(), m.server.clone())
}

/// Most groups whose transports are kept at once (the audit's and the cross-check's, and those
/// they named before an edit).
const MAX_GROUP_CLIENTS: usize = 8;

/// The shared client (module docs).
#[derive(Default)]
pub struct GroupClient {
    client: Mutex<Option<Arc<dyn DnsServerClient>>>,
    /// The options each group's transport is built with ([`GroupClient::init`]); `None` while a
    /// test's transport serves every group ([`GroupClient::set_client`]).
    opts: Mutex<Option<crate::modules::download::client::HttpOptions>>,
    /// Each group's transport (module docs: connections by group).
    per_group: Mutex<HashMap<String, Arc<dyn DnsServerClient>>>,
    /// A proxy's revision now ([`RouteRevisions`]); none: every route's is 0.
    revisions: Mutex<Option<RouteRevisions>>,
    /// Whether any route changed since an attempt started ([`RouteChanges`]).
    changes: Mutex<Option<RouteChanges>>,
    /// Members that failed recently: until when they are passed over, how they failed, and
    /// their route's revision then.
    failed: Mutex<HashMap<Key, Failed>>,
    /// Moves on with every [`GroupClient::reset`] (under the `failed` lock).
    epoch: std::sync::atomic::AtomicU64,
}

/// What a request's outcome is noted against: the client's epoch when it was sent
/// ([`GroupClient::asking`]), and the routes' change count then. An outcome from before a reset
/// is ignored, and so is a routed member's from before a route changed: it went through a route
/// that may no longer be the one in force.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Asking(u64, u64);

impl GroupClient {
    /// Builds core's `DnsServerClient` unless a test set one.
    pub fn init(&self, opts: &crate::modules::download::client::HttpOptions) {
        if let Ok(mut g) = self.client.lock()
            && g.is_none()
        {
            *g = Some(Arc::new(crate::lookups::clients::CoreDns::new(opts)));
            *self
                .opts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(opts.clone());
            if let Some(book) = opts.routes.clone() {
                let changes = book.clone();
                self.set_route_revisions(Arc::new(move |proxy: &str| book.0.revision_now(proxy)));
                self.set_route_changes(Arc::new(move || changes.0.changes()));
            }
        }
    }

    /// Where a proxy's revision now is read from (core's routes; tests set their own).
    pub fn set_route_revisions(&self, revisions: RouteRevisions) {
        *self
            .revisions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(revisions);
    }

    /// Where the routes' change count is read from (core's routes; tests set their own).
    pub fn set_route_changes(&self, changes: RouteChanges) {
        *self
            .changes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(changes);
    }

    /// The routes' change count now (0 when no routes are known).
    fn changes_now(&self) -> u64 {
        let changes = self
            .changes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        changes.map_or(0, |c| c())
    }

    /// Whether an outcome for `member` of a request sent at `asking` still counts: no reset
    /// since, and for a routed member no route change since.
    fn counts(&self, asking: Asking, member: &CoreMember) -> bool {
        self.epoch.load(std::sync::atomic::Ordering::SeqCst) == asking.0
            && (member.server.proxy.is_none() || self.changes_now() == asking.1)
    }

    /// The revision of proxy `proxy` now (0 when no routes are known).
    fn revision_of(&self, proxy: &str) -> u64 {
        let revisions = self
            .revisions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        revisions.map_or(0, |r| r(proxy))
    }

    /// Replaces the transport (tests): it serves every group.
    pub fn set_client(&self, c: Arc<dyn DnsServerClient>) {
        if let Ok(mut g) = self.client.lock() {
            *g = Some(c);
            *self
                .opts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
            self.per_group
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
        }
    }

    /// The transport, once built.
    pub fn client(&self) -> Option<Arc<dyn DnsServerClient>> {
        self.client.lock().ok()?.clone()
    }

    /// Group `group`'s own transport, once built (module docs: connections by group).
    pub fn client_for(&self, group: &str) -> Option<Arc<dyn DnsServerClient>> {
        let Some(opts) = self
            .opts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
        else {
            return self.client();
        };
        let mut g = self
            .per_group
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(c) = g.get(group) {
            return Some(Arc::clone(c));
        }
        if g.len() >= MAX_GROUP_CLIENTS {
            g.clear();
        }
        let c: Arc<dyn DnsServerClient> = Arc::new(crate::lookups::clients::CoreDns::new(&opts));
        g.insert(group.to_owned(), Arc::clone(&c));
        Some(c)
    }

    /// The failures still in force.
    fn current(&self) -> std::sync::MutexGuard<'_, HashMap<Key, Failed>> {
        let now = Instant::now();
        let mut failed = self
            .failed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A member whose route moved on since it failed (its proxy edited, or a credential
        // rotated) is asked again at once (#66).
        failed.retain(|(_, _, server), (until, _, revision)| {
            *until > now
                && server
                    .proxy
                    .as_deref()
                    .is_none_or(|p| self.revision_of(p) == *revision)
        });
        failed
    }

    /// The members of `group` that `eligible` allows, in the order to ask them: from the
    /// `start`-th in the group's order on, wrapping (an item's retries go to other members in
    /// turn), those not passed over since they failed first.
    pub fn order<'a>(
        &self,
        group: &'a CoreGroup,
        start: usize,
        eligible: impl Fn(&CoreMember) -> bool,
    ) -> Vec<&'a CoreMember> {
        let failed = self.current();
        let ok: Vec<&CoreMember> = group.members.iter().filter(|m| eligible(m)).collect();
        let n = ok.len();
        let rotated = (0..n).map(|i| ok[(start + i) % n]);
        let (fresh, passed): (Vec<_>, Vec<_>) = rotated.partition(|m| !failed.contains_key(&key(m)));
        fresh.into_iter().chain(passed).collect()
    }

    /// The members of `group` not passed over now, in the group's order.
    pub fn fresh<'a>(&self, group: &'a CoreGroup) -> Vec<&'a CoreMember> {
        let failed = self.current();
        group
            .members
            .iter()
            .filter(|m| !failed.contains_key(&key(m)))
            .collect()
    }

    /// The member one query goes to (the first of [`GroupClient::order`]); `None` when none is
    /// eligible.
    pub fn pick<'a>(
        &self,
        group: &'a CoreGroup,
        start: usize,
        eligible: impl Fn(&CoreMember) -> bool,
    ) -> Option<&'a CoreMember> {
        self.order(group, start, eligible).into_iter().next()
    }

    /// True when no member of `group` can be reached now: each couldn't be within
    /// [`SKIP_FAILED`] ([`Failure::Unreachable`]), or it has none. A member that was reached and
    /// failed the request doesn't count: what waits for a reachable member would wait on it for
    /// ever.
    pub fn all_unreachable(&self, group: &CoreGroup) -> bool {
        let failed = self.current();
        group.members.iter().all(|m| {
            failed
                .get(&key(m))
                .is_some_and(|(_, f, _)| *f == Failure::Unreachable)
        })
    }

    /// True when some member of `group` was reached and failed the request within
    /// [`SKIP_FAILED`] ([`Failure::Request`]): the group isn't unreachable.
    pub fn any_reached(&self, group: &CoreGroup) -> bool {
        let failed = self.current();
        group.members.iter().any(|m| {
            failed
                .get(&key(m))
                .is_some_and(|(_, f, _)| *f == Failure::Request)
        })
    }

    /// Taken before a request is sent: its outcome is noted against it.
    pub fn asking(&self) -> Asking {
        Asking(
            self.epoch.load(std::sync::atomic::Ordering::SeqCst),
            self.changes_now(),
        )
    }

    /// `member` failed as `how` on a request sent at `asking`: it is passed over for
    /// [`SKIP_FAILED`]. Nothing when a reset came since, or for a routed member a route change.
    pub fn failed(&self, asking: Asking, member: &CoreMember, how: Failure) {
        let counts = self.counts(asking, member);
        let mut failed = self
            .failed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if counts && self.epoch.load(std::sync::atomic::Ordering::SeqCst) == asking.0 {
            let revision = member.server.proxy.as_deref().map_or(0, |p| self.revision_of(p));
            failed.insert(key(member), (Instant::now() + SKIP_FAILED, how, revision));
        }
    }

    /// `member` answered a request sent at `asking`: it is no longer passed over. Nothing when a
    /// reset came since, or for a routed member a route change.
    pub fn answered(&self, asking: Asking, member: &CoreMember) {
        let counts = self.counts(asking, member);
        let mut failed = self
            .failed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if counts && self.epoch.load(std::sync::atomic::Ordering::SeqCst) == asking.0 {
            failed.remove(&key(member));
        }
    }

    /// Forgets every failure, and what requests sent before now will learn.
    pub fn reset(&self) {
        let mut failed = self
            .failed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        failed.clear();
        self.epoch.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use picket_lookup::DnsServer;

    pub(crate) fn member(id: &str) -> CoreMember {
        CoreMember {
            group: "g".into(),
            upstream: id.into(),
            operator: "quad9".into(),
            server: DnsServer {
                transport: picket_api::edge_config::UpstreamProtocol::Dot,
                ip: "192.0.2.1".parse().unwrap(),
                port: 853,
                tls_host: Some("dns.example".into()),
                trust_store: None,
                mozilla_roots: false,
                path: None,
                proxy: None,
            },
            identity: crate::config::shared::Identity {
                upstream: id.into(),
                ip: "192.0.2.1".parse().unwrap(),
                operator: Some("quad9".into()),
                domain: None,
            },
        }
    }

    /// #66: the same upstream, at the same address through the same proxy, in two groups is a
    /// member of each: what one group's requests learnt about it doesn't pass it over in the
    /// other, while every user of one group shares it. Each group has its own transport, kept
    /// for its next queries.
    #[tokio::test(start_paused = true)]
    async fn a_members_health_and_transport_are_its_groups() {
        let routed = |group: &str| {
            let mut m = member("a");
            m.group = group.into();
            m.server.proxy = Some("relay".into());
            m
        };
        let audit = CoreGroup {
            id: "audit".into(),
            members: vec![routed("audit")],
        };
        let check = CoreGroup {
            id: "check".into(),
            members: vec![routed("check")],
        };
        let c = GroupClient::default();
        c.failed(c.asking(), &audit.members[0], Failure::Unreachable);
        assert!(c.all_unreachable(&audit));
        assert!(!c.all_unreachable(&check), "another group's member is its own");
        assert_eq!(c.fresh(&check).len(), 1);
        assert!(c.fresh(&audit).is_empty(), "the same group's users share it");
        c.answered(c.asking(), &audit.members[0]);
        assert!(!c.all_unreachable(&audit));

        c.init(&crate::modules::download::client::HttpOptions::default());
        let a1 = c.client_for("audit").unwrap();
        let a2 = c.client_for("audit").unwrap();
        let b = c.client_for("check").unwrap();
        assert!(Arc::ptr_eq(&a1, &a2), "kept within the group");
        assert!(!Arc::ptr_eq(&a1, &b), "apart between groups");
    }

    /// #66: an outcome through a route that changed while the request was out is the old
    /// route's: neither a failure nor an answer counts. A failure noted on a revision is
    /// forgotten once the route's revision moves on.
    #[tokio::test(start_paused = true)]
    async fn outcomes_count_only_for_the_route_they_went_through() {
        use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
        let c = GroupClient::default();
        let revision = Arc::new(AtomicU64::new(1));
        let changes = Arc::new(AtomicU64::new(1));
        let (r, ch) = (Arc::clone(&revision), Arc::clone(&changes));
        c.set_route_revisions(Arc::new(move |_| r.load(SeqCst)));
        c.set_route_changes(Arc::new(move || ch.load(SeqCst)));
        let mut m = member("a");
        m.server.proxy = Some("relay".into());
        let group = CoreGroup {
            id: "g".into(),
            members: vec![m.clone()],
        };
        // Sent on revision 1; the route moves on before the failure comes back.
        let asking = c.asking();
        revision.store(2, SeqCst);
        changes.store(2, SeqCst);
        c.failed(asking, &m, Failure::Unreachable);
        assert!(!c.all_unreachable(&group), "a stale failure isn't noted");
        c.failed(c.asking(), &m, Failure::Unreachable);
        assert!(c.all_unreachable(&group));
        // An answer from before another change doesn't clear it either.
        let asking = c.asking();
        changes.store(3, SeqCst);
        c.answered(asking, &m);
        assert!(c.all_unreachable(&group), "a stale answer clears nothing");
        // Its route's revision moving on asks it again.
        revision.store(3, SeqCst);
        assert!(!c.all_unreachable(&group));
    }

    /// #72: members in the group's order; one that failed is passed over for 30 s while another
    /// hasn't; an answer clears it; with every member failed, the group's order applies again.
    /// Only members that couldn't be reached make the group unreachable.
    #[tokio::test(start_paused = true)]
    async fn a_failed_member_is_passed_over_for_thirty_seconds() {
        let group = CoreGroup {
            id: "g".into(),
            members: vec![member("a"), member("b"), member("c")],
        };
        let c = GroupClient::default();
        let order = |c: &GroupClient| -> Vec<String> {
            c.order(&group, 0, |_| true)
                .iter()
                .map(|m| m.upstream.clone())
                .collect()
        };
        let fresh =
            |c: &GroupClient| -> Vec<String> { c.fresh(&group).iter().map(|m| m.upstream.clone()).collect() };
        assert_eq!(order(&c), ["a", "b", "c"]);
        c.failed(c.asking(), &group.members[0], Failure::Unreachable);
        assert_eq!(order(&c), ["b", "c", "a"], "a is passed over");
        assert_eq!(fresh(&c), ["b", "c"]);
        assert!(!c.all_unreachable(&group));
        c.failed(c.asking(), &group.members[1], Failure::Unreachable);
        assert!(!c.any_reached(&group));
        c.failed(c.asking(), &group.members[2], Failure::Request);
        assert!(fresh(&c).is_empty());
        assert!(
            !c.all_unreachable(&group),
            "c was reached: the group isn't unreachable"
        );
        assert!(c.any_reached(&group));
        c.failed(c.asking(), &group.members[2], Failure::Unreachable);
        assert!(c.all_unreachable(&group));
        assert_eq!(
            order(&c),
            ["a", "b", "c"],
            "every member failed: the group's order"
        );
        c.answered(c.asking(), &group.members[1]);
        assert_eq!(order(&c), ["b", "a", "c"]);
        tokio::time::advance(SKIP_FAILED + Duration::from_secs(1)).await;
        assert_eq!(order(&c), ["a", "b", "c"], "30 s on, a is asked first again");
        assert!(!c.all_unreachable(&group));
        // From the second member on (a retry), wrapping; eligibility filters.
        let starts: Vec<String> = (0..4)
            .map(|s| c.pick(&group, s, |_| true).unwrap().upstream.clone())
            .collect();
        assert_eq!(starts, ["a", "b", "c", "a"]);
        assert_eq!(c.pick(&group, 0, |m| m.upstream != "a").unwrap().upstream, "b");
        assert!(c.pick(&group, 0, |_| false).is_none());
        let empty = CoreGroup {
            id: "empty".into(),
            members: vec![],
        };
        assert!(c.pick(&empty, 0, |_| true).is_none());
        assert!(c.all_unreachable(&empty));
        // A member's failure is its endpoint's: an edit of its address asks it again at once, and
        // a reset forgets every failure.
        c.failed(c.asking(), &group.members[0], Failure::Unreachable);
        let mut moved = group.members[0].clone();
        moved.server.ip = "192.0.2.9".parse().unwrap();
        let edited = CoreGroup {
            id: "g".into(),
            members: vec![moved, group.members[1].clone()],
        };
        assert_eq!(c.fresh(&edited).len(), 2);
        assert_eq!(fresh(&c), ["b", "c"]);
        let before = c.asking();
        c.reset();
        assert_eq!(fresh(&c), ["a", "b", "c"]);
        // What a request sent before the reset learns is ignored.
        c.failed(before, &group.members[0], Failure::Unreachable);
        assert_eq!(fresh(&c), ["a", "b", "c"]);
    }
}
