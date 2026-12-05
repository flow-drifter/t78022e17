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
//! - **Order:** members are asked in the group's order. One that failed (a connect, TLS or
//!   transport error, a timeout, or REFUSED: a member that won't answer this core) is passed over
//!   for [`SKIP_FAILED`] while another hasn't failed; with every member failed, the group's order
//!   applies again. Failures are kept by upstream id, so one the audit found down is passed over by
//!   the cross-check too.
//! - **Answers are the caller's only:** nothing here caches an answer, and core's resolver (feed,
//!   SQS and lookup-provider names) never sees one.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use picket_lookup::DnsServerClient;
use tokio::time::Instant;

use crate::config::shared::{CoreGroup, CoreMember};

/// How long a member that failed is passed over while another hasn't failed.
pub const SKIP_FAILED: Duration = Duration::from_secs(30);

/// The shared client (module docs).
#[derive(Default)]
pub struct GroupClient {
    client: Mutex<Option<Arc<dyn DnsServerClient>>>,
    /// Members that failed recently, by upstream id, until when they are passed over.
    failed: Mutex<HashMap<String, Instant>>,
}

impl GroupClient {
    /// Builds core's `DnsServerClient` unless a test set one.
    pub fn init(&self, opts: &crate::modules::download::client::HttpOptions) {
        if let Ok(mut g) = self.client.lock()
            && g.is_none()
        {
            *g = Some(Arc::new(crate::lookups::clients::CoreDns::new(opts)));
        }
    }

    /// Replaces the transport (tests).
    pub fn set_client(&self, c: Arc<dyn DnsServerClient>) {
        if let Ok(mut g) = self.client.lock() {
            *g = Some(c);
        }
    }

    /// The transport, once built.
    pub fn client(&self) -> Option<Arc<dyn DnsServerClient>> {
        self.client.lock().ok()?.clone()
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
        let now = Instant::now();
        let mut failed = self.failed.lock().unwrap_or_else(|p| p.into_inner());
        failed.retain(|_, until| *until > now);
        let ok: Vec<&CoreMember> = group.members.iter().filter(|m| eligible(m)).collect();
        let n = ok.len();
        let rotated = (0..n).map(|i| ok[(start + i) % n]);
        let (fresh, passed): (Vec<_>, Vec<_>) = rotated.partition(|m| !failed.contains_key(&m.upstream));
        fresh.into_iter().chain(passed).collect()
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

    /// True when every member of `group` is passed over now (each failed within [`SKIP_FAILED`]),
    /// or it has none.
    pub fn all_failed(&self, group: &CoreGroup) -> bool {
        let now = Instant::now();
        let failed = self.failed.lock().unwrap_or_else(|p| p.into_inner());
        group
            .members
            .iter()
            .all(|m| failed.get(&m.upstream).is_some_and(|until| *until > now))
    }

    /// `member` failed: it is passed over for [`SKIP_FAILED`].
    pub fn failed(&self, member: &CoreMember) {
        let mut failed = self.failed.lock().unwrap_or_else(|p| p.into_inner());
        failed.insert(member.upstream.clone(), Instant::now() + SKIP_FAILED);
    }

    /// `member` answered: it is no longer passed over.
    pub fn answered(&self, member: &CoreMember) {
        let mut failed = self.failed.lock().unwrap_or_else(|p| p.into_inner());
        failed.remove(&member.upstream);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use picket_lookup::DnsServer;

    pub(crate) fn member(id: &str) -> CoreMember {
        CoreMember {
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
            },
            identity: crate::config::shared::Identity {
                upstream: id.into(),
                ip: "192.0.2.1".parse().unwrap(),
                operator: Some("quad9".into()),
                domain: None,
            },
        }
    }

    /// #72: members in the group's order; one that failed is passed over for 30 s while another
    /// hasn't; an answer clears it; with every member failed, the group's order applies again.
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
        assert_eq!(order(&c), ["a", "b", "c"]);
        c.failed(&group.members[0]);
        assert_eq!(order(&c), ["b", "c", "a"], "a is passed over");
        assert!(!c.all_failed(&group));
        c.failed(&group.members[1]);
        c.failed(&group.members[2]);
        assert!(c.all_failed(&group));
        assert_eq!(
            order(&c),
            ["a", "b", "c"],
            "every member failed: the group's order"
        );
        c.answered(&group.members[1]);
        assert_eq!(order(&c), ["b", "a", "c"]);
        tokio::time::advance(SKIP_FAILED + Duration::from_secs(1)).await;
        assert_eq!(order(&c), ["a", "b", "c"], "30 s on, a is asked first again");
        assert!(!c.all_failed(&group));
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
        assert!(c.all_failed(&empty));
    }
}
