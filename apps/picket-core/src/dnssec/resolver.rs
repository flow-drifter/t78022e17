//! The validator's network path (core.md §8 "Resolver path", #72): every query the adapter can't
//! answer from the logged wire goes from core to a member of `dnssec.group`, a shared upstream
//! group whose members are all DoT or DoH, with DO=1 and CD=1 ([`super::validator::chain_query`]).
//! No edge, listener or LAN CA is involved: core's queries pass the gateway's forward path like
//! any other host's, and only ever to the group's members (by IP, with their own TLS name and
//! trust).
//!
//! The client is the one the cross-check shares ([`super::group::GroupClient`]): members are
//! asked in the group's order, and one that failed is passed over for 30 s. One query asks the
//! members not passed over, in order, until one answers (all of them when every member is passed
//! over, the group's order again):
//!
//! - a member that can't be reached (connecting or the TLS handshake failed or timed out) is
//!   passed over as unreachable, and the next is asked; when no member could be reached, the
//!   query is [`ResolveError::Unreachable`] and the item waits without using an attempt. While
//!   every member is unreachable, that is said at once, so a waiting queue doesn't knock on dead
//!   members for every item;
//! - a member that was reached and failed the request (a timeout, an HTTP error, a bad answer,
//!   REFUSED) is passed over too, and the next is asked; when none answers and one of them was
//!   reached, the query is a failed request ([`ResolveError::Failed`]), retried with backoff:
//!   a member that refuses core never makes the audit wait for ever;
//! - nothing falls back to another path: a group that is gone, too large or holds a plain member
//!   has no member to ask (validation reports it), and its items wait.
//!
//! Answers produce verdicts only: they go to the validator (whose chain cache serves validations
//! alone), never to core's resolver or any cache it uses, and nothing connects because of them.

use std::sync::Weak;
use std::time::Duration;

use async_trait::async_trait;
use hickory_net::proto::rr::{Name, RecordType};
use picket_lookup::DnsClientError;

use super::group::Failure;
use super::validator::{Answered, ChainResolver, ResolveError, chain_query};
use crate::config::shared::{CoreGroup, CoreMember};
use crate::state::AppState;

/// One request's timeout.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The production resolver: `dnssec.group`'s members, from core.
pub struct GroupResolver {
    state: Weak<AppState>,
}

impl GroupResolver {
    pub fn new(state: Weak<AppState>) -> Self {
        Self { state }
    }
}

/// Who answered: the member, its group and its route (the alert names them).
fn answered_by(group: &CoreGroup, m: &CoreMember) -> Answered {
    Answered {
        group: group.id.clone(),
        upstream: m.upstream.clone(),
        ip: m.server.ip,
        port: m.server.port,
        tls_host: m.server.tls_host.clone(),
        operator: (!m.operator.is_empty()).then(|| m.operator.clone()),
        route: m.route().into(),
    }
}

/// True when `answer` is the reply to `query`: the same id, and a response.
fn replies_to(answer: &[u8], query: &[u8]) -> bool {
    answer.len() >= 12 && answer.get(..2) == query.get(..2) && answer[2] & 0x80 != 0
}

#[async_trait]
impl ChainResolver for GroupResolver {
    async fn available(&self) -> bool {
        let Some(state) = self.state.upgrade() else {
            return false;
        };
        let refs = state.config.refs();
        let Some(group) = refs.dnssec.as_ref() else {
            return false;
        };
        state.dnssec.group.client().is_some() && !state.dnssec.group.all_unreachable(group)
    }

    async fn query(&self, qname: &Name, qtype: RecordType) -> Result<Vec<u8>, ResolveError> {
        self.answer(qname, qtype).await.map(|(w, _)| w)
    }

    async fn answer(
        &self,
        qname: &Name,
        qtype: RecordType,
    ) -> Result<(Vec<u8>, Option<Answered>), ResolveError> {
        let Some(state) = self.state.upgrade() else {
            return Err(ResolveError::Unreachable("core is stopping".into()));
        };
        let refs = state.config.refs();
        let Some(group) = refs.dnssec.clone() else {
            return Err(ResolveError::Unreachable(
                "the configuration isn't read yet".into(),
            ));
        };
        let gc = &state.dnssec.group;
        let Some(client) = gc.client() else {
            return Err(ResolveError::Unreachable(
                "core's DNS client isn't built yet".into(),
            ));
        };
        if group.members.is_empty() {
            return Err(ResolveError::Unreachable(format!(
                "upstream group {:?} has no DoT or DoH member to ask (dnssec.group)",
                group.id
            )));
        }
        if gc.all_unreachable(&group) {
            return Err(ResolveError::Unreachable(format!(
                "no member of upstream group {:?} could be reached in the last {} s",
                group.id,
                super::group::SKIP_FAILED.as_secs()
            )));
        }
        let query = chain_query(qname, qtype).map_err(ResolveError::Failed)?;
        // The members not passed over; with every member passed over, all of them in order.
        let fresh = gc.fresh(&group);
        let ask = if fresh.is_empty() {
            gc.order(&group, 0, |_| true)
        } else {
            fresh
        };
        let mut unreachable = String::new();
        // The last error from a member that was reached.
        let mut reached: Option<String> = None;
        for m in ask {
            let at = format!("{} ({}:{})", m.upstream, m.server.ip, m.server.port);
            match client.query(&m.server, &query, REQUEST_TIMEOUT).await {
                // REFUSED: a member that won't answer this core (an access list, say).
                Ok(answer) if replies_to(&answer, &query) && answer[3] & 0x0f == 5 => {
                    gc.failed(m, Failure::Request);
                    reached = Some(format!("{at} refused the query"));
                }
                Ok(answer) if replies_to(&answer, &query) => {
                    gc.answered(m);
                    return Ok((answer, Some(answered_by(&group, m))));
                }
                Ok(_) => {
                    gc.failed(m, Failure::Request);
                    reached = Some(format!("{at}: an answer that isn't the reply to the query"));
                }
                Err(DnsClientError::Connect(e)) => {
                    gc.failed(m, Failure::Unreachable);
                    unreachable = format!("{at}: {e}");
                }
                Err(e) => {
                    gc.failed(m, Failure::Request);
                    reached = Some(format!("{at}: {e}"));
                }
            }
        }
        Err(match reached {
            Some(why) => ResolveError::Failed(why),
            None => ResolveError::Unreachable(unreachable),
        })
    }
}
