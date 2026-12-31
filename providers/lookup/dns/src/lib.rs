//! `dns` (providers.md §5): asks a filtering resolver, such as Quad9 or NextDNS, whether it
//! blocks a name, and takes only the verdict from its answer. The answer never reaches a client
//! and never enters the DNS cache (edge.md §4).
//!
//! - **Transport:** one kind per provider (`dot` default, `doh`, `udp`, `tcp`), so an encrypted
//!   provider never falls back to plain DNS; a server may use the other protocol of its kind
//!   (a shared upstream group's DoT and DoH members). 1–8 servers by IP, listed in the config or
//!   a shared upstream group's members (core puts them in the config before the provider runs,
//!   so the module never sees the group), tried in order: a connect
//!   failure, an invalid answer or no answer within the per-server timeout ([`server_budget`]:
//!   [`SERVER_TIMEOUT`], or less to fit the time the call has left) moves on to the next until
//!   the caller drops the call, and a server that failed (one being asked when the call is
//!   dropped included) is skipped for 30 s while another works. A truncated UDP answer is
//!   retried over TCP within the same server's timeout; a truncated answer over a stream is
//!   invalid.
//! - **One domain's answer** that can't be used for what the domain publishes
//!   ([`AskError::is_the_domains`]) moves on to the next server too, but isn't the server's
//!   failure: it isn't skipped. Without a verdict from another server the lookup ends as
//!   [`LookupError::Other`], which counts neither for nor against the provider, so nobody can
//!   switch it off for every other name by getting such a name looked up.
//! - **Query:** picket-wire's upstream query writer: the name with `qtype` (`A` or `AAAA`), RD, a
//!   random ID, an OPT with DO and CD clear, no ECS, padding to 128 bytes on `dot` and `doh`.
//! - **Answer:** checked like an upstream answer (ID, question, structure; edge.md §7) and read
//!   with picket-wire's lookup facts; its TTLs are ignored.
//! - **Rules, detail, self-test, presets:** [`config`], [`rules`], [`detail`], [`presets`].

#![cfg_attr(
    test,
    allow(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::disallowed_methods,
        reason = "test code may cast freely; non-test code denies lossy casts"
    )
)]

pub mod config;
pub mod detail;
pub mod presets;
pub mod rules;

use std::sync::Mutex;
use std::time::Duration;

use anyhow::anyhow;
use picket_provider_sdk::upstream::UpstreamProtocol;
use picket_wire::answer::{Invalid, SentQuery, is_truncated_response};
use picket_wire::facts::{LookupFacts, lookup_answer_facts};
use picket_wire::name::QName;
use picket_wire::types::class;
use picket_wire::upstream::{QueryParams, random_query_id, write_query};
use serde_json::Value;
use tokio::time::Instant;

use picket_provider_sdk::lookup::{
    Answer, DnsClientError, DnsServer, LookupCtx, LookupError, LookupModule, Preset, SelfTest,
};

pub use config::{Config, PLAIN_DNS_WARNING, RawConfig};
use std::sync::PoisonError;

/// The module id.
pub const ID: &str = "dns";
/// How long one server gets before the next is tried, when the call has the time.
pub const SERVER_TIMEOUT: Duration = Duration::from_millis(1500);
/// The least a server gets while the call has at least that long left.
pub const MIN_SERVER_TIMEOUT: Duration = Duration::from_millis(100);
/// How long a server that failed is skipped while another works.
pub const SKIP_FAILED: Duration = Duration::from_secs(30);
/// Room for the largest query: a 255-byte name, padded to a multiple of 128.
const QUERY_BUF: usize = 512;

#[derive(Default)]
pub struct Module;

/// Per-provider record of servers that failed recently (kept in the provider's `LookupCtx`).
#[derive(Debug, Default)]
pub struct ServerHealth(Mutex<Vec<Option<Instant>>>);

impl ServerHealth {
    /// Server indexes in the order to try: those not skipped, in config order, then the skipped
    /// ones, in config order (tried only when every other one failed).
    pub fn order(&self, n: usize, now: Instant) -> Vec<usize> {
        let mut g = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        g.resize(n, None);
        let skipped = |i: usize| g.get(i).copied().flatten().is_some_and(|until| now < until);
        let mut out: Vec<usize> = (0..n).filter(|&i| !skipped(i)).collect();
        out.extend((0..n).filter(|&i| skipped(i)));
        out
    }

    pub fn failed(&self, i: usize, now: Instant) {
        let mut g = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(slot) = g.get_mut(i) {
            *slot = Some(now + SKIP_FAILED);
        }
    }

    pub fn ok(&self, i: usize) {
        let mut g = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(slot) = g.get_mut(i) {
            *slot = None;
        }
    }
}

/// Why one server gave no valid answer.
#[derive(Debug, thiserror::Error)]
pub enum AskError {
    #[error("{0}")]
    Client(#[from] DnsClientError),
    /// No answer within the per-server timeout (ms).
    #[error("no answer within {0} ms")]
    Timeout(u128),
    #[error("invalid answer: {0}")]
    Invalid(#[from] Invalid),
    /// TC set over a stream (TCP, DoT, DoH, or the TCP retry of a truncated UDP answer): not a
    /// whole answer, so not a valid one (providers.md §5 "Transport").
    #[error("invalid answer: truncated over {0}")]
    Truncated(&'static str),
    #[error("couldn't write the query")]
    Query,
}

impl AskError {
    /// True when the server answered, and what the looked-up domain publishes makes the answer
    /// unusable (its aliases, its record data, more records than fit a message): that says
    /// nothing about the server.
    fn is_the_domains(&self) -> bool {
        match self {
            Self::Invalid(i) => i.leaves_upstream_unjudged(),
            Self::Truncated(_) => true,
            Self::Client(_) | Self::Timeout(_) | Self::Query => false,
        }
    }
}

/// How long the next server gets (providers.md §5 "Transport": "no answer within a per-server
/// timeout moves on to the next until the caller drops the call"): [`SERVER_TIMEOUT`], cut to
/// fit the call's [`LookupCtx::deadline`]. While other servers remain, half the time left (at
/// least [`MIN_SERVER_TIMEOUT`] when that much is left), so the first, preferred, server gets
/// the most and a silent one still leaves time for the next; the last server gets all of it.
/// Zero once the deadline has passed.
pub fn server_budget(now: Instant, deadline: Option<Instant>, last: bool) -> Duration {
    let Some(deadline) = deadline else {
        return SERVER_TIMEOUT;
    };
    let left = deadline.saturating_duration_since(now);
    let share = if last {
        left
    } else {
        (left / 2).max(MIN_SERVER_TIMEOUT.min(left))
    };
    share.min(SERVER_TIMEOUT)
}

/// Asks one server within `budget` (UDP's TCP retry included) and checks its answer.
pub async fn ask(
    ctx: &LookupCtx,
    cfg: &Config,
    server: &DnsServer,
    qname: &QName,
    budget: Duration,
) -> Result<LookupFacts, AskError> {
    let until = Instant::now() + budget;
    let id = random_query_id();
    let params = QueryParams {
        id,
        cd: false,
        do_bit: false,
        pad: server.transport.is_encrypted(),
    };
    let mut buf = [0u8; QUERY_BUF];
    let n =
        write_query(&mut buf, qname.as_name(), cfg.qtype, class::IN, &params).map_err(|_| AskError::Query)?;
    let query = buf.get(..n).ok_or(AskError::Query)?;
    let mut answer = send(ctx, server, query, until, budget).await?;
    let mut transport = server.transport;
    // RFC 7766 §5: a truncated UDP answer is retried over TCP before it is checked.
    if transport == UpstreamProtocol::Udp && is_truncated_response(&answer, id) {
        let tcp = DnsServer {
            transport: UpstreamProtocol::Tcp,
            ..server.clone()
        };
        transport = UpstreamProtocol::Tcp;
        answer = send(ctx, &tcp, query, until, budget).await?;
    }
    // Over a stream TC has no use: a server that sets it didn't send the whole answer. Taking
    // it as valid would read a cut answer (often an empty NOERROR) as Clean.
    if is_truncated_response(&answer, id) {
        return Err(AskError::Truncated(detail::transport_text(transport)));
    }
    let sent = SentQuery {
        id,
        qname: qname.as_name(),
        qtype: cfg.qtype,
        qclass: class::IN,
    };
    Ok(lookup_answer_facts(&answer, &sent)?)
}

/// Sends one query, answered by `until` (the server's timeout, `budget` long).
async fn send(
    ctx: &LookupCtx,
    server: &DnsServer,
    query: &[u8],
    until: Instant,
    budget: Duration,
) -> Result<Vec<u8>, AskError> {
    let left = until.saturating_duration_since(Instant::now());
    let timed_out = AskError::Timeout(budget.as_millis());
    if left.is_zero() {
        return Err(timed_out);
    }
    match tokio::time::timeout(left, ctx.dns().query(server, query, left)).await {
        Ok(r) => Ok(r?),
        Err(_) => Err(timed_out),
    }
}

/// Marks the server being asked failed if the call is dropped meanwhile (the caller ran out of
/// `after_answer_timeout_ms`, or the provider was dropped), so the next call skips it.
struct Asking<'a> {
    health: &'a ServerHealth,
    index: usize,
    done: bool,
}

impl Drop for Asking<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.health.failed(self.index, Instant::now());
        }
    }
}

#[async_trait::async_trait]
impl LookupModule for Module {
    fn id(&self) -> &'static str {
        ID
    }

    fn display_name(&self) -> Option<&str> {
        Some("DNS resolver")
    }

    fn config_schema(&self) -> schemars::Schema {
        schemars::schema_for!(RawConfig)
    }
    fn validate(&self, cfg: &serde_json::Value) -> Result<(), String> {
        <Config as serde::Deserialize>::deserialize(cfg)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    async fn lookup(&self, ctx: &LookupCtx, cfg: &Value, name: &str) -> Result<Answer, LookupError> {
        let cfg = ctx
            .parsed::<Config>(cfg)
            .map_err(|e| LookupError::Other(anyhow!("invalid dns config: {e}")))?;
        let qname =
            QName::from_text(name).map_err(|_| LookupError::Other(anyhow!("the name can't be queried")))?;
        let health = ctx.state::<ServerHealth>();
        let mut last = String::new();
        let mut route_skip: Option<String> = None;
        let mut any_failed = false;
        let mut any_refused = false;
        let mut domains_own: Option<String> = None;
        let mut silent: Vec<(usize, String)> = Vec::new();
        let order = health.order(cfg.servers.len(), Instant::now());
        let count = order.len();
        for (k, i) in order.into_iter().enumerate() {
            let Some(server) = cfg.servers.get(i) else {
                continue;
            };
            let budget = server_budget(Instant::now(), ctx.deadline(), k + 1 == count);
            if budget.is_zero() {
                // The caller is about to drop the call: no server is asked for no time.
                if last.is_empty() {
                    last = "out of time".into();
                }
                any_failed = true;
                break;
            }
            let mut asking = Asking {
                health: &health,
                index: i,
                done: false,
            };
            let asked = ask(ctx, &cfg, &server.dns, &qname, budget).await;
            asking.done = true;
            match asked {
                Ok(facts) => {
                    let (verdict, rule) = rules::decide(&cfg, &facts);
                    // An unmatched DNS REFUSED response signals policy/access refusal rather than a
                    // verdict; try other servers first and surface `Refused` if all reachable
                    // servers refuse. A rule explicitly matching REFUSED still takes precedence.
                    if rule.is_none() && facts.rcode == picket_wire::types::rcode::REFUSED {
                        health.failed(i, Instant::now());
                        any_refused = true;
                        last = format!("{}: REFUSED", server.label);
                        continue;
                    }
                    health.ok(i);
                    let detail = detail::build(server, server.dns.transport, &facts, rule);
                    return Ok(Answer {
                        verdict,
                        detail: Some(detail),
                    });
                }
                Err(AskError::Client(DnsClientError::RouteUnavailable(why))) => {
                    // Sender has no route to this server or proxy: skip without penalising health.
                    route_skip.get_or_insert(why);
                }
                Err(e) if e.is_the_domains() => {
                    domains_own.get_or_insert(format!("{}: {e}", server.label));
                }
                Err(e) => {
                    health.failed(i, Instant::now());
                    any_failed = true;
                    last = format!("{}: {e}", server.label);
                    if matches!(
                        e,
                        AskError::Timeout(_) | AskError::Client(DnsClientError::Timeout)
                    ) {
                        silent.push((i, last.clone()));
                    }
                }
            }
        }
        // A name whose own servers are silent gets no answer from a working server either. That one still
        // answers about the root.
        if domains_own.is_none() {
            let count = silent.len();
            for (k, (i, why)) in silent.into_iter().enumerate() {
                let Some(server) = cfg.servers.get(i) else {
                    continue;
                };
                let budget = server_budget(Instant::now(), ctx.deadline(), k + 1 == count);
                let answered = match ask(ctx, &cfg, &server.dns, &QName::root(), budget).await {
                    Ok(_) => true,
                    Err(e) => e.is_the_domains(),
                };
                if answered {
                    health.ok(i);
                    domains_own = Some(why);
                    break;
                }
            }
        }
        // A server answered, so the provider works, whatever became of the other servers.
        if let Some(why) = domains_own {
            return Err(LookupError::Other(anyhow!(
                "no usable answer for this name ({why})"
            )));
        }
        if !any_failed
            && !any_refused
            && let Some(why) = route_skip
        {
            return Err(LookupError::RouteUnavailable(why));
        }
        if any_refused && !any_failed {
            return Err(LookupError::Refused {
                retry_after: None,
                message: format!("all reachable servers refused the query (last: {last})"),
            });
        }
        // No valid answer: an error, for the breaker and retries.
        Err(LookupError::Failed(anyhow!(
            "no valid answer from any server (last: {last})"
        )))
    }

    fn self_test(&self, cfg: &Value) -> Option<SelfTest> {
        match serde_json::from_value::<Config>(cfg.clone()) {
            Ok(c) => c.self_test,
            // A shared upstream group not resolved to its members yet (core's stored view of
            // the config): the self-test doesn't depend on the servers.
            Err(_) => serde_json::from_value::<RawConfig>(cfg.clone())
                .ok()
                .filter(|r| r.servers.group().is_some())
                .and_then(|r| {
                    Config::try_from(RawConfig {
                        servers: config::RawServers::List(vec![config::RawServer {
                            transport: None,
                            ip: std::net::IpAddr::from([192, 0, 2, 1]),
                            port: None,
                            tls_host: Some("group.invalid".into()),
                            trust_store: None,
                            mozilla_roots: false,
                            path: None,
                            upstream: None,
                            proxy: None,
                        }]),
                        transport: UpstreamProtocol::Dot,
                        ..r
                    })
                    .ok()
                })
                .and_then(|c| c.self_test),
        }
    }

    fn presets(&self) -> Vec<Preset> {
        presets::presets()
    }
}

#[cfg(test)]
mod tests;
