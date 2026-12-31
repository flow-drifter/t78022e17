//! picket-lookup: the lookup runtime (providers.md §1, §4). The same code runs sync lookups on
//! the edge (edge.md §10) and async lookups on core (core.md §7). The module contract
//! ([`LookupModule`], [`LookupCtx`] and their types) is `picket_provider_sdk::lookup`'s,
//! re-exported here; the built-in modules are crates of their own under `providers/lookup/`.
//!
//! - [`Registry`]: the modules a build links, by id, built on demand ([`registry`]); core and
//!   the edge list their built-ins.
//! - [`LookupClient`]: one per lookup provider: name check, RAM tier (edge), verdict-set hook,
//!   single-flight, limits, breaker, rejection pause, timeouts, late answers, metrics
//!   ([`client`]).
//! - [`selftest`]: self-test judgement and the decision logic core uses.
//! - [`cron`]: the one cron parser for self-tests and core's `cron` feed triggers.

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

pub mod client;
pub mod plugin;
pub mod registry;
pub mod selftest;
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;

pub use client::{
    AsyncOptions, AsyncOutcome, AsyncResult, Call, ClientOptions, ClientSnapshot, ErrorKind, LateAnswer,
    LateSink, LookupClient, ProviderSpec, Role, SetRecord, Source, StoredVerdict, SyncOutcome, SyncRequest,
    SyncResult, UpdateEffect, VerdictSet,
};
pub use picket_provider_sdk::http::{Head, Header, Request};
pub use picket_provider_sdk::lookup::{
    Answer, BatchSettings, Category, Connections, DETAIL_MAX, DnsClientError, DnsServer, DnsServerClient,
    Expect, HttpClient, HttpError, HttpRequest, HttpResponse, LookupCtx, LookupError, LookupModule,
    NoDnsClient, NoHttpClient, Preset, PresetBuild, SelfTest, Verdict, check_name, detail_fits, judged_name,
};
pub use picket_provider_sdk::{Clock, SystemClock, cron, header_names, secrets, url_for_logs, user_agent};
pub use registry::{ConfigError, ModuleFactory, Registry};
pub use selftest::{SelfTestAction, SelfTestResult, SelfTestRun, SelfTestState};

/// Builds a lookup provider's own connections, given its definition (its id, and the trust store
/// its HTTPS requests use). Called when the client is created and whenever the provider's config
/// or trust store changes ("saving a provider's config replaces its connections", providers.md §4).
pub type ConnectionFactory = std::sync::Arc<dyn Fn(&ProviderSpec) -> Connections + Send + Sync>;
