//! picket-edge-helper: the only long-running Picket process with `CAP_NET_ADMIN` and
//! `CAP_NET_RAW`. It owns Picket's ipsets and iptables rules and serves picket-edge over a Unix
//! socket (edge-firewall.md §4, edge-unifi.md §3–§4). It has no DNS, HTTP or parsing code
//! beyond what that needs.
//!
//! The same binary also runs as another user in a service of its own ([`names`]), which reads the
//! names of new connections on the gateway.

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

mod apply;
pub mod backend;
pub mod cli;
pub mod copies;
pub mod dump;
pub mod engine;
#[cfg(any(test, feature = "testkit"))]
pub mod fake;
pub mod fast;
pub mod ipset;
pub mod iptables;
pub mod names;
pub mod rules;
pub mod server;
pub mod shared;
pub mod snapshot;
pub mod users;
pub mod watch;
