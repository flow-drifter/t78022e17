//! The DNS clients core runs itself: DNSSEC validation, the shared resolver, proxy routes and
//! trust stores.

mod dnssec;
mod dnssec_restart;
mod proxy_routes;
mod shared;
mod trust_stores;
