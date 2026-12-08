//! The host client against the SDK's test server (feature `testkit`): options that trust its CA
//! and send its host names to it, so a test drives the real transport with real URLs; and the
//! loopback mTLS relay (#327).

use picket_provider_sdk::testkit::TestServer;

use crate::client::HttpOptions;

pub use picket_proxy::testkit::TestRelay;

/// Client options that trust `srv`'s test CA and send its host names to it.
pub fn http_options(srv: &TestServer) -> HttpOptions {
    HttpOptions {
        extra_roots: vec![srv.root_der.clone()],
        resolve: srv.hosts().iter().map(|h| (h.clone(), srv.addr)).collect(),
        ..HttpOptions::default()
    }
}
