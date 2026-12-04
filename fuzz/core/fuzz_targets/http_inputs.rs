//! Request headers and small text inputs the web port and CLI parse: the session `Cookie`,
//! `Content-Type`, `Host`, MACs, CIDRs, probe URLs, cursors, `Origin`. Never panic; a request
//! presents at most `MAX_PRESENTED` session tokens.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(h) = http::HeaderValue::from_bytes(data) {
        use http::header::{CONTENT_TYPE, COOKIE, ORIGIN};
        use picket_core::web::{media, session};
        let mut headers = http::HeaderMap::new();
        // HTTP/2 splits `Cookie` into several fields.
        for _ in 0..session::MAX_PRESENTED {
            headers.append(COOKIE, h.clone());
        }
        headers.insert(CONTENT_TYPE, h.clone());
        headers.insert(ORIGIN, h);
        for tls in [false, true] {
            assert!(session::tokens(&headers, tls).len() <= session::MAX_PRESENTED);
        }
        let _ = media::of(&headers);
        let _ = session::https_page(&headers);
    }
    let Ok(s) = std::str::from_utf8(data) else { return };
    let _ = picket_core::net::host_without_port(s);
    let _ = picket_core::net::normalize_mac(s);
    let _ = picket_core::net::parse_net(s);
    let _ = picket_core::edge_api::parse_probe_target(s);
    let _ = picket_core::web::api::decode_cursor(s);
    let _ = picket_core::config::validate::registrable_domain(s);
    if s.is_char_boundary(s.len() / 2) {
        let (a, b) = s.split_at(s.len() / 2);
        let _ = picket_core::web::protect::origin_allowed(Some(a), Some(b), true);
    }
    let _ = picket_core::lanca::name_under_zones(s, &["home.arpa".to_string()]);
    let _ = picket_core::settings::parse_firmware_version(s);
});
