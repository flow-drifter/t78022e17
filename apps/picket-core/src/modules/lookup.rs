//! The built-in lookup modules, each a crate under `providers/lookup/`, listed here as the edge
//! lists them.

pub use picket_lookup_dns as dns;
pub use picket_lookup_http_json as http_json;

/// The built-in lookup modules, none of them built yet.
pub fn builtin() -> picket_lookup::Registry {
    let mut r = picket_lookup::Registry::empty();
    for registered in [
        r.register_typed::<dns::Module, dns::Config>(dns::ID),
        r.register_typed::<http_json::Module, http_json::Config>(http_json::ID),
    ] {
        if let Err(e) = registered {
            panic!("a built-in lookup module: {e}")
        }
    }
    r
}
