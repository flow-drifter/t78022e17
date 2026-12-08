//! The lookup modules the edge links (providers.md §1): the built-ins, each a crate under
//! `providers/lookup/`, listed here as core lists them. A build with more modules adds them to
//! this registry and calls [`crate::cli::main_with_modules`].

use picket_lookup::Registry;

/// The built-in lookup modules, none of them built yet.
pub fn builtin_lookups() -> Registry {
    let mut r = Registry::empty();
    for registered in [
        r.register_typed::<picket_lookup_dns::Module, picket_lookup_dns::Config>(picket_lookup_dns::ID),
        r.register_typed::<picket_lookup_http_json::Module, picket_lookup_http_json::Config>(
            picket_lookup_http_json::ID,
        ),
    ] {
        if let Err(e) = registered {
            panic!("a built-in lookup module: {e}")
        }
    }
    r
}
