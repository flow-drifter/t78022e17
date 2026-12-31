//! The module as a plugin.
#![forbid(unsafe_code)]
fn main() -> std::process::ExitCode {
    picket_provider_sdk::plugin::lookup_main(reference_lookup::Example, env!("CARGO_PKG_VERSION"))
}
