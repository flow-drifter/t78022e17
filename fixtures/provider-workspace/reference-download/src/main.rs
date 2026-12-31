//! The module as a plugin.
#![forbid(unsafe_code)]
fn main() -> std::process::ExitCode {
    picket_provider_sdk::plugin::main(reference_download::Example, env!("CARGO_PKG_VERSION"))
}
