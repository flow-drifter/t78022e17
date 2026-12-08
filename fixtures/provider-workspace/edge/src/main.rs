#![forbid(unsafe_code)]
use std::sync::Arc;
fn main() -> Result<std::process::ExitCode, String> {
    let mut registry = picket_edge::modules::builtin_lookups();
    registry.register(
        "example_lookup",
        Arc::new(|| Arc::new(reference_lookup::Example)),
        Arc::new(reference_lookup::validate),
    )?;
    Ok(picket_edge::cli::main_with_modules(registry))
}
