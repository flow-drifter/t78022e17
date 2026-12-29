#![forbid(unsafe_code)]
fn main() -> Result<std::process::ExitCode, String> {
    let mut registry = picket_edge::modules::builtin_lookups();
    registry.register_module::<reference_lookup::Example>()?;
    Ok(picket_edge::cli::main_with_modules(registry))
}
