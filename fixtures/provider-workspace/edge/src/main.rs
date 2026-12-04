#![forbid(unsafe_code)]
fn main() -> Result<std::process::ExitCode, String> {
    let mut registry = picket_lookup::Registry::builtin();
    reference_lookup::register(&mut registry)?;
    Ok(picket_edge::cli::main_with_modules(registry))
}
