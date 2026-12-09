#![forbid(unsafe_code)]
use std::sync::Arc;
fn main() -> Result<std::process::ExitCode, String> {
    let mut modules = picket_core::modules::Catalogues::default();
    Arc::make_mut(&mut modules.downloads).register(Arc::new(reference_download::Example))?;
    Arc::make_mut(&mut modules.lookups).register(
        "example_lookup",
        Arc::new(|| Arc::new(reference_lookup::Example)),
        Arc::new(reference_lookup::validate),
    )?;
    Ok(picket_provider_run::main_with_modules(modules))
}
