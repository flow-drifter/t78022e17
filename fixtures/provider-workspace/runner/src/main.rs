#![forbid(unsafe_code)]
use std::sync::Arc;
fn main() -> Result<std::process::ExitCode, String> {
    let mut modules = picket_core::modules::Catalogues::default();
    Arc::make_mut(&mut modules.downloads).register(Arc::new(reference_download::Example))?;
    Arc::make_mut(&mut modules.lookups).register_module::<reference_lookup::Example>()?;
    Ok(picket_provider_run::main_with_modules(modules))
}
