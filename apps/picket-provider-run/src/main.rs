//! The runner with the built-in modules: core's catalogues.
fn main() -> std::process::ExitCode {
    picket_provider_run::main_with_modules(Default::default())
}
