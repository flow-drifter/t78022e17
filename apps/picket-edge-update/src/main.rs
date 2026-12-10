//! picket-edge-update (edge.md §15). See the library docs and [`cli::run`] for what each command
//! does.

use std::path::Path;
use std::process::ExitCode;

use picket_edge_update::cli;
use picket_edge_update::fsx::Root;
use picket_edge_update::system::RealSystem;

fn main() -> ExitCode {
    let args: Vec<String> = match std::env::args_os()
        .skip(1)
        .map(std::ffi::OsString::into_string)
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(args) => args,
        Err(bad) => {
            eprintln!("picket-edge-update: argument is not valid UTF-8: {bad:?}");
            return ExitCode::from(2);
        }
    };
    // The update the service runs sends its lines where the edge sends its own (#248).
    if matches!(cli::parse(&args), Ok(cli::Command::Update { .. })) {
        picket_edge_update::relay_logs();
    }
    // `install` copies the three binaries next to this one.
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let code = cli::run(
        &Root::system(),
        &RealSystem::default(),
        exe_dir.as_deref(),
        &args,
        &mut std::io::stdout(),
    );
    ExitCode::from(code)
}
