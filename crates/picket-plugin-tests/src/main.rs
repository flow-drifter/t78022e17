//! A plugin that is another one under each name it is started by: a module of Picket's, the example, or one
//! with a fault.

use std::path::PathBuf;
use std::process::ExitCode;

use picket_plugin_tests::{asking, faulty};
use picket_provider_sdk::download::DownloadModule;

fn plugin(module: impl DownloadModule) -> ExitCode {
    picket_provider_sdk::plugin::main(module, "1.2.3")
}

fn main() -> ExitCode {
    let program = PathBuf::from(std::env::args_os().next().unwrap_or_default());
    let name = program.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    match name {
        "alphamountain_threat_1000" => plugin(picket_download_alphamountain::Module),
        "asking" => plugin(asking::Module),
        "emerging_threats" => plugin(picket_download_emerging_threats::Module),
        "example_list" => plugin(reference_download::Example),
        "github" => plugin(picket_download_github::Module),
        "gitlab" => plugin(picket_download_gitlab::Module),
        "http" => plugin(picket_download_http::Module),
        "misp" => plugin(picket_download_misp::Module),
        "faulty" => plugin(faulty::Module),
        other => faulty::without_the_sdk(other),
    }
}
