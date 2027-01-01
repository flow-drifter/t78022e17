//! A plugin that is another one under each name it is started by: a module of Picket's, the example, or one
//! with a fault. Its file can end with `\nplugin <name> <version>` instead: Core stores a plugin under a name of
//! its own, and each such file is another build.

use std::ffi::OsStr;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::process::ExitCode;

use picket_plugin_tests::{asking, faulty, lookups, versions};
use picket_provider_sdk::plugin;

/// The name and version at the end of this program's file.
fn at_the_end() -> Option<(String, String)> {
    let mut file = std::fs::File::open("/proc/self/exe").ok()?;
    file.seek(SeekFrom::End(-128)).ok()?;
    let mut end = Vec::new();
    file.read_to_end(&mut end).ok()?;
    let end = String::from_utf8_lossy(&end).into_owned();
    let (name, version) = end.rsplit_once("\nplugin ")?.1.split_once(' ')?;
    Some((name.to_owned(), version.to_owned()))
}

fn main() -> ExitCode {
    let program = PathBuf::from(std::env::args_os().next().unwrap_or_default());
    let name = program.file_name().and_then(OsStr::to_str).unwrap_or_default();
    let (name, version) = at_the_end().unwrap_or((name.to_owned(), "1.2.3".into()));
    let number = version
        .split('.')
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or(1);
    match name.as_str() {
        "alphamountain_threat_1000" => plugin::main(picket_download_alphamountain::Module, &version),
        "asking" => plugin::main(asking::Module, &version),
        "emerging_threats" => plugin::main(picket_download_emerging_threats::Module, &version),
        "example_list" => plugin::main(reference_download::Example, &version),
        "github" => plugin::main(picket_download_github::Module::default(), &version),
        "gitlab" => plugin::main(picket_download_gitlab::Module, &version),
        "http" => plugin::main(picket_download_http::Module, &version),
        "misp" => plugin::main(picket_download_misp::Module, &version),
        "versions" | "versions_as_http" | "versions_as_dns" => {
            let module = versions::Module {
                number,
                id: match name.as_str() {
                    "versions_as_http" => "http",
                    "versions_as_dns" => "dns",
                    _ => "versions",
                },
            };
            plugin::main(module, &version)
        }
        "faulty" => plugin::main(faulty::Module, &version),
        "dns" => plugin::lookup_main(picket_lookup_dns::Module, &version),
        "example_lookup" => plugin::lookup_main(reference_lookup::Example, &version),
        "faulty_lookup" | "lookup_as_http" => {
            let id = if name == "faulty_lookup" {
                "faulty_lookup"
            } else {
                "http"
            };
            plugin::lookup_main(lookups::Module { number, id }, &version)
        }
        "http_json" => plugin::lookup_main(picket_lookup_http_json::Module, &version),
        other => faulty::without_the_sdk(other),
    }
}
