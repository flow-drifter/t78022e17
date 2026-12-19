//! Host packaging tool. Signing is a separate operation so no signing key
//! needs to be read by this program or the shared verifier.

use std::env;
use std::fs::{self, File};
use std::io;
use std::path::Path;

use picket_release::{GUARD_BINARY, GuardManifest, Manifest, generate, generate_guard};

fn main() -> io::Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [command, version, arch, directory, rest @ ..] = args.as_slice() else {
        return Err(usage());
    };
    let version = version.to_str().ok_or_else(usage)?;
    let arch = arch.to_str().ok_or_else(usage)?;
    let dir = Path::new(directory);
    let manifest = dir.join("manifest.json");
    let open = |name: &str| File::open(dir.join(name));
    match (command.to_str(), rest) {
        (Some("create"), []) => fs::write(manifest, generate(version, arch, open)?),
        (Some("verify"), [key]) => {
            let key = key.to_str().ok_or_else(usage)?;
            Manifest::verify(
                File::open(manifest)?,
                File::open(dir.join("manifest.json.minisig"))?,
                &[key.to_owned()],
                version,
                arch,
            )?
            .verify_files(open)
        }
        (Some("create-guard"), []) => fs::write(
            manifest,
            generate_guard(version, arch, || File::open(dir.join(GUARD_BINARY)))?,
        ),
        (Some("verify-guard"), [key]) => {
            let key = key.to_str().ok_or_else(usage)?;
            let m = GuardManifest::verify(
                File::open(manifest)?,
                File::open(dir.join("manifest.json.minisig"))?,
                &[key.to_owned()],
                version,
                arch,
            )?;
            if !m.matches(File::open(dir.join(GUARD_BINARY))?)? {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{GUARD_BINARY} does not match manifest"),
                ));
            }
            Ok(())
        }
        _ => Err(usage()),
    }
}

fn usage() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "usage: picket-release create|create-guard VERSION ARCH DIR | picket-release verify|verify-guard VERSION ARCH DIR PUBLIC_KEY",
    )
}
