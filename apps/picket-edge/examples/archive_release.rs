//! Offline release job. Keep the exact signed packages and the protocol examples
//! used by later upgrade tests in a versioned directory on durable storage.
//! See docs/decisions/0250-production-upgrades.md.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use minisign::{PublicKey, SignatureBox};
use picket_api::VERSION;
use picket_edge_update::platform::{LAYOUT, Settings};
use picket_edge_update::{release, snapshot, units, update};

#[derive(Parser)]
struct Archive {
    /// Final core package, with a detached .minisig beside it.
    #[arg(long)]
    deb: PathBuf,
    /// Both signed standalone edge installers.
    #[arg(long)]
    edge: PathBuf,
    /// Trusted release public key file, supplied independently.
    #[arg(long)]
    public_key: PathBuf,
    /// Durable release directory, outside the build workspace.
    #[arg(long)]
    store: PathBuf,
}

fn signed(src: &Path, dest: &Path, key: &PublicKey, comment: &str) -> Result<()> {
    fs::copy(src, dest).with_context(|| format!("copy {}", src.display()))?;
    let sig = dest.with_added_extension("minisig");
    fs::copy(src.with_added_extension("minisig"), &sig)?;
    let signature = SignatureBox::from_file(&sig)?;
    minisign::verify(key, &signature, File::open(dest)?, true, false, false)?;
    ensure!(
        signature.trusted_comment()? == comment,
        "expected signature for {comment}"
    );
    Ok(())
}

fn fixtures(out: &Path) -> Result<()> {
    let data = units::units_output(&Settings::defaults(&LAYOUT));
    fs::write(out.join("units.json"), serde_json::to_vec(&data)?)?;
    let result_id = "0123456789abcdef".to_owned();
    let ready = update::StateReady {
        result_id: result_id.clone(),
        ready_version: VERSION.into(),
    };
    fs::write(out.join("ready.json"), serde_json::to_vec(&ready)?)?;
    let handoff = release::Handoff {
        version: VERSION.into(),
        result_id: result_id.clone(),
        policy: [0; 32],
        bound_listeners: 0,
    };
    fs::write(out.join("handoff.json"), serde_json::to_vec(&handoff)?)?;
    let rollback = snapshot::Manifest {
        format: snapshot::FORMAT,
        result_id,
        transfer_id: 1,
        request_id: None,
        version: VERSION.into(),
        created_version_dir: true,
        current: None,
        boot_id: "00000000-0000-0000-0000-000000000001".into(),
        units: Default::default(),
    };
    fs::write(out.join("snapshot.json"), serde_json::to_vec(&rollback)?)?;
    fs::write(
        out.join("package-transitions.py"),
        include_bytes!("../../../scripts/package-transitions.py"),
    )?;
    Ok(())
}

fn edge(out: &Path, tree: &Path, arch: &str, key: &PublicKey) -> Result<()> {
    let name = format!("picket-edge-{VERSION}-{arch}");
    let dir = tree.join(format!("usr/share/picket-core/edge/{VERSION}/{name}"));
    let manifest = picket_release::Manifest::verify(
        File::open(dir.join("manifest.json"))?,
        File::open(dir.join("manifest.json.minisig"))?,
        &[key.to_base64()],
        VERSION,
        arch,
    )?;
    manifest.verify_files(|name| File::open(dir.join(name)))?;
    // Both artifacts can carry valid signatures for this version but come from
    // different builds. Check the exact installer we just copied and verified.
    let unpack = tempfile::tempdir()?;
    ensure!(
        Command::new("tar")
            .args(["--no-same-owner", "-xzf"])
            .arg(out.join(format!("{name}.tar.gz")))
            .arg("-C")
            .arg(unpack.path())
            .status()?
            .success(),
        "cannot extract the {arch} installer"
    );
    let standalone = unpack.path().join(name);
    manifest
        .verify_files(|binary| File::open(standalone.join(binary)))
        .with_context(|| format!("the {arch} installer does not match the bundled manifest"))?;
    for suffix in ["json", "json.minisig"] {
        fs::copy(
            dir.join(format!("manifest.{suffix}")),
            out.join(format!("manifest-{arch}.{suffix}")),
        )?;
    }
    let offer = picket_api::edge_config::ReleaseOffer {
        auto_update: true,
        version: VERSION.into(),
        blake3: manifest.id().to_hex().to_string(),
        install_now: None,
    };
    let response = serde_json::json!({"config": null, "release": offer, "requests": {"install_now": null}});
    fs::write(
        out.join(format!("offer-{arch}.json")),
        picket_api::ids::canonical_json(&response),
    )?;
    Ok(())
}

#[derive(serde::Deserialize)]
struct Policy {
    upgrade_floor: String,
    releases: Vec<String>,
}

fn policy(store: &Path, out: &Path, config: &[u8]) -> Result<String> {
    let mut next: Policy = serde_json::from_slice(config)?;
    ensure!(
        next.releases.pop().as_deref() == Some(VERSION),
        "release list must end at {VERSION}"
    );
    ensure!(
        next.upgrade_floor == VERSION || next.releases.contains(&next.upgrade_floor),
        "unknown floor"
    );
    // The store can lack releases that were never built here. Those it has must be in the
    // list, and the list must go on from the newest one's: the config alone can't tell us
    // if its author dropped a release.
    let mut archived = Vec::new();
    for entry in fs::read_dir(store)? {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str()
            && picket_api::update::is_release_version(name)
            && entry.file_type()?.is_dir()
        {
            archived.push(name.to_owned());
        }
    }
    if let Some(unknown) = archived.iter().find(|v| !next.releases.contains(v)) {
        bail!("the archive has {unknown}, which isn't in the release list");
    }
    if let Some(previous) = next.releases.iter().rev().find(|v| archived.contains(v)) {
        let path = store.join(previous).join("upgrade.json");
        let last: Policy = serde_json::from_slice(&fs::read(&path).context("missing previous release")?)?;
        ensure!(
            next.releases.starts_with(&last.releases),
            "release history changed"
        );
        ensure!(
            picket_api::update::compare_versions(VERSION, previous) == Some(std::cmp::Ordering::Greater),
            "release did not advance"
        );
        ensure!(
            picket_api::update::compare_versions(&next.upgrade_floor, &last.upgrade_floor)
                .is_some_and(|o| o.is_ge()),
            "upgrade floor moved back"
        );
    }
    fs::write(out.join("upgrade.json"), config)?;
    Ok(next.upgrade_floor)
}

fn main() -> Result<()> {
    archive(
        &Archive::parse(),
        include_bytes!("../../../packaging/upgrade.json"),
    )
}

fn archive(args: &Archive, config: &[u8]) -> Result<()> {
    let dest = args.store.join(VERSION);
    ensure!(!dest.try_exists()?, "release {VERSION} already archived");
    let stage = tempfile::tempdir_in(&args.store)?;
    let out = stage.path();
    let floor = policy(&args.store, out, config)?;
    fs::copy(&args.public_key, out.join("release.pub"))?;
    let key = PublicKey::from_file(out.join("release.pub"))?;
    let deb = out.join(format!("picket-core-{VERSION}.deb"));
    signed(&args.deb, &deb, &key, &format!("picket-core {VERSION}"))?;
    let metadata = Command::new("dpkg-deb")
        .arg("--show")
        .arg("--showformat=${Package} ${Version}")
        .arg(&deb)
        .output()?;
    let package = String::from_utf8(metadata.stdout)?;
    let version = package
        .strip_prefix("picket-core ")
        .context("expected a picket-core package")?;
    ensure!(
        metadata.status.success()
            && version.rsplit_once('-').map_or(version, |(v, _)| v) == VERSION.replacen('-', "~", 1),
        "wrong core package version"
    );
    let tree = tempfile::tempdir()?;
    ensure!(
        Command::new("dpkg-deb")
            .arg("--extract")
            .arg(&deb)
            .arg(tree.path())
            .status()?
            .success(),
        "cannot extract core package"
    );
    // The package version alone cannot distinguish builds with different floors.
    // Run only the core extracted from the verified package.
    let core = tree.path().join("usr/bin/picket-core");
    ensure!(fs::symlink_metadata(&core)?.is_file(), "missing core binary");
    let info = Command::new(core).arg("release-info").output()?;
    ensure!(
        info.status.success() && info.stdout == format!("{VERSION} {floor}\n").as_bytes(),
        "packaged core version or upgrade floor differs from the release config"
    );
    for arch in ["x86_64", "aarch64"] {
        let name = format!("picket-edge-{VERSION}-{arch}.tar.gz");
        signed(
            &args.edge.join(&name),
            &out.join(&name),
            &key,
            &format!("picket-edge {VERSION} {arch}"),
        )?;
        edge(out, tree.path(), arch, &key)?;
    }
    fixtures(out)?;
    let mut names = fs::read_dir(out)?
        .map(|f| f.map(|e| e.file_name()))
        .collect::<std::io::Result<Vec<_>>>()?;
    names.sort();
    ensure!(
        Command::new("sha256sum")
            .current_dir(out)
            .args(&names)
            .stdout(File::create(out.join("SHA256SUMS"))?)
            .status()?
            .success(),
        "checksum generation failed"
    );
    for entry in fs::read_dir(out)? {
        File::open(entry?.path())?.sync_all()?;
    }
    File::open(out)?.sync_all()?;
    fs::rename(out, dest)?;
    File::open(&args.store)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn config(floor: &str, releases: &[&str]) -> Vec<u8> {
        serde_json::json!({"upgrade_floor": floor, "releases": releases})
            .to_string()
            .into_bytes()
    }

    #[test]
    fn archive_checks_the_release_list_against_the_store() -> Result<()> {
        let store = tempfile::tempdir()?;
        let out = tempfile::tempdir()?;
        let previous = store.path().join("0.0.1");
        let check = |config: &[u8]| policy(store.path(), out.path(), config);
        let next = config(VERSION, &["0.0.1", VERSION]);
        check(&next)?; // it was never built here
        fs::create_dir(&previous)?;
        assert!(check(&next).is_err(), "it has no release list");
        fs::write(previous.join("upgrade.json"), config("0.0.1", &["0.0.1"]))?;
        check(&next)?;
        check(&config("0.0.1", &["0.0.1", "0.0.2", VERSION]))?;
        assert!(check(&config(VERSION, &[VERSION])).is_err(), "0.0.1 is gone");
        let other = config("0.0.1", &["0.0.0", "0.0.1", VERSION]);
        assert!(check(&other).is_err(), "another history");
        let both = ["0.0.0", "0.0.1"];
        fs::write(previous.join("upgrade.json"), config("0.0.1", &both))?;
        check(&other)?;
        assert!(
            check(&config("0.0.0", &["0.0.0", "0.0.1", VERSION])).is_err(),
            "a lower floor"
        );
        Ok(())
    }

    #[test]
    fn archive_requires_both_signed_architectures_and_never_replaces_a_release() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let args = Archive {
            deb: dir.join("core.deb"),
            edge: dir.into(),
            public_key: dir.join("key.pub"),
            store: dir.join("store"),
        };
        fs::create_dir(&args.store)?;
        let keys = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519)?;
        fs::write(&args.public_key, keys.pk.to_box()?.to_bytes())?;
        let sign = |path: &Path, comment: &str| -> Result<()> {
            let sig = minisign::sign(Some(&keys.pk), &keys.sk, File::open(path)?, Some(comment), None)?;
            fs::write(path.with_added_extension("minisig"), sig.to_string())?;
            Ok(())
        };
        let tree = dir.join("tree");
        fs::create_dir_all(tree.join("DEBIAN"))?;
        fs::write(
            tree.join("DEBIAN/control"),
            format!(
                "Package: picket-core\nVersion: {}-1\nArchitecture: all\nMaintainer: Picket\nDescription: archive test\n",
                VERSION.replacen('-', "~", 1)
            ),
        )?;
        fs::create_dir_all(tree.join("usr/bin"))?;
        let core = tree.join("usr/bin/picket-core");
        fs::write(
            &core,
            format!("#!/bin/sh\n[ \"$1\" = release-info ] && echo '{VERSION} {VERSION}'\n"),
        )?;
        fs::set_permissions(core, fs::Permissions::from_mode(0o700))?;
        for arch in ["x86_64", "aarch64"] {
            let name = format!("picket-edge-{VERSION}-{arch}");
            let path = tree.join(format!("usr/share/picket-core/edge/{VERSION}/{name}"));
            fs::create_dir_all(&path)?;
            let manifest = picket_release::generate(VERSION, arch, |binary| {
                fs::write(path.join(binary), format!("{arch} {binary}"))?;
                File::open(path.join(binary))
            })?;
            let installer = dir.join(format!("{name}.tar.gz"));
            ensure!(
                Command::new("tar")
                    .arg("-czf")
                    .arg(&installer)
                    .arg("-C")
                    .arg(path.parent().context("no parent")?)
                    .arg(&name)
                    .status()?
                    .success()
            );
            sign(&installer, &format!("picket-edge {VERSION} {arch}"))?;
            let doc = path.join("manifest.json");
            fs::write(&doc, manifest)?;
            sign(&doc, &format!("picket-edge-manifest {VERSION} {arch}"))?;
        }
        ensure!(
            Command::new("dpkg-deb")
                .arg("--build")
                .arg(&tree)
                .arg(&args.deb)
                .status()?
                .success()
        );
        sign(&args.deb, &format!("picket-core {VERSION}"))?;
        let installer = dir.join(format!("picket-edge-{VERSION}-aarch64.tar.gz"));
        let good = fs::read(&installer)?;
        fs::write(&installer, "damaged")?;
        let initial = config(VERSION, &[VERSION]);
        assert!(archive(&args, &initial).is_err());
        assert!(fs::read_dir(&args.store)?.next().is_none());
        let name = format!("picket-edge-{VERSION}-aarch64");
        let other = dir.join(&name);
        fs::create_dir(&other)?;
        for binary in picket_release::BINARIES {
            fs::write(other.join(binary), format!("another build of {binary}"))?;
        }
        ensure!(
            Command::new("tar")
                .arg("-czf")
                .arg(&installer)
                .arg("-C")
                .arg(dir)
                .arg(name)
                .status()?
                .success()
        );
        let comment = format!("picket-edge {VERSION} aarch64");
        sign(&installer, &comment)?;
        let err = archive(&args, &initial).unwrap_err();
        assert!(
            err.to_string().contains("does not match the bundled manifest"),
            "{err:#}"
        );
        assert!(fs::read_dir(&args.store)?.next().is_none());
        fs::write(&installer, good)?;
        sign(&installer, &comment)?;
        let previous = args.store.join("0.0.1");
        fs::create_dir(&previous)?;
        fs::write(previous.join("upgrade.json"), config("0.0.1", &["0.0.1"]))?;
        let versions = ["0.0.1", VERSION];
        let err = archive(&args, &config("0.0.1", &versions)).unwrap_err();
        assert!(err.to_string().contains("upgrade floor differs"), "{err:#}");
        assert!(!args.store.join(VERSION).try_exists()?);
        archive(&args, &config(VERSION, &versions))?;
        let out = args.store.join(VERSION);
        assert!(archive(&args, &config(VERSION, &versions)).is_err());
        ensure!(
            Command::new("sha256sum")
                .current_dir(&out)
                .args(["-c", "SHA256SUMS"])
                .status()?
                .success()
        );
        let ready = update::parse_ready_version(&fs::read(out.join("ready.json"))?)
            .context("missing ready version")?;
        assert_eq!(ready.ready_version, VERSION);
        assert!(units::parse_units_output(&fs::read(out.join("units.json"))?).is_ok());
        Ok(())
    }
}
