//! `guard.json`: the update of the guard installed on the gateway.

use std::path::PathBuf;

use picket_release::GUARD_BINARY;

use crate::api::Pending;
use crate::cli;
use crate::testing::{World, mkdir_mode, write_mode};

const NEW: &[u8] = b"the new guard";
const HANDED_OVER: &str = ".picket-unifi-guard update --no-wait";

/// A gateway with an edge of this release, an older guard, and a request to update it.
struct Asked {
    w: World,
    request: Pending,
}

impl Asked {
    fn new() -> Self {
        let w = World::new();
        w.install(crate::VERSION, false).unwrap();
        mkdir_mode(&w.root, "/data/picket-unifi-guard", 0o755);
        write_mode(w.real(crate::guard::INSTALLED), "the old guard", 0o755);
        std::fs::write(w.real(crate::uninstall::GUARD_UNIT), "[Unit]\n").unwrap();
        w.sys.st.borrow_mut().arch = "aarch64".into();
        let manifest =
            picket_release::generate_guard(crate::VERSION, "aarch64", || Ok(std::io::Cursor::new(NEW)))
                .unwrap();
        let comment = format!("picket-unifi-guard-manifest {} aarch64", crate::VERSION);
        let minisig = w.keys.sign(&manifest, &comment);
        let signed = picket_release::GuardManifest::verify(
            &manifest[..],
            minisig.as_bytes(),
            std::slice::from_ref(&w.keys.pub_b64),
            crate::VERSION,
            "aarch64",
        )
        .unwrap();
        let request = Pending {
            version: crate::VERSION.into(),
            blake3: signed.id().to_string(),
            manifest: String::from_utf8(manifest).unwrap(),
            minisig,
            ..Pending::default()
        };
        let asked = Self { w, request };
        std::fs::create_dir_all(asked.download().parent().unwrap()).unwrap();
        std::fs::create_dir_all(asked.path().parent().unwrap()).unwrap();
        std::fs::write(asked.download(), NEW).unwrap();
        asked.w.sys.clear_calls();
        asked
    }

    fn path(&self) -> PathBuf {
        self.w.real("/data/picket/var/releases/guard.json")
    }

    fn download(&self) -> PathBuf {
        let dir = format!("/data/picket/var/ap-guards/bin/{}", self.request.blake3);
        self.w.real(dir).join(GUARD_BINARY)
    }

    /// Runs the service and says whether the guard was handed over. The request is gone in any case, or
    /// the path unit would start the service again and again.
    fn run(&self) -> bool {
        std::fs::write(self.path(), serde_json::to_vec(&self.request).unwrap()).unwrap();
        self.service()
    }

    fn service(&self) -> bool {
        let args: [&str; 0] = [];
        assert_eq!(
            cli::run(&self.w.root, &self.w.sys, None, &args, &mut Vec::new()),
            0
        );
        assert!(std::fs::symlink_metadata(self.path()).is_err());
        assert!(!self.w.exists("/data/picket/bin/.picket-unifi-guard"));
        assert!(self.w.result().is_none(), "that is for the edge's own updates");
        self.w.sys.calls().iter().any(|call| call == HANDED_OVER)
    }
}

#[test]
fn a_signed_guard_of_this_release_is_handed_over() {
    let asked = Asked::new();
    assert!(asked.run());
    // Without a request there is nothing to do.
    asked.w.sys.clear_calls();
    assert!(!asked.service());
}

#[test]
fn an_edge_that_never_asked_for_anything_is_no_fault() {
    let asked = Asked::new();
    std::fs::remove_dir_all(asked.path().parent().unwrap()).unwrap();
    assert!(!asked.service());
}

#[test]
fn a_guard_that_refuses_the_update_ends_the_request() {
    let asked = Asked::new();
    asked.w.sys.fail(HANDED_OVER, 1);
    assert!(asked.run());
}

#[test]
fn nothing_else_is_run() {
    type Change = (&'static str, fn(&mut Asked));
    let changes: [Change; 11] = [
        ("another binary", |a| {
            std::fs::write(a.download(), "the bad guard").unwrap()
        }),
        ("a longer binary", |a| {
            std::fs::write(a.download(), [NEW, b"!"].concat()).unwrap();
        }),
        ("a link", |a| {
            std::fs::rename(a.download(), a.w.real("/data/elsewhere")).unwrap();
            std::os::unix::fs::symlink(a.w.real("/data/elsewhere"), a.download()).unwrap();
        }),
        ("no binary", |a| std::fs::remove_file(a.download()).unwrap()),
        ("another manifest", |a| a.request.manifest.push(' ')),
        ("another key", |a| {
            let comment = format!("picket-unifi-guard-manifest {} aarch64", crate::VERSION);
            a.request.minisig = crate::testing::Keys::new().sign(a.request.manifest.as_bytes(), &comment);
        }),
        ("another release", |a| a.request.version = "9.9.9".into()),
        ("a path as the digest", |a| a.request.blake3 = "../..".into()),
        ("updates are off", |a| {
            let path = a.w.real("/data/picket/etc/edge.json");
            let mut json: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            json["updates_enabled"] = false.into();
            std::fs::write(path, json.to_string()).unwrap();
        }),
        ("the guard was uninstalled", |a| {
            std::fs::remove_file(a.w.real(crate::uninstall::GUARD_UNIT)).unwrap();
        }),
        ("somebody installed a newer guard", |a| {
            a.w.sys.st.borrow_mut().guard_version = "9.9.9".into();
        }),
    ];
    for (what, change) in changes {
        let mut asked = Asked::new();
        change(&mut asked);
        assert!(!asked.run(), "{what}");
    }

    let asked = Asked::new();
    asked.w.sys.st.borrow_mut().guard_version = crate::VERSION.into();
    assert!(!asked.run(), "it is installed already");
}

#[test]
fn a_request_that_cannot_be_read_is_removed() {
    let asked = Asked::new();
    std::fs::write(asked.path(), "{").unwrap();
    assert!(!asked.service());
    std::fs::create_dir(asked.path()).unwrap();
    assert!(!asked.service());
    std::os::unix::fs::symlink(asked.download(), asked.path()).unwrap();
    assert!(!asked.service());
    assert!(asked.download().is_file(), "the link itself is removed");
}
