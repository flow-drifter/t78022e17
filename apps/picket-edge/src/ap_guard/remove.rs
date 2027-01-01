//! `picket-edge remove-ap-guards`: takes `picket-unifi-guard` off every access point this edge put
//! it on, with the guard's own `uninstall`. It needs what the edge stored (the access points it
//! deployed to, their SSH host keys, the UniFi API key), so it runs before that is deleted.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::Path;

use anyhow::{Result, anyhow, bail};
use picket_unifi::api::WDevice;

use super::{
    ApDeployStateFile, ApGuardConfig, CertStore, DIR_NAME, SshAuth, host_key_alias, known_hosts_has_alias,
    read_devices, read_mgmt, run_ssh_command, ssh_auth,
};
use crate::paths::DataLayout;

/// One access point this edge deployed to.
#[derive(Debug)]
pub struct Removal {
    pub mac: String,
    /// Its name in UniFi, or the one it had when the guard was deployed.
    pub name: Option<String>,
    /// Whether the guard is gone (or, in a preview, can be removed); else why not.
    pub result: Result<(), String>,
}

/// What an access point runs. `uninstall` comes first: only once it has succeeded are the guard's
/// files deleted, the config before the rest, so a run cut short there is finished by the next one
/// without the program. A certificate is recorded before a deploy reaches the access point, so
/// a guard there is ours only if it holds that certificate, which comes on stdin without its key.
/// `dir` and `systemd_dir` hold no characters the shell would read.
fn removal_cmd(dir: &str, systemd_dir: &str) -> String {
    format!(
        "set -e; want=$(cat); d={dir}; b=\"$d/picket-unifi-guard\"; c=\"$d/egress.json\"; \
         if [ -L \"$d\" ] || grep -q \" $d[ /]\" /proc/mounts; then \
           echo \"$d is a link or holds a mount; left alone\" >&2; exit 1; \
         fi; \
         if [ -e \"$c\" ] || ls {systemd_dir}/picket-unifi-guard* >/dev/null 2>&1; then \
           have=$(sed -n '/BEGIN CERTIFICATE/,/END CERTIFICATE/p' \"$d/ap-report.pem\" 2>/dev/null) || true; \
           if [ -z \"$want\" ] || [ \"$have\" != \"$want\" ]; then \
             echo \"the picket-unifi-guard there wasn't installed by this edge\" >&2; exit 1; \
           fi; \
           if [ ! -x \"$b\" ]; then echo \"$b is missing, so its uninstall can't run\" >&2; exit 1; fi; \
           if ! out=$(\"$b\" --config \"$c\" uninstall 2>&1); then printf '%s\\n' \"$out\" >&2; exit 1; fi; \
         fi; \
         rm -f \"$c\"; rm -rf \"$d\""
    )
}

#[derive(Debug)]
struct Recorded {
    device_id: Option<String>,
    /// The certificate installed there, as PEM; empty if none is known.
    certificate: String,
    /// Its name when the guard was deployed.
    name: String,
}

/// The access points this edge deployed to, or began to (a certificate is stored before a deploy,
/// its record after it), with their UniFi device IDs. A file that can't be read is an error, never an
/// empty list.
fn recorded(layout: &DataLayout) -> Result<BTreeMap<String, Recorded>> {
    let base = layout.root.join(DIR_NAME);
    let state = ApDeployStateFile::load(&base.join("state.json"))?;
    let mut aps: BTreeMap<String, Recorded> = state
        .by_mac
        .into_iter()
        .map(|(mac, rec)| {
            let r = Recorded {
                device_id: rec.device_id,
                // A former target's certificate is kept here.
                certificate: rec
                    .former
                    .and_then(|f| f.cert)
                    .map_or_else(String::new, |c| c.certificate_pem),
                name: rec.name,
            };
            (mac, r)
        })
        .collect();
    // The certificate is the newer of the two after a re-adoption, and `known_hosts` goes with it.
    let certs = CertStore::load(base.join(super::CERTS_FILE))?;
    for (mac, rec) in certs.by_mac {
        let name = aps.remove(&mac).map_or_else(String::new, |r| r.name);
        let r = Recorded {
            device_id: rec.device_id,
            certificate: rec.certificate_pem,
            name,
        };
        aps.insert(mac, r);
    }
    Ok(aps)
}

/// Drops an access point from the records, so the next run doesn't return to it.
fn forget(layout: &DataLayout, mac: &str) -> Result<()> {
    let base = layout.root.join(DIR_NAME);
    let mut certs = CertStore::load(base.join(super::CERTS_FILE))?;
    let keep: Vec<String> = certs.by_mac.keys().filter(|m| *m != mac).cloned().collect();
    certs.retain_macs(&keep.iter().map(String::as_str).collect())?;
    let state_path = base.join("state.json");
    let mut state = ApDeployStateFile::load(&state_path)?;
    if state.by_mac.remove(mac).is_some() {
        state.save(&state_path)?;
    }
    Ok(())
}

/// Where to reach `mac` over SSH: the address the controller gives it now, with the host key the
/// edge pinned when it deployed.
pub(super) fn locate(
    device: Option<&WDevice>,
    mac: &str,
    device_id: Option<&str>,
    known_hosts: &Path,
) -> Result<(Ipv4Addr, String)> {
    let dev = device.ok_or_else(|| anyhow!("the UniFi controller no longer lists it"))?;
    if dev.id.as_deref() != device_id {
        bail!("it was adopted again since the edge installed the guard");
    }
    if !crate::controller::read::is_online(dev.state) {
        bail!("the UniFi controller says it isn't connected");
    }
    let ip = dev
        .ip
        .as_deref()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow!("the UniFi controller gives no IPv4 address for it"))?;
    let alias = host_key_alias(mac, device_id);
    if !known_hosts_has_alias(known_hosts, &alias)? {
        bail!("the edge has no SSH host key stored for it");
    }
    Ok((ip, alias))
}

/// Removes the guard from every recorded access point, or with `yes` false only says whether each
/// could be reached. One that fails doesn't stop the others.
pub async fn run(layout: &DataLayout, cfg: &ApGuardConfig, yes: bool) -> Result<Vec<Removal>> {
    if yes {
        super::summary::clear(&layout.root);
    }
    let aps = recorded(layout)?;
    if aps.is_empty() {
        return Ok(Vec::new());
    }
    let access = async {
        let client = crate::controller::cleanup::build_cleanup_client(layout, &Default::default())?;
        let site = crate::controller::cleanup::resolve_single_site(&client)
            .await?
            .name;
        let auth = ssh_auth(cfg, read_mgmt(&client, &site)).await?;
        Ok((read_devices(&client, &site).await?, auth))
    };
    let (devices, auth) = match access.await {
        Ok(a) => a,
        // Each is named still: these records are all that says where the guard is.
        Err(e) => return Ok(none_reached(aps, &e)),
    };
    let known_hosts = layout.root.join(DIR_NAME).join("known_hosts");
    Ok(
        remove_each(layout, &devices, aps, yes, async |ip, alias, certificate| {
            uninstall_over_ssh(ip, alias, &auth, &known_hosts, certificate).await
        })
        .await,
    )
}

pub(super) async fn uninstall_over_ssh(
    ip: Ipv4Addr,
    alias: &str,
    auth: &SshAuth,
    known_hosts: &Path,
    certificate: &str,
) -> Result<()> {
    let cmd = removal_cmd("/data/picket-unifi-guard", "/etc/systemd/system");
    run_ssh_command(ip, alias, auth, known_hosts, &cmd, certificate.as_bytes()).await
}

fn none_reached(aps: BTreeMap<String, Recorded>, why: &anyhow::Error) -> Vec<Removal> {
    let result = Err(crate::diag::cap_chain(why));
    aps.into_iter()
        .map(|(mac, rec)| Removal {
            mac,
            name: Some(rec.name).filter(|n| !n.is_empty()),
            result: result.clone(),
        })
        .collect()
}

async fn remove_each(
    layout: &DataLayout,
    devices: &[WDevice],
    aps: BTreeMap<String, Recorded>,
    yes: bool,
    uninstall: impl AsyncFn(Ipv4Addr, &str, &str) -> Result<()>,
) -> Vec<Removal> {
    let known_hosts = layout.root.join(DIR_NAME).join("known_hosts");
    let mut out = Vec::new();
    for (mac, rec) in aps {
        let device = devices.iter().find(|d| d.mac.trim().eq_ignore_ascii_case(&mac));
        let result = match locate(device, &mac, rec.device_id.as_deref(), &known_hosts) {
            Ok((ip, alias)) if yes => match uninstall(ip, &alias, &rec.certificate).await {
                Ok(()) => forget(layout, &mac),
                Err(e) => Err(e),
            },
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        };
        out.push(Removal {
            name: device
                .and_then(|d| d.name.clone())
                .or(Some(rec.name).filter(|n| !n.is_empty())),
            mac,
            result: result.map_err(|e| crate::diag::cap_chain(&e)),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::process::Output;

    use picket_unifi::Trust;
    use picket_unifi::testkit::{KEY, Server, Site};
    use serde_json::json;

    use super::super::CERTS_FILE;
    use super::*;

    const AP1: &str = "02:00:00:00:00:01";
    const AP2: &str = "02:00:00:00:00:02";
    const AP3: &str = "02:00:00:00:00:03";

    /// AP1 and AP2 deployed, AP3 cut short before its record was written.
    fn layout(dir: &Path) -> DataLayout {
        let base = dir.join(DIR_NAME);
        std::fs::create_dir_all(&base).unwrap();
        let cert = |id: &str| json!({ "fingerprint": "f", "certificate_pem": "c", "key_pem": "k", "device_id": id, "report_name": "r" });
        let certs = json!({ AP1: cert("d1"), AP3: cert("d3") });
        std::fs::write(base.join(CERTS_FILE), certs.to_string()).unwrap();
        let state = json!({ "by_mac": { AP1: { "device_id": "d1" }, AP2: { "device_id": "d2" } } });
        std::fs::write(base.join("state.json"), state.to_string()).unwrap();
        let hosts: String = [(AP1, "d1"), (AP2, "d2"), (AP3, "d3")]
            .iter()
            .map(|(mac, id)| format!("{} ssh-ed25519 AAAA\n", host_key_alias(mac, Some(id))))
            .collect();
        std::fs::write(base.join("known_hosts"), hosts).unwrap();
        DataLayout::new(dir.to_path_buf())
    }

    fn device(mac: &str, id: &str, ip: &str) -> serde_json::Value {
        json!({ "_id": id, "mac": mac, "name": format!("ap-{id}"), "state": 1, "ip": ip, "type": "udm" })
    }

    /// Read from a controller as the command reads them.
    async fn devices(devices: Vec<serde_json::Value>) -> Vec<WDevice> {
        let site = Site {
            id: "site1".into(),
            name: "default".into(),
            role: "admin".into(),
            devices,
            ..Site::default()
        };
        let server = Server::start(vec![site], std::time::Duration::ZERO).await;
        let client =
            crate::controller::client::ControllerClient::with_trust(&server.url(), KEY, Trust::Loopback)
                .unwrap();
        read_devices(&client, "default").await.unwrap()
    }

    #[tokio::test]
    async fn every_ap_is_named_when_the_controller_cannot_be_asked() {
        let dir = tempfile::tempdir().unwrap();
        let l = layout(dir.path());
        // Also with automatic deployment turned off: this is how its guards are removed then.
        let cfg = ApGuardConfig {
            enabled: false,
            ..Default::default()
        };
        let summary = dir.path().join(DIR_NAME).join("summary.json");
        std::fs::write(&summary, "{}").unwrap();
        run(&l, &cfg, false).await.unwrap();
        assert!(summary.try_exists().unwrap(), "a preview changes nothing");
        let r = run(&l, &cfg, true).await.unwrap();
        assert!(!summary.try_exists().unwrap());
        assert_eq!(
            r.iter().map(|r| r.mac.as_str()).collect::<Vec<_>>(),
            [AP1, AP2, AP3]
        );
        assert!(r.iter().all(|r| r.result.is_err()), "{r:?}");
        assert_eq!(recorded(&l).unwrap().len(), 3);
    }

    #[tokio::test]
    async fn one_unreachable_ap_is_named_and_kept_while_the_others_are_cleaned() {
        let dir = tempfile::tempdir().unwrap();
        let l = layout(dir.path());
        let devices = devices(vec![
            device(AP1, "d1", "192.0.2.11"),
            device(AP2, "d2", "192.0.2.12"),
            device(AP3, "d3", "192.0.2.13"),
        ])
        .await;
        let calls = RefCell::new(Vec::new());
        let ssh = async |ip: Ipv4Addr, alias: &str, _: &str| {
            calls.borrow_mut().push((ip.to_string(), alias.to_owned()));
            if ip.octets()[3] == 12 {
                bail!("No route to host");
            }
            Ok(())
        };

        // A preview reaches no access point and forgets none.
        let r = remove_each(&l, &devices, recorded(&l).unwrap(), false, ssh).await;
        assert!(r.iter().all(|r| r.result.is_ok()) && r.len() == 3, "{r:?}");
        assert!(calls.borrow().is_empty());

        let r = remove_each(&l, &devices, recorded(&l).unwrap(), true, ssh).await;
        let ok: Vec<bool> = r.iter().map(|r| r.result.is_ok()).collect();
        assert_eq!(ok, [true, false, true], "{r:?}");
        assert_eq!(r[1].name.as_deref(), Some("ap-d2"));
        assert_eq!(
            calls.borrow()[0],
            ("192.0.2.11".to_owned(), host_key_alias(AP1, Some("d1")))
        );
        // Only the one that failed is left for the next run.
        assert_eq!(recorded(&l).unwrap().into_keys().collect::<Vec<_>>(), [AP2]);
    }

    /// Run as root, the command must leave the edge the files it reads at its next start.
    #[test]
    fn forgetting_an_ap_keeps_the_owner_of_the_edges_files() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let l = layout(dir.path());
        for file in [CERTS_FILE, "state.json"] {
            let path = dir.path().join(DIR_NAME).join(file);
            let Some(owner) = crate::fsutil::tests::give_away(&path) else {
                return;
            };
            let before = std::fs::read(&path).unwrap();
            forget(&l, AP1).unwrap();
            assert_ne!(std::fs::read(&path).unwrap(), before, "{file}");
            let m = std::fs::metadata(&path).unwrap();
            assert_eq!((m.uid(), m.gid()), owner, "{file}");
            // The next file is to be written again too.
            layout(dir.path());
        }
    }

    #[tokio::test]
    async fn an_ap_that_unifi_is_provisioning_is_cleaned() {
        let dir = tempfile::tempdir().unwrap();
        let l = layout(dir.path());
        // The uninstall's own changes in UniFi put it in this state for a while.
        let mut provisioning = device(AP1, "d1", "192.0.2.11");
        provisioning["state"] = json!(5);
        let devices = devices(vec![provisioning]).await;
        let mut aps = recorded(&l).unwrap();
        aps.retain(|mac, _| mac == AP1);
        let r = remove_each(&l, &devices, aps, true, async |_, _, _| Ok(())).await;
        assert!(matches!(&r[..], [r] if r.result.is_ok()), "{r:?}");
        assert!(!recorded(&l).unwrap().contains_key(AP1));
    }

    #[tokio::test]
    async fn an_ap_that_is_gone_offline_or_adopted_again_is_never_contacted() {
        let dir = tempfile::tempdir().unwrap();
        let l = layout(dir.path());
        let mut offline = device(AP2, "d2", "192.0.2.12");
        offline["state"] = json!(0);
        let devices = devices(vec![device(AP1, "new", "192.0.2.11"), offline]).await;
        let r = remove_each(&l, &devices, recorded(&l).unwrap(), true, async |_, _, _| {
            panic!("contacted")
        })
        .await;
        let why: Vec<String> = r.into_iter().map(|r| r.result.unwrap_err()).collect();
        assert!(why[0].contains("adopted again"), "{why:?}");
        assert!(why[1].contains("isn't connected"), "{why:?}");
        assert!(why[2].contains("no longer lists"), "{why:?}");
        assert_eq!(recorded(&l).unwrap().len(), 3);
    }

    #[test]
    fn unreadable_records_are_an_error_and_missing_ones_mean_no_access_point() {
        let dir = tempfile::tempdir().unwrap();
        let l = DataLayout::new(dir.path().to_path_buf());
        assert!(recorded(&l).unwrap().is_empty());
        std::fs::create_dir_all(dir.path().join(DIR_NAME)).unwrap();
        std::fs::write(dir.path().join(DIR_NAME).join("state.json"), "{").unwrap();
        recorded(&l).unwrap_err();
    }

    /// Runs the removal under `sh` on a guard whose `uninstall` exits with `status`.
    fn on_ap(root: &Path, status: i32) -> Output {
        let d = root.join("guard");
        let units = root.join("units");
        if d.is_dir() && d.join("picket-unifi-guard").exists() {
            let body = format!(
                "#!/bin/sh\n[ \"$1 $3\" = '--config uninstall' ] && [ -e \"$2\" ] || exit 9\n\
                 echo why it failed\n[ {status} = 0 ] && rm -f {}/picket-unifi-guard*\nexit {status}\n",
                units.display()
            );
            std::fs::write(d.join("picket-unifi-guard"), body).unwrap();
        }
        let certificate = std::fs::File::open(root.join("certificate")).unwrap();
        std::process::Command::new("sh")
            .args(["-c", &removal_cmd(d.to_str().unwrap(), units.to_str().unwrap())])
            .stdin(certificate)
            .output()
            .unwrap()
    }

    fn installed_ap() -> tempfile::TempDir {
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("guard");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::create_dir_all(t.path().join("units")).unwrap();
        for f in ["picket-unifi-guard", "egress.json", "ap-report.pem"] {
            std::fs::write(d.join(f), "").unwrap();
        }
        let ours = super::super::CertRecord::generate(None, "r").unwrap();
        std::fs::write(t.path().join("certificate"), &ours.certificate_pem).unwrap();
        std::fs::write(d.join("ap-report.pem"), ours.certificate_pem + &ours.key_pem).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o755);
        std::fs::set_permissions(d.join("picket-unifi-guard"), mode).unwrap();
        std::fs::write(t.path().join("units/picket-unifi-guard.service"), "").unwrap();
        t
    }

    #[test]
    fn the_guards_files_go_only_after_its_uninstall_succeeded() {
        let t = installed_ap();
        let guard = t.path().join("guard");
        let out = on_ap(t.path(), 1);
        assert!(!out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stderr), "why it failed\n");
        assert!(guard.join("ap-report.pem").exists());

        assert!(on_ap(t.path(), 0).status.success());
        assert!(!guard.exists());
        // Again, with nothing left.
        assert!(on_ap(t.path(), 0).status.success());

        // Cut short while the files were being deleted: the program and config are gone.
        std::fs::create_dir(&guard).unwrap();
        std::fs::write(guard.join("ap-report.pem"), "").unwrap();
        assert!(on_ap(t.path(), 0).status.success());
        assert!(!guard.exists());
    }

    #[test]
    fn a_link_a_foreign_guard_or_one_without_its_program_is_left_alone() {
        let theirs = super::super::CertRecord::generate(None, "r")
            .unwrap()
            .certificate_pem;
        for (recorded, there) in [
            (None, Some(theirs.as_str())),
            (None, None),
            (Some(""), Some("")),
            (Some(""), None),
        ] {
            let t = installed_ap();
            if let Some(recorded) = recorded {
                std::fs::write(t.path().join("certificate"), recorded).unwrap();
            }
            let file = t.path().join("guard/ap-report.pem");
            match there {
                Some(pem) => std::fs::write(&file, pem).unwrap(),
                None => std::fs::remove_file(&file).unwrap(),
            }
            let out = on_ap(t.path(), 0);
            assert!(String::from_utf8_lossy(&out.stderr).contains("wasn't installed by this edge"));
            assert!(t.path().join("guard/egress.json").exists());
        }

        let t = installed_ap();
        std::fs::remove_file(t.path().join("guard/picket-unifi-guard")).unwrap();
        assert!(!on_ap(t.path(), 0).status.success());
        assert!(t.path().join("guard/ap-report.pem").exists());

        let t = installed_ap();
        std::fs::rename(t.path().join("guard"), t.path().join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(t.path().join("elsewhere"), t.path().join("guard")).unwrap();
        assert!(!on_ap(t.path(), 0).status.success());
        assert!(t.path().join("elsewhere/ap-report.pem").exists());
    }
}
