//! An edge's UniFi controller worker and an edge's assignment (#729),
//! against the shared fake controller (`picket_unifi::testkit`). Nothing here reaches a real one.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::Method;
use serde_json::{Value, json};

use picket_api::unifi::{ControllerConfig, ControllerError, ControllerWrite, GroupKind, WriteOp, WriteState};
use picket_edge::controller::client::{ControllerClient, code};
use picket_edge::controller::{read, write};
use picket_edge::service::{self, Running, Tuning};
use picket_unifi::api::{Legacy, WClient};
use picket_unifi::testkit::{KEY, Server as Fixture, Site};

use crate::support::{Dirs, Lines, MockCore, dirs, wait_until, write_edge_json};

const T: Duration = Duration::from_secs(10);

/// The edge's side of the shared fake controller.
trait EdgeView {
    fn config(&self) -> ControllerConfig;
    fn writes_seen(&self) -> Vec<(Method, String)>;
    /// The timeline requests made, by query string.
    fn timeline_reads(&self) -> Vec<String>;
    fn reads_of(&self, suffix: &str) -> usize;
}

impl EdgeView for Fixture {
    fn config(&self) -> ControllerConfig {
        ControllerConfig {
            generation: "gen1".into(),
            url: self.url(),
            api_key: "${secret:unifi_key}".into(),
            api_key_revision: "r1".into(),
            pin_sha256: Some(self.leaf_sha256.iter().map(|b| format!("{b:02x}")).collect()),
            refresh_s: 300,
            ..Default::default()
        }
    }

    fn writes_seen(&self) -> Vec<(Method, String)> {
        self.with(|s| {
            s.requests
                .iter()
                .filter(|(m, path)| *m != Method::GET && !path.ends_with("/system-log/all"))
                .cloned()
                .collect()
        })
    }

    fn timeline_reads(&self) -> Vec<String> {
        self.with(|s| {
            s.queries
                .iter()
                .filter(|(p, _)| p.ends_with("ports/history/timeline"))
                .map(|(_, q)| q.clone())
                .collect()
        })
    }

    fn reads_of(&self, suffix: &str) -> usize {
        self.with(|s| {
            s.requests
                .iter()
                .filter(|(m, p)| *m == Method::GET && p.ends_with(suffix))
                .count()
        })
    }
}

/// A synthetic site in the Network 11.1.61 format with two networks, an active client in two groups with an
/// alias, an offline known client in one, a gateway and a switch.
fn site(id: &str, name: &str, role: &str) -> Site {
    Site {
        id: id.into(),
        name: name.into(),
        role: role.into(),
        networks: vec![
            json!({"_id": format!("{id}n1"), "name": "Default", "purpose": "corporate", "ip_subnet": "192.168.1.1/24", "enabled": true}),
            json!({"_id": format!("{id}n2"), "name": "Kids", "purpose": "corporate", "vlan": "20", "vlan_enabled": true, "ip_subnet": "192.168.20.1/24"}),
        ],
        sta: vec![json!({
            "mac": "AA:BB:CC:00:00:01", "ip": "192.168.20.10", "network_id": format!("{id}n2"),
            "is_wired": false, "ap_mac": "f0:00:00:00:00:02", "essid": "home", "last_seen": 1_800_000_000,
            "name": "Tablet", "hostname": "tablet", "network_members_group_ids": ["g1", "g2"]
        })],
        users: vec![
            json!({"_id": "u1", "mac": "aa:bb:cc:00:00:01", "name": "Tablet", "network_members_group_ids": ["g1", "g2"]}),
            json!({"_id": "u2", "mac": "aa:bb:cc:00:00:02", "name": "Laptop", "last_seen": 1_700_000_000, "network_members_group_ids": ["g1"]}),
        ],
        devices: vec![
            json!({"mac": "f0:00:00:00:00:01", "name": "Gateway", "model": "TEST-GW", "type": "udm", "adopted": true, "state": 1, "ip": "192.168.1.1"}),
            json!({"mac": "f0:00:00:00:00:02", "name": "AP", "model": "U7", "type": "uap", "adopted": true, "state": 1,
                   "uplink": {"uplink_mac": "f0:00:00:00:00:01", "uplink_remote_port": 4}}),
        ],
        groups: vec![
            json!({"id": "g1", "name": "Picket:Default:kids", "type": "CLIENTS", "members": ["aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"]}),
            json!({"id": "g2", "name": "Streaming", "type": "CLIENTS", "members": ["aa:bb:cc:00:00:01"]}),
        ],
        ..Default::default()
    }
}

fn client(cfg: &ControllerConfig) -> ControllerClient {
    ControllerClient::new(cfg, KEY).unwrap()
}

/// A write gate that always allows.
fn open() -> Result<(), ControllerError> {
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Reads

/// The site's lists in one inventory, one request at a time; membership, aliases, offline
/// clients and adoption as the controller reports them.
#[tokio::test]
async fn reads_the_site_one_request_at_a_time() {
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::from_millis(15)).await;
    let cfg = f.config();
    let inv = read::read(&client(&cfg), &cfg, "r1".into()).await;
    assert!(inv.complete, "{:?}", inv.error);
    assert_eq!(f.max_inflight.load(SeqCst), 1, "never two requests at once");
    assert_eq!(f.inflight.load(SeqCst), 0);
    assert_eq!(inv.version.as_deref(), Some(picket_unifi::testkit::VERSION));
    let s = inv.site.as_ref().unwrap();
    assert_eq!(s.id, "s1");
    let caps = &inv.capabilities;
    assert!(caps.groups && !caps.tags && caps.adoption && !caps.port_history && !caps.nat);
    assert_eq!(s.networks[1].vlan, Some(20));
    assert_eq!(s.networks[1].subnets, ["192.168.20.1/24"]);
    let tablet = s.clients.iter().find(|c| c.mac == "aa:bb:cc:00:00:01").unwrap();
    assert!(tablet.active);
    assert_eq!(tablet.name.as_deref(), Some("Tablet"));
    assert_eq!(tablet.groups, ["g1", "g2"], "multiple groups");
    assert_eq!(tablet.uplink.essid.as_deref(), Some("home"));
    let laptop = s.clients.iter().find(|c| c.mac == "aa:bb:cc:00:00:02").unwrap();
    assert!(!laptop.active, "an offline client stays");
    assert_eq!(laptop.groups, ["g1"]);
    assert!(
        s.devices
            .iter()
            .any(|d| d.is_gateway && d.mac == "f0:00:00:00:00:01")
    );
    assert_eq!(f.with(|s| s.unauthorised), 0);
    // A rename keeps the client and its memberships (ids are stable).
    f.with(|st| st.sites[0].users[1]["name"] = "Work laptop".into());
    let inv = read::read(&client(&cfg), &cfg, "r2".into()).await;
    let site = inv.site.unwrap();
    let laptop = site
        .clients
        .iter()
        .find(|c| c.mac == "aa:bb:cc:00:00:02")
        .unwrap();
    assert_eq!(
        (laptop.name.as_deref(), laptop.groups.as_slice()),
        (Some("Work laptop"), &["g1".to_owned()][..])
    );
}

/// The NAT capability is what the controller answers: the site's rule list, never assumed; a
/// failure costs the capability, never the read.
#[tokio::test]
async fn the_nat_capability_is_read_from_the_controller() {
    let mut s1 = site("s1", "default", "admin");
    s1.nat = Some(vec![]);
    let f = Fixture::start(vec![s1], Duration::ZERO).await;
    let cfg = f.config();
    let inv = read::read(&client(&cfg), &cfg, "r1".into()).await;
    assert!(inv.complete && inv.capabilities.nat);
    // No rule list: not the controller's capability.
    f.with(|s| s.sites[0].nat = None);
    let inv = read::read(&client(&cfg), &cfg, "r2".into()).await;
    assert!(inv.complete && !inv.capabilities.nat);
    // A failed NAT read: the read is complete, the capability unproven.
    f.with(|s| {
        s.sites[0].nat = Some(vec![]);
        s.fail.insert("default/nat".into(), 500);
    });
    let inv = read::read(&client(&cfg), &cfg, "r3".into()).await;
    assert!(inv.complete, "{:?}", inv.error);
    assert!(!inv.capabilities.nat);
    // A reply the NAT work would refuse proves nothing, even with an empty list.
    f.with(|s| {
        s.fail.clear();
        s.nat_list_reply = Some(json!({"meta": {"rc": "error", "msg": "api.err.NoPermission"}, "data": []}));
    });
    let inv = read::read(&client(&cfg), &cfg, "r4".into()).await;
    assert!(inv.complete, "{:?}", inv.error);
    assert!(!inv.capabilities.nat);
    f.with(|s| s.nat_list_reply = Some(json!({"meta": {"rc": "ok"}, "data": []})));
    let inv = read::read(&client(&cfg), &cfg, "r5".into()).await;
    assert!(
        inv.complete && inv.capabilities.nat,
        "a valid empty list proves it"
    );
}

/// A list that fails part-way leaves the read incomplete with the reason, and so does a key that
/// can't do what Picket needs.
#[tokio::test]
async fn partial_reads_are_never_complete() {
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let cfg = f.config();
    f.with(|s| s.fail.insert("/default/stat/device".into(), 500));
    let inv = read::read(&client(&cfg), &cfg, "r1".into()).await;
    assert!(!inv.complete);
    assert_eq!(inv.error.as_ref().unwrap().code, "http_500");
    assert!(inv.site.is_none(), "never sent as complete");
    f.with(|s| s.fail.clear());
    let inv = read::read(&client(&cfg), &cfg, "r2".into()).await;
    assert!(inv.complete);
    // A key that can only read.
    f.with(|s| s.sites[0].role = "readonly".into());
    let inv = read::read(&client(&cfg), &cfg, "r3".into()).await;
    assert!(!inv.complete && inv.site.is_none());
    assert_eq!(inv.error.unwrap().code, code::FORBIDDEN);
    // A wrong key: unauthorized.
    let bad = ControllerClient::new(&cfg, "wrong").unwrap();
    let inv = read::read(&bad, &cfg, "r4".into()).await;
    assert_eq!(inv.error.unwrap().code, code::UNAUTHORIZED);
}

/// Only single-site controllers are supported: one that lists more than one site, or none the
/// key can see, is refused with a clear error and no site is read.
#[tokio::test]
async fn a_controller_with_more_than_one_site_is_refused() {
    let f = Fixture::start(
        vec![site("s1", "default", "admin"), site("s2", "branch", "admin")],
        Duration::ZERO,
    )
    .await;
    let cfg = f.config();
    let inv = read::read(&client(&cfg), &cfg, "r1".into()).await;
    assert!(!inv.complete);
    assert!(inv.site.is_none());
    assert_eq!(inv.error.unwrap().code, picket_api::unifi::MULTI_SITE);
    assert_eq!(f.reads_of("/stat/device"), 0, "no site's lists are read");
    let f = Fixture::start(Vec::new(), Duration::ZERO).await;
    let cfg = f.config();
    let inv = read::read(&client(&cfg), &cfg, "r2".into()).await;
    assert_eq!(inv.error.unwrap().code, code::NOT_FOUND);
}

/// Trust is the config's: the pinned leaf or the private CA; otherwise nothing is sent.
#[tokio::test]
async fn controller_tls_is_verified_before_the_key_is_sent() {
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let mut cfg = f.config();
    assert!(
        read::read(&client(&cfg), &cfg, "r1".into()).await.complete,
        "pinned leaf"
    );
    cfg.pin_sha256 = Some("0".repeat(64));
    let before = f.with(|s| s.requests.len());
    let inv = read::read(&client(&cfg), &cfg, "r2".into()).await;
    assert_eq!(inv.error.unwrap().code, code::TLS_UNTRUSTED);
    cfg.pin_sha256 = None;
    let inv = read::read(&client(&cfg), &cfg, "r3".into()).await;
    assert_eq!(
        inv.error.unwrap().code,
        code::TLS_UNTRUSTED,
        "the Mozilla roots don't vouch for it"
    );
    assert_eq!(
        f.with(|s| s.requests.len()),
        before,
        "no request on an untrusted connection"
    );
    cfg.trust_store = Some(f.ca_pem.clone());
    assert!(
        read::read(&client(&cfg), &cfg, "r4".into()).await.complete,
        "private CA"
    );
}

// ---------------------------------------------------------------------------------------------
// Writes

fn w(id: &str, op: WriteOp) -> ControllerWrite {
    ControllerWrite {
        id: id.into(),
        generation: "gen1".into(),
        site: "s1".into(),
        op,
    }
}

fn set_profiles(
    id: &str,
    kind: GroupKind,
    mac: &str,
    profile: Option<&str>,
    allowed: &[&str],
) -> ControllerWrite {
    w(
        id,
        WriteOp::SetProfiles {
            kind,
            mac: mac.into(),
            profile: profile.map(Into::into),
            allowed: allowed.iter().map(|p| (*p).into()).collect(),
        },
    )
}

fn create_group(id: &str, kind: GroupKind, name: &str) -> ControllerWrite {
    w(
        id,
        WriteOp::CreateGroup {
            kind,
            name: name.into(),
        },
    )
}

fn rename_client(id: &str, mac: &str, name: &str) -> ControllerWrite {
    w(
        id,
        WriteOp::RenameClient {
            mac: mac.into(),
            name: name.into(),
        },
    )
}

/// Deltas keep other members and groups; renames and creations are read back.
#[tokio::test]
async fn writes_change_only_what_they_name_and_are_read_back() {
    let mut s = site("s1", "default", "admin");
    s.tags = Some(vec![
        json!({"_id": "t1", "name": "Picket:Default:iot", "member_device_macs": ["f0:00:00:00:00:02"]}),
    ]);
    s.groups[1]["name"] = json!("Picket:Default:home");
    let own = json!({"id": "g3", "name": "Streaming", "type": "CLIENTS", "members": ["aa:bb:cc:00:00:02"]});
    s.groups.push(own.clone());
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let cfg = f.config();
    let c = client(&cfg);
    let done = write::apply(
        &c,
        "default",
        &set_profiles(
            "w1",
            GroupKind::ClientGroup,
            "aa:bb:cc:00:00:02",
            Some("home"),
            &[],
        ),
        &open,
    )
    .await
    .unwrap();
    assert!(done.verified);
    let groups = f.with(|s| s.sites[0].groups.clone());
    assert_eq!(
        groups[0]["members"],
        json!(["aa:bb:cc:00:00:01"]),
        "only that MAC left g1"
    );
    assert_eq!(
        groups[1]["members"],
        json!(["aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"])
    );
    assert_eq!(
        groups[1]["name"], "Picket:Default:home",
        "the rest of the group as it was"
    );
    assert_eq!(groups[2], own, "a group that isn't Picket's");

    let done = write::apply(
        &c,
        "default",
        &rename_client("w2", "aa:bb:cc:00:00:02", "Homework"),
        &open,
    )
    .await
    .unwrap();
    assert!(done.verified);

    let done = write::apply(
        &c,
        "default",
        &set_profiles("w3", GroupKind::DeviceTag, "f0:00:00:00:00:01", Some("iot"), &[]),
        &open,
    )
    .await
    .unwrap();
    assert!(done.verified);
    assert_eq!(
        f.with(|s| s.sites[0].tags.as_ref().unwrap()[0]["member_device_macs"].clone()),
        json!(["f0:00:00:00:00:02", "f0:00:00:00:00:01"])
    );

    let remove = set_profiles("remove", GroupKind::DeviceTag, "f0:00:00:00:00:01", None, &[]);
    assert!(
        write::apply(&c, "default", &remove, &open)
            .await
            .unwrap()
            .verified
    );
    assert_eq!(
        f.with(|s| s.sites[0].tags.as_ref().unwrap()[0]["member_device_macs"].clone()),
        json!(["f0:00:00:00:00:02"])
    );
    let create_tag = create_group("tag", GroupKind::DeviceTag, "Picket:Default:infra");
    let done = write::apply(&c, "default", &create_tag, &open).await.unwrap();
    assert!(done.verified && done.created.is_some());

    let create = create_group("w4", GroupKind::ClientGroup, "Picket:Default:guests");
    let done = write::apply(&c, "default", &create, &open).await.unwrap();
    assert!(done.verified && done.created.is_some());
    // The same name again: it is there already, and nothing is made.
    let before = f.writes_seen().len();
    let again = write::apply(&c, "default", &create, &open).await.unwrap();
    assert_eq!(again, done);
    assert_eq!(f.writes_seen().len(), before);

    // A group that isn't there: nothing is written.
    let e = write::apply(
        &c,
        "default",
        &set_profiles(
            "w5",
            GroupKind::ClientGroup,
            "aa:bb:cc:00:00:02",
            Some("gone"),
            &[],
        ),
        &open,
    )
    .await
    .unwrap_err();
    assert_eq!(e.code, code::NOT_FOUND);
    assert_eq!(f.writes_seen().len(), before);

    // A later read confirms what a write did.
    let inv = read::read(&c, &cfg, "r1".into()).await;
    assert!(create.op.confirmed_by(inv.site.as_ref().unwrap()));

    // A creation the controller answers without the new id is verified by its name.
    f.with(|s| s.anonymous_creates = true);
    let anonymous = create_group("w6", GroupKind::ClientGroup, "Picket:Default:visitors");
    let done = write::apply(&c, "default", &anonymous, &open).await.unwrap();
    assert_eq!(
        done,
        write::Done {
            created: f.with(|s| s.sites[0].groups.last().unwrap()["id"].as_str().map(Into::into)),
            verified: true,
            error: None,
        }
    );

    // A group of another type by that name is not it.
    f.with(|s| {
        s.sites[0]
            .groups
            .push(json!({"id": "n1", "name": "Picket:Default:nets", "type": "NETWORKS"}))
    });
    let nets = create_group("w7", GroupKind::ClientGroup, "Picket:Default:nets");
    let done = write::apply(&c, "default", &nets, &open).await.unwrap();
    assert!(done.verified && done.created.as_deref() != Some("n1"), "{done:?}");
}

/// A UniFi device is found and read back in `stat/device`, and renamed by its id. One without a name
/// is listed with its model's: the reply shows it cleared, and a later read holds nothing against it.
#[tokio::test]
async fn a_unifi_device_is_renamed_and_its_name_cleared() {
    const ID: &str = "3f1b2c4d-0a1b-4c2d-8e3f-5a6b7c8d9e0f";
    let mut s = site("s1", "default", "admin");
    s.devices[1]["_id"] = json!(ID);
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let c = client(&f.config());
    let rename = |mac: &str, name: &str| {
        let (mac, name) = (mac.into(), name.into());
        w("w1", WriteOp::RenameDevice { mac, name })
    };
    let name = || f.with(|s| s.sites[0].devices[1]["name"].clone());
    for (to, shown) in [("Hall AP", "Hall AP"), ("", "U7")] {
        let op = rename("f0:00:00:00:00:02", to);
        let done = write::apply(&c, "default", &op, &open).await.unwrap();
        assert!(done.verified, "{to:?}: {done:?}");
        assert_eq!(name(), shown);
        let inv = read::read(&c, &f.config(), "r1".into()).await;
        assert!(op.op.confirmed_by(inv.site.as_ref().unwrap()), "{to:?}");
    }
    let path = format!("/proxy/network/api/s/default/rest/device/{ID}");
    let sent = f.writes_seen();
    assert_eq!(sent, [(Method::PUT, path.clone()), (Method::PUT, path)]);
    // A reply that was cut: a new name is read back, a cleared one can't be, so it fails.
    f.with(|s| s.silent_device_rename = true);
    let op = rename("f0:00:00:00:00:02", "Hall AP");
    assert!(write::apply(&c, "default", &op, &open).await.unwrap().verified);
    let op = rename("f0:00:00:00:00:02", "");
    let e = write::apply(&c, "default", &op, &open).await.unwrap_err();
    assert_eq!(e.code, code::MISMATCH);
    let sent = f.writes_seen().len();
    // A client's MAC, and a device without an id.
    for (mac, want) in [
        ("aa:bb:cc:00:00:01", code::NOT_FOUND),
        ("f0:00:00:00:00:01", code::INCOMPATIBLE),
    ] {
        let e = write::apply(&c, "default", &rename(mac, "x"), &open)
            .await
            .unwrap_err();
        assert_eq!(e.code, want);
    }
    assert_eq!(f.writes_seen().len(), sent);
}

/// A save from an older page, or two at once: the last one counts whole, and never adds to the other.
#[tokio::test]
async fn the_last_profile_set_is_the_only_one() {
    let mut s = site("s1", "default", "admin");
    for (id, name) in [
        ("g3", "Picket:Default:home"),
        ("g4", "Picket:Allow:home"),
        ("g5", "Picket:Allow:kids"),
    ] {
        s.groups
            .push(json!({"id": id, "name": name, "type": "CLIENTS", "members": []}));
    }
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let c = client(&f.config());
    let mac = "aa:bb:cc:00:00:01";
    let holds = || {
        f.with(|s| {
            let l = s.sites[0].groups.iter();
            let held = l.filter(|g| g["members"].as_array().unwrap().contains(&json!(mac)));
            held.map(|g| g["name"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        })
    };
    let sets: [(Option<&str>, &[&str], &[&str]); 4] = [
        (
            Some("home"),
            &["kids"],
            &["Streaming", "Picket:Default:home", "Picket:Allow:kids"],
        ),
        (
            Some("kids"),
            &["home"],
            &["Picket:Default:kids", "Streaming", "Picket:Allow:home"],
        ),
        (Some("home"), &[], &["Streaming", "Picket:Default:home"]),
        (None, &[], &["Streaming"]),
    ];
    for (profile, allowed, want) in sets {
        let op = set_profiles("w1", GroupKind::ClientGroup, mac, profile, allowed);
        assert!(write::apply(&c, "default", &op, &open).await.unwrap().verified);
        assert_eq!(holds(), want);
        let inv = read::read(&c, &f.config(), "r1".into()).await;
        assert!(op.op.confirmed_by(inv.site.as_ref().unwrap()));
    }
}

/// Two groups, or two tags, of one name become one: the members of both in the one kept, and the
/// other deleted only once the controller shows them there.
#[tokio::test]
async fn duplicates_are_merged_without_losing_a_member() {
    let mac = |n: u8| format!("aa:bb:cc:00:00:{n:02x}");
    let name = "Picket:Default:kids";
    let start = || async {
        let mut s = site("s1", "default", "admin");
        s.groups = vec![
            json!({"id": "g1", "name": name, "type": "CLIENTS", "members": [mac(1)], "extra": 1}),
            json!({"id": "g2", "name": name, "type": "CLIENTS", "members": [mac(1), mac(2)]}),
        ];
        s.tags = Some(vec![
            json!({"_id": "t1", "name": name, "member_device_macs": []}),
            json!({"_id": "t2", "name": name, "member_device_macs": ["f0:00:00:00:00:02"]}),
        ]);
        Fixture::start(vec![s], Duration::ZERO).await
    };
    let merge = |kind, keep: &str, from: &str| {
        w(
            "m",
            WriteOp::MergeGroups {
                kind,
                name: name.into(),
                keep: keep.into(),
                from: from.into(),
            },
        )
    };
    let groups = merge(GroupKind::ClientGroup, "g1", "g2");
    let f = start().await;
    let c = client(&f.config());
    for op in [&groups, &merge(GroupKind::DeviceTag, "t1", "t2")] {
        assert!(write::apply(&c, "default", op, &open).await.unwrap().verified);
        // Asked again: nothing left to do, nothing sent.
        let sent = f.writes_seen().len();
        assert!(write::apply(&c, "default", op, &open).await.unwrap().verified);
        assert_eq!(f.writes_seen().len(), sent);
    }
    let deletes: Vec<String> = f
        .writes_seen()
        .into_iter()
        .filter(|(m, _)| *m == Method::DELETE)
        .map(|(_, p)| p)
        .collect();
    assert_eq!(
        deletes,
        [
            "/proxy/network/v2/api/site/default/network-members-group/g2",
            "/proxy/network/v2/api/device-tags/t2",
        ]
    );
    assert_eq!(
        f.with(|s| (s.sites[0].groups.clone(), s.sites[0].tags.clone().unwrap())),
        (
            vec![
                json!({"id": "g1", "name": name, "type": "CLIENTS", "members": [mac(1), mac(2)], "extra": 1})
            ],
            vec![json!({"_id": "t1", "name": name, "member_device_macs": ["f0:00:00:00:00:02"]})],
        )
    );

    // Stopped between the two requests: both stay, the kept one with every member.
    let f = start().await;
    let c = client(&f.config());
    let left = AtomicUsize::new(1);
    let once = || {
        if left.fetch_sub(1, SeqCst) == 1 {
            Ok(())
        } else {
            Err(ControllerError::new(code::NOT_GRANTED, "revoked"))
        }
    };
    let e = write::apply(&c, "default", &groups, &once).await.unwrap_err();
    assert_eq!(e.code, code::NOT_GRANTED);
    let now = f.with(|s| s.sites[0].groups.clone());
    assert_eq!(now.len(), 2);
    assert_eq!(now[0]["members"], json!([mac(1), mac(2)]));

    // The controller says it added the member and didn't: nothing is deleted.
    let f = start().await;
    let c = client(&f.config());
    f.with(|s| s.ignore_member_changes = true);
    for op in [&groups, &merge(GroupKind::DeviceTag, "t1", "t2")] {
        let e = write::apply(&c, "default", op, &open).await.unwrap_err();
        assert_eq!(e.code, code::MISMATCH);
    }
    assert!(f.writes_seen().iter().all(|(m, _)| m != Method::DELETE));

    // One renamed since it was read is someone's own now: nothing is sent.
    for renamed in [0, 1] {
        let f = start().await;
        let c = client(&f.config());
        f.with(|s| s.sites[0].groups[renamed]["name"] = json!("Kids"));
        let e = write::apply(&c, "default", &groups, &open).await.unwrap_err();
        assert_eq!(e.code, code::MISMATCH);
        assert!(f.writes_seen().is_empty());
    }
}

/// A deleted profile's group or device tag goes by its id, members or not, while it still has its
/// name.
#[tokio::test]
async fn a_group_is_deleted_by_id_while_it_has_its_name() {
    let mut s = site("s1", "default", "admin");
    s.tags = Some(vec![
        json!({"_id": "t1", "name": "Picket:Default:kids", "member_device_macs": ["f0:00:00:00:00:02"]}),
        json!({"_id": "t2", "name": "Switches", "member_device_macs": []}),
    ]);
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let cfg = f.config();
    let c = client(&cfg);
    let delete = |kind, id: &str| {
        w(
            "d",
            WriteOp::DeleteGroup {
                kind,
                id: id.into(),
                name: "Picket:Default:kids".into(),
            },
        )
    };
    // `g2` and `t2` are the administrator's own.
    for (kind, id) in [(GroupKind::ClientGroup, "g2"), (GroupKind::DeviceTag, "t2")] {
        let e = write::apply(&c, "default", &delete(kind, id), &open)
            .await
            .unwrap_err();
        assert_eq!(e.code, code::MISMATCH);
    }
    assert!(f.writes_seen().is_empty());

    let group_op = delete(GroupKind::ClientGroup, "g1");
    assert!(
        write::apply(&c, "default", &group_op, &open)
            .await
            .unwrap()
            .verified
    );
    let tag_op = delete(GroupKind::DeviceTag, "t1");
    assert!(
        write::apply(&c, "default", &tag_op, &open)
            .await
            .unwrap()
            .verified
    );
    assert_eq!(
        f.writes_seen(),
        [
            (
                Method::DELETE,
                "/proxy/network/v2/api/site/default/network-members-group/g1".into(),
            ),
            (Method::DELETE, "/proxy/network/v2/api/device-tags/t1".into()),
        ]
    );
    let inv = read::read(&c, &cfg, "r1".into()).await;
    let inv_site = inv.site.as_ref().unwrap();
    let left_groups: Vec<&str> = inv_site.groups.iter().map(|g| g.id.as_str()).collect();
    assert_eq!(left_groups, ["g2"]);
    let left_tags: Vec<&str> = inv_site.tags.iter().map(|t| t.id.as_str()).collect();
    assert_eq!(left_tags, ["t2"]);
    assert!(group_op.op.confirmed_by(inv_site));
    assert!(tag_op.op.confirmed_by(inv_site));
    // Gone already: done without another write.
    let sent = f.writes_seen().len();
    for op in [&group_op, &tag_op] {
        assert!(write::apply(&c, "default", op, &open).await.unwrap().verified);
    }
    assert_eq!(f.writes_seen().len(), sent);
}

/// What a read can't trust makes it incomplete, never a complete read with less in it: two
/// sides of a membership that disagree, a legacy reply without its data or with fewer entries
/// than it counts, a device whose MAC isn't one, an object listed twice.
#[tokio::test]
async fn untrustworthy_lists_leave_the_read_incomplete() {
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let cfg = f.config();
    let c = client(&cfg);
    let base = f.with(|s| s.sites[0].clone());
    type Change = fn(&mut Site);
    let cases: [(&str, &str, Change); 5] = [
        // The laptop was taken out of g1, but its record still says g1 (read before the change).
        ("stale membership", code::INCONSISTENT, |s| {
            s.groups[0]["members"] = json!(["aa:bb:cc:00:00:01"]);
        }),
        (
            "a record naming a group that doesn't list it",
            code::INCONSISTENT,
            |s| {
                s.users[1]["network_members_group_ids"] = json!(["g1", "g2"]);
            },
        ),
        ("a device without a MAC", code::INCOMPATIBLE, |s| {
            s.devices[1]["mac"] = json!("not-a-mac");
        }),
        ("a network twice", code::INCOMPATIBLE, |s| {
            let n = s.networks[0].clone();
            s.networks.push(n);
        }),
        ("a group member that isn't a MAC", code::INCOMPATIBLE, |s| {
            s.groups[1]["members"] = json!(["aa:bb:cc:00:00:01", "x"]);
        }),
    ];
    for (n, (what, want, change)) in cases.into_iter().enumerate() {
        f.with(|s| {
            s.sites[0] = base.clone();
            change(&mut s.sites[0]);
        });
        let inv = read::read(&c, &cfg, format!("r{n}")).await;
        assert!(!inv.complete, "{what}");
        assert_eq!(inv.error.as_ref().unwrap().code, want, "{what}: {:?}", inv.error);
    }
    f.with(|s| s.sites[0] = base.clone());
    assert!(read::read(&c, &cfg, "ok".into()).await.complete);

    // The legacy envelope: `data` absent, or fewer entries than `meta.count`.
    let none: Legacy<WClient> = serde_json::from_value(json!({"meta": {"rc": "ok"}})).unwrap();
    assert_eq!(none.ok("/x").unwrap_err().code, code::INCOMPATIBLE);
    let cut: Legacy<WClient> = serde_json::from_value(
        json!({"meta": {"rc": "ok", "count": 3}, "data": [{"mac": "aa:bb:cc:00:00:01"}]}),
    )
    .unwrap();
    assert_eq!(cut.ok("/x").unwrap_err().code, code::TRUNCATED);
    let whole: Legacy<WClient> = serde_json::from_value(
        json!({"meta": {"rc": "ok", "count": "1"}, "data": [{"mac": "aa:bb:cc:00:00:01"}]}),
    )
    .unwrap();
    assert_eq!(whole.ok("/x").unwrap().len(), 1);
}

// ---------------------------------------------------------------------------------------------
// The worker and the assignment, end to end with the mock core

fn tuning(d: &Dirs) -> Tuning {
    let mut t = crate::support::fast_tuning(d);
    let default_shipper = Tuning::default().shipper;
    t.shipper.retry_min = default_shipper.retry_min;
    t.shipper.retry_max = default_shipper.retry_max;
    t.neighbours = Some(picket_edge::neighbours::Neighbours::new());
    t.unifi.dnsfilter = vec![];
    t.unifi.dnsmasq = vec![];
    t.controller.tick = Duration::from_millis(50);
    t.controller.coalesce = Duration::from_millis(50);
    t.controller.min_gap = Duration::from_millis(300);
    t.controller.retry = Duration::from_millis(300);
    t
}

async fn start(d: &Dirs, t: Tuning) -> Running {
    service::start(d.options(), t, |_| {}).await.unwrap()
}

fn doc(extra: Value) -> Value {
    let mut v = json!({
        "edge": {"id": "e-01", "name": "test-edge"},
        "listeners": [{"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"}],
        "profiles": {"default": {}},
        "logging": {"spool_after_s": 1, "batch_max": 1000},
    });
    for (k, x) in extra.as_object().unwrap() {
        v[k] = x.clone();
    }
    v
}

/// Starts an edge whose config gives it its own controller `f`, with the key sealed in its
/// envelope, without waiting for a successful read.
async fn designate(core: &MockCore, d: &Dirs, f: &Fixture, t: Tuning) -> (Running, String) {
    write_edge_json(&d.config, Some(core), json!({}));
    core.set_config(&doc(json!({})));
    let r = start(d, t).await;
    assert!(wait_until(T, || core.edge_secrets_key().is_some()).await);
    let env = core.seal_secrets(&core.edge_secrets_key().unwrap(), &[("unifi_key", "r1", KEY)]);
    let controller = serde_json::to_value(f.config()).unwrap();
    let m = core.set_config(&doc(json!({
        "secrets": {"id": env}, "unifi": {"controller": controller},
        "controller_authority": grant("gen1"),
    })));
    core.changed(&m);
    (r, env)
}

/// Core's grant of writes to the controller of `generation` (`requests.controller_authority`).
fn grant(generation: &str) -> Value {
    json!({"generation": generation})
}

async fn integrated(core: &MockCore, d: &Dirs, f: &Fixture, t: Tuning) -> (Running, String) {
    let (r, env) = designate(core, d, f, t).await;
    assert!(
        wait_until(T, || core.with(|s| s.inventories.iter().any(|i| i.complete))).await,
        "a complete read reaches core: {:?} {:?}",
        core.with(|s| s.inventories.last().map(|i| i.error.clone())),
        r.edge.conditions.snapshot()
    );
    (r, env)
}

/// A closed edge (`picket_edge::starts`) leaves UniFi as its last config left it: it asks the
/// controller nothing, where the same edge read it and wrote to it before, and forgets nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_edge_sends_nothing_to_its_controller() {
    let core = MockCore::start().await;
    let d = dirs();
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let (r, _) = integrated(&core, &d, &f, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);
    let id = core.config_id();
    assert!(
        wait_until(T, || edge
            .state
            .get()
            .configs
            .first()
            .is_some_and(|c| c.hash == id)
            && edge.state.get().attempt.is_none())
        .await
    );
    r.shutdown().await;
    crate::starts::crashed(&d, 3);
    let path = d.data.join("state.json");
    let mut state: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    state["unifi_nat_repairs"] = json!({"k4": {
        "generation": "gen1", "detected_at": "2026-01-01T00:00:00Z",
        "uninterrupted_protection": false, "fully_verified": false,
    }});
    std::fs::write(&path, serde_json::to_vec(&state).unwrap()).unwrap();
    core.with(|s| {
        s.config = None;
        s.heartbeats.clear();
    });
    f.with(|s| s.requests.clear());
    let r = start(&d, tuning(&d)).await;
    // Several rounds of the worker, which runs every 50 ms: the heartbeats are 200 ms apart.
    assert!(wait_until(T, || core.with(|s| s.heartbeats.len() >= 5)).await);
    assert_eq!(r.edge.active().config, None);
    f.with(|s| assert_eq!(s.requests, []));
    // An open redirect gap waits for the config that names the controller (#2490).
    assert!(r.edge.state.get().unifi_nat_repairs.contains_key("k4"));
    r.shutdown().await;
}

/// An edge reads its controller at start, sends complete inventories, makes core's writes once
/// each with their read-back, answers a refresh request, and reads again soon after the
/// neighbour table shows a MAC it didn't know (coalesced).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_integrated_edge_reads_writes_and_refreshes() {
    let core = MockCore::start().await;
    let d = dirs();
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let (r, env) = integrated(&core, &d, &f, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);
    assert_eq!(f.with(|s| s.unauthorised), 0);
    let inv = core
        .with(|s| s.inventories.iter().rev().find(|i| i.complete).cloned())
        .unwrap();
    assert_eq!(inv.site.as_ref().unwrap().clients.len(), 2);

    // Writes, and a refresh.
    let writes = json!([
        {"id": "w1", "generation": "gen1", "site": "s1", "op": {"set_profiles": {"kind": "client_group", "mac": "aa:bb:cc:00:00:02"}}},
        {"id": "w2", "generation": "gen1", "site": "s1", "op": {"rename_client": {"mac": "aa:bb:cc:00:00:01", "name": "Kids tablet"}}},
        {"id": "w3", "generation": "gen1", "site": "s9", "op": {"rename_client": {"mac": "aa:bb:cc:00:00:01", "name": "x"}}},
        // Asked under another controller: never made with this one, nor reported.
        {"id": "w4", "generation": "gen0", "site": "s1", "op": {"rename_client": {"mac": "aa:bb:cc:00:00:01", "name": "old"}}},
        // The controller has no device tags: failed with nothing sent.
        {"id": "w5", "generation": "gen1", "site": "s1", "op": {"set_profiles": {"kind": "device_tag", "mac": "f0:00:00:00:00:01", "profile": "iot"}}}
    ]);
    let controller = serde_json::to_value(f.config()).unwrap();
    let m = core.set_config(&doc(json!({
        "secrets": {"id": env}, "unifi": {"controller": controller.clone()},
        "controller_writes": writes, "controller_refresh": "0123456789abcdef",
        "controller_authority": grant("gen1"),
    })));
    core.changed(&m);
    let state_of = |id: &str| {
        edge.state
            .get()
            .applied
            .controller_writes
            .get(id)
            .map(|r| r.state)
    };
    assert!(
        wait_until(T, || state_of("w1") == Some(WriteState::Verified)
            && state_of("w2") == Some(WriteState::Verified)
            && state_of("w3") == Some(WriteState::Failed)
            && state_of("w5") == Some(WriteState::Failed))
        .await,
        "{:?}",
        edge.state.get().applied.controller_writes
    );
    assert_eq!(state_of("w4"), None, "another generation's write waits");
    assert_eq!(
        edge.state.get().applied.controller_writes["w5"]
            .error
            .as_ref()
            .unwrap()
            .code,
        code::UNSUPPORTED
    );
    assert!(
        wait_until(T, || edge.state.get().applied.controller_refresh.as_deref()
            == Some("0123456789abcdef"))
        .await
    );
    let puts = f.writes_seen().len();
    assert_eq!(puts, 2, "one put per write: {:?}", f.writes_seen());
    assert!(
        wait_until(T, || core.with(|s| s.heartbeats.last().is_some_and(|h| h
            .applied
            .controller_writes
            .len()
            == 4)))
        .await,
        "reported to core"
    );
    // Each once: later rounds don't write again.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(f.writes_seen().len(), puts);
    // A manifest without them drops their results.
    let m = core.set_config(&doc(
        json!({"secrets": {"id": env}, "unifi": {"controller": controller}}),
    ));
    core.changed(&m);
    assert!(wait_until(T, || edge.state.get().applied.controller_writes.is_empty()).await);

    // A MAC the last read didn't know: one coalesced read soon, then one retry, no more.
    tokio::time::sleep(Duration::from_millis(400)).await;
    let reads = f.reads_of("/stat/sta");
    let mac = picket_edge::neighbours::parse_mac("aa:bb:cc:00:00:99").unwrap();
    edge.neighbours.apply(&[
        picket_edge::neighbours::Change::Upsert {
            ip: "192.168.1.50".parse().unwrap(),
            mac,
        },
        picket_edge::neighbours::Change::Upsert {
            ip: "192.168.1.51".parse().unwrap(),
            mac,
        },
    ]);
    assert!(
        wait_until(T, || f.reads_of("/stat/sta") >= reads + 2).await,
        "a read and one retry"
    );
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        f.reads_of("/stat/sta"),
        reads + 2,
        "the gains coalesce, and the retry happens once"
    );

    // A known client at an address the last read didn't give it (it moved, or took another's
    // address): a read soon. IPv6 addresses are read at most once a minute.
    let reads = f.reads_of("/stat/sta");
    let tablet = picket_edge::neighbours::parse_mac("aa:bb:cc:00:00:01").unwrap();
    edge.neighbours.apply(&[picket_edge::neighbours::Change::Upsert {
        ip: "fd00::1234".parse().unwrap(),
        mac: tablet,
    }]);
    assert!(
        wait_until(T, || f.reads_of("/stat/sta") > reads).await,
        "a new IPv6 address"
    );
    tokio::time::sleep(Duration::from_millis(400)).await;
    let reads = f.reads_of("/stat/sta");
    edge.neighbours.apply(&[picket_edge::neighbours::Change::Upsert {
        ip: "fd00::1235".parse().unwrap(),
        mac: tablet,
    }]);
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(f.reads_of("/stat/sta"), reads, "the next IPv6 address waits");
    edge.neighbours.apply(&[picket_edge::neighbours::Change::Upsert {
        ip: "192.168.1.77".parse().unwrap(),
        mac: tablet,
    }]);
    assert!(
        wait_until(T, || f.reads_of("/stat/sta") > reads).await,
        "a move is read soon"
    );
    r.shutdown().await;
}

/// A read-only key is refused: nothing is sent to the controller, and the edge says why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_only_key_never_writes_and_is_reported() {
    let core = MockCore::start().await;
    let d = dirs();
    let f = Fixture::start(vec![site("s1", "default", "readonly")], Duration::ZERO).await;
    let (r, env) = designate(&core, &d, &f, tuning(&d)).await;
    let controller = serde_json::to_value(f.config()).unwrap();
    let m = core.set_config(&doc(json!({
        "secrets": {"id": env}, "unifi": {"controller": controller},
        "controller_authority": grant("gen1"),
        "controller_writes": [
            {"id": "w1", "generation": "gen1", "site": "s1", "op": {"set_profiles": {"kind": "client_group", "mac": "aa:bb:cc:00:00:02"}}},
            {"id": "w2", "generation": "gen1", "site": "s1", "op": {"create_group": {"kind": "client_group", "name": "Picket:Default:x"}}}
        ]
    })));
    core.changed(&m);
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || edge
            .conditions
            .is_set("unifi_controller", Some(code::FORBIDDEN)))
        .await
    );
    assert!(edge.state.get().applied.controller_writes.is_empty());
    assert!(f.writes_seen().is_empty(), "{:?}", f.writes_seen());
    r.shutdown().await;
}

/// Core rejects an inventory for a different generation, including a failed read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_timeout_reports_the_generation_that_started_the_read() {
    let core = MockCore::start().await;
    let d = dirs();
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::from_secs(3)).await;
    let mut t = tuning(&d);
    t.controller.read_deadline = Duration::from_millis(1800);
    let (r, env) = designate(&core, &d, &f, t).await;
    assert!(
        wait_until(T, || f.inflight.load(std::sync::atomic::Ordering::SeqCst) > 0).await,
        "gen1 read must be in flight"
    );
    // Switch the active controller generation while the gen1 read is still in flight.
    let mut gen2 = f.config();
    gen2.generation = "gen2".into();
    let m = core.set_config(&doc(json!({
        "secrets": {"id": env},
        "unifi": {"controller": serde_json::to_value(gen2).unwrap()},
        "controller_authority": grant("gen2"),
    })));
    core.changed(&m);
    assert!(
        wait_until(T, || r
            .edge
            .active()
            .config
            .as_ref()
            .and_then(|c| c.policy.unifi.controller.as_ref())
            .is_some_and(|c| c.generation == "gen2"))
        .await,
        "active config must switch to gen2 before gen1 times out"
    );
    assert!(
        core.with(|s| s.inventories.is_empty()),
        "gen1 read must still be in flight when gen2 activates"
    );
    assert!(
        wait_until(T, || core.with(|s| s.inventories.iter().any(|i| !i.complete
            && i.generation == "gen1"
            && i.started_at < i.observed_at
            && i.error.as_ref().is_some_and(|e| e.code == code::TIMEOUT))))
        .await
    );
    r.shutdown().await;
}

/// A controller that fails holds `unifi_controller` (keyed by the error) and still tells core
/// with an incomplete read; the next complete read clears it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_reads_hold_a_condition_and_are_retried() {
    let core = MockCore::start().await;
    let d = dirs();
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let (r, _) = integrated(&core, &d, &f, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);
    f.with(|s| s.fail.insert("/stat/sta".into(), 503));
    edge.controller.hint();
    let held = |k: &str| edge.conditions.is_set("unifi_controller", Some(k));
    assert!(
        wait_until(T, || held("http_503")).await,
        "{:?}",
        edge.conditions.snapshot()
    );
    assert!(
        wait_until(T, || core
            .with(|s| s.inventories.last().is_some_and(|i| !i.complete)))
        .await
    );
    f.with(|s| s.fail.clear());
    assert!(wait_until(T, || !held("http_503")).await, "a retry clears it");
    // The controller condition clears before the recovered inventory reaches Core.
    assert!(
        wait_until(T, || core
            .with(|s| s.inventories.last().is_some_and(|i| i.complete)))
        .await
    );
    r.shutdown().await;
}

/// Reads core refuses renew nothing, so the edge says so until core takes one again. A core that is
/// away or busy is no reason for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reads_core_refuses_hold_a_condition() {
    let core = MockCore::start().await;
    let d = dirs();
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let (r, _) = integrated(&core, &d, &f, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);
    let held = || edge.conditions.is_set("unifi_controller", Some("core_refused"));
    for status in [413, 422] {
        core.with(|s| s.refuse_inventory = Some(status));
        edge.controller.hint();
        assert!(wait_until(T, held).await, "{:?}", edge.conditions.snapshot());
        // Neither the next read nor one core doesn't answer ends it.
        core.with(|s| s.refuse_inventory = Some(503));
        let before = f.reads_of("/stat/sta");
        assert!(wait_until(T, || f.reads_of("/stat/sta") > before + 2).await);
        assert!(held());
        core.with(|s| s.refuse_inventory = None);
        assert!(wait_until(T, || !held()).await, "a read core takes ends it");
    }
    r.shutdown().await;
}

/// An edge fetches the leased assignment, verifies, stores and reports it; a
/// restart applies the stored one under the same lease; an expired lease grants nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_assignment_is_verified_stored_and_leased() {
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    core.set_config(&doc(json!({})));
    let r = start(&d, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);
    let a = picket_api::unifi::Assignment {
        site: "s1".into(),
        generation: "g1".into(),
        ..Default::default()
    };
    let bytes = serde_json::to_vec(&a).unwrap();
    let id = picket_api::ids::object_id(&bytes);
    let fp = edge.identity.fp_path();
    core.with(|s| {
        s.objects
            .insert(format!("assignments/{fp}/{id}.json"), bytes.clone())
    });
    let now = jiff::Timestamp::now().as_second();
    let lease = json!({"id": id, "observed_at": now - 10, "expires_at": now + 3600});
    let m = core.set_config(&doc(
        json!({"unifi": {"controller": {"generation": "g1"}}, "assignment": lease}),
    ));
    core.changed(&m);
    assert!(
        wait_until(T, || core.with(|s| s.heartbeats.last().is_some_and(|h| h
            .have
            .assignment
            .as_ref()
            .is_some_and(|l| l.id == id && l.expires_at == now + 3600))))
        .await,
        "reported in use"
    );
    assert_eq!(
        edge.state.get().unifi_assignment.as_ref().unwrap().expires_at,
        now + 3600
    );
    assert!(d.data.join(format!("assignments/{id}.json")).exists());
    assert!(!edge.conditions.is_set("unifi_assignment", Some("missing")));

    // An assignment that isn't the one named is refused, and the old one goes on.
    let other = picket_api::unifi::Assignment {
        site: "s1".into(),
        generation: "g1".into(),
        adoption_known: true,
        ..Default::default()
    };
    let other_id = picket_api::ids::object_id(&serde_json::to_vec(&other).unwrap());
    core.with(|s| {
        s.objects
            .insert(format!("assignments/{fp}/{other_id}.json"), b"{}".to_vec())
    });
    let m = core.set_config(&doc(json!({"unifi": {"controller": {"generation": "g1"}},
        "assignment": {"id": other_id, "observed_at": now - 5, "expires_at": now + 3600}})));
    core.changed(&m);
    let refused = |a: &picket_api::session::ActivationStatus| {
        let failure = a.failure.as_ref();
        failure.is_some_and(|f| f.component == "assignment" && f.head.as_deref() == Some(other_id.as_str()))
    };
    assert!(
        wait_until(T, || edge
            .convergence
            .load()
            .activation
            .as_ref()
            .is_some_and(refused))
        .await
    );
    assert!(picket_edge::assignment::have(&edge).is_some_and(|l| l.id == id));
    assert!(!edge.conditions.is_set("unifi_assignment", None));

    // Back to the first, then a lease that has ended.
    let m = core.set_config(&doc(json!({"unifi": {"controller": {"generation": "g1"}},
        "assignment": {"id": id, "observed_at": now - 9, "expires_at": now - 1}})));
    core.changed(&m);
    assert!(wait_until(T, || edge.conditions.is_set("unifi_assignment", Some("expired"))).await);
    assert!(picket_edge::assignment::have(&edge).is_none());
    r.shutdown().await;

    // A restart without core: the stored assignment under its stored (ended) lease, never renewed.
    drop(core);
    let r = start(&d, tuning(&d)).await;
    let held = r
        .edge
        .assignment
        .held()
        .expect("stored assignment applies at start");
    assert_eq!(held.lease.expires_at, now - 1);
    assert!(picket_edge::assignment::have(&r.edge).is_none());
    r.shutdown().await;
}

/// After each complete read an edge sends the site's moves and the controller's
/// history to core, one batch per site, in the same serialised pass. A batch core didn't
/// acknowledge moves nothing: the next read sends every MAC again and reads the history from the
/// same start. Once acknowledged, the next history read resumes at that end, a little earlier,
/// and only moves are sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn topology_follows_each_complete_read_and_resumes() {
    use picket_api::unifi::{TOPOLOGY_BACKFILL_MS, TOPOLOGY_OVERLAP_MS, TopologySource};
    let core = MockCore::start().await;
    let d = dirs();
    let now = jiff::Timestamp::now().as_millisecond();
    let mut s = site("s1", "default", "admin");
    s.events = Some(vec![
        json!({"id":"e2","event":"CLIENT_CONNECTED_WIRELESS","timestamp":now-60_000,
            "parameters":{"CLIENT":{"id":"aa:bb:cc:00:00:01"},"DEVICE":{"id":"f0:00:00:00:00:02"},"WLAN":{"name":"home"}}}),
        json!({"id":"e0","event":"DEVICE_ONLINE","timestamp":now-7_200_000}),
    ]);
    s.timeline = Some(vec![
        json!({"timestamp": now - 3_600_000, "client_mac": "aa:bb:cc:00:00:02",
        "device_mac": "f0:00:00:00:00:01", "port_idx": 5, "event": "connected", "_id": "t1"}),
    ]);
    core.with(|st| st.topology_fail = 1);
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let (r, _env) = integrated(&core, &d, &f, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || core.with(|st| st.topology_fail == 0)).await,
        "the first batch was refused"
    );
    assert!(edge.state.get().unifi_topology_cursor.is_none());
    assert!(
        core.with(|st| st
            .inventories
            .iter()
            .any(|i| i.complete && i.capabilities.port_history)),
        "the port timeline is readable"
    );

    edge.controller.hint();
    assert!(wait_until(T, || core.with(|st| !st.topologies.is_empty())).await);
    let first = core.with(|st| st.topologies[0].clone());
    assert_eq!(first.site, "s1");
    assert!(first.check().is_ok());
    let snapshot = first
        .events
        .iter()
        .filter(|e| e.source == TopologySource::Snapshot)
        .count();
    assert_eq!(
        snapshot, 3,
        "the active client and both devices, again: {first:?}"
    );
    assert_eq!(
        first.snapshot_macs.as_ref().map(Vec::len),
        Some(3),
        "without a base the batch names every MAC the read showed"
    );
    let mut history: Vec<&str> = first
        .events
        .iter()
        .filter(|e| e.source == TopologySource::History)
        .map(|e| e.key.as_str())
        .collect();
    history.sort_unstable();
    assert_eq!(
        history,
        ["h:e2", "p:t1"],
        "roams, and wired moves from the port timeline rather than the event list"
    );
    let from = first.history_from_ms.unwrap();
    assert!(
        from <= now - TOPOLOGY_BACKFILL_MS + 60_000,
        "the first read backfills the window"
    );
    let to = first.history_to_ms.unwrap();
    assert!(
        wait_until(T, || picket_edge::state::TopologyCursor::get(
            edge.state.get().unifi_topology_cursor.as_ref(),
            &first.generation,
            "s1"
        ) == Some(picket_edge::state::HistoryCursor {
            through_ms: to,
            caught_up: true,
            resume_ms: None,
        }))
        .await,
        "the acknowledged end is kept"
    );

    edge.controller.hint();
    assert!(wait_until(T, || core.with(|st| st.topologies.len() >= 2)).await);
    let second = core.with(|st| st.topologies[1].clone());
    assert_eq!(second.history_from_ms, Some(to - TOPOLOGY_OVERLAP_MS));
    assert!(
        second.events.iter().all(|e| e.source == TopologySource::History),
        "nothing moved: {:?}",
        second.events
    );
    assert_eq!(second.snapshot_macs, None, "a diff carries its own departures");
    assert_eq!(
        f.max_inflight.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "one request at a time"
    );
    r.shutdown().await;
}

// ---------------------------------------------------------------------------------------------
// The wired port timeline and hints from other edges

fn port_entry(at: i64, mac: &str, port: u16, id: &str) -> Value {
    json!({"timestamp": at, "client_mac": mac, "device_mac": "f0:00:00:00:00:01", "port_idx": port,
           "event": "connected", "_id": id})
}

/// The timeline is read oldest first in windows that halve while a reply may be cut short, down
/// to a minute (past which it is a `truncated` gap), within a request bound; a missing endpoint
/// or a reply in an unknown format is a gap and claims nothing.
#[tokio::test]
async fn the_port_timeline_is_read_in_bounded_windows() {
    use picket_edge::controller::ports::{self, MAX_REQUESTS, SPLIT_AT, Status};
    let now = jiff::Timestamp::now().as_millisecond();
    let since = now - 4 * 60_000;
    let mut s = site("s1", "default", "admin");
    // A full reply's worth of moves 30 s into the interval, and one more later.
    let mut t: Vec<Value> = (0..SPLIT_AT)
        .map(|i| {
            port_entry(
                since + 30_000,
                "aa:bb:cc:00:00:05",
                1 + (i % 40) as u16,
                &format!("b{i}"),
            )
        })
        .collect();
    t.push(port_entry(since + 200_000, "aa:bb:cc:00:00:06", 3, "late"));
    s.timeline = Some(t);
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let c = client(&f.config());
    let devices = std::collections::BTreeMap::new();
    let deadline = || tokio::time::Instant::now() + T;
    let p = ports::read_ports(&c, "default", since, now, &devices, deadline()).await;
    assert_eq!(p.status, Status::Readable);
    assert_eq!(p.reached, now);
    assert_eq!(
        p.events.len(),
        SPLIT_AT + 1,
        "the minute held full is kept, as a gap"
    );
    assert_eq!(p.gaps.len(), 1);
    assert_eq!(
        (p.gaps[0].from_ms, p.gaps[0].to_ms, p.gaps[0].reason.as_str()),
        (since, since + 60_000, "truncated")
    );
    let reads = f.timeline_reads();
    assert_eq!(
        reads.first().map(String::as_str),
        Some(format!("start={since}&end={now}").as_str()),
        "one request for the whole interval first"
    );
    assert_eq!(
        reads.len(),
        5,
        "4 min → 2 → 1 min, and the other halves: {reads:?}"
    );

    // A burst dense enough to exhaust the request budget before reaching the end.
    let start = since - 3_600_000;
    let mut s = site("s1", "default", "admin");
    s.timeline = Some(
        (0..SPLIT_AT * 8)
            .map(|i| port_entry(start + i as i64 * 250, "aa:bb:cc:00:00:05", 1, &format!("x{i}")))
            .collect(),
    );
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let c = client(&f.config());
    let p = ports::read_ports(&c, "default", start, now, &devices, deadline()).await;
    let reads = f.timeline_reads();
    assert_eq!(reads.len(), MAX_REQUESTS);
    assert_eq!(p.status, Status::Readable);
    // At four events per second a four-minute page splits, but two minutes
    // fit. Request 16 finishes the seventh two-minute window.
    let completed = start + 7 * 120_000;
    assert_eq!(
        reads.last().unwrap(),
        &format!("start={}&end={completed}", completed - 120_000)
    );
    assert_eq!(p.reached, completed);
    assert!(p.reached < now);
    assert!(p.events.iter().all(|e| e.at_ms <= p.reached));

    // No timeline, and one in a format this release can't read.
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let c = client(&f.config());
    let p = ports::read_ports(&c, "default", since, now, &devices, deadline()).await;
    assert_eq!(p.status, Status::Unavailable("ports_unsupported"));
    assert_eq!((p.gaps[0].from_ms, p.gaps[0].to_ms), (since, now));
    assert!(p.events.is_empty());
    let mut s = site("s1", "default", "admin");
    s.timeline = Some(vec![
        port_entry(since + 1, "aa:bb:cc:00:00:05", 1, "ok"),
        json!({"timestamp": since + 2, "port": {"idx": 2}, "clients": ["aa:bb:cc:00:00:05"]}),
    ]);
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let c = client(&f.config());
    let p = ports::read_ports(&c, "default", since, now, &devices, deadline()).await;
    assert_eq!(p.status, Status::Readable);
    assert_eq!(p.gaps[0].reason, "ports_unrecognised");
    assert_eq!((p.gaps[0].from_ms, p.gaps[0].to_ms), (since, now));
    assert_eq!(p.events.len(), 1);
    assert_eq!(p.events[0].at_ms, since + 1);
}

/// A reply in an unknown format after windows read in full: their moves stand, and only the rest
/// is a gap.
#[tokio::test]
async fn an_unknown_timeline_reply_keeps_the_windows_read_before_it() {
    use picket_edge::controller::ports::{self, Status};
    let now = jiff::Timestamp::now().as_millisecond();
    let since = now - 4 * 60_000;
    let early = port_entry(since + 30_000, "aa:bb:cc:00:00:05", 1, "early");
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    f.with(|s| {
        s.timeline_replies = [
            // Cut short: read again in halves.
            Some(json!({"meta": {"rc": "ok", "count": 2}, "data": [early]})),
            Some(json!([early])),
            Some(json!({"unknown": true})),
        ]
        .into();
    });
    let c = client(&f.config());
    let devices = std::collections::BTreeMap::new();
    let end = tokio::time::Instant::now() + T;
    let p = ports::read_ports(&c, "default", since, now, &devices, end).await;
    assert_eq!(p.status, Status::Unavailable("ports_unrecognised"));
    assert_eq!(p.reached, now);
    assert_eq!(p.events.len(), 1);
    let gaps: Vec<_> = p
        .gaps
        .iter()
        .map(|g| (g.from_ms, g.to_ms, g.reason.as_str()))
        .collect();
    assert_eq!(gaps, [(since + 2 * 60_000, now, "ports_unrecognised")]);
}

/// Even a short page can be incomplete. If the second half stalls, the next
/// inventory must resume at the first half's acknowledged end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_short_timeline_page_resumes_after_the_last_complete_window() {
    use picket_api::unifi::TOPOLOGY_BACKFILL_MS;
    use picket_edge::state::{HistoryCursor, TopologyCursor};

    let core = MockCore::start().await;
    let d = dirs();
    let now = jiff::Timestamp::now().as_millisecond();
    let mut s = site("s1", "default", "admin");
    s.events = Some(vec![]);
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let movement = |at, port| {
        json!({"timestamp":at,"type":"CLIENT_CONNECTED",
        "mac":"02:00:00:00:00:08","source_mac":"02:00:00:00:00:02","port_idx":port})
    };
    let early = movement(now - TOPOLOGY_BACKFILL_MS * 3 / 4, 2);
    let late = movement(now - TOPOLOGY_BACKFILL_MS / 4, 6);
    f.with(|state| {
        state.timeline_replies = [
            Some(json!({"meta":{"rc":"ok","count":2},"data":[late]})),
            Some(json!([early])),
            None,
            Some(json!([late])),
        ]
        .into();
    });
    let mut t = tuning(&d);
    t.controller.read_deadline = Duration::from_secs(2);
    let (r, _) = integrated(&core, &d, &f, t).await;
    assert!(wait_until(T, || core.with(|st| !st.topologies.is_empty())).await);
    let first = core.with(|st| st.topologies[0].clone());
    let start = first.history_from_ms.expect("the completed half was sent");
    let midpoint = start + TOPOLOGY_BACKFILL_MS / 2;
    assert_eq!(first.history_to_ms, Some(midpoint));
    let ports = |t: &picket_api::unifi::Topology| {
        t.events
            .iter()
            .filter(|e| e.mac == "02:00:00:00:00:08")
            .map(|e| e.uplink.port)
            .collect::<Vec<_>>()
    };
    assert_eq!(ports(&first), [Some(2)]);
    assert!(
        wait_until(T, || TopologyCursor::get(
            r.edge.state.get().unifi_topology_cursor.as_ref(),
            &first.generation,
            "s1"
        ) == Some(HistoryCursor {
            through_ms: midpoint,
            caught_up: false,
            resume_ms: None,
        }))
        .await
    );

    r.edge.controller.hint();
    assert!(wait_until(T, || core.with(|st| st.topologies.len() >= 2)).await);
    let second = core.with(|st| st.topologies[1].clone());
    assert_eq!(second.history_from_ms, Some(midpoint));
    assert_eq!(ports(&second), [Some(6)]);
    assert!(f.timeline_reads()[3].starts_with(&format!("start={midpoint}&")));
    r.shutdown().await;
}

/// A move Core never received cannot stand in for an observed port on retry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_port_move_cannot_hide_the_next_snapshot() {
    use picket_api::unifi::TopologySource;
    let core = MockCore::start().await;
    let d = dirs();
    let mut s = site("s1", "default", "admin");
    let mac = "02:00:00:00:00:07";
    s.sta.push(json!({
        "mac": mac, "network_id": "s1n1", "is_wired": true,
        "sw_mac": s.devices[0]["mac"], "sw_port": 3
    }));
    s.events = Some(vec![]);
    let at = jiff::Timestamp::now().as_millisecond() - 60_000;
    s.timeline = Some(vec![port_entry(at, mac, 8, "move")]);
    core.with(|st| st.topology_fail = 1);
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let (r, _) = integrated(&core, &d, &f, tuning(&d)).await;
    assert!(wait_until(T, || core.with(|st| st.topology_fail == 0)).await);
    assert!(core.with(|st| st.topologies.is_empty()));
    // The timeline is unavailable when the edge retries, but inventory is complete.
    f.with(|s| s.sites[0].timeline = None);
    r.edge.controller.hint();
    assert!(wait_until(T, || core.with(|st| !st.topologies.is_empty())).await);
    let b = core.with(|st| st.topologies[0].clone());
    assert_eq!(b.check(), Ok(()));
    assert!(b.snapshot_macs.as_ref().unwrap().iter().any(|m| m == mac));
    let sent = b
        .events
        .iter()
        .find(|e| e.mac == mac)
        .expect("resend the observed client");
    assert_eq!(sent.source, TopologySource::Snapshot);
    assert_eq!(sent.uplink.port, Some(3));
    r.shutdown().await;
}

/// A cable move the timeline shows wins over a read that still shows the old port: the batch
/// carries the port event, not the stale snapshot place, and claims the history it read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn port_events_win_over_a_stale_read() {
    use picket_api::unifi::TopologySource;
    let core = MockCore::start().await;
    let d = dirs();
    let now = jiff::Timestamp::now().as_millisecond();
    let mut s = site("s1", "default", "admin");
    s.sta.push(json!({
        "mac": "aa:bb:cc:00:00:07", "ip": "192.168.1.70", "network_id": "s1n1", "is_wired": true,
        "sw_mac": "f0:00:00:00:00:01", "sw_port": 3, "last_seen": 1_800_000_000, "hostname": "desk"
    }));
    s.events = Some(vec![
        json!({"id":"e1","event":"CLIENT_CONNECTED_WIRED","timestamp":now-120_000}),
    ]);
    s.timeline = Some(vec![port_entry(now - 60_000, "aa:bb:cc:00:00:07", 8, "mv")]);
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let (r, _env) = integrated(&core, &d, &f, tuning(&d)).await;
    assert!(wait_until(T, || core.with(|st| !st.topologies.is_empty())).await);
    let b = core.with(|st| st.topologies[0].clone());
    assert!(b.check().is_ok());
    let desk: Vec<_> = b.events.iter().filter(|e| e.mac == "aa:bb:cc:00:00:07").collect();
    assert_eq!(desk.len(), 1, "{desk:?}");
    assert_eq!(desk[0].key, "p:mv");
    assert_eq!(desk[0].source, TopologySource::History);
    assert_eq!(desk[0].uplink.port, Some(8));
    assert!(b.history_from_ms.is_some() && b.history_to_ms.is_some());
    assert!(
        b.events.iter().any(|e| e.source == TopologySource::Snapshot),
        "other places still go"
    );
    r.shutdown().await;
}

/// A member list the write didn't read whole is never put back, and a group listed twice is
/// refused: either would drop members the write never named. Nothing is sent.
#[tokio::test]
async fn memberships_change_only_from_whole_reads() {
    let mut s = site("s1", "default", "admin");
    s.tags = Some(vec![json!({"_id": "t1", "name": "Picket:Default:iot"})]);
    s.groups[1]["name"] = json!("Picket:Default:home");
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let c = client(&f.config());
    let groups = |mac: &str| set_profiles("w1", GroupKind::ClientGroup, mac, Some("home"), &[]);
    type Change = fn(&mut Site);
    let cases: [(&str, &str, Change); 3] = [
        ("no members", code::INCOMPATIBLE, |s| {
            s.groups[1].as_object_mut().unwrap().remove("members");
        }),
        ("a member that isn't a MAC", code::INCOMPATIBLE, |s| {
            s.groups[1]["members"] = json!(["aa:bb:cc:00:00:01", 7]);
        }),
        ("the group twice", code::INCOMPATIBLE, |s| {
            let g = s.groups[1].clone();
            s.groups.push(g);
        }),
    ];
    let base = f.with(|s| s.sites[0].clone());
    for (what, want, change) in cases {
        f.with(|s| {
            s.sites[0] = base.clone();
            change(&mut s.sites[0]);
        });
        let e = write::apply(&c, "default", &groups("aa:bb:cc:00:00:02"), &open)
            .await
            .unwrap_err();
        assert_eq!(e.code, want, "{what}: {e:?}");
    }
    let e = write::apply(
        &c,
        "default",
        &set_profiles("w2", GroupKind::DeviceTag, "f0:00:00:00:00:01", Some("iot"), &[]),
        &open,
    )
    .await
    .unwrap_err();
    assert_eq!(e.code, code::INCOMPATIBLE, "a tag without its member table");
    assert!(f.writes_seen().is_empty(), "{:?}", f.writes_seen());
    // A read is refused alike: a group without its member list isn't one without members.
    f.with(|s| s.sites[0].groups[1].as_object_mut().unwrap().remove("members"));
    let inv = read::read(&c, &f.config(), "r1".into()).await;
    assert!(!inv.complete);
    assert_eq!(inv.error.unwrap().code, code::INCOMPATIBLE);
}

/// A membership left behind is removed only while neither client list has the client, and only
/// from the group named.
#[tokio::test]
async fn a_client_with_a_record_keeps_the_membership_left_behind() {
    const GONE: &str = "aa:bb:cc:00:00:09";
    let mut s = site("s1", "default", "admin");
    for g in &mut s.groups {
        g["members"].as_array_mut().unwrap().push(GONE.into());
    }
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let c = client(&f.config());
    let remove = w(
        "w1",
        WriteOp::RemoveMember {
            mac: GONE.into(),
            group: "g2".into(),
        },
    );
    let record = json!({"mac": "AA:BB:CC:00:00:09"});
    type List = fn(&mut Site) -> &mut Vec<Value>;
    let lists: [List; 2] = [|s| &mut s.users, |s| &mut s.sta];
    for list in lists {
        f.with(|s| list(&mut s.sites[0]).push(record.clone()));
        let e = write::apply(&c, "default", &remove, &open).await.unwrap_err();
        assert_eq!(e.code, code::CLIENT_KNOWN);
        f.with(|s| list(&mut s.sites[0]).pop());
    }
    assert!(f.writes_seen().is_empty());
    let done = write::apply(&c, "default", &remove, &open).await.unwrap();
    assert!(done.verified, "{done:?}");
    let groups = f.with(|s| s.sites[0].groups.clone());
    assert_eq!(
        groups[0]["members"],
        json!(["aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02", GONE])
    );
    assert_eq!(groups[1]["members"], json!(["aa:bb:cc:00:00:01"]));
    // Gone from the group already: nothing more is sent.
    assert!(
        write::apply(&c, "default", &remove, &open)
            .await
            .unwrap()
            .verified
    );
    assert_eq!(f.writes_seen().len(), 1);
}

/// The gate is asked before each request a write makes: one that closes stops it before the
/// next.
#[tokio::test]
async fn a_closed_gate_stops_a_write_between_requests() {
    let mut s = site("s1", "default", "admin");
    s.groups[1]["name"] = json!("Picket:Default:home");
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let c = client(&f.config());
    let both = set_profiles(
        "w1",
        GroupKind::ClientGroup,
        "aa:bb:cc:00:00:02",
        Some("home"),
        &[],
    );
    let closed = || Err(ControllerError::new(code::NOT_GRANTED, "revoked"));
    let e = write::apply(&c, "default", &both, &closed).await.unwrap_err();
    assert_eq!(e.code, code::NOT_GRANTED);
    assert!(f.writes_seen().is_empty());
    let left = AtomicUsize::new(1);
    let once = || {
        if left.fetch_sub(1, SeqCst) == 1 {
            Ok(())
        } else {
            Err(ControllerError::new(code::NOT_GRANTED, "revoked"))
        }
    };
    // Stopped after one change went through: accepted with why it stopped, never verified.
    let done = write::apply(&c, "default", &both, &once).await.unwrap();
    assert!(!done.verified);
    assert_eq!(done.error.unwrap().code, code::NOT_GRANTED);
    assert_eq!(f.writes_seen().len(), 1, "{:?}", f.writes_seen());
}

/// A write whose reply is lost may have been made: the read-back decides, and one it shows is
/// verified, never failed for good.
#[tokio::test]
async fn a_write_whose_reply_is_lost_is_read_back() {
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let c = client(&f.config());
    f.with(|s| s.lose_write_reply = true);
    let path = "/proxy/network/api/s/default/rest/user/u2";
    let e = c
        .call(Method::PUT, path, Some(&json!({"name": "Desk"})), 1 << 20)
        .await
        .unwrap_err();
    assert_eq!(e.code, code::NO_REPLY);
    let rename = rename_client("w1", "aa:bb:cc:00:00:02", "Study");
    f.with(|s| s.lose_write_reply = true);
    let done = write::apply(&c, "default", &rename, &open).await.unwrap();
    assert!(done.verified, "{done:?}");
    let create = create_group("w2", GroupKind::ClientGroup, "Picket:Default:guests");
    f.with(|s| s.lose_write_reply = true);
    let done = write::apply(&c, "default", &create, &open).await.unwrap();
    let made = f.with(|s| s.sites[0].groups.last().unwrap()["id"].clone());
    assert!(
        done.verified && done.created.as_deref() == made.as_str(),
        "{done:?}"
    );
    assert!(!f.with(|s| s.lose_write_reply), "the replies were lost");
    assert_eq!(f.writes_seen().len(), 3, "each sent once: {:?}", f.writes_seen());
}

/// A profile write puts each group back as it is listed right before its put, so a member an
/// administrator adds meanwhile stays; one added after its put shows in the read-back as a group
/// changed during the write (`mismatch`).
#[tokio::test]
async fn a_member_added_in_unifi_during_a_profile_write_is_kept_or_reported() {
    let mut s = site("s1", "default", "admin");
    s.groups[1]["name"] = json!("Picket:Default:home");
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let c = client(&f.config());
    // The laptop goes into home (g2), then out of kids (g1): two puts.
    let op = set_profiles(
        "w1",
        GroupKind::ClientGroup,
        "aa:bb:cc:00:00:02",
        Some("home"),
        &[],
    );
    let add = |m: &str| {
        f.with(|s| {
            s.sites[0].groups[1]["members"]
                .as_array_mut()
                .unwrap()
                .push(json!(m));
        });
    };
    let checks = AtomicUsize::new(0);
    let gate = || {
        match checks.fetch_add(1, SeqCst) {
            0 => add("aa:bb:cc:00:00:07"),
            1 => add("aa:bb:cc:00:00:08"),
            _ => {}
        }
        Ok(())
    };
    let e = write::apply(&c, "default", &op, &gate).await.unwrap_err();
    assert_eq!(e.code, code::MISMATCH);
    let home = f.with(|s| s.sites[0].groups[1]["members"].clone());
    for m in ["aa:bb:cc:00:00:02", "aa:bb:cc:00:00:07", "aa:bb:cc:00:00:08"] {
        assert!(home.as_array().unwrap().contains(&json!(m)), "{m}: {home}");
    }
    assert_eq!(f.writes_seen().len(), 2, "{:?}", f.writes_seen());
}

/// An administrator adds `mac` to the site's client group at `group`.
fn add_member(f: &Fixture, group: usize, mac: &str) {
    f.with(|s| {
        s.sites[0].groups[group]["members"]
            .as_array_mut()
            .unwrap()
            .push(json!(mac));
    });
}

/// Taking a client out of a group puts the group back as it is listed after the last check, so a
/// member an administrator adds meanwhile stays.
#[tokio::test]
async fn a_member_added_in_unifi_during_a_removal_is_kept() {
    let mut s = site("s1", "default", "admin");
    s.groups[1]["members"] = json!(["aa:bb:cc:00:00:01", "aa:bb:cc:00:00:09"]);
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let c = client(&f.config());
    let remove = w(
        "w1",
        WriteOp::RemoveMember {
            mac: "aa:bb:cc:00:00:09".into(),
            group: "g2".into(),
        },
    );
    let gate = || {
        add_member(&f, 1, "aa:bb:cc:00:00:07");
        Ok(())
    };
    let done = write::apply(&c, "default", &remove, &gate).await.unwrap();
    assert!(done.verified, "{done:?}");
    assert_eq!(
        f.with(|s| s.sites[0].groups[1]["members"].clone()),
        json!(["aa:bb:cc:00:00:01", "aa:bb:cc:00:00:07"])
    );
}

/// A member an administrator adds to either of two duplicates during their merge is moved with the
/// rest, or keeps the merge from deleting anything.
#[tokio::test]
async fn a_member_added_in_unifi_during_a_merge_is_kept() {
    let mac = |n: u8| format!("aa:bb:cc:00:00:{n:02x}");
    let name = "Picket:Default:kids";
    let merge = w(
        "m",
        WriteOp::MergeGroups {
            kind: GroupKind::ClientGroup,
            name: name.into(),
            keep: "g1".into(),
            from: "g2".into(),
        },
    );
    // `(check, group, member)`: who is added to which group at which check. `left`: the members of
    // each group afterwards, or of the one left.
    let run = async |from: Value, adds: &[(usize, usize, u8)], left: &[&[u8]]| {
        let mut s = site("s1", "default", "admin");
        s.groups = vec![
            json!({"id": "g1", "name": name, "type": "CLIENTS", "members": [mac(1)]}),
            json!({"id": "g2", "name": name, "type": "CLIENTS", "members": from}),
        ];
        let f = Fixture::start(vec![s], Duration::ZERO).await;
        let c = client(&f.config());
        let checks = AtomicUsize::new(0);
        let gate = || {
            let now = checks.fetch_add(1, SeqCst);
            for (_, group, member) in adds.iter().filter(|(at, ..)| *at == now) {
                add_member(&f, *group, &mac(*member));
            }
            Ok(())
        };
        let done = write::apply(&c, "default", &merge, &gate).await;
        let groups: Vec<Value> = f.with(|s| s.sites[0].groups.iter().map(|g| g["members"].clone()).collect());
        let left: Vec<Value> = left
            .iter()
            .map(|g| g.iter().map(|m| json!(mac(*m))).collect())
            .collect();
        assert_eq!(groups, left, "{adds:?}: {done:?}");
        done
    };
    let two = json!([mac(1), mac(2)]);
    // Before the members move.
    let done = run(two.clone(), &[(0, 0, 3), (0, 1, 4)], &[&[1, 3, 2, 4]]).await;
    assert!(done.unwrap().verified);
    // Between the two requests, to the one to delete, and to the one kept.
    for (group, left) in [(1, [&[1, 2][..], &[1, 2, 5]]), (0, [&[1, 2, 5], &[1, 2]])] {
        let e = run(two.clone(), &[(1, group, 5)], &left).await.unwrap_err();
        assert_eq!(e.code, code::MISMATCH);
    }
    // With nothing to move at first.
    let done = run(json!([mac(1)]), &[(0, 1, 6)], &[&[1, 6]]).await;
    assert!(done.unwrap().verified);
}

/// What the read right before a put finds decides it: a change someone already made sends
/// nothing (so a check that stops the next put stops the write with nothing sent), and a group
/// renamed meanwhile is left alone.
#[tokio::test]
async fn each_profile_put_goes_by_the_read_right_before_it() {
    let mut s = site("s1", "default", "admin");
    s.groups[1]["name"] = json!("Picket:Default:home");
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let c = client(&f.config());
    let op = set_profiles(
        "w1",
        GroupKind::ClientGroup,
        "aa:bb:cc:00:00:02",
        Some("home"),
        &[],
    );
    let checks = AtomicUsize::new(0);
    let gate = || match checks.fetch_add(1, SeqCst) {
        0 => {
            f.with(|s| {
                s.sites[0].groups[1]["members"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!("aa:bb:cc:00:00:02"));
            });
            Ok(())
        }
        _ => Err(ControllerError::new(code::UNCONFIRMED, "core didn't answer")),
    };
    let e = write::apply(&c, "default", &op, &gate).await.unwrap_err();
    assert_eq!(e.code, code::UNCONFIRMED, "nothing went out");
    assert!(f.writes_seen().is_empty(), "{:?}", f.writes_seen());
    f.with(|s| {
        s.sites[0].groups[1]["members"]
            .as_array_mut()
            .unwrap()
            .retain(|m| m != "aa:bb:cc:00:00:02");
    });
    let renamed = || {
        f.with(|s| s.sites[0].groups[1]["name"] = json!("Admins"));
        Ok(())
    };
    let e = write::apply(&c, "default", &op, &renamed).await.unwrap_err();
    assert_eq!(e.code, code::MISMATCH);
    assert!(f.writes_seen().is_empty(), "{:?}", f.writes_seen());
}

/// A refused event list makes the interval a gap, so the history moves on; a failure for a
/// moment is read again next time.
#[tokio::test]
async fn a_refused_event_list_is_a_gap() {
    let mut s = site("s1", "default", "admin");
    s.events = Some(vec![]);
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let c = client(&f.config());
    for (status, reason) in [
        (403, Some("forbidden")),
        (401, Some("forbidden")),
        (404, Some("unsupported")),
        (500, None),
    ] {
        f.with(|s| s.fail.insert("system-log/all".into(), status));
        let later = tokio::time::Instant::now() + Duration::from_secs(60);
        let read = picket_edge::controller::topology::read_history(
            &c,
            "default",
            1_000,
            2_000,
            later,
            &Default::default(),
            &mut None,
        )
        .await;
        match reason {
            Some(reason) => {
                let h = read.unwrap();
                let gaps: Vec<_> = h
                    .gaps
                    .iter()
                    .map(|g| (g.from_ms, g.to_ms, g.reason.as_str()))
                    .collect();
                assert_eq!(gaps, [(1_000, 2_000, reason)], "{status}");
                assert_eq!(h.covered, None);
            }
            None => assert!(read.is_err(), "{status}"),
        }
    }
}

/// A read of more than a day keeps the pages of the event list that came in time; a shorter one is read again
/// as a whole, as is one that got no page.
#[tokio::test]
async fn a_slow_history_read_of_days_keeps_the_pages_it_got() {
    const HOUR: i64 = 3_600_000;
    let now = 100 * HOUR;
    let mut s = site("s1", "default", "admin");
    let event = |i: i64| {
        json!({"id": format!("e-{i}"), "timestamp": now - i, "event": "CLIENT_CONNECTED_WIRELESS",
            "parameters": {"CLIENT": {"id": format!("00:00:00:00:{:02x}:{:02x}", i / 256, i % 256)},
                "DEVICE": {"id": "aa:bb:cc:dd:ee:01"}, "NETWORK": {"id": "lan"}}})
    };
    s.events = Some((0..2_500).map(event).collect());
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let c = client(&f.config());
    let mut warned = None;
    for (stalled, hours, kept) in [(2, 72, Some(2_000)), (2, 12, None), (0, 72, None)] {
        let before = warned;
        f.with(|s| s.stall_events_from = Some(stalled));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let since = now - hours * HOUR;
        let read = picket_edge::controller::topology::read_history(
            &c,
            "default",
            since,
            now,
            deadline,
            &Default::default(),
            &mut warned,
        )
        .await;
        assert!(
            warned.is_some() && (before.is_none() || before == warned),
            "logged once"
        );
        let Some(kept) = kept else {
            assert_eq!(read.unwrap_err().code, code::TIMEOUT, "{stalled} {hours}");
            continue;
        };
        // The oldest event read may share its time with one of the next page.
        let cut = now - (kept - 1);
        let h = read.unwrap();
        assert_eq!(h.events.len() as i64, kept - 1);
        assert_eq!(h.covered, Some((cut + 1, now)));
        let gaps: Vec<_> = h
            .gaps
            .iter()
            .map(|g| (g.from_ms, g.to_ms, g.reason.as_str()))
            .collect();
        assert_eq!(gaps, [(since, cut, "truncated")]);
    }
}

/// A creation the controller accepted stands when the read-back fails: a later read verifies it.
#[tokio::test]
async fn a_later_read_verifies_a_creation_whose_read_back_failed() {
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let cfg = f.config();
    let c = client(&cfg);
    f.with(|s| s.fail_read_after_create = true);
    let create = create_group("w1", GroupKind::ClientGroup, "Picket:Default:guests");
    let done = write::apply(&c, "default", &create, &open).await.unwrap();
    assert!(!done.verified);
    assert!(done.error.is_some());
    let inv = read::read(&c, &cfg, "r1".into()).await;
    assert!(create.op.confirmed_by(inv.site.as_ref().unwrap()));
}

#[tokio::test]
async fn a_successful_create_with_an_oversized_body_is_made_once() {
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let c = client(&f.config());
    f.with(|s| s.oversized_create = true);
    let create = create_group("w1", GroupKind::ClientGroup, "Picket:Default:guests");
    let done = write::apply(&c, "default", &create, &open).await.unwrap();
    // The reply was cut; the list names it.
    let made = f.with(|s| s.sites[0].groups.last().unwrap()["id"].clone());
    assert!(done.verified && done.created.as_deref() == made.as_str());
    assert_eq!(f.writes_seen().len(), 1);
}

/// The API key goes only with the config made for its revision: an envelope newer than the
/// config in force (a config held back, or one that failed to activate) stops the worker, and
/// the new key reaches the controller only once a config made for it is in force.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_newer_than_the_config_is_never_sent() {
    let core = MockCore::start().await;
    let d = dirs();
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let (r, _) = integrated(&core, &d, &f, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);
    let env = core.seal_secrets(
        &core.edge_secrets_key().unwrap(),
        &[("unifi_key", "r2", "rotated-key")],
    );
    let old = serde_json::to_value(f.config()).unwrap();
    let m = core.set_config(&doc(json!({
        "secrets": {"id": env}, "unifi": {"controller": old}, "controller_authority": grant("gen1"),
    })));
    core.changed(&m);
    let refused = || {
        edge.conditions.snapshot().iter().any(|c| {
            c.kind == picket_api::session::condition_kind::UNIFI_CONTROLLER
                && c.key.as_deref() == Some(code::NO_SECRET)
        })
    };
    assert!(wait_until(T, refused).await, "{:?}", edge.conditions.snapshot());
    let n = f.with(|s| s.requests.len());
    edge.controller.hint();
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(f.with(|s| s.requests.len()), n, "nothing more is sent");
    assert_eq!(f.with(|s| s.unauthorised), 0, "the new key never went out");
    assert!(
        f.with(|s| s.api_keys.iter().all(|k| k.as_deref() != Some("rotated-key"))),
        "rotated key must not reach the controller before the config revision updates"
    );
    // A config made for the new revision: the new key goes with it.
    let mut new = f.config();
    new.api_key_revision = "r2".into();
    let m = core.set_config(&doc(json!({
        "secrets": {"id": env}, "unifi": {"controller": serde_json::to_value(new).unwrap()},
        "controller_authority": grant("gen1"),
    })));
    core.changed(&m);
    assert!(
        wait_until(T, || f.with(
            |s| s.unauthorised > 0 && s.api_keys.iter().any(|k| k.as_deref() == Some("rotated-key"))
        ))
        .await,
        "rotated-key must actually reach the fixture: {:?}",
        f.with(|s| s.api_keys.clone())
    );
    r.shutdown().await;
}

/// Writes follow core's grant in the requests, not only the config: one for another controller, or
/// none, keeps them waiting, and a grant makes them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writes_follow_cores_grant_not_only_the_config() {
    let core = MockCore::start().await;
    let d = dirs();
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let (r, env) = integrated(&core, &d, &f, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);
    let controller = serde_json::to_value(f.config()).unwrap();
    let write = |id: &str| json!({"id": id, "generation": "gen1", "site": "s1", "op": {"rename_client": {"mac": "aa:bb:cc:00:00:01", "name": id}}});
    let serve = |extra: Value| {
        let mut v = json!({"secrets": {"id": env}, "unifi": {"controller": controller.clone()}});
        v.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let m = core.set_config(&doc(v));
        core.changed(&m);
    };
    let result = |id: &str| edge.state.get().applied.controller_writes.get(id).cloned();
    for (extra, want_auth) in [
        (json!({}), None),
        (json!({"controller_authority": grant("gen0")}), Some("gen0")),
    ] {
        let mut v = json!({"controller_writes": [write("w2")]});
        v.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        serve(v);
        assert!(
            wait_until(T, || {
                let reqs = edge.controller.requests();
                reqs.writes.iter().any(|w| w.id == "w2")
                    && reqs.authority.as_ref().map(|a| a.generation.as_str()) == want_auth
            })
            .await,
            "edge must receive the manifest with w2 and authority {want_auth:?}"
        );
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(result("w2").is_none(), "no grant: the write waits");
    }
    assert!(f.writes_seen().is_empty(), "{:?}", f.writes_seen());
    serve(json!({"controller_writes": [write("w2")], "controller_authority": grant("gen1")}));
    assert!(
        wait_until(T, || result("w2")
            .is_some_and(|r| r.state == WriteState::Verified))
        .await,
        "{:?}",
        result("w2")
    );
    assert_eq!(f.writes_seen().len(), 1);
    r.shutdown().await;
}

/// Serves `extra` beside the controller config (and `env`'s secrets), lets the edge's own
/// manifest fetch take it, and runs `meanwhile` before core answers the first fetch that
/// confirms a write (one without `If-None-Match`).
async fn confirming(core: &MockCore, f: &Fixture, env: &str, extra: Value, meanwhile: impl FnOnce()) {
    let mut steps = core.step_config_fetches();
    let controller = serde_json::to_value(f.config()).unwrap();
    let mut v = json!({"secrets": {"id": env}, "unifi": {"controller": controller}});
    v.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    let m = core.set_config(&doc(v));
    core.changed(&m);
    let mut meanwhile = Some(meanwhile);
    while let Ok(Some((inm, permit))) = tokio::time::timeout(T, steps.recv()).await {
        if inm.is_none()
            && let Some(m) = meanwhile.take()
        {
            m();
            #[expect(clippy::let_underscore_must_use, reason = "the fetch may have given up")]
            let _ = permit.send(());
            break;
        }
        #[expect(clippy::let_underscore_must_use, reason = "the fetch may have given up")]
        let _ = permit.send(());
    }
    assert!(meanwhile.is_none(), "a write asked core to confirm it");
    core.resume_config_fetches();
}

fn rename(id: &str) -> Value {
    json!({"id": id, "generation": "gen1", "site": "s1", "op": {"rename_client": {"mac": "aa:bb:cc:00:00:01", "name": id}}})
}

/// Core's manifest decides at the moment a write goes out: a write it no longer lists is never
/// sent, though the manifest the edge holds still asks for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_core_withdrew_is_never_sent() {
    let core = MockCore::start().await;
    let d = dirs();
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let (r, env) = integrated(&core, &d, &f, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);
    let controller = serde_json::to_value(f.config()).unwrap();
    confirming(
        &core,
        &f,
        &env,
        json!({"controller_writes": [rename("w1")], "controller_authority": grant("gen1")}),
        || {
            core.set_config(&doc(json!({
                "secrets": {"id": env}, "unifi": {"controller": controller},
                "controller_authority": grant("gen1"),
            })));
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(
        edge.controller.requests().writes.iter().any(|w| w.id == "w1"),
        "the edge still holds the manifest that asked for it"
    );
    assert!(f.writes_seen().is_empty(), "{:?}", f.writes_seen());
    assert!(!edge.state.get().applied.controller_writes.contains_key("w1"));
    assert!(edge.state.get().unifi_writes_started.is_empty());
    r.shutdown().await;
}

/// A group change is read after core confirmed it. When core takes the grant back, or drops the write,
/// while the controller answers that read, nothing is sent any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_withdrawn_during_the_last_read_stops_the_write() {
    let member = json!({"mac": "aa:bb:cc:00:00:09", "group": "g1"});
    let kids = "Picket:Default:kids";
    let delete = json!({"delete_group": {"kind": "client_group", "id": "g1", "name": kids}});
    let merge = json!({"merge_groups": {"kind": "client_group", "name": kids, "keep": "g1", "from": "g3"}});
    for (op, dropped) in [
        (delete.clone(), false),
        (delete, true),
        (merge, false),
        (json!({ "remove_member": member }), false),
    ] {
        let core = MockCore::start().await;
        let d = dirs();
        let mut s = site("s1", "default", "admin");
        s.groups[0]["members"]
            .as_array_mut()
            .unwrap()
            .push("aa:bb:cc:00:00:09".into());
        s.groups
            .push(json!({"id": "g3", "name": kids, "type": "CLIENTS", "members": ["aa:bb:cc:00:00:08"]}));
        let f = Fixture::start(vec![s], Duration::ZERO).await;
        let (r, env) = integrated(&core, &d, &f, tuning(&d)).await;
        let edge = Arc::clone(&r.edge);
        let mut steps = core.step_config_fetches();
        let write = json!({"id": "w1", "generation": "gen1", "site": "s1", "op": op});
        let m = core.set_config(&doc(json!({
            "secrets": {"id": env}, "unifi": {"controller": f.config()},
            "controller_writes": [write], "controller_authority": grant("gen1"),
        })));
        core.changed(&m);
        // Core confirms the write twice (a fetch without `If-None-Match`): before it is marked as
        // started, and before its request.
        let mut confirmed = 0;
        while confirmed < 2 {
            let (inm, permit) = tokio::time::timeout(T, steps.recv()).await.unwrap().unwrap();
            confirmed += usize::from(inm.is_none());
            if confirmed < 2 {
                permit.send(()).unwrap();
                continue;
            }
            // The controller answers nothing while its state is held here.
            tokio::task::block_in_place(|| {
                f.with(|_| {
                    let idle = f.inflight.load(SeqCst);
                    permit.send(()).unwrap();
                    // flaky-ok: only ends the wait with a message when no read comes
                    let asked = std::time::Instant::now();
                    while f.inflight.load(SeqCst) == idle {
                        assert!(asked.elapsed() < T, "the group is read once core has confirmed");
                        std::thread::yield_now();
                    }
                    assert_eq!(edge.state.get().unifi_writes_started, ["w1"]);
                    if dropped {
                        let mut now = (*edge.controller.requests()).clone();
                        now.writes.clear();
                        edge.controller.set_requests(now);
                    } else {
                        edge.controller.withdraw();
                    }
                });
            });
        }
        let settled = || edge.state.get().unifi_writes_started.is_empty();
        assert!(wait_until(T, settled).await, "{op}");
        assert!(f.writes_seen().is_empty(), "{op}: {:?}", f.writes_seen());
        // The result of a write that core dropped goes with it.
        if !dropped {
            let result = edge.state.get().applied.controller_writes["w1"].clone();
            assert_eq!(result.state, WriteState::Failed, "{op}: {result:?}");
            assert_eq!(result.error.unwrap().code, code::NOT_GRANTED, "{op}");
        }
        core.resume_config_fetches();
        r.shutdown().await;
    }
}

/// An edge cut off from core writes nothing under the grant it holds (its designation may have
/// moved meanwhile); the write waits, unmarked, and goes once core confirms the grant again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_core_cant_confirm_writes_nothing() {
    let core = MockCore::start().await;
    let d = dirs();
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let (r, env) = integrated(&core, &d, &f, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);
    confirming(
        &core,
        &f,
        &env,
        json!({"controller_writes": [rename("w1")], "controller_authority": grant("gen1")}),
        || core.with(|s| s.forbid_config = true),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(edge.controller.requests().authority.is_some(), "the grant held");
    assert!(f.writes_seen().is_empty(), "{:?}", f.writes_seen());
    assert!(!edge.state.get().applied.controller_writes.contains_key("w1"));
    assert!(edge.state.get().unifi_writes_started.is_empty());
    core.with(|s| s.forbid_config = false);
    assert!(
        wait_until(T, || edge
            .state
            .get()
            .applied
            .controller_writes
            .get("w1")
            .is_some_and(|r| r.state == WriteState::Verified))
        .await,
        "{:?}",
        edge.state.get().applied.controller_writes
    );
    assert_eq!(f.writes_seen().len(), 1);
    r.shutdown().await;
}

/// Core confirms the grant before a write is marked started, then can't at the check right before
/// its request: nothing was sent, and the write waits for the next pass instead of failing for
/// good.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_core_cant_confirm_at_its_request_waits() {
    a_write_core_cant_confirm_at_its_request(Unconfirmed::Unmarked).await;
}

/// As above, while `state.json` can't be written: the write stays marked started, and runs once,
/// as soon as its marker's removal is saved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_core_cant_confirm_runs_once_its_unmarking_is_saved() {
    a_write_core_cant_confirm_at_its_request(Unconfirmed::Unsaved).await;
}

/// As above, with the write gone from the manifest before `state.json` can be written again: its
/// marker still goes, with no controller write.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_write_core_couldnt_confirm_is_unmarked_once_that_is_saved() {
    a_write_core_cant_confirm_at_its_request(Unconfirmed::UnsavedThenDropped).await;
}

/// What follows a write core can't confirm at its request.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Unconfirmed {
    /// Its started marker is removed at once.
    Unmarked,
    /// `state.json` can't be written as the write turns unconfirmed, then can again.
    Unsaved,
    /// As `Unsaved`, and the manifest drops the write before `state.json` can be written.
    UnsavedThenDropped,
}

async fn a_write_core_cant_confirm_at_its_request(case: Unconfirmed) {
    let core = MockCore::start().await;
    let d = dirs();
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let (r, env) = integrated(&core, &d, &f, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);
    let mut steps = core.step_config_fetches();
    let controller = serde_json::to_value(f.config()).unwrap();
    let m = core.set_config(&doc(json!({
        "secrets": {"id": env}, "unifi": {"controller": controller},
        "controller_writes": [rename("w1")], "controller_authority": grant("gen1"),
    })));
    core.changed(&m);
    let mut confirmations = 0;
    let mut blocked = None;
    let mut reads = 0;
    while let Ok(Some((inm, permit))) = tokio::time::timeout(T, steps.recv()).await {
        if inm.is_none() {
            confirmations += 1;
            if confirmations == 2 {
                core.with(|s| s.forbid_config = true);
                // The write is marked started by now: only the marker's removal can't be saved.
                if case != Unconfirmed::Unmarked {
                    blocked = Some(crate::support::block_state_writes(&edge));
                }
                // Later fetches go straight through, and the worker reads the controller only once
                // the pass that couldn't confirm is over.
                core.resume_config_fetches();
                reads = f.reads_of("/stat/sta");
            }
        }
        #[expect(clippy::let_underscore_must_use, reason = "the fetch may have given up")]
        let _ = permit.send(());
        if confirmations == 2 {
            break;
        }
    }
    drop(steps);
    assert_eq!(confirmations, 2, "the write asked core twice");
    assert!(
        wait_until(T, || f.reads_of("/stat/sta") > reads).await,
        "the pass that couldn't confirm ends"
    );
    assert!(f.writes_seen().is_empty(), "{:?}", f.writes_seen());
    assert!(!edge.state.get().applied.controller_writes.contains_key("w1"));
    let started = edge.state.get().unifi_writes_started.clone();
    if blocked.is_some() {
        assert_eq!(started, ["w1"], "the marker stays until its removal is saved");
    } else {
        assert!(started.is_empty(), "{started:?}");
    }
    core.with(|s| s.forbid_config = false);
    if case == Unconfirmed::UnsavedThenDropped {
        let m = core.set_config(&doc(json!({
            "secrets": {"id": env}, "unifi": {"controller": controller},
            "controller_authority": grant("gen1"),
        })));
        core.changed(&m);
        edge.fetch_now.notify_one();
        let asked = || edge.controller.requests().writes.iter().any(|w| w.id == "w1");
        assert!(wait_until(T, || !asked()).await, "the manifest drops w1");
        assert_eq!(edge.state.get().unifi_writes_started, ["w1"]);
    }
    if let Some(path) = blocked {
        std::fs::remove_dir(&path).unwrap();
    }
    if case == Unconfirmed::UnsavedThenDropped {
        assert!(
            wait_until(T, || edge.state.get().unifi_writes_started.is_empty()).await,
            "the marker goes once its removal can be saved"
        );
        // The manifest no longer asks for w1, so no pass can write it.
        assert!(f.writes_seen().is_empty(), "{:?}", f.writes_seen());
        assert!(
            !edge.state.get().applied.controller_writes.contains_key("w1"),
            "{:?}",
            edge.state.get().applied.controller_writes
        );
        r.shutdown().await;
        return;
    }
    assert!(
        wait_until(T, || edge
            .state
            .get()
            .applied
            .controller_writes
            .get("w1")
            .is_some_and(|r| r.state == WriteState::Verified))
        .await,
        "{:?}",
        edge.state.get().applied.controller_writes
    );
    assert_eq!(f.writes_seen().len(), 1);
    assert!(edge.state.get().unifi_writes_started.is_empty());
    r.shutdown().await;
}

/// A refresh is answered only by a read core stores as the snapshot: one core kept its older
/// snapshot over is read again soon, as an incomplete one is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refresh_waits_for_a_read_core_stores() {
    let core = MockCore::start().await;
    let d = dirs();
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let (r, env) = integrated(&core, &d, &f, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);
    let reads = core.with(|s| {
        s.keep_snapshot = 1;
        s.inventories.len()
    });
    let controller = serde_json::to_value(f.config()).unwrap();
    let m = core.set_config(&doc(json!({
        "secrets": {"id": env}, "unifi": {"controller": controller},
        "controller_refresh": "0123456789abcdef", "controller_authority": grant("gen1"),
    })));
    core.changed(&m);
    assert!(
        wait_until(T, || edge.state.get().applied.controller_refresh.as_deref()
            == Some("0123456789abcdef"))
        .await
    );
    core.with(|s| {
        assert_eq!(s.keep_snapshot, 0);
        let complete = s.inventories[reads..].iter().filter(|i| i.complete).count();
        assert!(
            complete >= 2,
            "the read core didn't store answered nothing: {complete}"
        );
    });
    r.shutdown().await;
}

/// Core gets the pictures it asks for from the console, by the names in the console's own list of
/// models, and nothing it didn't ask for. Whatever the console answers, the read itself is done.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_edge_fetches_the_pictures_core_asks_for() {
    use picket_api::unifi::{FoundPicture, PictureReport, PictureVersion, WantedPicture};
    let core = MockCore::start().await;
    let d = dirs();
    let hash = "0123456789abcdef0123456789abcdef";
    let id = "f1a5c0de-0000-4000-8000-000000000001";
    let mut s1 = site("s1", "default", "admin");
    s1.models = Some(vec![
        json!({"model_name": "TEST-GW", "id": id, "default_image_id": hash, "topology_image_id": "x"}),
        json!({"model_name": "U7", "id": "f1a5c0de-2", "default_image_id": hash}),
        json!({"model_name": "PATH", "id": "../../../../api", "default_image_id": hash}),
        json!({"model_name": "BARE", "id": "f1a5c0de-3"}),
        json!({"model_name": "PAGE", "id": "f1a5c0de-4", "default_image_id": hash}),
    ]);
    let f = Fixture::start(vec![s1], Duration::ZERO).await;
    let file = format!("{id}_default_{hash}_64.png");
    f.with(|s| {
        s.pictures.insert(file.clone(), b"\x89PNG".to_vec());
        s.pictures
            .insert(format!("f1a5c0de-4_default_{hash}_64.png"), b"<html>".to_vec());
    });
    let (r, env) = integrated(&core, &d, &f, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);
    let mut n = 0;
    // What the edge sends after a read whose answer asks for `keys`.
    let mut fetched = async |keys: &[&str], held: Option<PictureVersion>| {
        n += 1;
        let before = core.with(|s| {
            s.wanted_pictures = keys
                .iter()
                .map(|k| WantedPicture {
                    model: (*k).to_owned(),
                    held: held.clone(),
                })
                .collect();
            s.pictures.len()
        });
        let refresh = format!("{n:016x}");
        core.changed(&core.set_config(&doc(json!({
            "secrets": {"id": env}, "unifi": {"controller": f.config()},
            "controller_refresh": refresh, "controller_authority": grant("gen1"),
        }))));
        assert!(
            wait_until(T, || edge.state.get().applied.controller_refresh.as_ref()
                == Some(&refresh))
            .await
        );
        (before, core.with(|s| s.wanted_pictures.is_empty()))
    };
    let sent = async |at: usize| {
        assert!(wait_until(T, || core.with(|s| s.pictures.len() > at)).await);
        core.with(|s| s.pictures[at].pictures.clone())
    };
    let report = |key: &str, found| PictureReport {
        model: key.to_owned(),
        found,
    };
    let none = |keys: &[&str]| {
        keys.iter()
            .map(|k| report(k, FoundPicture::None))
            .collect::<Vec<_>>()
    };

    let (at, _) = fetched(&["TEST-GW", "PAGE", "U7", "PATH", "BARE", "GONE"], None).await;
    let version = PictureVersion {
        file: file.clone(),
        etag: format!("\"{file}\""),
    };
    let png = FoundPicture::Png {
        version: version.clone(),
        data: "iVBORw==".into(),
    };
    let mut all = vec![report("TEST-GW", png.clone())];
    all.extend(none(&["U7", "PATH", "BARE", "GONE"]));
    assert_eq!(sent(at).await, all);
    f.with(|s| {
        let asked: Vec<_> = s.requests.iter().filter(|(_, p)| p.contains("uidb")).collect();
        assert_eq!(
            asked.len(),
            3,
            "a picture, a page and one that isn't there: {asked:?}"
        );
    });

    // The one core has: only whether it changed. Under another name it is another picture.
    let (at, _) = fetched(&["TEST-GW"], Some(version.clone())).await;
    assert_eq!(sent(at).await, [report("TEST-GW", FoundPicture::Unchanged)]);
    let old = PictureVersion {
        file: "old.png".into(),
        ..version.clone()
    };
    let (at, _) = fetched(&["TEST-GW"], Some(old)).await;
    assert_eq!(sent(at).await, [report("TEST-GW", png)]);
    f.with(|s| assert_eq!(s.picture_checks[3..], [Some(version.etag.clone()), None]));

    // A console that fails or refuses says nothing of its pictures, and the read is done all the same.
    f.with(|s| s.fail.insert("_64.png".into(), 401));
    let (failed, answered) = fetched(&["TEST-GW", "U7"], None).await;
    assert!(answered);
    assert!(wait_until(T, || f.with(|s| s.picture_checks.len() == 6)).await);
    // An older console has no list of models.
    f.with(|s| s.sites[0].models = None);
    // One that had a list before isn't ready now, and says nothing of the picture core has.
    let lists = f.reads_of("/models");
    fetched(&["TEST-GW"], Some(version)).await;
    assert!(wait_until(T, || f.reads_of("/models") > lists).await);
    let (at, _) = fetched(&["TEST-GW"], None).await;
    assert_eq!(at, failed, "nothing was sent of the failures");
    assert_eq!(sent(at).await, none(&["TEST-GW"]));
    f.with(|s| assert_eq!(s.picture_checks.len(), 6, "the first refusal ended it"));
    r.shutdown().await;
}

/// A list of models the edge can't read is said once in the log, however often core asks again.
///
/// On one thread, so the log lines of the edge's tasks reach this test's subscriber.
#[tokio::test]
async fn a_list_of_models_that_cant_be_read_is_logged_once() {
    let lines = Lines::default();
    let l = lines.clone();
    let _log = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || l.clone())
            .finish(),
    );
    let warnings = || lines.containing("list of device models can't be read").len();
    let core = MockCore::start().await;
    let d = dirs();
    let mut s1 = site("s1", "default", "admin");
    s1.models = Some(vec![json!("TEST-GW")]);
    let f = Fixture::start(vec![s1], Duration::ZERO).await;
    let (r, env) = integrated(&core, &d, &f, tuning(&d)).await;
    let ask = async |n: usize| {
        core.with(|s| {
            s.wanted_pictures = vec![picket_api::unifi::WantedPicture {
                model: "TEST-GW".into(),
                held: None,
            }];
        });
        core.changed(&core.set_config(&doc(json!({
            "secrets": {"id": env}, "unifi": {"controller": f.config()},
            "controller_refresh": format!("{n:016x}"), "controller_authority": grant("gen1"),
        }))));
        assert!(wait_until(T, || f.reads_of("/models") == n).await);
    };
    ask(1).await;
    assert!(wait_until(T, || warnings() == 1).await);
    ask(2).await;
    // Read again, the list is there: what core gets shows that the second try is over.
    f.with(|s| s.sites[0].models = Some(Vec::new()));
    ask(3).await;
    assert!(wait_until(T, || core.with(|s| s.pictures.len() == 1)).await);
    assert_eq!(warnings(), 1);
    r.shutdown().await;
}

/// A withdrawal, or a replacement that comes with a new config, that `state.json` can't keep
/// still takes the stored assignment away: a restart without core applies none, rather than the
/// superseded one until its lease ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_that_cant_be_saved_leaves_no_assignment_to_restart_with() {
    use std::os::unix::fs::PermissionsExt as _;
    for replaced in [false, true] {
        let core = MockCore::start().await;
        let d = dirs();
        write_edge_json(&d.config, Some(&core), json!({}));
        core.set_config(&doc(json!({})));
        let r = start(&d, tuning(&d)).await;
        let edge = Arc::clone(&r.edge);
        let a = picket_api::unifi::Assignment {
            site: "s1".into(),
            generation: "g1".into(),
            ..Default::default()
        };
        let bytes = serde_json::to_vec(&a).unwrap();
        let id = picket_api::ids::object_id(&bytes);
        let fp = edge.identity.fp_path();
        core.with(|s| s.objects.insert(format!("assignments/{fp}/{id}.json"), bytes));
        let now = jiff::Timestamp::now().as_second();
        let lease = |id: &str| json!({"id": id, "observed_at": now - 10, "expires_at": now + 3600});
        let m = core.set_config(&doc(
            json!({"unifi": {"controller": {"generation": "g1"}}, "assignment": lease(&id)}),
        ));
        core.changed(&m);
        let stored = d.data.join(format!("assignments/{id}.json"));
        assert!(wait_until(T, || edge.assignment.held().is_some() && stored.exists()).await);
        // `state.json` can't be replaced while its directory takes no new files.
        let mode = |m: u32| std::fs::set_permissions(&d.data, std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o500);
        let other = serde_json::to_vec(&picket_api::unifi::Assignment {
            adoption_known: true,
            ..a
        })
        .unwrap();
        let other_id = picket_api::ids::object_id(&other);
        core.with(|s| {
            s.objects
                .insert(format!("assignments/{fp}/{other_id}.json"), other)
        });
        let next = if replaced {
            // Another assignment, under another config.
            json!({"unifi": {"controller": {"generation": "g1"}}, "edge": {"id": "e-01", "name": "renamed"},
                "assignment": lease(&other_id)})
        } else {
            json!({"unifi": {"controller": {"generation": "g1"}}})
        };
        let m = core.set_config(&doc(next));
        core.changed(&m);
        let now_held = || edge.assignment.held().map(|h| h.lease.id.clone());
        let expected = replaced.then_some(other_id);
        let gone = wait_until(T, || now_held() == expected && !stored.exists()).await;
        r.shutdown().await;
        mode(0o700);
        assert!(gone, "replaced {replaced}: it stops, and its stored copy goes");
        let st: serde_json::Value =
            serde_json::from_slice(&std::fs::read(d.data.join("state.json")).unwrap()).unwrap();
        assert!(
            !st["unifi_assignment"].is_null(),
            "replaced {replaced}: the save failed: {st}"
        );
        drop(core);
        let r = start(&d, tuning(&d)).await;
        assert!(r.edge.assignment.held().is_none(), "replaced {replaced}");
        r.shutdown().await;
    }
}

/// #2567: while `state.json` can't be written, the edge goes on under the assignment and the lease that
/// core sends now, and stores them once it can. A restart meanwhile never applies an assignment that
/// core replaced, nor a lease that core made shorter, unless the file of that can't be deleted either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_assignment_that_cant_be_saved_is_applied_and_saved_later() {
    use picket_edge::assignment::Assignments;
    use std::os::unix::fs::PermissionsExt as _;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    core.set_config(&doc(json!({})));
    let r = start(&d, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);
    let fp = edge.identity.fp_path();
    // Each its own assignment, told apart by its profile.
    let ids: Vec<String> = ["p0", "p1", "p2", "p3"]
        .iter()
        .map(|profile| {
            let a = picket_api::unifi::Assignment {
                site: (*profile).into(),
                generation: "g1".into(),
                ..Default::default()
            };
            let bytes = serde_json::to_vec(&a).unwrap();
            let id = picket_api::ids::object_id(&bytes);
            core.with(|s| s.objects.insert(format!("assignments/{fp}/{id}.json"), bytes));
            id
        })
        .collect();
    let now = jiff::Timestamp::now().as_second();
    let offer = |id: &str, ends: i64, observed: i64, name: &str| {
        let m = core.set_config(&doc(json!({
            "unifi": {"controller": {"generation": "g1"}}, "edge": {"id": "e-01", "name": name},
            "assignment": {"id": id, "observed_at": now + observed, "expires_at": now + ends},
        })));
        core.changed(&m);
    };
    let applied = |id: &str, ends: i64| {
        let held = edge.assignment.held().map(|h| h.lease.clone());
        held.is_some_and(|l| l.id == id && l.expires_at == now + ends)
    };
    let after_restart = || {
        let layout = picket_edge::paths::DataLayout::new(&d.data);
        let state = picket_edge::state::StateStore::load(&layout.state_json()).unwrap();
        let held = Assignments::load(&layout, &state.get()).held();
        held.map(|h| (h.lease.id.clone(), h.lease.expires_at - now))
    };
    let mode = |dir: &str, m: u32| {
        std::fs::set_permissions(d.data.join(dir), std::fs::Permissions::from_mode(m)).unwrap();
    };
    offer(&ids[0], 3600, -50, "one");
    assert!(wait_until(T, || applied(&ids[0], 3600)).await);
    assert!(wait_until(T, || after_restart() == Some((ids[0].clone(), 3600))).await);

    mode("", 0o500);
    // Renewed: a restart has the same assignment under the earlier end.
    offer(&ids[0], 5000, -40, "one");
    assert!(wait_until(T, || applied(&ids[0], 5000)).await);
    assert_eq!(after_restart(), Some((ids[0].clone(), 3600)));
    // Shorter than what is stored.
    offer(&ids[0], 1000, -30, "one");
    assert!(wait_until(T, || applied(&ids[0], 1000)).await);
    assert!(wait_until(T, || after_restart().is_none()).await);
    // Replaced under the same config, then with another one.
    offer(&ids[1], 3600, -20, "one");
    assert!(wait_until(T, || applied(&ids[1], 3600)).await);
    assert_eq!(after_restart(), None);
    // It is in use, so the edge didn't fail to take it. A round is over once the next one fetches.
    for again in ["again", "and again"] {
        let n = core.with(|s| s.fetches.len());
        core.changed(again);
        assert!(wait_until(T, || core.with(|s| s.fetches.len()) > n).await);
    }
    let failure = edge
        .convergence
        .load()
        .activation
        .as_ref()
        .and_then(|a| a.failure.clone());
    assert_eq!(failure, None);
    offer(&ids[2], 3600, -10, "two");
    assert!(wait_until(T, || applied(&ids[2], 3600)).await);
    assert_eq!(after_restart(), None);
    mode("", 0o700);
    core.changed(&core.set_config(&doc(json!({
        "unifi": {"controller": {"generation": "g1"}}, "edge": {"id": "e-01", "name": "two"},
        "flush": {"dns": "1111111111111111"},
        "assignment": {"id": ids[2], "observed_at": now - 10, "expires_at": now + 3600},
    }))));
    assert!(wait_until(T, || after_restart() == Some((ids[2].clone(), 3600))).await);

    // Core has only a release to offer by the time the disk takes writes.
    mode("", 0o500);
    offer(&ids[1], 3600, -9, "two");
    assert!(wait_until(T, || applied(&ids[1], 3600)).await);
    let update = core.update_only(Value::Null, Value::Null);
    let fetched = || edge.convergence.load().fetched.as_deref() == Some(update.as_str());
    assert!(wait_until(T, fetched).await);
    mode("", 0o700);
    edge.fetch_now.notify_one();
    assert!(wait_until(T, || after_restart() == Some((ids[1].clone(), 3600))).await);
    offer(&ids[2], 3600, -8, "two");
    assert!(wait_until(T, || after_restart() == Some((ids[2].clone(), 3600))).await);

    // Neither the write nor the deletion works.
    mode("assignments", 0o500);
    mode("", 0o500);
    // A shorter lease: a restart would have the longer one.
    offer(&ids[2], 1000, -7, "two");
    assert!(wait_until(T, || applied(&ids[2], 1000)).await);
    assert_eq!(after_restart(), Some((ids[2].clone(), 3600)));
    mode("", 0o700);
    mode("assignments", 0o700);
    edge.fetch_now.notify_one();
    assert!(wait_until(T, || after_restart() == Some((ids[2].clone(), 1000))).await);
    // Another assignment.
    mode("assignments", 0o500);
    mode("", 0o500);
    offer(&ids[3], 3600, -5, "two");
    assert!(wait_until(T, || applied(&ids[3], 3600)).await);
    // Later rounds only try to store it.
    for again in ["again", "and again"] {
        let n = core.with(|s| s.fetches.len());
        core.changed(again);
        assert!(wait_until(T, || core.with(|s| s.fetches.len()) > n).await);
    }
    let key = format!("assignments/{fp}/{}.json", ids[3]);
    assert_eq!(core.with(|s| s.object_gets[&key]), 1, "fetched once");
    assert!(applied(&ids[3], 3600));
    // It is stored once the disk takes writes, though core has only a release to offer by then.
    let update = core.update_only(Value::Null, Value::Null);
    let fetched = || edge.convergence.load().fetched.as_deref() == Some(update.as_str());
    assert!(wait_until(T, fetched).await);
    assert_eq!(after_restart(), Some((ids[2].clone(), 1000)));
    mode("", 0o700);
    mode("assignments", 0o700);
    edge.fetch_now.notify_one();
    assert!(wait_until(T, || after_restart() == Some((ids[3].clone(), 3600))).await);
    r.shutdown().await;
}

/// A release-only reply supersedes the last manifest: the controller grant it carried goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_only_reply_withdraws_the_grant() {
    let core = MockCore::start().await;
    let d = dirs();
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let (r, _) = integrated(&core, &d, &f, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);
    assert!(edge.controller.requests().authority.is_some());
    core.update_only(Value::Null, Value::Null);
    assert!(wait_until(T, || edge.controller.requests().authority.is_none()).await);
    r.shutdown().await;
}

// Port-53 NAT rules (#729)

mod nat_rules {
    use super::*;
    use picket_api::unifi_nat::{Family, NatIntent, NatRule, NatState, RuleState};
    use picket_edge::controller::{dns_firewall, nat};
    use picket_unifi::ledger::TrackedResource;

    /// What `state.json` keeps, in memory, and how many more times writing is allowed (`None`:
    /// always).
    #[derive(Default)]
    struct Mem(
        Mutex<BTreeMap<String, NatRule>>,
        AtomicUsize,
        Mutex<Option<usize>>,
        /// Whether each next save fails, in turn (then they succeed).
        Mutex<std::collections::VecDeque<bool>>,
    );

    #[async_trait::async_trait]
    impl nat::Store for Mem {
        fn reserved(&self, _: &NatRule) -> bool {
            true // Simulate immediate confirmation in the standalone reconciler tests.
        }

        async fn save(&self, local: &BTreeMap<String, NatRule>) -> Result<(), String> {
            if self.3.lock().unwrap().pop_front() == Some(true) {
                return Err("disk full".into());
            }
            *self.0.lock().unwrap() = local.clone();
            self.1.fetch_add(1, SeqCst);
            Ok(())
        }

        async fn may_write(&self) -> Result<(), ControllerError> {
            match &mut *self.2.lock().unwrap() {
                Some(0) => Err(ControllerError::new(code::NOT_GRANTED, "revoked")),
                Some(n) => {
                    *n -= 1;
                    Ok(())
                }
                None => Ok(()),
            }
        }

        fn still_open(&self) -> Result<(), ControllerError> {
            Ok(())
        }
    }

    /// Core and one edge's `state.json`: core lists every rule it knows, marking for
    /// removal those no intent of the generation wants, and keeps what the edge reports as core
    /// does.
    #[derive(Default)]
    struct Sim {
        core: BTreeMap<String, NatRule>,
        store: Mem,
    }

    impl Sim {
        async fn pass(
            &mut self,
            c: &ControllerClient,
            x: &nat::Context,
            intents: &[NatIntent],
        ) -> nat::Outcome {
            let keys: std::collections::BTreeSet<&str> = intents
                .iter()
                .filter(|i| i.generation == x.generation)
                .map(|i| i.key.as_str())
                .collect();
            let known: Vec<NatRule> = self
                .core
                .values()
                .map(|r| NatRule {
                    marker: r.marker.clone(),
                    key: r.key.clone(),
                    generation: r.generation.clone(),
                    edge: r.edge.clone(),
                    network: r.network.clone(),
                    family: r.family,
                    rule_id: r.rule_id.clone(),
                    target: r.target,
                    remove: !keys.contains(r.key.as_str()),
                    ..Default::default()
                })
                .collect();
            let local = self.store.0.lock().unwrap().clone();
            let out = nat::reconcile(c, x, intents, &known, &local, &self.store).await;
            for (m, r) in &out.rules {
                if r.state == RuleState::Removed {
                    self.core.remove(m);
                } else {
                    self.core.insert(m.clone(), r.clone());
                }
            }
            out
        }

        async fn pass_one(
            &mut self,
            c: &ControllerClient,
            x: &nat::Context,
            intent: &NatIntent,
        ) -> nat::Outcome {
            self.pass(c, x, std::slice::from_ref(intent)).await
        }

        /// The rules Picket owns now, by key.
        fn owned(&self) -> BTreeMap<String, String> {
            self.core
                .values()
                .filter(|r| r.state == RuleState::Owned)
                .filter_map(|r| r.rule_id.clone().map(|id| (r.key.clone(), id)))
                .collect()
        }
    }

    fn ctx() -> nat::Context {
        nat::Context {
            site: Some("default".to_owned()),
            generation: "g1".into(),
            now: 1_800_000_000,
            boot: 1_000,
            absent: BTreeMap::new(),
            removed: std::collections::BTreeSet::new(),
            stuck: BTreeMap::new(),
            ids: Arc::default(),
        }
    }

    fn intent(key: &str, network: &str, family: Family, target: Option<&str>) -> NatIntent {
        NatIntent {
            key: key.into(),
            generation: "g1".into(),
            edge: "e1".into(),
            network: network.into(),
            network_name: Some(network.into()),
            family,
            target: target.map(|t| t.parse().unwrap()),
        }
    }

    fn managed(key: &str, target: &str) -> NatIntent {
        intent(key, "s1n2", Family::Ipv4, Some(target))
    }

    /// An administrator's rule: port 443 of the Default network to a server.
    fn admin_rule() -> Value {
        json!({
            "_id": "admin1", "type": "DNAT", "description": "web server", "enabled": true,
            "in_interface": "s1n1", "ip_version": "IPV4", "protocol": "tcp", "ip_address": "192.168.1.50",
            "port": "443", "destination_filter": {"filter_type": "ADDRESS_AND_PORT", "address": "", "port": "443"},
            "source_filter": {"filter_type": "NONE"}
        })
    }

    async fn with_nat(rules: Vec<Value>) -> Fixture {
        let mut s = site("s1", "default", "admin");
        s.nat = Some(rules);
        Fixture::start(vec![s], Duration::ZERO).await
    }

    async fn nat_setup(rules: Vec<Value>) -> (Fixture, ControllerClient, Sim, nat::Context) {
        let f = with_nat(rules).await;
        let c = client(&f.config());
        (f, c, Sim::default(), ctx())
    }

    fn serve_nat(core: &MockCore, env: &str, f: &Fixture, intents: &[NatIntent], known: &[NatRule]) {
        let m = core.set_config(&doc(json!({
            "secrets": {"id": env},
            "unifi": {"controller": f.config()},
            "controller_authority": grant("gen1"),
            "controller_nat": intents,
            "controller_nat_rules": known,
        })));
        core.changed(&m);
    }

    fn nat_rule_in_state(r: &Running, state: RuleState) -> Option<NatRule> {
        r.edge
            .state
            .get()
            .applied
            .controller_nat_rules
            .values()
            .find(|v| v.state == state)
            .cloned()
    }

    /// Drives a managed NAT intent through Core's two-step reservation (`Creating` -> `Owned`)
    /// and returns the resulting owned rule record.
    async fn reserve_and_own_nat(
        core: &MockCore,
        r: &Running,
        env: &str,
        f: &Fixture,
        intent: &NatIntent,
    ) -> NatRule {
        serve_nat(core, env, f, std::slice::from_ref(intent), &[]);
        assert!(wait_until(T, || nat_rule_in_state(r, RuleState::Creating).is_some()).await);
        let rec = nat_rule_in_state(r, RuleState::Creating).unwrap();
        serve_nat(
            core,
            env,
            f,
            std::slice::from_ref(intent),
            std::slice::from_ref(&rec),
        );
        assert!(wait_until(T, || nat_rule_in_state(r, RuleState::Owned).is_some()).await);
        nat_rule_in_state(r, RuleState::Owned).unwrap()
    }

    use picket_edge::controller::dns_allow::Redirects;

    struct AlwaysGate;

    #[async_trait::async_trait]
    impl picket_edge::controller::dns_firewall::Gate for AlwaysGate {
        async fn may_write(&self) -> Result<(), ControllerError> {
            Ok(())
        }

        fn still_open(&self) -> Result<(), ControllerError> {
            Ok(())
        }
    }

    fn prepare_trial_handoff(d: &Dirs, active_cfg_hash: &str, run_id: &str) {
        use picket_edge_update::release::{HANDOFF, Handoff};
        use picket_edge_update::snapshot::NAME as SNAPSHOT_NAME;

        std::fs::create_dir_all(d.data.join(SNAPSHOT_NAME)).unwrap();
        let current_link = d.data.join("current");
        if std::fs::symlink_metadata(&current_link).is_err() {
            std::os::unix::fs::symlink(picket_api::release_version(), &current_link).unwrap();
        }
        let policy_bytes = serde_json::to_vec(&(
            active_cfg_hash,
            BTreeMap::<&str, (&str, bool)>::new(),
            BTreeMap::<&str, &str>::new(),
            None::<&str>,
        ))
        .unwrap();
        let handoff = Handoff {
            version: picket_api::release_version().to_owned(),
            result_id: run_id.into(),
            policy: *blake3::hash(&policy_bytes).as_bytes(),
            bound_listeners: 1,
        };
        std::fs::write(d.data.join(HANDOFF), serde_json::to_vec(&handoff).unwrap()).unwrap();
    }

    #[tokio::test]
    async fn core_knows_the_marker_before_a_redirect_is_created() {
        let core = MockCore::start().await;
        let d = dirs();
        let f = with_nat(vec![]).await;
        let (r, env) = integrated(&core, &d, &f, tuning(&d)).await;
        let mut intent = managed("k4", "192.0.2.1:5353");
        intent.generation = "gen1".into();
        serve_nat(&core, &env, &f, std::slice::from_ref(&intent), &[]);
        assert!(wait_until(T, || nat_rule_in_state(&r, RuleState::Creating).is_some()).await);
        let rec = nat_rule_in_state(&r, RuleState::Creating).unwrap();
        assert!(rec.rule_id.is_none());
        assert_eq!(count(&f, Method::POST), 0);
        serve_nat(
            &core,
            &env,
            &f,
            std::slice::from_ref(&intent),
            std::slice::from_ref(&rec),
        );
        assert!(wait_until(T, || nat_rule_in_state(&r, RuleState::Owned).is_some()).await);
        assert_eq!(
            nat_rule_in_state(&r, RuleState::Owned).unwrap().marker,
            rec.marker
        );
        assert_eq!(count(&f, Method::POST), 1);
        r.shutdown().await;
    }

    /// A WireGuard server's network gets its redirect as a LAN's does. UniFi refuses to delete the network
    /// until the redirect is gone. Other VPNs are read as such.
    #[tokio::test]
    async fn a_wireguard_servers_network_can_be_deleted_once_its_redirect_is_gone() {
        const WG: &str = "00000000000000000000000a";
        let mut s = site("s1", "default", "admin");
        s.networks.clear();
        for (id, purpose, kind) in [
            (WG, "remote-user-vpn", "wireguard-server"),
            ("00000000000000000000000b", "remote-user-vpn", "openvpn-server"),
            ("00000000000000000000000c", "vpn-client", "wireguard-client"),
        ] {
            s.networks.push(
                json!({"_id": id, "name": kind, "purpose": purpose, "vpn_type": kind, "enabled": true,
                "ip_subnet": "198.51.100.1/24"}),
            );
        }
        s.nat = Some(vec![]);
        s.enable_zone_firewall();
        let f = Fixture::start(vec![s], Duration::ZERO).await;
        let c = client(&f.config());
        let read = read::read(&c, &f.config(), "r1".into()).await;
        let vpns: Vec<_> = read.site.unwrap().networks.iter().map(|n| n.vpn).collect();
        assert_eq!(vpns, [Some(picket_api::unifi::Vpn::WireguardServer), None, None]);

        let path = format!("/proxy/network/api/s/default/rest/networkconf/{WG}");
        let delete = || f.with(|s| s.call(&Method::DELETE, &path, None)).0;
        let (mut sim, x) = (Sim::default(), ctx());
        let intent = intent("wg", WG, Family::Ipv4, Some("198.51.100.1:5335"));
        sim.pass(&c, &x, std::slice::from_ref(&intent)).await;
        assert_eq!(sim.owned().len(), 1);
        assert_eq!(
            f.with(|s| s.sites[0].nat.as_ref().unwrap()[0]["in_interface"].clone()),
            WG
        );
        assert_eq!(delete(), 400);
        sim.pass(&c, &x, &[]).await;
        assert!(sim.core.is_empty());
        assert_eq!(delete(), 200);
    }

    /// A route-based IPsec tunnel is read with its interface and the other site's networks. Whatever isn't as
    /// known is no such tunnel, and never fails the read.
    #[tokio::test]
    async fn only_a_route_based_ipsec_tunnel_is_read_as_one() {
        let ipsec = |change: Value| {
            let mut n = json!({"_id": "00000000000000000000000a", "name": "Branch", "purpose": "site-vpn",
                "vpn_type": "ipsec-vpn", "enabled": true, "ifname": "vti64", "ipsec_dynamic_routing": true,
                "remote_vpn_subnets": ["203.0.113.0/24", "10.50.0.0/16"]});
            for (k, v) in change.as_object().unwrap() {
                n[k] = v.clone();
            }
            n
        };
        let many: Vec<String> = (0..65).map(|i| format!("10.{i}.0.0/16")).collect();
        for (change, known) in [
            (json!({}), true),
            (json!({"ipsec_dynamic_routing": false}), false),
            (json!({"ipsec_dynamic_routing": null}), false),
            (json!({"vpn_type": "openvpn-site-to-site"}), false),
            (json!({"ifname": ""}), false),
            (json!({"ifname": "vti64;x"}), false),
            (json!({"ifname": 64}), false),
            (json!({"remote_vpn_subnets": []}), false),
            (json!({"remote_vpn_subnets": ["203.0.113.0/24", "branch"]}), false),
            (json!({"remote_vpn_subnets": "203.0.113.0/24"}), false),
            (json!({"remote_vpn_subnets": many}), false),
        ] {
            let mut s = site("s1", "default", "admin");
            s.networks = vec![ipsec(change.clone())];
            let f = Fixture::start(vec![s], Duration::ZERO).await;
            let read = read::read(&client(&f.config()), &f.config(), "r1".into()).await;
            assert!(read.complete, "{change}: {:?}", read.error);
            assert_eq!(read.check(), Ok(()), "{change}");
            let n = read.site.unwrap().networks.swap_remove(0);
            assert_eq!(
                n.vpn,
                known.then_some(picket_api::unifi::Vpn::IpsecSite),
                "{change}"
            );
            let want = picket_api::unifi::Tunnel {
                interface: "vti64".into(),
                remote: vec!["203.0.113.0/24".into(), "10.50.0.0/16".into()],
            };
            assert_eq!(n.tunnel, known.then_some(want), "{change}");
        }

        // Another VPN between sites that has no such tunnel, and its networks.
        for (other, known) in [
            (json!({"remote_vpn_subnets": ["10.50.3.0/24"]}), false),
            (
                json!({"remote_vpn_subnets": ["10.60.0.0/16", "10.0.0.0/8"]}),
                false,
            ),
            (
                json!({"remote_vpn_subnets": ["10.50.3.0/24"], "vpn_type": "openvpn-site-to-site"}),
                false,
            ),
            (json!({"remote_vpn_subnets": ["branch"]}), false),
            (json!({"remote_vpn_subnets": null}), false),
            (json!({"remote_vpn_subnets": ["10.60.0.0/16"]}), true),
            (
                json!({"remote_vpn_subnets": ["10.50.3.0/24"], "enabled": false}),
                true,
            ),
        ] {
            let mut s = site("s1", "default", "admin");
            let mut policy_based =
                ipsec(json!({"_id": "00000000000000000000000b", "ipsec_dynamic_routing": false}));
            for (k, v) in other.as_object().unwrap() {
                policy_based[k] = v.clone();
            }
            s.networks = vec![policy_based, ipsec(json!({}))];
            let f = Fixture::start(vec![s], Duration::ZERO).await;
            let read = read::read(&client(&f.config()), &f.config(), "r1".into()).await;
            assert_eq!((read.complete, read.check()), (true, Ok(())), "{:?}", read.error);
            let told = read
                .site
                .unwrap()
                .networks
                .iter()
                .map(|n| n.tunnel.is_some())
                .collect::<Vec<_>>();
            assert_eq!(told, [known, false], "{other}");
        }

        // More ranges than an inventory may hold: none of the tunnels, whatever order UniFi lists them in.
        for (tunnels, known) in [(16, 16), (17, 0)] {
            let mut s = site("s1", "default", "admin");
            let each = (0..tunnels).map(|i| {
                let id = format!("{i:024x}");
                ipsec(json!({"_id": id, "ifname": format!("vti{i}"), "remote_vpn_subnets": many[..64]}))
            });
            s.networks = each.collect();
            let f = Fixture::start(vec![s], Duration::ZERO).await;
            let read = read::read(&client(&f.config()), &f.config(), "r1".into()).await;
            assert_eq!((read.complete, read.check()), (true, Ok(())), "{:?}", read.error);
            let networks = read.site.unwrap().networks;
            assert_eq!(networks.iter().filter(|n| n.tunnel.is_some()).count(), known);
        }
    }

    /// Core grants writes and asks for `intents`, then ends the grant alone as the edge asks it to
    /// confirm the write that follows. The edge isn't told, so the manifest it holds still grants
    /// it. Returns once the pass that asked is over.
    async fn ends_the_grant_at_the_write(
        core: &MockCore,
        r: &Running,
        f: &Fixture,
        env: &str,
        intents: &[NatIntent],
        known: &[NatRule],
    ) {
        let mut steps = core.step_config_fetches();
        serve_nat(core, env, f, intents, known);
        let mut reads = None;
        while reads.is_none()
            && let Ok(Some((inm, permit))) = tokio::time::timeout(T, steps.recv()).await
        {
            let held = r.edge.controller.requests();
            // A pass that began with the manifest before this one may ask as well.
            if inm.is_none() && held.authority.is_some() && held.nat_rules == known {
                core.set_config(&doc(json!({
                    "secrets": {"id": env},
                    "unifi": {"controller": f.config()},
                    "controller_nat": intents,
                    "controller_nat_rules": known,
                })));
                reads = Some(f.reads_of("/stat/sta"));
            }
            #[expect(clippy::let_underscore_must_use, reason = "the fetch may have given up")]
            let _ = permit.send(());
        }
        let reads = reads.expect("the edge asked core before it wrote");
        core.resume_config_fetches();
        // The worker reads the controller again only once the pass is over.
        r.edge.controller.hint();
        assert!(
            wait_until(T, || f.reads_of("/stat/sta") > reads).await,
            "the pass that asked core ends"
        );
    }

    /// Core's grant ends while the edge is about to create a redirect: none is created.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn no_redirect_is_created_once_core_ends_the_grant() {
        let core = MockCore::start().await;
        let d = dirs();
        let f = with_nat(vec![]).await;
        let (r, env) = integrated(&core, &d, &f, tuning(&d)).await;
        let mut intent = managed("k4", "192.0.2.1:5353");
        intent.generation = "gen1".into();
        serve_nat(&core, &env, &f, std::slice::from_ref(&intent), &[]);
        assert!(wait_until(T, || nat_rule_in_state(&r, RuleState::Creating).is_some()).await);
        let rec = nat_rule_in_state(&r, RuleState::Creating).unwrap();
        ends_the_grant_at_the_write(&core, &r, &f, &env, &[intent], &[rec]).await;
        assert!(f.writes_seen().is_empty(), "{:?}", f.writes_seen());
        r.shutdown().await;
    }

    /// The same for the gateway's own DNS block policies, which the edge creates as soon as it is
    /// granted writes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn no_block_policy_is_created_once_core_ends_the_grant() {
        let core = MockCore::start().await;
        let d = dirs();
        let f = with_zone_firewall().await;
        write_edge_json(&d.config, Some(&core), json!({}));
        core.set_config(&doc(json!({})));
        let r = start(&d, tuning(&d)).await;
        assert!(wait_until(T, || core.edge_secrets_key().is_some()).await);
        let env = core.seal_secrets(&core.edge_secrets_key().unwrap(), &[("unifi_key", "r1", KEY)]);
        let m = core.set_config(&doc(json!({
            "secrets": {"id": env}, "unifi": {"controller": f.config()},
        })));
        core.changed(&m);
        assert!(wait_until(T, || core.with(|s| s.inventories.iter().any(|i| i.complete))).await);
        ends_the_grant_at_the_write(&core, &r, &f, &env, &[], &[]).await;
        assert!(f.writes_seen().is_empty(), "{:?}", f.writes_seen());
        r.shutdown().await;
    }

    /// A redirect changed in UniFi is put back after any complete read, a hinted one too, not
    /// only at the next periodic pass.
    #[tokio::test]
    async fn a_hinted_read_checks_the_redirects() {
        let core = MockCore::start().await;
        let d = dirs();
        let f = with_nat(vec![]).await;
        let (r, env) = integrated(&core, &d, &f, tuning(&d)).await;
        let mut intent = managed("k4", "192.0.2.1:5353");
        intent.generation = "gen1".into();
        reserve_and_own_nat(&core, &r, &env, &f, &intent).await;
        let verified = || {
            r.edge
                .state
                .get()
                .applied
                .controller_nat
                .get("k4")
                .is_some_and(|x| x.state == NatState::Verified)
        };
        assert!(wait_until(T, verified).await);
        // An administrator sends the redirect elsewhere; a webhook asks for a read.
        f.with(|s| s.sites[0].nat.as_mut().unwrap()[0]["port"] = json!("53"));
        let puts = count(&f, Method::PUT);
        r.edge.controller.hint();
        assert!(
            wait_until(T, || count(&f, Method::PUT) > puts
                && rules(&f)[0]["port"] == "5353")
            .await,
            "{:?}",
            rules(&f)
        );
        r.shutdown().await;
    }

    /// A redirect that isn't written as core took the grant back is no fault of UniFi's: no warning says
    /// so, which nothing would end while the grant is gone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_redirect_write_without_a_grant_raises_no_unifi_warning() {
        let core = MockCore::start().await;
        let d = dirs();
        let f = with_nat(vec![]).await;
        let (r, env) = integrated(&core, &d, &f, tuning(&d)).await;
        let mut intent = managed("k4", "192.0.2.1:5353");
        intent.generation = "gen1".into();
        serve_nat(&core, &env, &f, std::slice::from_ref(&intent), &[]);
        assert!(wait_until(T, || nat_rule_in_state(&r, RuleState::Creating).is_some()).await);
        let rec = nat_rule_in_state(&r, RuleState::Creating).unwrap();
        // The pass that reserved it is over before the one to look at begins: a read follows it.
        core.set_config(&doc(json!({
            "secrets": {"id": env}, "unifi": {"controller": f.config()},
            "controller_nat": [intent], "controller_nat_rules": [rec],
        })));
        core.changed(&core.config_id());
        assert!(wait_until(T, || r.edge.controller.requests().authority.is_none()).await);
        let reads = f.reads_of("/stat/device");
        r.edge.controller.hint();
        assert!(wait_until(T, || f.reads_of("/stat/device") > reads).await);
        let mut steps = core.step_config_fetches();
        serve_nat(&core, &env, &f, &[intent], &[rec]);
        // Core confirms the create once before the edge prepares it, and not again at its request.
        let mut asked = 0;
        while asked < 2 {
            let (inm, permit) = tokio::time::timeout(T, steps.recv()).await.unwrap().unwrap();
            asked += usize::from(inm.is_none());
            if asked == 2 {
                core.set_config(&doc(json!({
                    "secrets": {"id": env}, "unifi": {"controller": f.config()},
                })));
            }
            permit.send(()).unwrap();
        }
        core.resume_config_fetches();
        drop(steps);
        let result = || r.edge.state.get().applied.controller_nat.get("k4").cloned();
        let refused = || {
            result()
                .and_then(|x| x.error)
                .is_some_and(|e| e.code == code::NOT_GRANTED)
        };
        assert!(wait_until(T, refused).await, "{:?}", result());
        assert_eq!(
            result().unwrap().state,
            NatState::Failed,
            "refused at its request"
        );
        assert!(rules(&f).is_empty());
        let warned = r.edge.conditions.is_set("unifi_nat", Some("failed"));
        assert!(!warned, "{:?}", r.edge.conditions.snapshot());
        r.shutdown().await;
    }

    /// Core drops a redirect while the edge is about to open the firewall for it: nothing is opened, though
    /// core still grants writes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_firewall_isnt_opened_for_a_redirect_core_dropped_meanwhile() {
        let core = MockCore::start().await;
        let d = dirs();
        let f = with_zone_firewall().await;
        let (r, env) = integrated(&core, &d, &f, tuning(&d)).await;
        assert!(wait_until(T, || firewall_policies(&f).len() == 12).await);
        let mut intent = managed("k4", "192.0.2.1:5353");
        intent.generation = "gen1".into();
        let mut steps = core.step_config_fetches();
        serve_nat(&core, &env, &f, &[intent], &[]);
        loop {
            let (inm, permit) = tokio::time::timeout(T, steps.recv()).await.unwrap().unwrap();
            if inm.is_none() {
                assert!(!r.edge.controller.requests().nat.is_empty());
                serve_nat(&core, &env, &f, &[], &[]);
                permit.send(()).unwrap();
                break;
            }
            permit.send(()).unwrap();
        }
        core.resume_config_fetches();
        drop(steps);
        assert!(wait_until(T, || r.edge.controller.requests().nat.is_empty()).await);
        // The passes after this read are over once the next one begins.
        for _ in 0..2 {
            let reads = f.reads_of("/stat/device");
            r.edge.controller.hint();
            assert!(wait_until(T, || f.reads_of("/stat/device") > reads).await);
        }
        assert_eq!(f.writes_seen().len(), 12, "{:?}", f.writes_seen());
        r.shutdown().await;
    }

    /// A redirect that core wants gone goes before the policy that lets its DNS through: stopped between
    /// the two, the network would have no DNS.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_redirect_goes_before_its_way_through_the_firewall() {
        let core = MockCore::start().await;
        let d = dirs();
        let f = with_zone_firewall().await;
        let (r, env) = integrated(&core, &d, &f, tuning(&d)).await;
        let mut intent = managed("k4", "192.0.2.1:5353");
        intent.generation = "gen1".into();
        let mut rec = reserve_and_own_nat(&core, &r, &env, &f, &intent).await;
        let allow = || {
            let all = firewall_policies(&f);
            let allow = |p: &&Value| p["name"].as_str().unwrap().starts_with("PicketEdge:DNS-Allow4:");
            all.iter()
                .find(allow)
                .map(|p| p["id"].as_str().unwrap().to_owned())
        };
        assert!(wait_until(T, || allow().is_some()).await);
        let policy = allow().unwrap();
        rec.remove = true;
        serve_nat(&core, &env, &f, &[], &[rec]);
        assert!(wait_until(T, || rules(&f).is_empty() && allow().is_none()).await);
        let deleted = |what: &str| {
            let writes = f.writes_seen();
            let hit = |(m, p): &(Method, String)| *m == Method::DELETE && p.contains(what);
            writes.iter().position(hit).unwrap()
        };
        assert!(deleted("/nat/") < deleted(&policy), "{:?}", f.writes_seen());
        r.shutdown().await;
    }

    /// An edge with the firewall helper, whose networks are all on `lo`.
    async fn with_helper(
        core: &MockCore,
        d: &Dirs,
        f: &Fixture,
    ) -> (Running, String, crate::helperkit::Helper) {
        let helper = crate::helperkit::start();
        let mut t = tuning(d);
        t.firewall.socket = helper.path.clone();
        t.interfaces = Some(picket_edge::dns::interfaces::Interfaces::simulated(
            picket_edge::testkit::link_table("lo"),
        ));
        let (r, env) = integrated(core, d, f, t).await;
        (r, env, helper)
    }

    /// Core's config and assignment redirect `intent`'s network, so the helper looks for the redirect.
    fn redirect_on_the_helper(
        core: &MockCore,
        r: &Running,
        env: &str,
        f: &Fixture,
        intent: &NatIntent,
        known: &[NatRule],
    ) {
        let a = picket_api::unifi::Assignment {
            site: "s1".into(),
            generation: "gen1".into(),
            networks: vec![picket_api::unifi::NetworkAssignment {
                id: intent.network.clone(),
                subnets: picket_edge::testkit::SUBNETS.map(Into::into).to_vec(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let bytes = serde_json::to_vec(&a).unwrap();
        let id = picket_api::ids::object_id(&bytes);
        let object = format!("assignments/{}/{id}.json", r.edge.identity.fp_path());
        core.with(|s| s.objects.insert(object, bytes));
        let now = jiff::Timestamp::now().as_second(); // flaky-ok: a lease far from its end
        let port = crate::dns::free_dualstack_port();
        let m = core.set_config(&doc(json!({
            "listeners": [{"id": "lan-dns", "proto": "dns", "bind": format!("[::]:{port}")}],
            "secrets": {"id": env},
            "unifi": {
                "controller": f.config(),
                "networks": [{"network": intent.network, "redirect": true}],
            },
            "assignment": {"id": id, "observed_at": now - 10, "expires_at": now + 3600},
            "controller_authority": grant("gen1"),
            "controller_nat": [intent],
            "controller_nat_rules": known,
        })));
        core.changed(&m);
    }

    /// The helper no longer finds a redirect of Picket's: the edge reads the controller at once and
    /// puts the rule right, and doesn't read again while the redirect stays missing (#2552).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_missing_redirect_is_looked_up_in_unifi_once() {
        let core = MockCore::start().await;
        let d = dirs();
        let f = with_nat(vec![]).await;
        let (r, env, _helper) = with_helper(&core, &d, &f).await;
        let mut intent = managed("k4", "192.0.2.1:5353");
        intent.generation = "gen1".into();
        reserve_and_own_nat(&core, &r, &env, &f, &intent).await;
        // Unchanged below: other rules from core would have them checked without a read.
        let known = r.edge.controller.requests().nat_rules.clone();
        let reads = || f.reads_of("/stat/device");
        let before = reads();

        // Someone changes the rule in UniFi, and the gateway has no redirect for the network. The
        // helper looks for one from this config on.
        f.with(|s| s.sites[0].nat.as_mut().unwrap()[0]["port"] = json!("53"));
        redirect_on_the_helper(&core, &r, &env, &f, &intent, &known);
        assert!(
            wait_until(T, || rules(&f)[0]["port"] == "5353").await,
            "{:?} {:?}",
            rules(&f),
            r.edge.fw.state.load().conditions
        );
        assert_eq!(reads(), before + 1);

        // Still missing: only a hint has the controller read again.
        assert!(!picket_edge::network_dns::missing_redirects(&r.edge).is_empty());
        r.edge.controller.hint();
        assert!(wait_until(T, || reads() > before + 1).await);
        assert_eq!(reads(), before + 2);
        r.shutdown().await;
    }

    /// A redirected network moves to another firewall zone in UniFi. The helper sees it in the gateway's
    /// rules, and the edge lets the network's DNS through in the new zone without waiting for its next
    /// regular read.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_network_that_moves_to_another_zone_is_looked_up_at_once() {
        let core = MockCore::start().await;
        let d = dirs();
        let f = with_zone_firewall().await;
        let (r, env, helper) = with_helper(&core, &d, &f).await;
        let zone = |chain: &str| {
            let table = crate::helperkit::fx("filter-block-all-reject.rules").replace(
                "-A UBIOS_FORWARD_IN_USER -i br0 ",
                &format!("-A UBIOS_FORWARD_IN_USER -i lo -j {chain}\n-A UBIOS_FORWARD_IN_USER -i br0 "),
            );
            helper.b.set_table(
                picket_edge_helper::iptables::Family::V4,
                picket_edge_helper::iptables::TableName::Filter,
                &table,
            );
        };
        zone("UBIOS_LAN_IN_USER");
        let mut intent = managed("k4", "192.0.2.1:5353");
        intent.generation = "gen1".into();
        reserve_and_own_nat(&core, &r, &env, &f, &intent).await;
        let known = r.edge.controller.requests().nat_rules.clone();
        let before = f.reads_of("/stat/device");
        redirect_on_the_helper(&core, &r, &env, &f, &intent, &known);
        let seen = |chain: &str| {
            let zones = picket_edge::network_dns::zone_chains(&r.edge);
            zones.get(&intent.network).is_some_and(|c| c == chain)
        };
        assert!(wait_until(T, || seen("UBIOS_LAN_IN_USER")).await);
        let allowed_in = |zone: &str| {
            let all = allow_policies(&f);
            all.len() == 1 && all[0]["source"]["zoneId"] == zone
        };
        // The helper finds no redirect, for which the edge has read UniFi once, and so it has noted the zone.
        // Wait until that read has fetched the zones too: nothing else would have the edge read again soon.
        let settled = || {
            let seen = f.with(|s| s.requests.clone());
            let reads = seen.iter().filter(|(_, p)| p.ends_with("/stat/device")).count();
            let last = |what: &str| seen.iter().rposition(|(_, p)| p.contains(what));
            reads == before + 1 && last("/firewall/zones") > last("/stat/device")
        };
        assert!(wait_until(T, || settled() && allowed_in("zone-internal")).await);

        f.with(|s| s.sites[0].move_to_zone(&intent.network, "zone-hotspot"));
        zone("UBIOS_WAN_IN_USER");
        assert!(wait_until(T, || seen("UBIOS_WAN_IN_USER")).await);
        assert!(
            wait_until(T, || allowed_in("zone-hotspot")).await,
            "{:?}",
            allow_policies(&f)
        );
        r.shutdown().await;
    }

    /// A controller that can't be read leaves a verified redirect unproven. Without the helper's
    /// proof of the kernel redirect (none runs here), protection counts as lost: the gap is
    /// reported at once and stays unverified after the same rule is read back, since only the
    /// helper can show coverage again (#1551).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_unreadable_controller_without_helper_proof_is_a_redirect_gap() {
        let core = MockCore::start().await;
        let d = dirs();
        let f = with_nat(vec![]).await;
        let (r, env) = integrated(&core, &d, &f, tuning(&d)).await;
        let mut intent = managed("k4", "192.0.2.1:5353");
        intent.generation = "gen1".into();
        reserve_and_own_nat(&core, &r, &env, &f, &intent).await;
        let result = || r.edge.state.get().applied.controller_nat.get("k4").cloned();
        assert!(wait_until(T, || result().is_some_and(|x| x.state == NatState::Verified)).await);
        let rule_id = result().unwrap().rule_id;
        assert!(rule_id.is_some());
        assert!(result().unwrap().repaired.is_none());

        f.with(|s| s.fail.insert("/nat".into(), 502));
        r.edge.controller.hint();
        let unverified_gap = || {
            result().is_some_and(|x| {
                x.repaired
                    .as_ref()
                    .is_some_and(|g| !g.fully_verified && g.unprotected_from.is_some())
            })
        };
        assert!(wait_until(T, unverified_gap).await, "{:?}", result());

        f.with(|s| s.fail.clear());
        r.edge.controller.hint();
        assert!(
            wait_until(T, || result().is_some_and(|x| x.state == NatState::Verified)).await,
            "{:?}",
            result()
        );
        assert_eq!(result().unwrap().rule_id, rule_id);
        assert!(unverified_gap(), "{:?}", result());
        assert!(
            r.edge
                .state
                .get()
                .unifi_nat_repairs
                .get("k4")
                .is_some_and(|g| !g.fully_verified)
        );

        // A gap that isn't verified yet stays, whatever core acknowledges, and a restart keeps when
        // it began.
        let gap = result().unwrap().repaired.unwrap();
        let acknowledge = |detected_at: &str| {
            core.send(picket_api::session::SessionMessage::AckNatRepairs(vec![
                picket_api::session::NatRepairAck {
                    key: "k4".into(),
                    detected_at: detected_at.into(),
                },
            ]));
        };
        acknowledge(&gap.detected_at);
        // Messages are taken in order, so the acknowledgement is through once this one is answered.
        let fetches = || core.with(|s| s.fetches.len());
        let before = fetches();
        core.changed(&core.config_id());
        assert!(wait_until(T, || fetches() > before).await);
        r.shutdown().await;

        f.with(|s| s.requests.clear());
        let r = start(&d, tuning(&d)).await;
        // Only an open gap has the rules looked at again and again without a new read of the
        // controller, which lists them once itself, as its first check of them does.
        assert!(wait_until(T, || f.reads_of("/nat") > 2 * f.reads_of("/stat/device") + 1).await);
        let after = r.edge.state.get().unifi_nat_repairs["k4"].clone();
        assert!(!after.fully_verified);
        assert_eq!(
            (after.detected_at, after.unprotected_from),
            (gap.detected_at, gap.unprotected_from)
        );
        r.shutdown().await;
    }

    /// A gap stored under an earlier controller generation isn't reported after a restart: the
    /// redirect of this one is verified (#2483).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_gap_of_an_earlier_generation_is_dropped_at_a_restart() {
        let core = MockCore::start().await;
        let d = dirs();
        let f = with_nat(vec![]).await;
        let (r, env) = integrated(&core, &d, &f, tuning(&d)).await;
        let mut intent = managed("k4", "192.0.2.1:5353");
        intent.generation = "gen1".into();
        let rec = reserve_and_own_nat(&core, &r, &env, &f, &intent).await;
        serve_nat(&core, &env, &f, &[intent], &[rec]);
        let verified = |r: &Running| {
            let st = r.edge.state.get();
            let res = st.applied.controller_nat.get("k4").cloned();
            res.filter(|x| x.state == NatState::Verified)
        };
        assert!(wait_until(T, || verified(&r).is_some()).await);
        // Stored, so that the next start has the controller's config from its first pass on.
        let id = core.config_id();
        let stored = || {
            let st = r.edge.state.get();
            st.attempt.is_none() && st.configs.first().is_some_and(|c| c.hash == id)
        };
        assert!(wait_until(T, stored).await);
        r.shutdown().await;

        let path = d.data.join("state.json");
        let mut state: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        state["unifi_nat_repairs"] = json!({"k4": {
            "generation": "gen0", "detected_at": "2026-01-01T00:00:00Z",
            "uninterrupted_protection": false, "fully_verified": false,
        }});
        std::fs::write(&path, serde_json::to_vec(&state).unwrap()).unwrap();
        let r = start(&d, tuning(&d)).await;
        // The pass that drops the gap saves its results with it.
        let dropped = || r.edge.state.get().unifi_nat_repairs.is_empty() && verified(&r).is_some();
        assert!(wait_until(T, dropped).await);
        assert_eq!(verified(&r).unwrap().repaired, None);
        r.shutdown().await;
    }

    #[tokio::test]
    async fn nat_transitions_wake_heartbeat_immediately() {
        let core = MockCore::start().await;
        let d = dirs();
        let f = with_nat(vec![]).await;
        f.with(|s| s.sites[0].enable_zone_firewall());
        let mut t = tuning(&d);
        // Long periodic interval so only explicit `heartbeat_now` wakeups arrive during the test.
        t.session.heartbeat = Duration::from_secs(600);
        let (r, env) = integrated(&core, &d, &f, t).await;
        let mut intent = managed("k4", "192.0.2.1:5353");
        intent.generation = "gen1".into();
        let before_reserve = core.with(|s| s.heartbeats.len());
        serve_nat(&core, &env, &f, std::slice::from_ref(&intent), &[]);
        assert!(
            wait_until(T, || {
                core.with(|s| {
                    s.heartbeats.iter().skip(before_reserve).any(|h| {
                        h.applied
                            .controller_nat
                            .get("k4")
                            .is_some_and(|res| res.state == NatState::Missing)
                            && h.applied
                                .controller_nat_rules
                                .values()
                                .any(|rule| rule.state == RuleState::Creating)
                    })
                })
            })
            .await,
            "reservation transition must wake heartbeat immediately"
        );
        let rec = core
            .with(|s| {
                s.heartbeats.iter().rev().find_map(|h| {
                    h.applied
                        .controller_nat_rules
                        .values()
                        .find(|rule| rule.state == RuleState::Creating)
                        .cloned()
                })
            })
            .unwrap();
        let before_verify = core.with(|s| s.heartbeats.len());
        serve_nat(
            &core,
            &env,
            &f,
            std::slice::from_ref(&intent),
            std::slice::from_ref(&rec),
        );
        assert!(
            wait_until(T, || {
                core.with(|s| {
                    s.heartbeats.len() > before_verify
                        && s.heartbeats.last().is_some_and(|h| {
                            h.applied
                                .controller_nat
                                .get("k4")
                                .is_some_and(|res| res.state == NatState::Verified)
                                && h.applied
                                    .controller_nat_rules
                                    .get(&rec.marker)
                                    .is_some_and(|rule| rule.state == RuleState::Owned)
                                && !h.conditions.iter().any(|c| c.kind == "unifi_nat")
                        })
                })
            })
            .await,
            "verification and condition clearance must wake heartbeat immediately"
        );
        r.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn controller_write_wakes_heartbeat_immediately() {
        let core = MockCore::start().await;
        let d = dirs();
        let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
        let mut t = tuning(&d);
        // Long periodic interval so only explicit `heartbeat_now` wakeups arrive during the test.
        t.session.heartbeat = Duration::from_secs(600);
        let (r, env) = integrated(&core, &d, &f, t).await;
        let before = core.with(|s| s.heartbeats.len());
        let w_ok = json!({
            "id": "w-fast-1",
            "generation": "gen1",
            "site": "s1",
            "op": {"rename_client": {"mac": "aa:bb:cc:00:00:01", "name": "renamed-fast"}}
        });
        let w_bad = json!({
            "id": "w-fast-bad",
            "generation": "gen1",
            "site": "s1",
            "op": {"rename_client": {"mac": "not-a-mac", "name": "bad"}}
        });
        let m = core.set_config(&doc(json!({
            "secrets": {"id": env},
            "unifi": {"controller": f.config()},
            "controller_authority": grant("gen1"),
            "controller_writes": [w_ok, w_bad],
        })));
        core.changed(&m);
        assert!(
            wait_until(T, || {
                core.with(|s| {
                    s.heartbeats.iter().skip(before).any(|h| {
                        h.applied
                            .controller_writes
                            .get("w-fast-1")
                            .is_some_and(|res| res.state == WriteState::Verified)
                            && h.applied
                                .controller_writes
                                .get("w-fast-bad")
                                .is_some_and(|res| res.state == WriteState::Failed)
                    })
                })
            })
            .await,
            "completed and locally rejected controller writes must wake heartbeat immediately"
        );
        r.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn controller_write_batch_coalesces_heartbeat_wakeup() {
        let core = MockCore::start().await;
        let d = dirs();
        let mut s = site("s1", "default", "admin");
        for i in 1..=4 {
            s.users.push(json!({
                "_id": format!("ub{i}"),
                "mac": format!("02:00:00:00:00:0{i}"),
                "name": format!("initial-{i}"),
                "network_members_group_ids": [],
            }));
        }
        let f = Fixture::start(vec![s], Duration::ZERO).await;
        let mut t = tuning(&d);
        // Long periodic interval so only explicit `heartbeat_now` wakeups arrive during the test.
        t.session.heartbeat = Duration::from_secs(600);
        let (r, env) = integrated(&core, &d, &f, t).await;
        let before = core.with(|s| s.heartbeats.len());
        let writes: Vec<Value> = (1..=4)
            .map(|i| {
                json!({
                    "id": format!("w-batch-{i}"),
                    "generation": "gen1",
                    "site": "s1",
                    "op": {"rename_client": {"mac": format!("02:00:00:00:00:0{i}"), "name": format!("dev-{i}")}}
                })
            })
            .collect();
        let m = core.set_config(&doc(json!({
            "secrets": {"id": env},
            "unifi": {"controller": f.config()},
            "controller_authority": grant("gen1"),
            "controller_writes": writes,
        })));
        core.changed(&m);
        assert!(
            wait_until(T, || {
                core.with(|s| {
                    s.heartbeats.iter().skip(before).any(|h| {
                        (1..=4).all(|i| {
                            h.applied
                                .controller_writes
                                .get(&format!("w-batch-{i}"))
                                .is_some_and(|res| res.state == WriteState::Verified)
                        })
                    })
                })
            })
            .await,
            "all four writes in a batch must be reported promptly"
        );
        // The very first heartbeat carrying any write result from this batch must carry all four,
        // confirming writes() coalesced the four saves into one heartbeat wake.
        let first_with_writes = core.with(|s| {
            s.heartbeats
                .iter()
                .skip(before)
                .find(|h| (1..=4).any(|i| h.applied.controller_writes.contains_key(&format!("w-batch-{i}"))))
                .cloned()
        });
        let first = first_with_writes.expect("heartbeat with batch write results");
        for i in 1..=4 {
            let id = format!("w-batch-{i}");
            assert_eq!(
                first.applied.controller_writes.get(&id).map(|res| res.state),
                Some(WriteState::Verified),
                "first write heartbeat must already carry {id}, got {:?}",
                first.applied.controller_writes.keys().collect::<Vec<_>>()
            );
        }
        r.shutdown().await;
    }

    fn rules(f: &Fixture) -> Vec<Value> {
        f.with(|s| s.sites[0].nat.clone().unwrap_or_default())
    }

    fn count(f: &Fixture, m: Method) -> usize {
        f.writes_seen().iter().filter(|(x, _)| *x == m).count()
    }

    /// The update to UniFi Network 11 gives the redirects and their networks new ids. A pass before a complete read
    /// shows them changes nothing. After it, each redirect is the same rule as before: it isn't written, a new
    /// port reaches it, and it goes when nothing wants it any more. A rule that could be Picket's or a copy is left
    /// alone (#2847).
    #[tokio::test]
    async fn redirects_outlive_new_ids() {
        use picket_edge::controller::ids::{Ids, Memory};
        use picket_unifi::testkit::State;
        const KIDS: &str = "0000000000000000000000a1";
        const GUESTS: &str = "0000000000000000000000b2";
        let mut s = site("s1", "default", "admin");
        s.id = "000000000000000000000051".into();
        s.networks[0]["_id"] = GUESTS.into();
        s.networks[1]["_id"] = KIDS.into();
        s.sta.clear();
        s.users.clear();
        s.groups.clear();
        s.nat = Some(vec![]);
        let f = Fixture::start(vec![s], Duration::ZERO).await;
        let c = client(&f.config());
        let (mut sim, mut x) = (Sim::default(), ctx());
        let kids = |t: &str| intent("kids", KIDS, Family::Ipv4, Some(t));
        let guests = intent("guests", GUESTS, Family::Ipv4, Some("192.168.1.1:5335"));
        let both = [kids("192.168.20.1:5335"), guests.clone()];
        sim.pass(&c, &x, &both).await;
        assert_eq!(sim.owned().len(), 2);
        let old = sim.owned();

        f.with(|s| {
            s.sites[0].to_network_11();
            // Somebody copied one of them.
            let rules = s.sites[0].nat.as_mut().unwrap();
            let mut copy = rules
                .iter()
                .find(|r| r["in_interface"] == picket_unifi::testkit::new_id(GUESTS).as_str())
                .unwrap()
                .clone();
            copy["_id"] = "00000000-0000-4000-8000-000000000001".into();
            copy["rule_index"] = json!(90);
            rules.push(copy);
        });
        let writes = f.writes_seen().len();
        let out = sim.pass(&c, &x, &both).await;
        assert!(!out.read_ok && out.retry);
        assert!(
            out.rules.values().all(|r| r.state == RuleState::Unknown),
            "{:?}",
            out.rules
        );
        assert_eq!(f.writes_seen().len(), writes);

        let resolve = |s: &mut State, memory: Option<&Memory>| {
            let networks: Vec<picket_unifi::api::WNetwork> =
                serde_json::from_value(json!(s.sites[0].networks)).unwrap();
            let site = json!({"_id": s.sites[0].id, "legacy_id": s.sites[0].legacy_id});
            Ids::resolve(
                &serde_json::from_value(site).unwrap(),
                &networks,
                memory,
                "g1",
                &["gw"],
            )
            .unwrap()
        };
        let ids = f.with(|s| resolve(s, None));
        let memory = ids.remember(None, "g1", &["gw"]);
        x.ids = Arc::new(ids);
        let before_core = sim.core.clone();
        let out = sim.pass(&c, &x, &both).await;
        assert_eq!(out.results["kids"].state, NatState::Verified, "{:?}", out.results);
        assert_eq!(out.results["guests"].state, NatState::Conflict);
        assert_ne!(sim.owned()["kids"], old["kids"]);
        assert_eq!(f.writes_seen().len(), writes);

        // One read lacks its network: the rule is still known by it, wanted or not.
        let lacking = f.with(|s| {
            let all = s.sites[0].networks.clone();
            s.sites[0].networks.remove(1);
            let ids = resolve(s, memory.as_ref());
            s.sites[0].networks = all;
            ids
        });
        assert_eq!(lacking, *x.ids);
        x.ids = Arc::new(lacking);
        let out = sim.pass(&c, &x, &both).await;
        assert_eq!(out.results["kids"].state, NatState::Verified, "{:?}", out.results);
        assert_eq!(f.writes_seen().len(), writes);

        let out = sim.pass(&c, &x, &[kids("192.168.20.1:5400")]).await;
        assert_eq!(out.results["kids"].state, NatState::Verified, "{:?}", out.results);
        let kids_id = sim.owned()["kids"].clone();
        let rule = rules(&f)
            .into_iter()
            .find(|r| r["_id"] == kids_id.as_str())
            .unwrap();
        assert_eq!(rule["port"], "5400");
        assert_eq!(rule["in_interface"], picket_unifi::testkit::new_id(KIDS));
        // Core still has what it had before the update: what this edge wrote since stands.
        let writes = f.writes_seen().len();
        let acknowledged = std::mem::replace(&mut sim.core, before_core);
        let out = sim.pass(&c, &x, &[kids("192.168.20.1:5400")]).await;
        assert_eq!(out.results["kids"].state, NatState::Verified, "{:?}", out.results);
        assert_eq!(sim.owned()["kids"], kids_id);
        sim.core = acknowledged;

        // Back to Network 10, before and after a read has shown it.
        f.with(|s| {
            let rules = s.sites[0].nat.as_mut().unwrap();
            rules.retain(|r| r["rule_index"] != 90);
            s.sites[0].to_network_10();
        });
        for ids in [Arc::clone(&x.ids), Arc::default()] {
            x.ids = ids;
            let out = sim.pass(&c, &x, &[kids("192.168.20.1:5400")]).await;
            assert_eq!(out.results["kids"].state, NatState::Verified, "{:?}", out.results);
            assert_eq!(sim.owned()["kids"], old["kids"]);
        }
        // The guests' rule is known again too, and nothing wants it any more.
        assert_eq!(f.writes_seen().len(), writes + 1);
        assert_eq!(count(&f, Method::DELETE), 1);
        assert_eq!(sim.owned().len(), 1);

        // A rule left over from another controller doesn't hold up the redirects of this one.
        let mut other = sim.core.values().next().unwrap().clone();
        other.marker = "00000000deadbeef".into();
        other.generation = "g0".into();
        other.rule_id = Some("0000000000000000000000ff".into());
        sim.core.insert(other.marker.clone(), other);
        f.with(|s| {
            let mut guards = admin_rule();
            guards["_id"] = "00000000-0000-4000-8000-000000000002".into();
            guards["in_interface"] = GUESTS.into();
            s.sites[0].nat.as_mut().unwrap().push(guards);
        });
        let out = sim.pass(&c, &x, &[kids("192.168.20.1:5400")]).await;
        assert!(out.read_ok);
        assert_eq!(out.results["kids"].state, NatState::Verified, "{:?}", out.results);
        sim.pass(&c, &x, &[]).await;
        assert!(sim.owned().is_empty(), "{:?}", sim.core);
        assert_eq!(rules(&f).len(), 1, "the other one");
    }

    /// A managed redirect is created, read back, updated in place, left alone when it is right,
    /// and removed when core asks for it; the administrator's rule is never touched.
    #[tokio::test]
    async fn managed_rules_live_through_create_update_and_removal() {
        let mut existing = admin_rule();
        existing["rule_index"] = json!(23);
        let (f, c, mut sim, x) = nat_setup(vec![existing.clone()]).await;
        let v4 = managed("k4", "192.168.20.1:53");
        let v6 = intent("k6", "s1n2", Family::Ipv6, Some("[fd20::1]:53"));

        let out = sim.pass(&c, &x, &[v4.clone(), v6.clone()]).await;
        assert!(!out.retry);
        for k in ["k4", "k6"] {
            assert_eq!(
                out.results[k].state,
                NatState::Verified,
                "{k}: {:?}",
                out.results[k]
            );
            assert!(out.results[k].conflicts.is_empty());
            assert_eq!(out.results[k].generation, "g1");
        }
        let listed = rules(&f);
        assert_eq!(listed[1]["rule_index"], 24);
        assert_eq!(listed[2]["rule_index"], 25);
        let id4 = sim.owned()["k4"].clone();
        assert_eq!(out.results["k4"].rule_id.as_deref(), Some(id4.as_str()));
        // Not acknowledged by core when the pass ended: kept on disk with its id.
        assert_eq!(out.local.len(), 2);
        assert!(
            out.local
                .values()
                .all(|r| r.rule_id.is_some() && r.state == RuleState::Owned)
        );
        let r = rules(&f);
        assert_eq!(r.len(), 3);
        assert_eq!(r[0], existing.clone());
        let mine = r.iter().find(|x| x["_id"] == id4.as_str()).unwrap();
        assert_eq!(mine["in_interface"], "s1n2");
        assert_eq!(mine["ip_version"], "IPV4");
        assert_eq!(mine["protocol"], "tcp_udp");
        assert_eq!(mine["destination_filter"]["port"], "53");
        assert!(out.results["k4"].marker.is_some());
        assert_eq!(mine["description"].as_str(), Some("PicketEdge:DNS:s1n2:IPv4"));
        assert_eq!(
            (mine["ip_address"].as_str(), mine["port"].as_str()),
            (Some("192.168.20.1"), Some("53"))
        );

        // Nothing to do: reads only. Core has acknowledged both: `state.json` lets them go.
        let before = f.writes_seen().len();
        let out = sim.pass(&c, &x, &[v4.clone(), v6.clone()]).await;
        assert_eq!(f.writes_seen().len(), before);
        assert_eq!(out.results["k4"].state, NatState::Verified);
        assert!(out.local.is_empty(), "{:?}", out.local);
        assert!(sim.store.0.lock().unwrap().is_empty());

        // A replacement listener on 5353: the same rule, updated in place.
        let moved = managed("k4", "192.168.20.1:5353");
        let out = sim.pass(&c, &x, &[moved.clone(), v6.clone()]).await;
        assert_eq!(out.results["k4"].state, NatState::Verified);
        assert!(out.results["k4"].drift);
        assert_eq!(sim.owned()["k4"], id4);
        let w = f.writes_seen();
        assert_eq!(w.last().unwrap().0, Method::PUT);
        assert!(w.last().unwrap().1.ends_with(&format!("/nat/{id4}")));
        let r = rules(&f);
        assert_eq!(r.len(), 3);
        let mine = r.iter().find(|x| x["_id"] == id4.as_str()).unwrap();
        assert_eq!(mine["port"], "5353");
        assert_eq!(
            mine["description"].as_str(),
            Some("PicketEdge:DNS:s1n2:IPv4"),
            "the predictable description stays"
        );

        // IPv6 off: core marks its rule for removal. It goes, the rest stays.
        let out = sim.pass_one(&c, &x, &moved).await;
        assert!(!sim.owned().contains_key("k6"));
        assert!(!out.results.contains_key("k6"));
        assert_eq!(rules(&f).len(), 2);
        assert_eq!(f.writes_seen().last().unwrap().0, Method::DELETE);

        // Every network off: Picket's rules are gone, the administrator's stays as it was.
        let out = sim.pass(&c, &x, &[]).await;
        assert!(sim.core.is_empty() && out.results.is_empty());
        assert_eq!(rules(&f), vec![existing.clone()]);
        assert!(f.writes_seen().iter().all(|(_, p)| !p.contains("admin1")));
        assert_eq!(f.max_inflight.load(SeqCst), 1, "one request at a time");
    }

    /// An administrator's own redirect is never adopted or changed, even one just as wanted.
    #[tokio::test]
    async fn an_administrators_redirect_is_a_conflict() {
        let theirs = json!({
            "_id": "theirs", "type": "DNAT", "enabled": true, "in_interface": "s1n1", "ip_version": "IPV4",
            "protocol": "tcp_udp", "ip_address": "192.168.1.1", "port": "53",
            "destination_filter": {"filter_type": "ADDRESS_AND_PORT", "address": "", "port": "53"},
            "source_filter": {"filter_type": "NONE"}, "description": "DNS to gateway"
        });
        let (f, c, mut sim, x) = nat_setup(vec![theirs.clone()]).await;
        let same = intent("a", "s1n1", Family::Ipv4, Some("192.168.1.1:53"));
        let out = sim.pass_one(&c, &x, &same).await;
        assert_eq!(out.results["a"].state, NatState::Conflict);
        assert_eq!(out.results["a"].conflicts, ["theirs"]);
        assert!(sim.core.is_empty(), "a match is never adopted");
        assert!(f.writes_seen().is_empty(), "{:?}", f.writes_seen());
        assert_eq!(rules(&f), vec![theirs]);
    }

    /// An administrator's rule on the same traffic blocks Picket's writes; one elsewhere doesn't.
    #[tokio::test]
    async fn conflicting_rules_block_writes_and_keep_what_picket_owns() {
        let exclude = json!({
            "_id": "excl", "type": "DNAT", "exclude": true, "enabled": true, "in_interface": "s1n2",
            "protocol": "udp", "destination_filter": {"port": "53"}
        });
        let (f, c, mut sim, x) = nat_setup(vec![admin_rule(), exclude]).await;
        let blocked = managed("k", "192.168.20.1:53");
        let free = intent("j", "s1n1", Family::Ipv4, Some("192.168.1.1:53"));
        let out = sim.pass(&c, &x, &[blocked.clone(), free]).await;
        assert_eq!(out.results["k"].state, NatState::Conflict);
        assert_eq!(out.results["k"].conflicts, ["excl"]);
        assert_eq!(
            out.results["j"].state,
            NatState::Verified,
            "port 443 elsewhere is no conflict"
        );
        assert_eq!(f.writes_seen().len(), 1);

        // A rule Picket owned before the conflict appeared stays as it is.
        f.with(|s| s.sites[0].nat.as_mut().unwrap().retain(|r| r["_id"] != "excl"));
        let out = sim.pass_one(&c, &x, &blocked).await;
        assert_eq!(out.results["k"].state, NatState::Verified);
        let id = sim.owned()["k"].clone();
        f.with(|s| {
            s.sites[0].nat.as_mut().unwrap().push(json!({
                "_id": "later", "type": "DNAT", "enabled": true, "in_interface": "s1n2", "ip_version": "IPV4",
                "protocol": "tcp_udp", "ip_address": "10.0.0.53", "port": "53", "destination_filter": {"port": "53"}
            }));
        });
        let n = f.writes_seen().len();
        let out = sim.pass_one(&c, &x, &blocked).await;
        assert_eq!(out.results["k"].state, NatState::Conflict);
        assert_eq!(out.results["k"].rule_id.as_deref(), Some(id.as_str()));
        assert_eq!(f.writes_seen().len(), n, "nothing written, nothing removed");
        assert!(rules(&f).iter().any(|r| r["_id"] == id.as_str()));
    }

    /// A list Picket can't read whole writes nothing: an administrator's redirect of the same
    /// traffic listed without a usable id, or Picket's own rule listed twice, fails the pass
    /// instead of being left out, so no create goes around the conflict or beside the rule.
    #[tokio::test]
    async fn a_list_with_an_unreadable_rule_writes_nothing() {
        let theirs = json!({
            "type": "DNAT", "enabled": true, "in_interface": "s1n2", "ip_version": "IPV4",
            "protocol": "tcp_udp", "ip_address": "10.0.0.53", "port": "53", "destination_filter": {"port": "53"}
        });
        let (f, c, mut sim, x) = nat_setup(vec![admin_rule(), theirs]).await;
        let i = managed("k", "192.168.20.1:53");
        for _ in 0..2 {
            let out = sim.pass_one(&c, &x, &i).await;
            assert_eq!(out.results["k"].state, NatState::Failed, "{:?}", out.results["k"]);
            assert_eq!(
                out.results["k"].error.as_ref().map(|e| e.code.as_str()),
                Some("incompatible")
            );
            assert!(out.retry);
        }
        assert!(f.writes_seen().is_empty());

        // Readable again: Picket's rule is made once; listed twice, nothing more is written.
        f.with(|s| s.sites[0].nat = Some(vec![admin_rule()]));
        let out = sim.pass_one(&c, &x, &i).await;
        assert_eq!(out.results["k"].state, NatState::Verified);
        let mine = rules(&f).into_iter().find(|r| r["_id"] != "admin1").unwrap();
        f.with(|s| s.sites[0].nat.as_mut().unwrap().push(mine.clone()));
        let n = f.writes_seen().len();
        let out = sim.pass_one(&c, &x, &i).await;
        assert_eq!(out.results["k"].state, NatState::Failed);
        assert_eq!(f.writes_seen().len(), n);
    }

    /// UniFi's reply to a create is cut, so the new rule's id isn't known: only the redirect that was
    /// asked for is taken as Picket's, never another rule that nobody claims.
    #[tokio::test]
    async fn a_created_redirect_without_a_reply_is_told_from_other_rules() {
        let (f, c, mut sim, x) = nat_setup(vec![admin_rule()]).await;
        let i = managed("k", "192.168.20.1:53");
        f.with(|s| s.malformed_write_reply = true);
        let out = sim.pass_one(&c, &x, &i).await;
        let res = &out.results["k"];
        assert_eq!(res.state, NatState::Verified, "{res:?}");
        assert_eq!((rules(&f).len(), &rules(&f)[0]), (2, &admin_rule()));
        assert_eq!(res.rule_id.as_deref(), rules(&f)[1]["_id"].as_str());
    }

    /// A create whose answer is lost is found at the next pass by the redirect it asked for, not
    /// created twice; a rule merely named like Picket's is never taken for it.
    #[tokio::test]
    async fn an_interrupted_create_is_found_by_its_redirect_never_by_name() {
        let lookalike = json!({
            "_id": "lookalike", "type": "DNAT", "enabled": false, "description": "PicketEdge:DNS[0000]",
            "in_interface": "s1n2", "ip_version": "IPV4", "protocol": "tcp_udp", "ip_address": "192.168.20.1",
            "port": "53", "destination_filter": {"port": "53"}
        });
        let (f, c, sim, x) = nat_setup(vec![lookalike.clone()]).await;
        f.with(|s| s.lose_nat_create = true);
        let store = sim.store;
        let i = managed("k", "192.168.20.1:53");
        // Core never hears of it: the edge stops before its next heartbeat.
        let out = nat::reconcile(&c, &x, std::slice::from_ref(&i), &[], &BTreeMap::new(), &store).await;
        assert_eq!(out.results["k"].state, NatState::Failed);
        assert!(out.retry);
        let saved = store.0.lock().unwrap().clone();
        let o = saved.values().next().unwrap();
        assert!(
            o.rule_id.is_none() && o.state == RuleState::Creating && o.key == "k",
            "the marker was saved before the create: {o:?}"
        );
        assert_eq!(rules(&f).len(), 2, "the controller made it anyway");

        // A restart: the rule comes back from the store and is found by its redirect.
        let out = nat::reconcile(&c, &x, std::slice::from_ref(&i), &[], &saved, &store).await;
        assert_eq!(
            out.results["k"].state,
            NatState::Verified,
            "{:?}",
            out.results["k"]
        );
        assert_eq!(count(&f, Method::POST), 1);
        assert_ne!(out.results["k"].rule_id.as_deref(), Some("lookalike"));
        assert_eq!(rules(&f)[0], lookalike, "never adopted, never changed");
    }

    /// A rule Picket owns that was edited or removed outside Picket is put back, in place when it
    /// still exists.
    #[tokio::test]
    async fn drift_is_put_back() {
        let (f, c, mut sim, x) = nat_setup(vec![]).await;
        let i = managed("k", "192.168.20.1:53");
        sim.pass_one(&c, &x, &i).await;
        let id = sim.owned()["k"].clone();
        f.with(|s| s.sites[0].nat.as_mut().unwrap()[0]["protocol"] = "udp".into());
        let out = sim.pass_one(&c, &x, &i).await;
        assert_eq!(out.results["k"].state, NatState::Verified);
        assert!(out.results["k"].drift);
        assert_eq!(sim.owned()["k"], id);
        assert_eq!(rules(&f)[0]["protocol"], "tcp_udp");
        // One that isn't listed is made again once a later list lacks it too.
        f.with(|s| s.sites[0].nat.as_mut().unwrap().clear());
        let out = sim.pass_one(&c, &x, &i).await;
        assert_eq!(out.results["k"].state, NatState::Accepted);
        assert!(out.retry && rules(&f).is_empty());
        let later = nat::Context {
            boot: x.boot + nat::UNLISTED_S,
            absent: out.absent,
            ..x
        };
        let out = sim.pass_one(&c, &later, &i).await;
        assert_eq!(out.results["k"].state, NatState::Verified);
        assert_ne!(sim.owned()["k"], id, "recreated");
        assert_eq!(sim.core.len(), 1, "the removed one is forgotten");
    }

    /// When a rule is marked for cleanup (`remove = true`) after an administrator repurposed its
    /// target, port, protocol, or filter while keeping the `PicketEdge:DNS:` description, Picket
    /// must not overwrite its recorded target or send `DELETE`; it transitions the rule to
    /// `RuleState::Released`.
    #[tokio::test]
    async fn cleanup_refuses_to_delete_admin_repurposed_rule() {
        let (f, c, mut sim, x) = nat_setup(vec![]).await;
        let i = managed("k", "192.168.20.1:53");
        sim.pass_one(&c, &x, &i).await;
        let id = sim.owned()["k"].clone();
        // Admin repurposes the rule's target IP while keeping the PicketEdge:DNS: prefix.
        f.with(|s| {
            s.sites[0].nat.as_mut().unwrap()[0]["ip_address"] = "10.99.99.99".into();
        });
        // Core now requests removal of the rule (network unmanaged / removed).
        let out = sim.pass(&c, &x, &[]).await;
        let rec = out.rules.values().next().expect("tracked rule");
        assert_eq!(rec.rule_id.as_deref(), Some(id.as_str()));
        assert_eq!(rec.state, RuleState::Released);
        assert_eq!(rec.error.as_ref().map(|e| e.code.as_str()), Some("released"));
        assert_eq!(count(&f, Method::DELETE), 0, "must never delete repurposed rule");
        assert_eq!(rules(&f).len(), 1, "repurposed rule stays intact in UniFi");
    }

    /// An outage keeps the redirect: an intent without a target, or one missing from the
    /// manifest, never removes a rule Picket owns; only core's request does.
    #[tokio::test]
    async fn outages_and_missing_intents_keep_owned_rules() {
        let (f, c, mut sim, x) = nat_setup(vec![]).await;
        let i = managed("k", "192.168.20.1:53");
        sim.pass_one(&c, &x, &i).await;
        let no_target = NatIntent {
            target: None,
            ..i.clone()
        };
        let out = sim.pass_one(&c, &x, &no_target).await;
        assert_eq!(out.results["k"].state, NatState::NoTarget);
        // A manifest cut short or out of date: the intent is missing, and core didn't ask for a
        // removal.
        let known: Vec<NatRule> = sim.core.values().cloned().collect();
        assert!(known.iter().all(|r| !r.remove));
        let out = nat::reconcile(&c, &x, &[], &known, &BTreeMap::new(), &sim.store).await;
        assert_eq!(out.rules.values().next().unwrap().state, RuleState::Owned);
        assert_eq!(rules(&f).len(), 1);
        assert_eq!(count(&f, Method::DELETE), 0);
        // A failed read leaves it too, and is retried.
        f.with(|s| s.fail.insert("/nat".into(), 500));
        let out = sim.pass(&c, &x, &[]).await;
        let r = out.rules.values().next().unwrap();
        assert_eq!(r.state, RuleState::Unknown);
        assert!(out.retry);
        assert_eq!(sim.core.len(), 1);
        assert_eq!(count(&f, Method::DELETE), 0);
    }

    /// Two empty lists with a restart of the edge between them, which forgets since when the rule is missing: the
    /// redirect is neither made twice nor left behind.
    #[tokio::test]
    async fn empty_lists_around_a_restart_leave_the_redirect_as_it_was() {
        for wanted in [true, false] {
            let (f, c, mut sim, x) = nat_setup(vec![]).await;
            let i = managed("k", "192.168.20.1:53");
            sim.pass_one(&c, &x, &i).await;
            let (id, made) = (sim.owned()["k"].clone(), count(&f, Method::POST));
            let intents = if wanted { vec![i] } else { vec![] };
            let listed = f.with(|s| std::mem::take(s.sites[0].nat.as_mut().unwrap()));
            for boot in [x.boot, x.boot + nat::UNLISTED_S] {
                let started = nat::Context { boot, ..ctx() };
                let out = sim.pass(&c, &started, &intents).await;
                assert!(out.retry);
                assert_eq!(sim.owned()["k"], id);
            }
            f.with(|s| s.sites[0].nat = Some(listed));
            let out = sim.pass(&c, &x, &intents).await;
            assert_eq!(count(&f, Method::POST), made);
            if wanted {
                assert_eq!(out.results["k"].state, NatState::Verified, "{:?}", out.results);
                assert_eq!(sim.owned()["k"], id);
            }
            assert_eq!(rules(&f).len(), usize::from(wanted));
        }
    }

    /// Two lists in a row lack a redirect that is still wanted: a pass's, and the one it reads its own write back
    /// from. Once UniFi lists it again, one redirect is left, and it works.
    #[tokio::test]
    async fn two_lists_without_a_wanted_rule_leave_one_redirect() {
        let (f, c, mut sim, x) = nat_setup(vec![]).await;
        let i = managed("k", "192.168.20.1:53");
        sim.pass_one(&c, &x, &i).await;
        let listed = f.with(|s| std::mem::take(s.sites[0].nat.as_mut().unwrap()));
        sim.pass_one(&c, &x, &i).await;
        f.with(|s| s.sites[0].nat.as_mut().unwrap().extend(listed));
        let mut out = sim.pass_one(&c, &x, &i).await;
        for _ in 0..2 {
            out = sim.pass_one(&c, &x, &i).await;
        }
        assert_eq!(rules(&f).len(), 1);
        assert_eq!(out.results["k"].state, NatState::Verified, "{:?}", out.results);
    }

    /// One empty list of rules doesn't make Picket forget its own: a redirect that nothing wants any more is still
    /// deleted once UniFi lists the rules again.
    #[tokio::test]
    async fn one_empty_list_leaves_no_rule_behind() {
        let (f, c, mut sim, x) = nat_setup(vec![]).await;
        let i = managed("k", "192.168.20.1:53");
        sim.pass_one(&c, &x, &i).await;
        assert_eq!(rules(&f).len(), 1);
        // Nothing wants the redirect any more, and this answer lists no rules.
        let listed = f.with(|s| std::mem::take(s.sites[0].nat.as_mut().unwrap()));
        sim.pass(&c, &x, &[]).await;
        f.with(|s| s.sites[0].nat = Some(listed));
        sim.pass(&c, &x, &[]).await;
        assert_eq!(rules(&f), Vec::<Value>::new(), "left behind");
    }

    /// Only intents of the config's controller generation are acted on: core's manifest may run
    /// ahead of the config, or behind it.
    #[tokio::test]
    async fn intents_of_another_generation_wait() {
        let (f, c, mut sim, x) = nat_setup(vec![]).await;
        let other = NatIntent {
            generation: "g2".into(),
            ..managed("k", "192.168.20.1:53")
        };
        let out = sim.pass_one(&c, &x, &other).await;
        assert!(out.results.is_empty());
        assert!(f.writes_seen().is_empty());
        assert!(rules(&f).is_empty());
    }

    /// The edge with a lost `state.json` takes over the rules core lists: each is proven Picket's
    /// by its id, prefix, network and family and kept in place, never created again. One of another
    /// generation stays for a person, and one whose prefix was removed is released, and not
    /// removed.
    #[tokio::test]
    async fn ownership_moves_by_proof_and_never_by_trust() {
        let (f, c, mut sim, x) = nat_setup(vec![]).await;
        let i = managed("k", "192.168.20.1:53");
        sim.pass_one(&c, &x, &i).await;
        sim.pass_one(&c, &x, &i).await;
        let id = sim.owned()["k"].clone();
        let posts = count(&f, Method::POST);

        // 1. An empty `state.json` under the SAME generation: proven by (generation, id, prefix,
        // network, family) and updated in place without recreating.
        let i_same_gen = NatIntent {
            target: Some("192.168.20.1:5353".parse().unwrap()),
            ..i.clone()
        };
        let mut next = Sim {
            core: sim.core.clone(),
            store: Mem::default(),
        };
        let out = next.pass_one(&c, &x, &i_same_gen).await;
        assert_eq!(
            out.results["k"].state,
            NatState::Verified,
            "{:?}",
            out.results["k"]
        );
        assert_eq!(next.owned()["k"], id, "updated in place");
        assert_eq!(count(&f, Method::POST), posts, "never created twice");

        // 2. Under a NEW controller generation (`g2`), predictable descriptions without random
        // markers cannot prove ownership across controller replacement: the old rule stays
        // Unproven and the intent reports Conflict instead of mutating a potentially foreign rule.
        let g2 = nat::Context {
            generation: "g2".into(),
            ..x.clone()
        };
        let i2 = NatIntent {
            generation: "g2".into(),
            target: Some("192.168.20.1:5353".parse().unwrap()),
            ..i.clone()
        };
        let mut replaced = Sim {
            core: next.core.clone(),
            store: Mem::default(),
        };
        let out_g2 = replaced.pass_one(&c, &g2, &i2).await;
        assert_eq!(
            out_g2.results["k"].state,
            NatState::Conflict,
            "{:?}",
            out_g2.results["k"]
        );
        assert!(
            replaced
                .core
                .values()
                .all(|r| r.state == RuleState::Unproven && r.generation == "g1"),
            "old generation rule must not be silently re-owned under g2"
        );
        assert_eq!(count(&f, Method::POST), posts, "never created over conflict");

        // A rule of an older generation that isn't on this controller: unproven, kept, never
        // removed by Picket, even when core asks.
        next.core.insert(
            "0123456789abcdef".into(),
            NatRule {
                marker: "0123456789abcdef".into(),
                key: "gone".into(),
                generation: "g0".into(),
                edge: "e9".into(),
                network: "s1n1".into(),
                rule_id: Some("ffffffffffffffffffffffff".into()),
                ..Default::default()
            },
        );
        let out = next.pass_one(&c, &x, &i_same_gen).await;
        let u = &out.rules["0123456789abcdef"];
        assert_eq!(u.state, RuleState::Unproven);
        assert!(u.remove);
        assert_eq!(u.error.as_ref().unwrap().code, "unproven");
        assert!(next.core.contains_key("0123456789abcdef"), "not forgotten");

        // An administrator takes Picket's label off its rule: released, an administrator's rule
        // from then on, and a conflict for the intent that names it.
        let deletes = count(&f, Method::DELETE);
        f.with(|s| s.sites[0].nat.as_mut().unwrap()[0]["description"] = "mine now".into());
        let out = next.pass_one(&c, &x, &i_same_gen).await;
        let m = out.results["k"].clone();
        assert_eq!(m.state, NatState::Conflict, "{m:?}");
        assert_eq!(m.conflicts, std::slice::from_ref(&id));
        let rel = out
            .rules
            .values()
            .find(|r| r.rule_id.as_deref() == Some(id.as_str()))
            .unwrap();
        assert_eq!(rel.state, RuleState::Released);
        // Turned off: the released rule is never removed.
        let out = next.pass(&c, &x, &[]).await;
        assert!(out.results.is_empty());
        assert_eq!(count(&f, Method::DELETE), deletes);
        assert_eq!(rules(&f).len(), 1);
    }

    /// A copy of Picket's rule (the same but for its id) is never taken for
    /// it: once Picket's own is gone, the copy is a conflict.
    #[tokio::test]
    async fn a_copy_of_a_picket_rule_is_never_adopted() {
        let (f, c, mut sim, x) = nat_setup(vec![]).await;
        let i = managed("k", "192.168.20.1:53");
        sim.pass_one(&c, &x, &i).await;
        f.with(|s| {
            let n = s.sites[0].nat.as_mut().unwrap();
            let mut copy = n[0].clone();
            copy["_id"] = "cccccccccccccccccccccccc".into();
            n.clear();
            n.push(copy);
        });
        let out = sim.pass_one(&c, &x, &i).await;
        assert_eq!(out.results["k"].state, NatState::Conflict);
        assert_eq!(out.results["k"].conflicts, ["cccccccccccccccccccccccc"]);
        assert!(
            out.results["k"]
                .error
                .as_ref()
                .unwrap()
                .detail
                .contains("Picket's label")
        );
        let later = nat::Context {
            boot: x.boot + nat::UNLISTED_S,
            absent: out.absent,
            ..x
        };
        let out = sim.pass_one(&c, &later, &i).await;
        assert_eq!(out.results["k"].state, NatState::Conflict);
        assert!(sim.core.is_empty(), "Picket's own was read back as gone");
        assert_eq!(count(&f, Method::POST), 1);
        assert_eq!(count(&f, Method::PUT) + count(&f, Method::DELETE), 0);
    }

    /// A second rule of Picket's for one redirect goes only once the one kept is verified: without
    /// a target nothing says which of them works.
    #[tokio::test]
    async fn a_duplicate_goes_only_once_the_kept_rule_is_verified() {
        let (f, c, mut sim, x) = nat_setup(vec![]).await;
        let i = managed("k", "192.168.20.1:53");
        sim.pass_one(&c, &x, &i).await;
        let first = sim.core.values().next().unwrap().clone();
        // Another rule Picket made for the same key, sorted first, and turned off.
        let marker = "0123456789abcdef";
        let second = "000000000000000000000001";
        f.with(|s| {
            let nat = s.sites[0].nat.as_mut().unwrap();
            let mut r = nat[0].clone();
            r["_id"] = second.into();
            r["enabled"] = false.into();
            r["description"] = r["description"]
                .as_str()
                .unwrap()
                .replace(&first.marker, marker)
                .into();
            nat.push(r);
        });
        sim.core.insert(
            marker.into(),
            NatRule {
                marker: marker.into(),
                rule_id: Some(second.into()),
                ..first.clone()
            },
        );
        let untargeted = NatIntent {
            target: None,
            ..i.clone()
        };
        let out = sim.pass_one(&c, &x, &untargeted).await;
        assert_eq!(out.results["k"].state, NatState::NoTarget);
        assert_eq!(count(&f, Method::DELETE), 0);
        assert_eq!(rules(&f).len(), 2);
        // With its target the working one is kept, and the other goes.
        let out = sim.pass_one(&c, &x, &i).await;
        assert_eq!(out.results["k"].state, NatState::Verified);
        assert_eq!(out.results["k"].rule_id, first.rule_id);
        assert_eq!(rules(&f).len(), 1);
    }

    /// A duplicate goes only while the rule kept for its redirect is still listed as wanted: one an
    /// administrator changes during the pass (here, during the removal of another duplicate)
    /// leaves the rest, and the pass is retried.
    #[tokio::test]
    async fn a_duplicate_stays_while_the_kept_rule_changes() {
        let (f, c, mut sim, x) = nat_setup(vec![]).await;
        let i = managed("k", "192.168.20.1:53");
        sim.pass_one(&c, &x, &i).await;
        let first = sim.core.values().next().unwrap().clone();
        let kept = first.rule_id.clone().unwrap();
        // Two more rules Picket made for the same key, turned off: never the one kept.
        for (marker, id) in [
            ("0000000000000001", "000000000000000000000001"),
            ("0000000000000002", "000000000000000000000002"),
        ] {
            f.with(|s| {
                let nat = s.sites[0].nat.as_mut().unwrap();
                let mut r = nat[0].clone();
                r["_id"] = id.into();
                r["enabled"] = false.into();
                r["rule_index"] = (nat.len() + 10).into();
                r["description"] = r["description"]
                    .as_str()
                    .unwrap()
                    .replace(&first.marker, marker)
                    .into();
                nat.push(r);
            });
            sim.core.insert(
                marker.into(),
                NatRule {
                    marker: marker.into(),
                    rule_id: Some(id.into()),
                    ..first.clone()
                },
            );
        }
        // The first removal lands with an administrator's edit of the kept rule.
        f.with(|s| s.strip_on_nat = Some((Method::DELETE, kept.clone())));
        let out = sim.pass_one(&c, &x, &i).await;
        assert_eq!(count(&f, Method::DELETE), 1, "{:?}", f.writes_seen());
        let left: Vec<_> = rules(&f).iter().map(|r| r["_id"].clone()).collect();
        assert_eq!(left, [json!(kept), json!("000000000000000000000002")]);
        assert!(out.retry);
    }

    /// A create whose answer was lost, for a redirect turned off before its rule shows: it stays
    /// `creating` for a while, so a rule the controller makes late is found and removed. Only one
    /// absent for [`nat::LOST_CREATE_S`] counts as gone.
    #[tokio::test]
    async fn a_lost_create_is_awaited_before_it_counts_as_gone() {
        let (f, c, mut sim, mut x) = nat_setup(vec![]).await;
        let i = managed("k", "192.168.20.1:53");
        f.with(|s| s.refuse_nat_create = true);
        let out = sim.pass_one(&c, &x, &i).await;
        assert_eq!(out.results["k"].state, NatState::Failed);
        let marker = sim.core.keys().next().unwrap().clone();
        assert!(rules(&f).is_empty());
        // Turned off: the controller makes the create later.
        x.absent = out.absent;
        let out = sim.pass(&c, &x, &[]).await;
        assert_eq!(out.rules[&marker].state, RuleState::Creating);
        assert!(out.retry);
        x.absent = out.absent;
        let almost = nat::Context {
            boot: x.boot + nat::LOST_CREATE_S - 1,
            ..x.clone()
        };
        let out = sim.pass(&c, &almost, &[]).await;
        assert_eq!(out.rules[&marker].state, RuleState::Creating);
        x.absent = out.absent;
        let mut late = nat::desired_body(&i, "192.168.20.1:53".parse().unwrap());
        late["_id"] = "000000000000000000000009".into();
        f.with(|s| s.sites[0].nat.as_mut().unwrap().push(late));
        let out = sim.pass(&c, &x, &[]).await;
        assert_eq!(out.rules[&marker].state, RuleState::Removed);
        assert_eq!(count(&f, Method::DELETE), 1);
        assert!(rules(&f).is_empty());

        // One that never shows is gone once it has been absent long enough.
        let mut sim = Sim::default();
        let mut x = ctx();
        f.with(|s| s.refuse_nat_create = true);
        let out = sim.pass_one(&c, &x, &i).await;
        let marker = sim.core.keys().next().unwrap().clone();
        x.absent = out.absent;
        let out = sim.pass(&c, &x, &[]).await;
        assert_eq!(out.rules[&marker].state, RuleState::Creating);
        x.absent = out.absent;
        x.boot += nat::LOST_CREATE_S;
        let out = sim.pass(&c, &x, &[]).await;
        assert_eq!(out.rules[&marker].state, RuleState::Removed);
        assert!(sim.core.is_empty());
    }

    /// A pass that can't read the site's NAT rules, or has no complete read of the site yet,
    /// leaves every rule as it was: unknown, never removed.
    #[tokio::test]
    async fn an_unread_site_leaves_rules_as_they_were() {
        let (f, c, mut sim, x) = nat_setup(vec![]).await;
        let a = managed("a", "192.168.20.1:53");
        let out = sim.pass_one(&c, &x, &a).await;
        assert_eq!(out.results["a"].state, NatState::Verified);
        let site_rules = || f.with(|s| s.sites[0].nat.clone().unwrap());
        assert_eq!(site_rules().len(), 1);
        // The rule list fails: the rule stays as it was, unknown.
        f.with(|s| s.fail.insert("default/nat".into(), 500));
        let out = sim.pass(&c, &x, &[]).await;
        assert!(out.rules.values().all(|r| r.state == RuleState::Unknown));
        assert_eq!(
            site_rules().len(),
            1,
            "nothing removed while the site can't be read"
        );
        // No complete read of the site yet: unknown, not gone.
        f.with(|s| s.fail.clear());
        let unread = nat::Context { site: None, ..ctx() };
        let out = sim.pass(&c, &unread, &[a]).await;
        assert_eq!(out.results["a"].state, NatState::Failed);
        assert!(out.rules.values().all(|r| r.state == RuleState::Unknown));
        assert_eq!(site_rules().len(), 1);
    }

    /// A controller without the endpoint, and one that stores the rule with another meaning, are
    /// never reported as protection.
    #[tokio::test]
    async fn unsupported_and_rewritten_rules_are_never_verified() {
        let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
        let cfg = f.config();
        let x = ctx();
        let i = managed("k", "192.168.20.1:53");
        let mut sim = Sim::default();
        let out = sim.pass_one(&client(&cfg), &x, &i).await;
        assert_eq!(out.results["k"].state, NatState::Unsupported);
        assert!(f.writes_seen().is_empty());

        let (f, c, _, _) = nat_setup(vec![]).await;
        f.with(|s| s.nat_rewrite = true);
        let out = sim.pass_one(&c, &x, &i).await;
        assert_eq!(out.results["k"].state, NatState::Accepted);
        assert_eq!(out.results["k"].error.as_ref().unwrap().code, code::MISMATCH);
        assert!(out.retry);
        assert!(
            sim.owned().contains_key("k"),
            "owned, so it can be fixed or removed"
        );
    }

    /// The id a create's reply gives is saved at once and is the only way to the rule from then
    /// on: a copy of it under another id is an administrator's, never adopted.
    #[tokio::test]
    async fn a_created_rules_id_is_kept_and_a_copy_never_adopted() {
        let (f, c, sim, x) = nat_setup(vec![]).await;
        f.with(|s| s.copy_nat_create = true);
        let store = sim.store;
        let i = managed("k", "192.168.20.1:53");
        let out = nat::reconcile(&c, &x, std::slice::from_ref(&i), &[], &BTreeMap::new(), &store).await;
        let listed = rules(&f);
        let copy = listed[0]["_id"].as_str().unwrap().to_owned();
        assert_eq!(
            out.results["k"].state,
            NatState::Accepted,
            "{:?}",
            out.results["k"]
        );
        assert_ne!(out.results["k"].rule_id.as_deref(), Some(copy.as_str()));
        let saved = store.0.lock().unwrap().clone();
        let rec = saved.values().next().unwrap();
        let id = rec.rule_id.clone().expect("the reply's id was saved");
        assert_ne!(id, copy);
        // The next pass (after a restart, too): the rule is gone under its id, and the copy is
        // someone else's, carrying Picket's label.
        f.with(|s| s.copy_nat_create = false);
        let out = nat::reconcile(&c, &x, std::slice::from_ref(&i), &[], &saved, &store).await;
        assert_eq!(
            out.results["k"].state,
            NatState::Conflict,
            "{:?}",
            out.results["k"]
        );
        assert_eq!(out.results["k"].conflicts, vec![copy.clone()]);
        assert!(
            out.rules
                .values()
                .all(|r| r.rule_id.as_deref() != Some(copy.as_str()))
        );
        assert_eq!(count(&f, Method::POST), 1);
        assert_eq!(rules(&f).len(), 1, "the copy is never changed or removed");
    }

    /// A create whose read-back fails keeps the id its reply gave, so the next pass proves the
    /// rule by it.
    #[tokio::test]
    async fn a_failed_read_back_keeps_the_created_id() {
        let (f, c, sim, x) = nat_setup(vec![]).await;
        f.with(|s| s.fail_read_after_create = true);
        let store = sim.store;
        let i = managed("k", "192.168.20.1:53");
        let out = nat::reconcile(&c, &x, std::slice::from_ref(&i), &[], &BTreeMap::new(), &store).await;
        assert_eq!(out.results["k"].state, NatState::Accepted);
        let id = rules(&f)[0]["_id"].as_str().unwrap().to_owned();
        let saved = store.0.lock().unwrap().clone();
        assert_eq!(
            saved.values().next().unwrap().rule_id.as_deref(),
            Some(id.as_str())
        );
        let out = nat::reconcile(&c, &x, std::slice::from_ref(&i), &[], &saved, &store).await;
        assert_eq!(out.results["k"].state, NatState::Verified);
        assert_eq!(out.results["k"].rule_id.as_deref(), Some(id.as_str()));
        assert_eq!(count(&f, Method::POST), 1);
    }

    /// The created id's own save fails and so does the read-back: the pass's last save keeps
    /// the id, so a restart never has to find the rule by its redirect.
    #[tokio::test]
    async fn a_created_id_whose_save_failed_is_saved_again() {
        let (f, c, sim, x) = nat_setup(vec![]).await;
        f.with(|s| s.fail_read_after_create = true);
        let store = sim.store;
        // The marker's save, then the id's.
        *store.3.lock().unwrap() = [false, true].into();
        let i = managed("k", "192.168.20.1:53");
        let out = nat::reconcile(&c, &x, std::slice::from_ref(&i), &[], &BTreeMap::new(), &store).await;
        assert_eq!(out.results["k"].state, NatState::Accepted);
        let id = rules(&f)[0]["_id"].as_str().unwrap().to_owned();
        let saved = store.0.lock().unwrap().clone();
        assert_eq!(
            saved.values().next().unwrap().rule_id.as_deref(),
            Some(id.as_str()),
            "{saved:?}"
        );
    }

    /// A rule Picket owned whose prefix an administrator removes during a pass is released at
    /// the next read-back, never written to again in that pass.
    #[tokio::test]
    async fn a_prefix_removed_during_a_pass_releases_the_rule_at_once() {
        let (f, c, mut sim, x) = nat_setup(vec![]).await;
        sim.pass_one(&c, &x, &managed("k1", "192.168.20.1:53")).await;
        let first = sim.owned()["k1"].clone();
        // k1 goes (core asks for its rule's removal) and k2 comes: k2's create lands with the
        // administrator's edit of k1's rule.
        f.with(|s| s.strip_on_nat = Some((Method::POST, first.clone())));
        let k2 = intent("k2", "s1n1", Family::Ipv4, Some("192.168.1.1:53"));
        let out = sim.pass_one(&c, &x, &k2).await;
        assert_eq!(out.results["k2"].state, NatState::Verified);
        assert_eq!(count(&f, Method::DELETE), 0, "{:?}", f.writes_seen());
        assert!(rules(&f).iter().any(|r| r["_id"] == first.as_str()));
        let r = out.rules.values().find(|r| r.key == "k1").unwrap();
        assert_eq!(r.state, RuleState::Released, "{r:?}");
    }

    /// Two rules to remove in one pass: one an administrator takes over while the other is
    /// deleted is released at that deletion's read-back, and never deleted.
    #[tokio::test]
    async fn a_rule_taken_over_during_another_removal_is_kept() {
        let (f, c, mut sim, x) = nat_setup(vec![]).await;
        let k2 = intent("k2", "s1n1", Family::Ipv4, Some("192.168.1.1:53"));
        sim.pass(&c, &x, &[managed("k1", "192.168.20.1:53"), k2]).await;
        // The markers are random: whichever rule goes second is the one taken over.
        let second = sim.core.values().last().unwrap().rule_id.clone().unwrap();
        f.with(|s| s.strip_on_nat = Some((Method::DELETE, second.clone())));
        let out = sim.pass(&c, &x, &[]).await;
        assert_eq!(count(&f, Method::DELETE), 1, "{:?}", f.writes_seen());
        let left: Vec<_> = rules(&f).iter().map(|r| r["_id"].clone()).collect();
        assert_eq!(left, [second.as_str()]);
        let state = |id: &str| {
            out.rules
                .values()
                .find(|r| r.rule_id.as_deref() == Some(id))
                .map(|r| r.state)
        };
        assert_eq!(state(&second), Some(RuleState::Released));
    }

    /// Writing is asked for again before each request: a grant revoked during a pass stops
    /// what is left of it.
    #[tokio::test]
    async fn a_revoked_grant_stops_the_pass_in_flight() {
        let (f, c, sim, x) = nat_setup(vec![]).await;
        let store = sim.store;
        // One create asks twice (before its marker is saved, and before the request).
        *store.2.lock().unwrap() = Some(2);
        let a = managed("a", "192.168.20.1:53");
        let b = intent("b", "s1n1", Family::Ipv4, Some("192.168.1.1:53"));
        let out = nat::reconcile(&c, &x, &[a, b], &[], &BTreeMap::new(), &store).await;
        assert_eq!(out.results["a"].state, NatState::Verified);
        assert_eq!(out.results["b"].state, NatState::Failed, "{:?}", out.results["b"]);
        assert_eq!(count(&f, Method::POST), 1);
        // A removal core asks for is held back too.
        let known: Vec<NatRule> = out
            .rules
            .values()
            .map(|r| NatRule {
                remove: true,
                ..r.clone()
            })
            .collect();
        let out = nat::reconcile(&c, &x, &[], &known, &BTreeMap::new(), &store).await;
        assert!(out.rules.values().all(|r| r.state == RuleState::Owned));
        assert_eq!(count(&f, Method::DELETE), 0);
        assert_eq!(rules(&f).len(), 1);
    }

    /// Core can't tell whose console the reads are of: the edge holds the reason until it can, and says nothing of
    /// the rules it saw there.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_read_of_an_unclear_console_holds_a_condition() {
        let left_over = json!({
            "_id": "left-over", "type": "DNAT", "enabled": true, "description": "PicketEdge:DNS:Guest:IPv4",
            "in_interface": "s1n1", "ip_version": "IPV4", "protocol": "tcp_udp", "ip_address": "192.168.1.53",
            "port": "53", "destination_filter": {"port": "53"}, "source_filter": {"filter_type": "NONE"}
        });
        let core = MockCore::start().await;
        let d = dirs();
        let f = with_nat(vec![left_over]).await;
        let why = ControllerError::new("console_unproven", "no connected gateway");
        core.with(|s| s.unclear = Some(why));
        let (r, _) = integrated(&core, &d, &f, tuning(&d)).await;
        let edge = Arc::clone(&r.edge);
        let condition = |kind: &str| {
            let all = edge.conditions.snapshot();
            all.into_iter().find(|c| c.kind == kind)
        };
        assert!(wait_until(T, || condition("unifi_controller").is_some()).await);
        let more = core.with(|s| s.inventories.len()) + 2;
        assert!(wait_until(T, || core.with(|s| s.inventories.len()) >= more).await);
        let c = condition("unifi_controller").unwrap();
        assert_eq!(c.key.as_deref(), Some("console_unproven"));
        assert_eq!(c.detail.unwrap()["detail"], "no connected gateway");
        assert!(condition("unifi_nat").is_none());
        core.with(|s| s.unclear = None);
        let clear = || condition("unifi_controller").is_none() && condition("unifi_nat").is_some();
        assert!(wait_until(T, clear).await, "{:?}", edge.conditions.snapshot());
        r.shutdown().await;
    }

    /// Pass 2 raises `unifi_nat:untracked` for untracked `PicketEdge:` NAT rules even when no NAT
    /// intents are active (without auto-deleting them or flagging `PicketGuard:` rules), and live
    /// NAT passes persist tracked NAT IDs to `unifi-state.json` without wiping them on transient
    /// controller errors.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn unifi_state_ledger_and_untracked_nat_alert() {
        use picket_unifi::ledger::{ManagedOwner, ResourceKind, StateLedger};

        let orphan = json!({
            "_id": "orphan_edge_nat",
            "type": "DNAT",
            "enabled": true,
            "description": "PicketEdge:DNS:Guest:IPv4",
            "in_interface": "s1n1",
            "ip_version": "IPV4",
            "protocol": "tcp_udp",
            "ip_address": "192.168.1.53",
            "port": "53",
            "destination_filter": {"port": "53"},
            "source_filter": {"filter_type": "NONE"}
        });
        let guard_rule = json!({
            "_id": "guard_nat_rule",
            "type": "DNAT",
            "enabled": true,
            "description": "PicketGuard:Block GW",
            "in_interface": "s1n1",
            "ip_version": "IPV4",
            "protocol": "tcp_udp",
            "ip_address": "192.168.1.1",
            "port": "443",
            "destination_filter": {"port": "443"},
            "source_filter": {"filter_type": "NONE"}
        });

        let core = MockCore::start().await;
        let d = dirs();
        let f = with_nat(vec![orphan.clone(), guard_rule.clone()]).await;
        let (r, env) = integrated(&core, &d, &f, tuning(&d)).await;

        // Even with 0 active NAT intents, Pass 2 raises `unifi_nat:untracked` for the orphan
        // `PicketEdge:` rule only, without touching the controller.
        assert!(
            wait_until(T, || {
                r.edge
                    .conditions
                    .snapshot()
                    .iter()
                    .any(|c| c.kind == "unifi_nat" && c.key.as_deref() == Some("untracked"))
            })
            .await,
            "expected unifi_nat:untracked condition: {:?}",
            r.edge.conditions.snapshot()
        );
        let cond = r
            .edge
            .conditions
            .snapshot()
            .into_iter()
            .find(|c| c.kind == "unifi_nat" && c.key.as_deref() == Some("untracked"))
            .unwrap();
        let detail = cond.detail.as_ref().unwrap();
        assert_eq!(detail["count"], 1, "{detail}");
        assert_eq!(detail["resources"][0]["unifi_id"], "orphan_edge_nat");
        assert_eq!(detail["resources"][0]["kind"], "nat_rule");
        assert_eq!(count(&f, Method::DELETE), 0, "Pass 2 must be alert-only");
        assert!(rules(&f).iter().any(|x| x["_id"] == "orphan_edge_nat"));

        // Configure a managed NAT intent on s1n2 -> edge creates its own rule and persists it to
        // `unifi-state.json`.
        let mut i = managed("k4", "192.0.2.1:5353");
        i.generation = "gen1".into();
        let owned = reserve_and_own_nat(&core, &r, &env, &f, &i).await;
        let state_path = d.data.join("unifi-state.json");
        assert!(
            wait_until(T, || {
                StateLedger::load(&state_path, ManagedOwner::Edge).is_ok_and(|l| l.resources.len() == 1)
            })
            .await
        );
        let ledger = StateLedger::load(&state_path, ManagedOwner::Edge).unwrap();
        assert_eq!(ledger.owner, ManagedOwner::Edge);
        assert_eq!(ledger.site.as_deref(), Some("default"));
        assert_eq!(ledger.controller_generation.as_deref(), Some("gen1"));
        assert_eq!(ledger.resources.len(), 1);
        assert_eq!(ledger.resources[0].kind, ResourceKind::NatRule);
        assert_eq!(ledger.resources[0].unifi_id, owned.rule_id.clone().unwrap());
        assert_eq!(ledger.resources[0].marker.as_deref(), Some(owned.marker.as_str()));
        assert!(
            ledger.resources[0]
                .name
                .as_deref()
                .is_some_and(|n| n.starts_with("PicketEdge:DNS:")),
            "{:?}",
            ledger.resources[0]
        );

        // A transient controller 500 on /nat must never wipe unifi-state.json.
        f.with(|s| s.fail.insert("default/nat".into(), 500));
        let remove = NatRule {
            remove: true,
            ..owned.clone()
        };
        serve_nat(&core, &env, &f, &[], &[remove]);
        assert!(wait_until(T, || nat_rule_in_state(&r, RuleState::Unknown).is_some()).await);
        let kept = StateLedger::load(&state_path, ManagedOwner::Edge).unwrap();
        assert_eq!(
            kept.resources.len(),
            1,
            "transient controller failure must not wipe unifi-state.json"
        );
        assert_eq!(kept.resources[0].unifi_id, owned.rule_id.unwrap());

        r.shutdown().await;
    }

    /// The `PicketEdge:` rules reported as left over, by id.
    fn left_over(r: &Running) -> Vec<String> {
        let conditions = r.edge.conditions.snapshot();
        let held = conditions
            .iter()
            .find(|c| c.kind == "unifi_nat" && c.key.as_deref() == Some("untracked"));
        let Some(detail) = held.and_then(|c| c.detail.as_ref()) else {
            return vec![];
        };
        let resources = detail["resources"].as_array().unwrap();
        resources
            .iter()
            .map(|r| r["unifi_id"].as_str().unwrap().to_owned())
            .collect()
    }

    /// A rule this edge made that Core doesn't know any more (a new core.db) is reported, and left
    /// alone. While Core is only away, also over a restart of the edge, it isn't.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_recorded_rule_core_does_not_know_is_reported_as_left_over() {
        use picket_unifi::ledger::{ManagedOwner, StateLedger};

        let core = MockCore::start().await;
        let d = dirs();
        let f = with_nat(vec![]).await;
        let (r, env) = integrated(&core, &d, &f, tuning(&d)).await;
        let mut i = managed("k4", "192.0.2.1:5353");
        i.generation = "gen1".into();
        let owned = reserve_and_own_nat(&core, &r, &env, &f, &i).await;
        let id = owned.rule_id.clone().unwrap();
        // Core records it, so that it isn't the edge's to keep any more.
        serve_nat(&core, &env, &f, &[i], &[owned]);
        let acknowledged = || {
            let st = r.edge.state.get();
            st.unifi_nat.is_empty() && !st.applied.controller_nat_rules.is_empty()
        };
        assert!(wait_until(T, acknowledged).await);
        let ledger = d.data.join("unifi-state.json");
        let recorded = || {
            StateLedger::load(&ledger, ManagedOwner::Edge)
                .is_ok_and(|l| l.resources.iter().any(|x| x.unifi_id == id))
        };
        assert!(wait_until(T, recorded).await);
        let active = r.edge.active().config_hash.clone().unwrap();
        let stored = || {
            let st = r.edge.state.get();
            st.configs.iter().any(|c| c.hash == active)
        };
        assert!(wait_until(T, stored).await);
        let edge = Arc::clone(&r.edge);
        r.shutdown().await;
        // A restart can clear the edge's list of rules before its stored config is live.
        edge.state
            .update(|s| s.applied.controller_nat_rules.clear())
            .unwrap();
        drop(edge);

        // Core answers neither sessions nor manifests; it only takes the read.
        let reads = core.with(|s| {
            s.config_unavailable = true;
            s.session_status = Some(503);
            s.inventories.len()
        });
        let r = start(&d, tuning(&d)).await;
        let read = || core.with(|s| s.inventories[reads..].iter().any(|i| i.complete));
        assert!(wait_until(T, read).await);
        assert_eq!(left_over(&r), Vec::<String>::new());

        // Back, with a new database: it grants writes, but knows neither the network nor the rule.
        core.with(|s| {
            s.config_unavailable = false;
            s.session_status = None;
        });
        serve_nat(&core, &env, &f, &[], &[]);
        let gone_from_requests = || {
            let req = r.edge.controller.requests();
            req.authority.is_some() && req.nat_rules.is_empty()
        };
        assert!(wait_until(T, gone_from_requests).await);
        let reported = || {
            r.edge.controller.hint();
            left_over(&r) == [id.clone()]
        };
        assert!(
            wait_until(T, reported).await,
            "{:?}",
            r.edge.conditions.snapshot()
        );
        assert_eq!(count(&f, Method::DELETE), 0);
        r.shutdown().await;
    }

    /// During an unconfirmed update trial, `picket-edge` must neither apply controller writes nor
    /// delete/reconcile NAT rules or sweep `unifi-state.json`; once confirmed, deferred writes and
    /// NAT cleanup proceed immediately.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn trial_mode_defers_unifi_writes_and_ledger_updates_until_confirmed() {
        use picket_edge::controller::ControllerRequests;
        use picket_edge_update::update::READY_FILE;
        use picket_unifi::ledger::{ManagedOwner, StateLedger};

        let core = MockCore::start().await;
        let d = dirs();
        let f = with_nat(vec![]).await;
        let (r1, env) = integrated(&core, &d, &f, tuning(&d)).await;

        // First boot (confirmed): create one owned NAT rule and persist unifi-state.json.
        let mut i = managed("k4", "192.0.2.1:5353");
        i.generation = "gen1".into();
        let owned = reserve_and_own_nat(&core, &r1, &env, &f, &i).await;
        let state_path = d.data.join("unifi-state.json");
        assert!(
            wait_until(T, || {
                StateLedger::load(&state_path, ManagedOwner::Edge).is_ok_and(|l| l.resources.len() == 1)
            })
            .await
        );
        let active_cfg_hash = r1.edge.active().config_hash.clone().unwrap();
        assert!(
            wait_until(T, || {
                r1.edge
                    .state
                    .get()
                    .configs
                    .iter()
                    .any(|c| c.hash == active_cfg_hash)
            })
            .await
        );
        r1.shutdown().await;

        // Prepare an unconfirmed trial restart against the same data dir.
        let run_id = "1111222233334444";
        prepare_trial_handoff(&d, &active_cfg_hash, run_id);

        // While the candidate restarts in trial mode, Core requests a write and removal of the
        // existing NAT rule.
        let remove = NatRule {
            remove: true,
            ..owned.clone()
        };
        let m = core.set_config(&doc(json!({
            "secrets": {"id": env},
            "unifi": {"controller": f.config()},
            "controller_authority": grant("gen1"),
            "controller_writes": [{
                "id": "w-trial-1",
                "generation": "gen1",
                "site": "s1",
                "op": {"rename_client": {"mac": "aa:bb:cc:00:00:01", "name": "After Trial"}}
            }],
            "controller_nat": [],
            "controller_nat_rules": [remove],
        })));
        core.changed(&m);

        let writes_before = f.writes_seen().len();
        let mut t = tuning(&d);
        let result_path = d.data.join("update-result.json");
        t.update_result = Some(result_path.clone());
        let r2 = start(&d, t).await;
        assert!(r2.edge.state.is_trial(), "edge must start in trial mode");
        assert!(
            wait_until(T, || d.data.join(READY_FILE).exists()).await,
            "trial candidate should pass offline readiness"
        );
        // Even if controller requests (a write and a NAT removal) are already queued on the
        // worker during the trial, `Worker` must defer all UniFi mutations and ledger sweeps
        // until the trial is confirmed.
        r2.edge.controller.set_requests(ControllerRequests {
            writes: vec![rename_client("w-trial-1", "aa:bb:cc:00:00:01", "After Trial")],
            refresh: None,
            authority: Some(picket_api::unifi::ControllerAuthority {
                generation: "gen1".into(),
                url: f.config().url,
            }),
            nat: Vec::new(),
            nat_rules: vec![remove],
        });
        tokio::time::sleep(Duration::from_millis(250)).await;

        assert_eq!(
            f.writes_seen().len(),
            writes_before,
            "no controller mutations may occur during an unconfirmed trial: {:?}",
            f.writes_seen()
        );
        assert_eq!(rules(&f).len(), 1, "existing NAT rule must remain during trial");
        let during_trial = StateLedger::load(&state_path, ManagedOwner::Edge).unwrap();
        assert_eq!(
            during_trial.resources.len(),
            1,
            "unifi-state.json must preserve previous-release IDs during trial"
        );

        // Confirm the trial -> pending write and NAT cleanup proceed immediately.
        let confirmed = json!({
            "outcome": "ok",
            "result_id": run_id,
            "version": picket_api::release_version(),
        });
        std::fs::write(&result_path, confirmed.to_string()).unwrap();

        assert!(
            wait_until(T, || {
                !r2.edge.state.is_trial()
                    && r2
                        .edge
                        .state
                        .get()
                        .applied
                        .controller_writes
                        .get("w-trial-1")
                        .is_some_and(|w| w.state == WriteState::Verified)
                    && rules(&f).is_empty()
            })
            .await,
            "deferred writes and NAT cleanup should complete after trial confirmation"
        );
        assert!(
            wait_until(T, || {
                StateLedger::load(&state_path, ManagedOwner::Edge).is_ok_and(|l| l.resources.is_empty())
            })
            .await
        );
        r2.shutdown().await;
    }

    async fn with_zone_firewall() -> Fixture {
        let mut s = site("s1", "default", "admin");
        s.nat = Some(vec![]);
        s.enable_zone_firewall();
        Fixture::start(vec![s], Duration::ZERO).await
    }

    fn firewall_policies(f: &Fixture) -> Vec<Value> {
        f.with(|s| s.sites[0].firewall_policies.clone())
    }

    /// The console's address changes in Core, but it is the same console: its ledger stays in use,
    /// so a policy an administrator took over isn't made again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_policy_taken_over_stays_so_under_the_consoles_new_address() {
        taken_over_at_a_new_address(false).await;
    }

    /// The console gets another address under the same generation. Until Core has judged it, the edge
    /// writes nothing there. Then its ledger stays in use, also where it can't tell the console by itself.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn nothing_is_written_at_a_new_address_until_core_has_proven_it() {
        use picket_unifi::ledger::{ManagedOwner, StateLedger};

        let core = MockCore::start().await;
        let d = dirs();
        let f = with_zone_firewall().await;
        let (r, env) = integrated(&core, &d, &f, tuning(&d)).await;
        serve_nat(&core, &env, &f, &[], &[]);
        let state_path = d.data.join("unifi-state.json");
        let recorded = || StateLedger::load(&state_path, ManagedOwner::Edge).unwrap();
        assert!(
            wait_until(T, || recorded().resources.len() == 12).await,
            "{:?}",
            recorded()
        );
        let policies = firewall_policies(&f);
        // Two connected gateways: the edge can't tell the console by one.
        f.with(|st| {
            let mut second = st.sites[0].devices[0].clone();
            second["mac"] = json!("f0:00:00:00:00:09");
            st.sites[0].devices.push(second);
            // What the next pass with a grant puts right.
            st.sites[0].firewall_policies[0]["enabled"] = json!(false);
        });
        let damaged = firewall_policies(&f);
        let writes = f.writes_seen().len();

        let old = f.config().url;
        let mut moved = f.config();
        moved.url = old.replace("127.0.0.1", "localhost");
        let new = moved.url.clone();
        assert_ne!(old, new);
        let serve = |authority: Value| {
            core.with(|s| s.inventories.clear());
            let m = core.set_config(&doc(json!({
                "secrets": {"id": env},
                "unifi": {"controller": moved},
                "controller_authority": authority,
                "controller_nat": [],
                "controller_nat_rules": [],
            })));
            core.changed(&m);
        };
        let read_there = || core.with(|s| s.inventories.iter().any(|i| i.complete && i.url == new));
        // No grant, and one for the address before, as a manifest under way may have it.
        for (i, authority) in [Value::Null, json!({"generation": "gen1", "url": old})]
            .into_iter()
            .enumerate()
        {
            serve(authority.clone());
            if i == 0 {
                assert!(wait_until(T, read_there).await);
            }
            let want = authority["url"].as_str().map(str::to_owned);
            let has = || {
                r.edge
                    .controller
                    .requests()
                    .authority
                    .as_ref()
                    .map(|a| a.url.clone())
            };
            assert!(wait_until(T, || has() == want).await, "{:?}", has());
            // A read's passes are over once the next read begins.
            for _ in 0..2 {
                let reads = f.reads_of("/stat/sta");
                r.edge.controller.hint();
                assert!(wait_until(T, || f.reads_of("/stat/sta") > reads).await);
            }
            assert_eq!(f.writes_seen().len(), writes, "{:?}", f.writes_seen());
            assert_eq!(firewall_policies(&f), damaged);
        }

        serve(json!({"generation": "gen1", "url": new}));
        assert!(
            wait_until(T, || recorded().controller_url.as_ref() == Some(&new)).await,
            "{:?}",
            recorded()
        );
        assert_eq!(recorded().resources.len(), 12);
        assert_eq!(firewall_policies(&f).len(), policies.len(), "no second copies");
        r.shutdown().await;
    }

    /// The same while UniFi reports the gateway as disconnected: whose the ledger is can't be told
    /// then, so nothing is written until it is back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_new_address_waits_for_the_gateway_before_policies_are_written() {
        taken_over_at_a_new_address(true).await;
    }

    async fn taken_over_at_a_new_address(gateway_away: bool) {
        use picket_unifi::ledger::{LedgerConsole, ManagedOwner, ResourceKind, StateLedger};

        let core = MockCore::start().await;
        let d = dirs();
        let f = with_zone_firewall().await;
        f.with(|st| {
            if gateway_away {
                st.sites[0].devices[0]["state"] = json!(0);
            }
            st.sites[0].firewall_policies.push(json!({
                "id": "fp-taken-over",
                "enabled": true,
                "name": "Our DNS block",
                "description": "",
                "action": {"type": "REJECT"},
                "source": {"zoneId": "zone-internal"},
                "destination": {"zoneId": "zone-gateway"},
                "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"},
                "loggingEnabled": true,
                "metadata": {"origin": "USER_DEFINED"}
            }));
        });
        let state_path = d.data.join("unifi-state.json");
        let mut ledger = StateLedger::new(ManagedOwner::Edge);
        ledger.controller_url = Some("https://127.0.0.1:1".into());
        ledger.console = Some(LedgerConsole {
            site_id: "s1".into(),
            gateway_mac: "f0:00:00:00:00:01".into(),
        });
        ledger.site = Some("default".into());
        ledger.record_resource(TrackedResource {
            logical_key: "dns_fw:gateway_dns:zone-internal".into(),
            kind: ResourceKind::FirewallPolicy,
            unifi_id: "fp-taken-over".into(),
            name: Some("PicketEdge:DNS-GW:Internal".into()),
            site: Some("default".into()),
            marker: Some("gw:zone-internal".into()),
            released: false,
            networks: BTreeMap::new(),
            extra: BTreeMap::new(),
        });
        ledger.save_atomic(&state_path, 0o640).unwrap();

        let (r, env) = integrated(&core, &d, &f, tuning(&d)).await;
        serve_nat(&core, &env, &f, &[], &[]);
        if gateway_away {
            let held = || r.edge.conditions.is_set("unifi_nat", Some("dns_firewall_failed"));
            assert!(wait_until(T, held).await, "{:?}", r.edge.conditions.snapshot());
            assert_eq!(firewall_policies(&f).len(), 1, "{:?}", firewall_policies(&f));
            f.with(|st| st.sites[0].devices[0]["state"] = json!(1));
            // Read again soon.
            let mut fast = f.config();
            fast.refresh_s = 0;
            let m = core.set_config(&doc(json!({
                "secrets": {"id": env},
                "unifi": {"controller": fast},
                "controller_authority": grant("gen1"),
                "controller_nat": [],
                "controller_nat_rules": [],
            })));
            core.changed(&m);
        }

        // 4 zones * 3 policies, one of them the administrator's.
        let recorded = || StateLedger::load(&state_path, ManagedOwner::Edge).unwrap();
        assert!(
            wait_until(T, || recorded().resources.len() == 12).await,
            "policies={:?}, ledger={:?}",
            firewall_policies(&f),
            recorded()
        );
        let l = recorded();
        assert_eq!(l.controller_url, Some(f.config().url));
        let released: Vec<_> = l.resources.iter().filter(|x| x.released).collect();
        assert_eq!(released.len(), 1, "{released:?}");
        assert_eq!(released[0].unifi_id, "fp-taken-over");
        let policies = firewall_policies(&f);
        assert_eq!(policies.len(), 12);
        assert!(
            !policies.iter().any(|p| p["name"] == "PicketEdge:DNS-GW:Internal"),
            "{policies:?}"
        );
        r.shutdown().await;
    }

    /// Lets every write go, and takes over all policies for an administrator (renamed, without
    /// Picket's prefix) as the pass asks for its first one.
    struct TakenOverMidPass<'a>(&'a Fixture, std::sync::atomic::AtomicBool);

    #[async_trait::async_trait]
    impl dns_firewall::Gate for TakenOverMidPass<'_> {
        async fn may_write(&self) -> Result<(), ControllerError> {
            if !self.1.swap(true, SeqCst) {
                self.0.with(|s| {
                    for p in &mut s.sites[0].firewall_policies {
                        p["name"] = json!("Ours now");
                    }
                });
            }
            Ok(())
        }

        fn still_open(&self) -> Result<(), ControllerError> {
            Ok(())
        }
    }

    /// Core confirms every write; what this edge knows calls off each one after the first `.1`.
    struct ClosesAfter<'a>(&'a Fixture, usize);

    #[async_trait::async_trait]
    impl dns_firewall::Gate for ClosesAfter<'_> {
        async fn may_write(&self) -> Result<(), ControllerError> {
            Ok(())
        }

        fn still_open(&self) -> Result<(), ControllerError> {
            if self.0.writes_seen().len() >= self.1 {
                return Err(ControllerError::new(code::NOT_GRANTED, "revoked"));
            }
            Ok(())
        }
    }

    /// A pass called off before any of its requests, between a policy and its place in the order too,
    /// sends no further one. The next pass goes on from there and makes nothing twice.
    #[tokio::test]
    async fn a_firewall_pass_called_off_between_its_requests_is_finished_by_the_next() {
        // Picket's policies have to go above an administrator's block of everything.
        let start = async || {
            let f = with_zone_firewall().await;
            f.with(|s| {
                let s = &mut s.sites[0];
                s.firewall_policies.push(json!({
                    "id": "admin-block-all", "enabled": true, "name": "Block All", "description": "",
                    "index": 10_000, "action": {"type": "REJECT"},
                    "source": {"zoneId": "zone-internal"}, "destination": {"zoneId": "zone-external"},
                    "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"}, "loggingEnabled": true,
                    "metadata": {"origin": "USER_DEFINED"}
                }));
                s.firewall_policy_ordering.insert(
                    ("zone-internal".into(), "zone-external".into()),
                    (vec!["admin-block-all".into()], vec![]),
                );
            });
            f
        };
        let whole = start().await;
        let c = client(&whole.config());
        reconcile(&c, "default", &[], &Default::default(), &AlwaysGate).await;
        let requests: Vec<Method> = whole.writes_seen().into_iter().map(|(m, _)| m).collect();
        let (creates, order) = requests.split_at(12);
        assert!(creates.iter().all(|m| m == Method::POST) && order == [Method::PUT]);
        for sent in 0..requests.len() {
            let f = start().await;
            let c = client(&f.config());
            let gate = ClosesAfter(&f, sent);
            let out = reconcile(&c, "default", &[], &Default::default(), &gate).await;
            assert_eq!(f.writes_seen().len(), sent);
            assert!(out.retry && !out.external_dot_armed, "{sent}: {out:?}");
            let out = reconcile(&c, "default", &out.tracked, &Default::default(), &AlwaysGate).await;
            assert_eq!(f.writes_seen().len(), requests.len(), "{sent}");
            assert!(
                out.external_dot_armed && out.gateway_dns_armed && !out.retry,
                "{sent}"
            );
            assert_eq!(firewall_policies(&f).len(), 13, "{sent}");
        }
    }

    /// An administrator takes over Picket's policies while a pass puts them right: past the write
    /// already on its way, none is changed.
    #[tokio::test]
    async fn policies_taken_over_during_a_pass_are_left_alone() {
        let f = with_zone_firewall().await;
        let c = client(&f.config());
        let out = reconcile(&c, "default", &[], &Default::default(), &AlwaysGate).await;
        assert_eq!(out.tracked.len(), 12, "{out:?}");
        // Every policy needs putting right.
        f.with(|s| {
            for p in &mut s.sites[0].firewall_policies {
                p["loggingEnabled"] = json!(false);
            }
        });
        let gate = TakenOverMidPass(&f, Default::default());
        let out = reconcile(&c, "default", &out.tracked, &Default::default(), &gate).await;
        let policies = firewall_policies(&f);
        assert_eq!(policies.len(), 12, "none deleted, none made again");
        let changed: Vec<_> = policies
            .iter()
            .filter(|p| p["name"] != "Ours now" || p["loggingEnabled"] == true)
            .collect();
        assert_eq!(changed.len(), 1, "{changed:?}");
        assert_eq!(out.tracked.iter().filter(|t| t.released).count(), 11);
    }

    /// A zone list that can't be right writes nothing: which zone a policy is for would be a guess.
    #[tokio::test]
    async fn a_zone_listed_twice_or_without_an_id_writes_nothing() {
        for (id, name) in [("zone-internal", "Again"), ("not an id", "Odd")] {
            let f = with_zone_firewall().await;
            f.with(|s| {
                s.sites[0].firewall_zones.as_mut().unwrap().push(json!({
                    "id": id, "name": name, "networkIds": [], "metadata": {"origin": "USER_DEFINED"}
                }));
            });
            let c = client(&f.config());
            let out = reconcile(&c, "default", &[], &Default::default(), &AlwaysGate).await;
            assert_eq!(
                out.error.map(|e| e.code).as_deref(),
                Some(code::INCOMPATIBLE),
                "{id}"
            );
            assert!(f.writes_seen().is_empty(), "{id}: {:?}", f.writes_seen());
        }
    }

    /// Connecting a UniFi controller with write authority arms zone-wide DNS/DoT/DoH block
    /// policies immediately across every non-Gateway/non-External zone even with zero network
    /// profiles or NAT intents, persists them in `unifi-state.json`, and performs zero writes in
    /// steady state.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn dns_firewall_arms_immediately_on_connect_without_profiles_and_is_idempotent() {
        use picket_unifi::ledger::{ManagedOwner, ResourceKind, StateLedger};

        let core = MockCore::start().await;
        let d = dirs();
        let f = with_zone_firewall().await;
        let mut t = tuning(&d);
        t.controller.min_refresh = Duration::from_millis(100);
        let (r, env) = integrated(&core, &d, &f, t).await;

        serve_nat(&core, &env, &f, &[], &[]);

        let state_path = d.data.join("unifi-state.json");
        // 4 non-Gateway/non-External zones (Internal, Vpn, Dmz, Hotspot) * 3 policies = 12.
        assert!(
            wait_until(T, || {
                StateLedger::load(&state_path, ManagedOwner::Edge).is_ok_and(|l| {
                    l.resources
                        .iter()
                        .filter(|res| res.kind == ResourceKind::FirewallPolicy)
                        .count()
                        == 12
                })
            })
            .await,
            "policies={:?}, conds={:?}",
            firewall_policies(&f),
            r.edge.conditions.snapshot()
        );

        let policies = firewall_policies(&f);
        assert_eq!(policies.len(), 12);
        for p in &policies {
            let name = p["name"].as_str().unwrap();
            assert!(name.starts_with("PicketEdge:"), "{name}");
            assert!(name.chars().count() <= 32, "{name}");
            assert_eq!(p["enabled"], true);
            assert_eq!(p["loggingEnabled"], true);
            assert_eq!(p["action"]["type"], "REJECT");
            assert_eq!(p["ipProtocolScope"]["ipVersion"], "IPV4_AND_IPV6");
            assert!(p.get("connectionStateFilter").is_none(), "{p}");
            assert!(
                p["description"]
                    .as_str()
                    .unwrap()
                    .starts_with("PicketEdge:DNSFW["),
                "{p}"
            );
        }
        // Gateway rule blocks :53 only (never :853 or :9853).
        let gw_internal = policies
            .iter()
            .find(|p| p["name"] == "PicketEdge:DNS-GW:Internal")
            .unwrap();
        assert_eq!(gw_internal["destination"]["zoneId"], "zone-gateway");
        assert_eq!(
            gw_internal["destination"]["trafficFilter"]["portFilter"]["items"],
            json!([{"type": "PORT_NUMBER", "value": 53}])
        );
        // External port rule blocks :53 and :853 TCP/UDP.
        let ext_vpn = policies
            .iter()
            .find(|p| p["name"] == "PicketEdge:DNS-Ext:Vpn")
            .unwrap();
        assert_eq!(ext_vpn["destination"]["zoneId"], "zone-external");
        assert_eq!(
            ext_vpn["destination"]["trafficFilter"]["portFilter"]["items"],
            json!([
                {"type": "PORT_NUMBER", "value": 53},
                {"type": "PORT_NUMBER", "value": 853}
            ])
        );
        // External DPI rule blocks DoH + DoT apps with all protocols / all states.
        let app_internal = policies
            .iter()
            .find(|p| p["name"] == "PicketEdge:DNS-App:Internal")
            .unwrap();
        assert_eq!(app_internal["destination"]["zoneId"], "zone-external");
        assert!(app_internal["ipProtocolScope"].get("protocolFilter").is_none());
        assert_eq!(
            app_internal["destination"]["trafficFilter"]["applicationFilter"]["applicationIds"],
            json!([1_310_917, 1_310_919])
        );
        assert!(
            !r.edge.conditions.snapshot().iter().any(|c| c.kind == "unifi_nat"),
            "{:?}",
            r.edge.conditions.snapshot()
        );

        // Force an actual second periodic firewall reconciliation pass (via short refresh_s /
        // min_refresh) and verify steady state performs zero controller writes and zero ledger
        // rewrites (identical bytes and mtime).
        let writes_after_initial = f.writes_seen().len();
        let reads_before = f.reads_of("/firewall/policies");
        let ledger_before = std::fs::read(&state_path).unwrap();
        let mtime_before = std::fs::metadata(&state_path).unwrap().modified().unwrap();
        let mut fast_cfg = f.config();
        fast_cfg.refresh_s = 0;
        let m2 = core.set_config(&doc(json!({
            "secrets": {"id": env},
            "unifi": {"controller": fast_cfg},
            "controller_authority": grant("gen1"),
            "controller_nat": [],
            "controller_nat_rules": [],
        })));
        core.changed(&m2);
        assert!(
            wait_until(T, || f.reads_of("/firewall/policies") > reads_before).await,
            "expected a second steady-state firewall policy read"
        );
        // Wait for one more periodic tick so any stray write/save would land.
        let reads_second = f.reads_of("/firewall/policies");
        assert!(
            wait_until(T, || f.reads_of("/firewall/policies") > reads_second).await,
            "expected periodic steady-state firewall reconciliation"
        );
        assert_eq!(
            f.writes_seen().len(),
            writes_after_initial,
            "steady state must make zero controller writes: {:?}",
            f.writes_seen()
        );
        assert_eq!(std::fs::read(&state_path).unwrap(), ledger_before);
        assert_eq!(
            std::fs::metadata(&state_path).unwrap().modified().unwrap(),
            mtime_before,
            "steady-state ledger save must skip disk writes (mtime unchanged)"
        );

        r.shutdown().await;
    }

    /// A pass that remembers no write that left a field.
    async fn reconcile(
        c: &ControllerClient,
        site: &str,
        tracked: &[TrackedResource],
        redirects: &Redirects,
        gate: &dyn dns_firewall::Gate,
    ) -> dns_firewall::Outcome {
        let (stuck, absent) = Default::default();
        dns_firewall::reconcile(c, site, tracked, redirects, &stuck, &absent, gate).await
    }

    /// A pass `boot` seconds after the machine started, after one that found `since`.
    async fn reconcile_at(
        c: &ControllerClient,
        tracked: &[TrackedResource],
        redirects: &Redirects,
        boot: i64,
        since: BTreeMap<String, i64>,
    ) -> dns_firewall::Outcome {
        let absent = dns_firewall::Absent { boot, since };
        let stuck = Default::default();
        dns_firewall::reconcile(c, "default", tracked, redirects, &stuck, &absent, &AlwaysGate).await
    }

    /// `s1n2` ("Kids"), redirected to `target`.
    fn kids_redirected(target: &str, held: &[u16]) -> Redirects {
        let intent = NatIntent {
            network_name: Some("Kids".into()),
            ..managed("k4", target)
        };
        Redirects::new("g1", &[intent], std::iter::empty(), held.iter().copied())
    }

    fn allow_policies(f: &Fixture) -> Vec<Value> {
        firewall_policies(f)
            .into_iter()
            .filter(|p| {
                p["name"]
                    .as_str()
                    .is_some_and(|n| n.starts_with("PicketEdge:DNS-Allow"))
            })
            .collect()
    }

    fn policy_ports(p: &Value) -> Vec<u64> {
        p["destination"]["trafficFilter"]["portFilter"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["value"].as_u64().unwrap())
            .collect()
    }

    /// A redirected network's zone lets only that network's DNS reach only the redirect's port,
    /// through a port change and another zone, until the profile is taken away (#2015).
    #[tokio::test]
    async fn a_redirected_network_may_reach_the_edges_dns_port_from_any_zone() {
        let f = with_zone_firewall().await;
        f.with(|s| s.sites[0].move_to_zone("s1n2", "zone-hotspot"));
        let c = client(&f.config());
        let v4 = "192.168.20.1:5335";

        let out = reconcile(&c, "default", &[], &kids_redirected(v4, &[]), &AlwaysGate).await;
        assert_eq!(out.error, None);
        assert_eq!(out.redirects_blocked, Some(vec![]));
        assert!(out.gateway_dns_armed && out.external_dot_armed);
        let policies = allow_policies(&f);
        assert_eq!(policies.len(), 1, "{policies:?}");
        let p = &policies[0];
        assert_eq!(p["name"], "PicketEdge:DNS-Allow4:Hotspot");
        assert_eq!(p["action"], json!({"type": "ALLOW", "allowReturnTraffic": false}));
        assert_eq!(
            p["source"],
            json!({"zoneId": "zone-hotspot", "trafficFilter": {
                "type": "NETWORK",
                "networkFilter": {"networkIds": ["ext-s1n2"], "matchOpposite": false},
            }})
        );
        assert_eq!(p["destination"]["zoneId"], "zone-gateway");
        assert_eq!(policy_ports(p), [5335]);
        assert_eq!(p["ipProtocolScope"]["ipVersion"], "IPV4");
        assert_eq!(
            p["ipProtocolScope"]["protocolFilter"],
            json!({"type": "PRESET", "preset": {"name": "TCP_UDP"}})
        );
        assert_eq!(p["loggingEnabled"], false);

        // Nothing to write while nothing changes.
        let writes = f.writes_seen().len();
        let out = reconcile(
            &c,
            "default",
            &out.tracked,
            &kids_redirected(v4, &[]),
            &AlwaysGate,
        )
        .await;
        assert_eq!(f.writes_seen().len(), writes);

        // A new port, while the edge still holds the old one; then without it, in another zone.
        let moved = "192.168.20.1:5400";
        let both = kids_redirected(moved, &[5335]);
        let out = reconcile(&c, "default", &out.tracked, &both, &AlwaysGate).await;
        assert_eq!(policy_ports(&allow_policies(&f)[0]), [5335, 5400]);
        f.with(|s| s.sites[0].move_to_zone("s1n2", "zone-dmz"));
        // Another redirected network there shares the policy.
        f.with(|s| s.sites[0].move_to_zone("s1n1", "zone-dmz"));
        let mut two = kids_redirected(moved, &[]);
        two.networks.insert("s1n1".into(), None);
        let out = reconcile(&c, "default", &out.tracked, &two, &AlwaysGate).await;
        assert_eq!(out.redirects_blocked, Some(vec![]));
        let policies = allow_policies(&f);
        assert_eq!(policies.len(), 1, "{policies:?}");
        assert_eq!(policies[0]["source"]["zoneId"], "zone-dmz");
        assert_eq!(policy_ports(&policies[0]), [5400]);
        assert_eq!(policies[0]["ipProtocolScope"]["ipVersion"], "IPV4");
        assert_eq!(
            policies[0]["source"]["trafficFilter"]["networkFilter"]["networkIds"],
            json!(["ext-s1n1", "ext-s1n2"])
        );

        // The profile is taken away.
        let out = reconcile(&c, "default", &out.tracked, &Redirects::default(), &AlwaysGate).await;
        assert_eq!(allow_policies(&f), Vec::<Value>::new());
        // The records of both policies it had go once UniFi has left them out for a minute.
        let none = Redirects::default();
        let out = reconcile_at(&c, &out.tracked, &none, 10, out.absent).await;
        assert_eq!(out.tracked.len(), 14);
        let out = reconcile_at(&c, &out.tracked, &none, 10 + nat::UNLISTED_S, out.absent).await;
        assert_eq!(out.tracked.len(), 12);
    }

    const WG: &str = "00000000000000000000000a";
    const IPSEC: &str = "00000000000000000000000b";

    /// With a WireGuard server's network and an IPsec site's in `Vpn`.
    async fn with_vpns() -> Fixture {
        let mut s = site("s1", "default", "admin");
        s.networks.extend([
            json!({"_id": WG, "name": "Road", "purpose": "remote-user-vpn", "vpn_type": "wireguard-server",
                "enabled": true, "ip_subnet": "198.51.100.1/24"}),
            json!({"_id": IPSEC, "name": "Branch", "purpose": "site-vpn", "vpn_type": "ipsec-vpn",
                "enabled": true, "ifname": "vti64", "ipsec_dynamic_routing": true,
                "remote_vpn_subnets": ["203.0.113.0/24", "10.50.0.0/16", "10.50.7.0/24"]}),
        ]);
        s.enable_zone_firewall();
        Fixture::start(vec![s], Duration::ZERO).await
    }

    fn redirected(networks: &[&str]) -> Redirects {
        let mut r = kids_redirected("192.168.20.1:5335", &[]);
        r.networks = networks.iter().map(|n| ((*n).to_owned(), None)).collect();
        r
    }

    /// An administrator's block of everything from `zone` to the gateway, limited to `source`.
    fn block_all(zone: &str, source: Value) -> Value {
        json!({
            "id": "block-all", "enabled": true, "name": "Block All", "action": {"type": "BLOCK"},
            "source": {"zoneId": zone, "trafficFilter": source},
            "destination": {"zoneId": "zone-gateway"},
            "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"},
            "metadata": {"origin": "USER_DEFINED"},
        })
    }

    /// Whether Picket's policy `name` for `zone` is above the block of [`block_all`].
    fn above_the_block(f: &Fixture, name: &str, zone: &str) -> bool {
        let policies = firewall_policies(f);
        let own = policies.iter().find(|p| p["name"] == name).unwrap()["id"].clone();
        let order = f.with(|s| {
            let pair = (zone.to_owned(), "zone-gateway".to_owned());
            s.sites[0].firewall_policy_ordering[&pair].0.clone()
        });
        let at = |id: &str| order.iter().position(|o| o == id).unwrap();
        at(own.as_str().unwrap()) < at("block-all")
    }

    fn address_filter(ranges: &[&str]) -> Value {
        let items: Vec<_> = ranges
            .iter()
            .map(|r| json!({"type": "SUBNET", "value": r}))
            .collect();
        json!({"type": "IP_ADDRESS",
            "ipAddressFilter": {"type": "IP_ADDRESSES", "matchOpposite": false, "items": items}})
    }

    /// All addresses but `ranges`.
    fn all_but(ranges: &[&str]) -> Value {
        let mut f = address_filter(ranges);
        f["ipAddressFilter"]["matchOpposite"] = true.into();
        f
    }

    /// A site with addresses that no policy can name may have some of those a block leaves out.
    #[tokio::test]
    async fn a_block_of_all_addresses_but_some_counts_only_for_known_networks() {
        for (remote, above) in [
            (json!(["10.50.0.0/16"]), true),
            (json!(["10.50.0.0/16", "0.0.0.0/0"]), false),
        ] {
            let f = with_vpns().await;
            f.with(|s| {
                s.sites[0].networks[3]["remote_vpn_subnets"] = remote.clone();
                s.sites[0].firewall_policies = vec![block_all("zone-vpn", all_but(&["198.51.100.0/24"]))];
            });
            let c = client(&f.config());
            let out = reconcile(&c, "default", &[], &redirected(&[IPSEC]), &AlwaysGate).await;
            assert_eq!(out.error, None, "{remote}");
            let is_above = above_the_block(&f, "PicketEdge:DNS-Allow4:Vpn", "zone-vpn");
            assert_eq!(is_above, above, "{remote}");
        }
    }

    /// A narrower block of all addresses but some, of the DNS port alone, keeps its place above Picket's policy,
    /// and is named for the network it blocks.
    #[tokio::test]
    async fn a_block_of_the_port_for_all_addresses_but_some_is_reported() {
        for (left_out, blocked) in [
            ("10.50.0.0/16", true),
            ("198.51.100.0/24", false),
            ("198.51.100.7/32", false),
        ] {
            let f = with_vpns().await;
            let mut block = block_all("zone-vpn", all_but(&[left_out]));
            block["name"] = "Only the branch".into();
            block["destination"]["trafficFilter"] = json!({"type": "PORT", "portFilter": {"type": "PORTS",
                "matchOpposite": false, "items": [{"type": "PORT_NUMBER", "value": 5335}]}});
            f.with(|s| s.sites[0].firewall_policies = vec![block]);
            let c = client(&f.config());
            let redirects = redirected(&[WG]);
            let out = reconcile(&c, "default", &[], &redirects, &AlwaysGate).await;
            assert_eq!(out.error, None, "{left_out}");
            assert!(
                !above_the_block(&f, "PicketEdge:DNS-Allow4:Vpn", "zone-vpn"),
                "{left_out}"
            );
            let found = out.redirects_blocked.unwrap();
            assert_eq!(found.len(), usize::from(blocked), "{left_out}: {found:?}");
            if blocked {
                assert_eq!(found[0].networks, ["Road"]);
                assert!(found[0].why.contains("Only the branch"), "{found:?}");
            }
            let writes = f.writes_seen().len();
            reconcile(&c, "default", &out.tracked, &redirects, &AlwaysGate).await;
            assert_eq!(f.writes_seen().len(), writes, "{left_out}");
        }
    }

    /// UniFi takes no VPN in a policy's list of networks, so the policy for a VPN's DNS names its addresses. It
    /// goes above every block of the whole VPN, whatever that one names it by.
    #[tokio::test]
    async fn a_vpns_dns_passes_a_block_of_the_vpn() {
        let server = |opposite: bool| {
            json!({"type": "VPN_SERVER",
                "vpnServerFilter": {"vpnServerIds": [format!("ext-{WG}")], "matchOpposite": opposite}})
        };
        let tunnel = json!({"type": "SITE_TO_SITE_VPN_TUNNEL",
            "siteToSiteVpnTunnelFilter": {"siteToSiteVpnTunnelId": format!("ext-{IPSEC}")}});
        let branch = ["10.50.0.0/16", "10.50.7.0/24", "203.0.113.0/24"];
        let both = [
            "10.50.0.0/16",
            "10.50.7.0/24",
            "198.51.100.0/24",
            "203.0.113.0/24",
        ];
        for (networks, ranges, block, above) in [
            (vec![WG], &["198.51.100.0/24"][..], Value::Null, true),
            (vec![IPSEC], &branch, Value::Null, true),
            (vec![WG, IPSEC], &both, Value::Null, true),
            (vec![WG], &["198.51.100.0/24"], server(false), true),
            (vec![IPSEC], &branch, server(false), false),
            (vec![IPSEC], &branch, server(true), true),
            (vec![IPSEC], &branch, tunnel.clone(), true),
            (vec![WG], &["198.51.100.0/24"], tunnel, false),
            (
                vec![WG],
                &["198.51.100.0/24"],
                address_filter(&["198.51.0.0/16"]),
                true,
            ),
            (
                vec![WG],
                &["198.51.100.0/24"],
                address_filter(&["fd00::/64", "198.51.100.0/24"]),
                true,
            ),
            // A block of one device isn't one of the network: it stays above Picket's policy.
            (
                vec![WG],
                &["198.51.100.0/24"],
                address_filter(&["198.51.100.7/32"]),
                false,
            ),
            // All addresses but some: above it only if none of the VPN's is among those.
            (vec![WG], &["198.51.100.0/24"], all_but(&["10.50.0.0/16"]), true),
            (
                vec![WG],
                &["198.51.100.0/24"],
                all_but(&["198.51.100.0/24"]),
                false,
            ),
            (
                vec![WG],
                &["198.51.100.0/24"],
                all_but(&["198.51.100.7/32"]),
                false,
            ),
            (vec![WG], &["198.51.100.0/24"], all_but(&["198.51.0.0/16"]), false),
            (vec![IPSEC], &branch, all_but(&["198.51.100.0/24"]), true),
            (vec![IPSEC], &branch, all_but(&["10.50.7.0/24"]), false),
        ] {
            let case = format!("{networks:?} {block}");
            let by_name = block["type"] != "IP_ADDRESS";
            let f = with_vpns().await;
            f.with(|s| s.sites[0].firewall_policies = vec![block_all("zone-vpn", block)]);
            let c = client(&f.config());
            let redirects = redirected(&networks);
            let out = reconcile(&c, "default", &[], &redirects, &AlwaysGate).await;
            assert_eq!(out.error, None, "{case}");
            assert_eq!(out.redirects_blocked, Some(vec![]), "{case}");
            let policies = allow_policies(&f);
            assert_eq!(policies.len(), 1, "{case}");
            assert_eq!(policies[0]["name"], "PicketEdge:DNS-Allow4:Vpn");
            assert_eq!(
                policies[0]["source"]["trafficFilter"],
                address_filter(ranges),
                "{case}"
            );
            let is_above = |name| above_the_block(&f, name, "zone-vpn");
            assert_eq!(is_above("PicketEdge:DNS-Allow4:Vpn"), above, "{case}");
            // Picket's own block goes above every block that names no single addresses.
            assert_eq!(is_above("PicketEdge:DNS-GW:Vpn"), by_name, "{case}");

            let writes = f.writes_seen().len();
            let out = reconcile(&c, "default", &out.tracked, &redirects, &AlwaysGate).await;
            assert_eq!((out.error, f.writes_seen().len()), (None, writes), "{case}");
        }
    }

    /// The policy follows the networks of its zone in place: a LAN there is named by its addresses while a VPN
    /// needs that, a changed range replaces the old one, and one that UniFi leaves out of an answer stays.
    #[tokio::test]
    async fn the_policy_for_a_vpn_follows_its_addresses_in_place() {
        let f = with_vpns().await;
        f.with(|s| s.sites[0].move_to_zone("s1n2", "zone-vpn"));
        let c = client(&f.config());
        let pass = async |tracked: &[TrackedResource], networks: &[&str]| {
            let out = reconcile(&c, "default", tracked, &redirected(networks), &AlwaysGate).await;
            assert_eq!(out.error, None);
            let policies = allow_policies(&f);
            assert_eq!(policies.len(), 1, "{policies:?}");
            let id = policies[0]["id"].clone();
            (out, id, policies[0]["source"]["trafficFilter"].clone())
        };
        let set = |network: &str, field: &str, value: Value| {
            f.with(|s| {
                let mut all = s.sites[0].networks.iter_mut();
                all.find(|n| n["_id"] == network).unwrap()[field] = value;
            });
        };
        let by_id = json!({"type": "NETWORK",
            "networkFilter": {"networkIds": ["ext-s1n2"], "matchOpposite": false}});
        let (out, id, source) = pass(&[], &["s1n2"]).await;
        assert_eq!(source, by_id);
        // A VPN joins while UniFi doesn't say the LAN's addresses: the LAN keeps its way, and the VPN, which has
        // none yet, is named.
        set("s1n2", "ip_subnet", Value::Null);
        let (out, _, source) = pass(&out.tracked, &["s1n2", WG]).await;
        assert_eq!(source, by_id);
        let blocked = out.redirects_blocked.unwrap();
        assert!(blocked.iter().any(|b| b.networks == ["Road"]), "{blocked:?}");
        set("s1n2", "ip_subnet", json!("192.168.20.1/24"));
        let (out, id2, source) = pass(&out.tracked, &["s1n2", WG]).await;
        assert_eq!(source, address_filter(&["192.168.20.0/24", "198.51.100.0/24"]));
        set(WG, "ip_subnet", json!("192.0.2.1/25"));
        let (out, id3, source) = pass(&out.tracked, &["s1n2", WG]).await;
        let both = address_filter(&["192.0.2.0/25", "192.168.20.0/24"]);
        assert_eq!(source, both);
        assert_eq!((&id2, &id3), (&id, &id));

        // Without its kind, and then without its range and its id too.
        for field in ["vpn_type", "ip_subnet", "external_id"] {
            set(WG, field, Value::Null);
            // An edge that lost its records finds the policy by its marker.
            if field == "ip_subnet" {
                pass(&[], &["s1n2", WG]).await;
            }
            let (out, _, source) = pass(&out.tracked, &["s1n2", WG]).await;
            assert_eq!(source, both, "{field}");
            assert!(out.tracked.iter().any(|t| t.networks.contains_key(WG)));
        }
        // Nor does it say what the policy has: that is left alone.
        let name = "PicketEdge:DNS-Allow4:Vpn";
        edit_policy(&f, name, |p| {
            p["source"]["trafficFilter"]["ipAddressFilter"]["items"] = Value::Null
        });
        let writes = f.writes_seen().len();
        pass(&out.tracked, &["s1n2", WG]).await;
        assert_eq!(f.writes_seen().len(), writes);
        let (_, id4, source) = pass(&out.tracked, &["s1n2"]).await;
        assert_eq!((source, id4), (by_id, id));
    }

    /// A site whose only network is all addresses, or has none of IPv4, is named with the reason and left out. The
    /// policy for the other VPN follows as ever.
    #[tokio::test]
    async fn a_site_without_a_usable_range_doesnt_hold_up_the_others() {
        for remote in [json!(["0.0.0.0/0"]), json!(["fd00:5::/64"])] {
            let f = with_vpns().await;
            f.with(|s| s.sites[0].networks[3]["remote_vpn_subnets"] = remote);
            let c = client(&f.config());
            let both = redirected(&[WG, IPSEC]);
            let out = reconcile(&c, "default", &[], &both, &AlwaysGate).await;
            f.with(|s| s.sites[0].networks[2]["ip_subnet"] = json!("192.0.2.1/25"));
            let out = reconcile(&c, "default", &out.tracked, &both, &AlwaysGate).await;
            assert_eq!(out.error, None);
            let source = &allow_policies(&f)[0]["source"]["trafficFilter"];
            assert_eq!(source, &address_filter(&["192.0.2.0/25"]));
            let blocked = out.redirects_blocked.unwrap();
            assert_eq!(blocked.len(), 1, "{blocked:?}");
            assert_eq!(blocked[0].networks, ["Branch"]);
            assert!(blocked[0].why.contains("no IPv4 addresses"));

            let alone = redirected(&[IPSEC]);
            reconcile(&c, "default", &out.tracked, &alone, &AlwaysGate).await;
            assert_eq!(allow_policies(&f), Vec::<Value>::new());
        }
    }

    /// UniFi refuses the new range of a VPN, and its next answer leaves out the VPN's id. The policy still has
    /// the old range, so it stays.
    #[tokio::test]
    async fn a_refused_range_doesnt_cost_a_vpn_its_policy() {
        let f = with_vpns().await;
        let c = client(&f.config());
        let vpn = redirected(&[WG]);
        let out = reconcile(&c, "default", &[], &vpn, &AlwaysGate).await;
        let policies = allow_policies(&f);
        let path = format!("/policies/{}", policies[0]["id"].as_str().unwrap());
        f.with(|s| {
            s.sites[0].networks[2]["ip_subnet"] = json!("192.0.2.1/25");
            s.fail.insert(path, 500);
        });
        let out = reconcile(&c, "default", &out.tracked, &vpn, &AlwaysGate).await;
        assert!(out.error.unwrap().detail.contains("PicketEdge:DNS-Allow4:Vpn"));
        f.with(|s| {
            s.fail.clear();
            s.sites[0].networks[2]["external_id"] = Value::Null;
        });
        let out = reconcile(&c, "default", &out.tracked, &vpn, &AlwaysGate).await;
        assert_eq!(out.error, None);
        let source = &allow_policies(&f)[0]["source"]["trafficFilter"];
        assert_eq!(source, &address_filter(&["192.0.2.0/25"]));
    }

    /// A VPN whose addresses UniFi has never said gets no policy, which would have no source, and is named.
    #[tokio::test]
    async fn a_vpn_without_addresses_is_reported() {
        let f = with_vpns().await;
        f.with(|s| s.sites[0].networks[2]["ip_subnet"] = Value::Null);
        let c = client(&f.config());
        let out = reconcile(&c, "default", &[], &redirected(&[WG]), &AlwaysGate).await;
        assert_eq!(allow_policies(&f), Vec::<Value>::new());
        let blocked = out.redirects_blocked.unwrap();
        assert!(
            blocked
                .iter()
                .any(|b| b.networks == ["Road"] && b.why.contains("which addresses"))
        );
    }

    /// The allow policies are written first. One that UniFi refuses doesn't hide a block that it refuses too.
    #[tokio::test]
    async fn a_refused_allow_doesnt_hide_a_refused_block() {
        let f = with_zone_firewall().await;
        f.with(|s| {
            // By an id that no policy can name.
            let mut zones = s.sites[0].firewall_zones.iter_mut().flatten();
            zones.find(|z| z["name"] == "Internal").unwrap()["networkIds"] = json!(["s1n2"]);
            s.refuse_firewall_policy_zone = Some("zone-dmz".into());
        });
        let c = client(&f.config());
        let kids = redirected(&["s1n2"]);
        let out = reconcile(&c, "default", &[], &kids, &AlwaysGate).await;
        let e = out.error.unwrap();
        assert!(e.detail.starts_with("PicketEdge:DNS-GW:Dmz: "), "{e:?}");
        assert!(out.redirects_blocked.unwrap()[0].why.contains("http_400"));

        // Alone it is the one that is named.
        f.with(|s| s.refuse_firewall_policy_zone = None);
        let out = reconcile(&c, "default", &out.tracked, &kids, &AlwaysGate).await;
        let e = out.error.unwrap();
        assert!(e.detail.starts_with("PicketEdge:DNS-Allow4:Internal: "), "{e:?}");
    }

    /// Picket's policy sits below an administrator's own policies and above a `Block All`. One of
    /// theirs that blocks the port stays in force, and is reported.
    #[tokio::test]
    async fn an_administrators_policy_keeps_its_place_and_a_block_is_reported() {
        let f = with_zone_firewall().await;
        let policy = |id: &str, action: &str, ports: Option<Value>| {
            let mut p = json!({
                "id": id, "enabled": true, "name": id, "action": {"type": action},
                "source": {"zoneId": "zone-internal"},
                "destination": {"zoneId": "zone-gateway"},
                "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"},
                "metadata": {"origin": "USER_DEFINED"},
            });
            if let Some(items) = ports {
                p["destination"]["trafficFilter"] = json!({"type": "PORT", "portFilter": {"type": "PORTS", "matchOpposite": false, "items": items}});
            }
            p
        };
        let web = json!([{"type": "PORT_NUMBER", "value": 443}]);
        let range = json!([{"type": "PORT_NUMBER_RANGE", "start": 5000, "stop": 6000}]);
        f.with(|s| {
            s.sites[0].firewall_policies = vec![
                policy("no-web", "BLOCK", Some(web)),
                policy("block-all", "BLOCK", None),
            ];
        });
        let c = client(&f.config());
        let redirects = kids_redirected("192.168.20.1:5335", &[]);
        let out = reconcile(&c, "default", &[], &redirects, &AlwaysGate).await;
        assert_eq!(out.redirects_blocked, Some(vec![]));
        let own = allow_policies(&f)[0]["id"].as_str().unwrap().to_owned();
        let order = f.with(|s| {
            let pair = ("zone-internal".to_owned(), "zone-gateway".to_owned());
            s.sites[0].firewall_policy_ordering[&pair].0.clone()
        });
        let at = |id: &str| order.iter().position(|o| o == id).unwrap();
        assert!(at("no-web") < at(&own) && at(&own) < at("block-all"), "{order:?}");

        // A block of the port itself, above Picket's policy.
        f.with(|s| {
            let site = &mut s.sites[0];
            site.firewall_policies[0] = policy("no-web", "BLOCK", Some(range));
        });
        let writes = f.writes_seen().len();
        let out = reconcile(&c, "default", &out.tracked, &redirects, &AlwaysGate).await;
        assert_eq!(
            f.writes_seen().len(),
            writes,
            "their policy and its place are theirs"
        );
        let blocked = out.redirects_blocked.unwrap();
        assert_eq!(blocked.len(), 1, "{blocked:?}");
        assert_eq!(blocked[0].networks, ["Kids"]);
        assert_eq!(blocked[0].zone.as_deref(), Some("Internal"));
        assert!(blocked[0].why.contains("no-web"), "{blocked:?}");

        // So does one below a `Block All` of another network, which Picket's policy stays under.
        let port = json!([{"type": "PORT_NUMBER", "value": 5335}]);
        let mut other = policy("block-other", "BLOCK", None);
        other["source"]["trafficFilter"] = json!({"type": "NETWORK",
            "networkFilter": {"networkIds": ["ext-s1n1"], "matchOpposite": false}});
        let f2 = with_zone_firewall().await;
        f2.with(|s| {
            s.sites[0].firewall_policies = vec![other, policy("no-dns", "BLOCK", Some(port.clone()))];
        });
        let out2 = reconcile(&client(&f2.config()), "default", &[], &redirects, &AlwaysGate).await;
        assert!(out2.redirects_blocked.unwrap()[0].why.contains("no-dns"));

        // They allow it above their block, in one policy per protocol.
        f.with(|s| {
            let site = &mut s.sites[0];
            for name in ["TCP", "UDP"] {
                let port = json!([{"type": "PORT_NUMBER", "value": 5335}]);
                let mut p = policy(name, "ALLOW", Some(port));
                p["ipProtocolScope"]["protocolFilter"] =
                    json!({"type": "NAMED_PROTOCOL", "matchOpposite": false, "protocol": {"name": name}});
                site.firewall_policies.push(p);
                let pair = ("zone-internal".to_owned(), "zone-gateway".to_owned());
                site.firewall_policy_ordering
                    .get_mut(&pair)
                    .unwrap()
                    .0
                    .insert(0, name.into());
            }
        });
        let out = reconcile(&c, "default", &out.tracked, &redirects, &AlwaysGate).await;
        assert_eq!(out.redirects_blocked, Some(vec![]));
    }

    /// An edited policy is put back; one whose marker was removed is the administrator's.
    #[tokio::test]
    async fn an_edited_allow_policy_is_repaired_and_a_released_one_left_alone() {
        let f = with_zone_firewall().await;
        let c = client(&f.config());
        let redirects = kids_redirected("192.168.20.1:5335", &[]);
        let edit = |change: fn(&mut Value)| {
            f.with(|s| {
                let name = "PicketEdge:DNS-Allow4:Internal";
                let p = s.sites[0]
                    .firewall_policies
                    .iter_mut()
                    .find(|p| p["name"] == name);
                change(p.unwrap());
            });
        };
        let out = reconcile(&c, "default", &[], &redirects, &AlwaysGate).await;
        let wanted = allow_policies(&f);
        for change in [
            (|p: &mut Value| p["source"]["trafficFilter"] = Value::Null) as fn(&mut Value),
            |p| p["source"]["trafficFilter"]["networkFilter"]["matchOpposite"] = true.into(),
            |p| p["action"]["type"] = "BLOCK".into(),
            |p| p["enabled"] = false.into(),
        ] {
            edit(change);
            let out = reconcile(&c, "default", &out.tracked, &redirects, &AlwaysGate).await;
            assert_eq!(out.redirects_blocked, Some(vec![]));
            assert_eq!(allow_policies(&f), wanted);
        }

        edit(|p| {
            p["description"] = "mine now".into();
        });
        let writes = f.writes_seen().len();
        let out = reconcile(&c, "default", &out.tracked, &redirects, &AlwaysGate).await;
        assert_eq!(out.redirects_blocked, Some(vec![]), "it still allows the port");
        // Reported once it doesn't, though Picket's block policy there is theirs too.
        edit(|p| p["enabled"] = false.into());
        f.with(|s| {
            let block = |p: &&mut Value| p["name"] == "PicketEdge:DNS-GW:Internal";
            let p = s.sites[0].firewall_policies.iter_mut().find(block);
            p.unwrap()["description"] = "mine too".into();
        });
        let out = reconcile(&c, "default", &out.tracked, &redirects, &AlwaysGate).await;
        assert_eq!(out.redirects_blocked.unwrap()[0].networks, ["Kids"]);
        f.with(|s| s.fail = [("/policies/ordering".into(), 403)].into());
        let out = reconcile(&c, "default", &out.tracked, &redirects, &AlwaysGate).await;
        assert_eq!(out.redirects_blocked.unwrap()[0].networks, ["Kids"]);
        f.with(|s| s.fail.clear());
        assert_eq!(f.writes_seen().len(), writes);
        assert!(
            out.tracked
                .iter()
                .any(|t| t.released && t.logical_key == "dns_fw:redirect_dns_ipv4:zone-internal")
        );
        let out = reconcile(&c, "default", &out.tracked, &Redirects::default(), &AlwaysGate).await;
        assert_eq!(
            allow_policies(&f).len(),
            1,
            "an administrator's policy isn't removed"
        );
        assert_eq!(out.error, None);
    }

    /// One reply gives a policy without its description or name. The edge leaves it alone meanwhile, as an
    /// administrator may have taken it over, and it is Picket's again with the next good reply.
    #[tokio::test]
    async fn a_policy_without_its_marks_once_is_not_given_up() {
        for field in ["description", "name"] {
            let f = with_zone_firewall().await;
            let c = client(&f.config());
            let none = Redirects::default();
            let out = reconcile(&c, "default", &[], &none, &AlwaysGate).await;
            let good = firewall_policies(&f);
            f.with(|s| {
                for p in &mut s.sites[0].firewall_policies {
                    p.as_object_mut().unwrap().remove(field);
                }
            });
            let bad = firewall_policies(&f);
            let writes = f.writes_seen().len();
            let out = reconcile(&c, "default", &out.tracked, &none, &AlwaysGate).await;
            assert_eq!(firewall_policies(&f), bad, "{field}");
            assert_eq!(f.writes_seen().len(), writes, "{field}");
            assert!(!out.external_dot_armed && !out.gateway_dns_armed, "{field}");

            f.with(|s| s.sites[0].firewall_policies.clone_from(&good));
            edit_policy(&f, "PicketEdge:DNS-GW:Internal", |p| p["enabled"] = false.into());
            let stored = serde_json::to_vec(&out.tracked).unwrap();
            let tracked: Vec<TrackedResource> = serde_json::from_slice(&stored).unwrap();
            let out = reconcile(&c, "default", &tracked, &none, &AlwaysGate).await;
            assert_eq!(firewall_policies(&f), good, "{field}");
            assert!(out.external_dot_armed && out.gateway_dns_armed, "{field}");
            assert!(out.tracked.iter().all(|t| !t.released), "{field}");
        }
    }

    /// Policies whose place in UniFi's order can't be read don't count as in force, though each is as
    /// Picket made it: an administrator's may come first.
    #[tokio::test]
    async fn policies_whose_order_is_unknown_dont_count() {
        let f = with_zone_firewall().await;
        let c = client(&f.config());
        let out = reconcile(&c, "default", &[], &Redirects::default(), &AlwaysGate).await;
        assert!(out.external_dot_armed && out.gateway_dns_armed);
        f.with(|s| s.fail.insert("/policies/ordering".into(), 500));
        let out = reconcile(&c, "default", &out.tracked, &Redirects::default(), &AlwaysGate).await;
        assert!(out.read_ok && !out.external_dot_armed && !out.gateway_dns_armed);
        f.with(|s| s.fail.clear());
        let out = reconcile(&c, "default", &out.tracked, &Redirects::default(), &AlwaysGate).await;
        assert!(out.external_dot_armed && out.gateway_dns_armed);
    }

    /// The policy of a redirect that ended goes, also when an administrator has taken over another one and
    /// when it was deleted in UniFi just before.
    #[tokio::test]
    async fn a_policy_no_longer_needed_goes_beside_one_taken_over() {
        for gone in [false, true] {
            let f = with_zone_firewall().await;
            let c = client(&f.config());
            let kids = kids_redirected("192.168.20.1:5335", &[]);
            let out = reconcile(&c, "default", &[], &kids, &AlwaysGate).await;
            edit_policy(&f, "PicketEdge:DNS-Ext:Internal", |p| {
                p["description"] = "ours now".into()
            });
            let out = reconcile(&c, "default", &out.tracked, &kids, &AlwaysGate).await;
            assert!(out.tracked.iter().any(|t| t.released));
            let id = allow_policies(&f)[0]["id"].as_str().unwrap().to_owned();
            if gone {
                f.with(|s| s.fail.insert(id.clone(), 404));
            }
            let out = reconcile(&c, "default", &out.tracked, &Redirects::default(), &AlwaysGate).await;
            assert_eq!(out.error, None, "{gone}");
            // A 404 says that it is gone. After any other answer the next passes look.
            assert_eq!(out.tracked.iter().any(|t| t.unifi_id == id), !gone, "{gone}");
            assert!(gone || allow_policies(&f).is_empty());
        }
    }

    /// While UniFi's list of applications can't be read, the policies that block DoH by application stay, above
    /// a block of everything that an administrator adds meanwhile.
    #[tokio::test]
    async fn application_policies_keep_their_place_while_the_applications_are_unknown() {
        let f = with_zone_firewall().await;
        let c = client(&f.config());
        let out = reconcile(&c, "default", &[], &Redirects::default(), &AlwaysGate).await;
        let policies = firewall_policies(&f).len();
        f.with(|s| {
            s.fail.insert("dpi/applications".into(), 500);
            let site = &mut s.sites[0];
            let mut block = block_all("zone-internal", Value::Null);
            block["id"] = "no-internet".into();
            block["destination"]["zoneId"] = "zone-external".into();
            site.firewall_policies.push(block);
            let pair = ("zone-internal".to_owned(), "zone-external".to_owned());
            let order = &mut site.firewall_policy_ordering.entry(pair).or_default().0;
            order.retain(|id| id != "no-internet");
            order.insert(0, "no-internet".into());
        });
        reconcile(&c, "default", &out.tracked, &Redirects::default(), &AlwaysGate).await;
        let now = firewall_policies(&f);
        assert_eq!(now.len(), policies + 1);
        let order = f.with(|s| {
            let pair = ("zone-internal".to_owned(), "zone-external".to_owned());
            s.sites[0].firewall_policy_ordering[&pair].0.clone()
        });
        for name in ["PicketEdge:DNS-App:Internal", "PicketEdge:DNS-Ext:Internal"] {
            let id = now.iter().find(|p| p["name"] == name).unwrap()["id"].as_str();
            let at = |id: Option<&str>| order.iter().position(|o| Some(o.as_str()) == id).unwrap();
            assert!(at(id) < at(Some("no-internet")), "{name}: {order:?}");
        }
    }

    /// The gateway's own filter leaves DNS over TLS on IPv6 to UniFi only while UniFi's policies are known to come
    /// first. When UniFi loses a redirect meanwhile, the gap is reported, but not as time without protection.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_edge_relies_on_unifis_policies_only_while_they_are_in_force() {
        let core = MockCore::start().await;
        let d = dirs();
        let f = with_zone_firewall().await;
        let mut t = tuning(&d);
        t.controller.min_refresh = Duration::from_millis(50);
        t.controller.retry = Duration::from_millis(50);
        let (r, env) = integrated(&core, &d, &f, t).await;
        let mut want = managed("k4", "192.168.20.1:5335");
        want.generation = "gen1".into();
        reserve_and_own_nat(&core, &r, &env, &f, &want).await;
        assert!(wait_until(T, || r.edge.fw.unifi_dot_managed()).await);
        let mut cfg = f.config();
        cfg.refresh_s = 0;
        let m = core.set_config(&doc(json!({
            "secrets": {"id": env},
            "unifi": {"controller": cfg},
            "controller_authority": grant("gen1"),
            "controller_nat": [want],
            "controller_nat_rules": r.edge.state.get().applied.controller_nat_rules.values().collect::<Vec<_>>(),
        })));
        core.changed(&m);
        // More reads of each list in turns, so that the redirect was verified after the last pass that made
        // policies. The read of the whole controller lists `/nat` too.
        for list in ["/firewall/policies", "/nat", "/firewall/policies", "/nat"] {
            let reads = f.reads_of(list);
            assert!(wait_until(T, || f.reads_of(list) > reads + 1).await, "{list}");
        }
        let result = || r.edge.state.get().applied.controller_nat.get("k4").cloned();
        f.with(|s| s.sites[0].nat.as_mut().unwrap().clear());
        let gap = || result().and_then(|x| x.repaired);
        assert!(wait_until(T, || gap().is_some()).await, "{:?}", result());
        assert_eq!(gap().unwrap().unprotected_from, None);

        f.with(|s| s.fail.insert("/policies/ordering".into(), 500));
        assert!(wait_until(T, || !r.edge.fw.unifi_dot_managed()).await);
        assert!(wait_until(T, || gap().is_some_and(|g| g.unprotected_from.is_some())).await);
        f.with(|s| s.fail.clear());
        assert!(wait_until(T, || r.edge.fw.unifi_dot_managed()).await);
        r.shutdown().await;
    }

    /// Lists that lack all policies or some of them, with a restart of the edge between them, for less than a
    /// minute: nothing is written, none counts as in place, and all are as before once UniFi lists them again,
    /// one that an administrator took over too.
    #[tokio::test]
    async fn policies_missing_from_the_list_arent_made_twice() {
        for all in [true, false] {
            let f = with_zone_firewall().await;
            let c = client(&f.config());
            let kids = kids_redirected("192.168.20.1:5335", &[]);
            let out = reconcile(&c, "default", &[], &kids, &AlwaysGate).await;
            edit_policy(&f, "PicketEdge:DNS-Ext:Internal", |p| {
                p["name"] = "Ours now".into()
            });
            let before = reconcile(&c, "default", &out.tracked, &kids, &AlwaysGate).await;
            let policies = firewall_policies(&f);
            let writes = f.writes_seen().len();
            f.with(|s| {
                s.sites[0]
                    .firewall_policies
                    .retain(|p| !all && p["source"]["zoneId"] != "zone-internal")
            });
            let (mut tracked, mut since) = (before.tracked.clone(), BTreeMap::new());
            for (boot, restarted) in [(100, false), (159, false), (200, true), (259, false)] {
                if restarted {
                    since.clear();
                }
                let out = reconcile_at(&c, &tracked, &kids, boot, since).await;
                assert_eq!(out.error, None, "{all}, {boot}");
                assert_eq!(f.writes_seen().len(), writes, "{all}, {boot}");
                assert!(!out.external_dot_armed && !out.gateway_dns_armed && out.retry);
                let blocked = out.redirects_blocked.unwrap();
                assert_eq!(blocked[0].networks, ["Kids"], "{blocked:?}");
                assert_eq!(out.tracked, before.tracked, "{all}, {boot}");
                (tracked, since) = (out.tracked, out.absent);
            }

            f.with(|s| s.sites[0].firewall_policies.clone_from(&policies));
            let out = reconcile_at(&c, &tracked, &kids, 300, since).await;
            assert_eq!(firewall_policies(&f), policies, "{all}");
            assert_eq!(f.writes_seen().len(), writes, "{all}");
            assert!(
                out.gateway_dns_armed && !out.retry && out.absent.is_empty(),
                "{all}"
            );
            assert_eq!(out.redirects_blocked, Some(vec![]));
            assert_eq!(out.tracked, before.tracked);
        }
    }

    /// UniFi lists the policies under other ids, as an update can: after a minute they are found by their marks,
    /// and nothing is written.
    #[tokio::test]
    async fn policies_under_new_ids_are_found_by_their_marks() {
        let f = with_zone_firewall().await;
        let c = client(&f.config());
        let kids = kids_redirected("192.168.20.1:5335", &[]);
        let old = reconcile(&c, "default", &[], &kids, &AlwaysGate).await;
        let writes = f.writes_seen().len();
        f.with(|s| {
            let s = &mut s.sites[0];
            for p in &mut s.firewall_policies {
                p["id"] = format!("{}-new", p["id"].as_str().unwrap()).into();
            }
            let order = s.firewall_policy_ordering.values_mut();
            for id in order.flat_map(|(before, after)| before.iter_mut().chain(after)) {
                id.push_str("-new");
            }
        });
        let out = reconcile_at(&c, &old.tracked, &kids, 100, BTreeMap::new()).await;
        assert!(!out.gateway_dns_armed && out.retry);
        let out = reconcile_at(&c, &out.tracked, &kids, 100 + nat::UNLISTED_S, out.absent).await;
        assert_eq!(f.writes_seen().len(), writes, "{:?}", f.writes_seen());
        assert!(out.external_dot_armed && out.gateway_dns_armed && !out.retry);
        assert_eq!(out.redirects_blocked, Some(vec![]));
        assert!(out.tracked.iter().all(|t| t.unifi_id.ends_with("-new")));
        let networks = |o: &dns_firewall::Outcome| {
            o.tracked
                .iter()
                .find(|t| !t.networks.is_empty())
                .unwrap()
                .networks
                .clone()
        };
        assert_eq!(networks(&out), networks(&old));
    }

    /// An administrator's copy of a policy still has Picket's marks. A list that lacks only the original, at the
    /// start of a pass or within it, doesn't make the copy Picket's: it stays as it is.
    #[tokio::test]
    async fn a_copy_isnt_taken_for_a_policy_that_one_list_lacks() {
        let name = "PicketEdge:DNS-Ext:Internal";
        for within in [false, true] {
            let f = with_zone_firewall().await;
            let c = client(&f.config());
            let none = Redirects::default();
            let out = reconcile(&c, "default", &[], &none, &AlwaysGate).await;
            let id = out
                .tracked
                .iter()
                .find(|t| t.name.as_deref() == Some(name))
                .unwrap()
                .unifi_id
                .clone();
            f.with(|s| {
                let policies = &mut s.sites[0].firewall_policies;
                let mut copy = policies.iter().find(|p| p["id"] == id.as_str()).unwrap().clone();
                copy["id"] = "fp-copy".into();
                copy["enabled"] = false.into();
                policies.push(copy);
            });
            let policies = firewall_policies(&f);
            let missing = || f.with(|s| s.sites[0].firewall_policies.retain(|p| p["id"] != id.as_str()));
            let out = if within {
                edit_policy(&f, "PicketEdge:DNS-GW:Dmz", |p| p["enabled"] = false.into());
                edit_policy(&f, "PicketEdge:DNS-GW:Hotspot", |p| p["enabled"] = false.into());
                let gate = BeforeWrite(missing);
                reconcile(&c, "default", &out.tracked, &none, &gate).await
            } else {
                missing();
                reconcile(&c, "default", &out.tracked, &none, &AlwaysGate).await
            };
            assert!(out.retry && !out.external_dot_armed, "{within}");
            let copy = |all: &[Value]| all.iter().find(|p| p["id"] == "fp-copy").unwrap().clone();
            assert_eq!(copy(&firewall_policies(&f)), copy(&policies), "{within}");
            f.with(|s| s.sites[0].firewall_policies.clone_from(&policies));
            let out = reconcile(&c, "default", &out.tracked, &none, &AlwaysGate).await;
            assert_eq!(firewall_policies(&f), policies, "{within}");
            assert!(out.external_dot_armed && out.gateway_dns_armed, "{within}");
        }
    }

    /// The first list of each pass lacks a policy, and the last one has it: it isn't missing, however long that
    /// goes on.
    #[tokio::test]
    async fn a_policy_that_a_later_list_has_is_not_missing() {
        let name = "PicketEdge:DNS-Ext:Internal";
        let f = with_zone_firewall().await;
        let c = client(&f.config());
        let none = Redirects::default();
        let mut out = reconcile(&c, "default", &[], &none, &AlwaysGate).await;
        let policies = firewall_policies(&f);
        for boot in [100, 200, 300] {
            f.with(|s| s.sites[0].firewall_policies.retain(|p| p["name"] != name));
            edit_policy(&f, "PicketEdge:DNS-GW:Dmz", |p| p["enabled"] = false.into());
            let gate = BeforeWrite(|| f.with(|s| s.sites[0].firewall_policies.clone_from(&policies)));
            let absent = dns_firewall::Absent {
                boot,
                since: out.absent,
            };
            let stuck = Default::default();
            out = dns_firewall::reconcile(&c, "default", &out.tracked, &none, &stuck, &absent, &gate).await;
            assert!(out.absent.is_empty() && out.retry, "{boot}");
            assert_eq!(firewall_policies(&f).len(), policies.len(), "{boot}");
        }
    }

    /// An administrator deletes a policy, and one they had taken over: after a minute both are made again, and
    /// nothing else is written.
    #[tokio::test]
    async fn a_deleted_policy_is_made_again_after_a_minute() {
        let f = with_zone_firewall().await;
        let c = client(&f.config());
        let none = Redirects::default();
        let out = reconcile(&c, "default", &[], &none, &AlwaysGate).await;
        edit_policy(&f, "PicketEdge:DNS-Ext:Internal", |p| {
            p["name"] = "Ours now".into()
        });
        let out = reconcile(&c, "default", &out.tracked, &none, &AlwaysGate).await;
        let writes = f.writes_seen().len();
        f.with(|s| {
            let gone = ["Ours now", "PicketEdge:DNS-GW:Dmz"];
            let policies = &mut s.sites[0].firewall_policies;
            policies.retain(|p| !gone.contains(&p["name"].as_str().unwrap()));
        });
        let out = reconcile_at(&c, &out.tracked, &none, 100, out.absent).await;
        assert!(out.retry && !out.external_dot_armed && !out.gateway_dns_armed);
        assert_eq!((f.writes_seen().len(), out.tracked.len()), (writes, 12));
        let out = reconcile_at(&c, &out.tracked, &none, 100 + nat::UNLISTED_S, out.absent).await;
        assert!(!out.retry && out.external_dot_armed && out.gateway_dns_armed);
        assert_eq!((f.writes_seen().len(), out.tracked.len()), (writes + 2, 12));
        assert!(out.absent.is_empty());
        let mut names: Vec<_> = firewall_policies(&f).iter().map(|p| p["name"].clone()).collect();
        names.sort_by_key(ToString::to_string);
        names.dedup();
        assert_eq!(names.len(), 12);
        assert!(names.iter().all(|n| n != "Ours now"));
    }

    /// UniFi says that it deleted a policy that isn't wanted any more, and keeps it: it is deleted again once it is
    /// listed, also if the next list lacks it. The record goes a minute after the policy has.
    #[tokio::test]
    async fn an_obsolete_policy_is_deleted_until_it_is_gone() {
        for lists_it in [true, false] {
            let f = with_zone_firewall().await;
            let c = client(&f.config());
            let none = Redirects::default();
            let kids = kids_redirected("192.168.20.1:5335", &[]);
            let out = reconcile(&c, "default", &[], &kids, &AlwaysGate).await;
            let allow = |f: &Fixture| {
                let all = firewall_policies(f);
                all.into_iter()
                    .find(|p| p["name"] == "PicketEdge:DNS-Allow4:Internal")
            };
            let id = allow(&f).unwrap()["id"].as_str().unwrap().to_owned();
            let recorded = |out: &dns_firewall::Outcome| out.tracked.iter().any(|t| t.unifi_id == id);
            f.with(|s| {
                s.keep_deleted.insert(id.clone());
                if !lists_it {
                    // The first list of the pass has it, the last one doesn't.
                    s.unlisted_after.insert(id.clone(), 1);
                }
            });
            let out = reconcile_at(&c, &out.tracked, &none, 100, out.absent).await;
            assert!(allow(&f).is_some() && recorded(&out) && out.retry, "{lists_it}");
            assert!(out.untracked.is_empty(), "{lists_it}");
            assert!(out.external_dot_armed && out.gateway_dns_armed, "{lists_it}");

            f.with(|s| s.keep_deleted.clear());
            let out = reconcile_at(&c, &out.tracked, &none, 101, out.absent).await;
            assert!(allow(&f).is_none() && recorded(&out) && out.retry, "{lists_it}");
            let writes = f.writes_seen().len();
            let out = reconcile_at(&c, &out.tracked, &none, 102, out.absent).await;
            assert!(recorded(&out) && out.retry, "{lists_it}");
            let out = reconcile_at(&c, &out.tracked, &none, 102 + nat::UNLISTED_S, out.absent).await;
            assert!(
                !recorded(&out) && !out.retry && out.absent.is_empty(),
                "{lists_it}"
            );
            assert_eq!(f.writes_seen().len(), writes, "{lists_it}");
        }
    }

    /// A policy that was deleted is wanted again within the minute: it is made at once. If UniFi had kept the old
    /// one, that one is used, or goes where a list lacked it and there are two.
    #[tokio::test]
    async fn a_policy_wanted_again_after_its_deletion_is_made_at_once() {
        for (kept, lists_it) in [(false, true), (true, true), (true, false)] {
            let f = with_zone_firewall().await;
            let c = client(&f.config());
            let none = Redirects::default();
            let kids = kids_redirected("192.168.20.1:5335", &[]);
            let out = reconcile(&c, "default", &[], &kids, &AlwaysGate).await;
            let allow = |f: &Fixture| {
                let mut all = firewall_policies(f);
                all.retain(|p| p["name"] == "PicketEdge:DNS-Allow4:Internal");
                all
            };
            let id = allow(&f)[0]["id"].as_str().unwrap().to_owned();
            if kept {
                f.with(|s| s.keep_deleted.insert(id.clone()));
            }
            let out = reconcile_at(&c, &out.tracked, &none, 100, out.absent).await;
            f.with(|s| {
                s.keep_deleted.clear();
                if !lists_it {
                    s.unlisted_after.insert(id.clone(), 0);
                }
            });
            let out = reconcile_at(&c, &out.tracked, &kids, 101, out.absent).await;
            assert!(
                out.redirects_blocked.as_ref().is_some_and(Vec::is_empty),
                "{kept} {lists_it}"
            );
            assert_eq!(allow(&f).len(), if lists_it { 1 } else { 2 }, "{kept} {lists_it}");
            let out = reconcile_at(&c, &out.tracked, &kids, 102, out.absent).await;
            assert!(
                out.redirects_blocked.as_ref().is_some_and(Vec::is_empty),
                "{kept} {lists_it}"
            );
            let left = allow(&f);
            assert_eq!(left.len(), 1, "{kept} {lists_it}");
            assert_eq!(
                left[0]["id"] == id.as_str(),
                kept && lists_it,
                "{kept} {lists_it}"
            );
        }
    }

    /// While UniFi doesn't list the policy for redirected DNS, the redirect ends, or its port changes: the
    /// policy is deleted or follows once it is listed again, and until then the redirect keeps its port. The
    /// second list of a pass may be the one that lacks it.
    #[tokio::test]
    async fn an_unlisted_policy_follows_the_redirect_once_it_is_back() {
        let name = "PicketEdge:DNS-Allow4:Internal";
        let missing = |f: &Fixture| f.with(|s| s.sites[0].firewall_policies.retain(|p| p["name"] != name));
        for (wanted, second_list) in [(None, false), (None, true), (Some(5400), false)] {
            let f = with_zone_firewall().await;
            let c = client(&f.config());
            let kids = kids_redirected("192.168.20.1:5335", &[]);
            let out = reconcile(&c, "default", &[], &kids, &AlwaysGate).await;
            let policies = firewall_policies(&f);
            let now = wanted.map_or_else(Redirects::default, |port| {
                kids_redirected(&format!("192.168.20.1:{port}"), &[])
            });
            let out = if second_list {
                edit_policy(&f, "PicketEdge:DNS-GW:Dmz", |p| p["enabled"] = false.into());
                let gate = BeforeWrite(|| missing(&f));
                reconcile(&c, "default", &out.tracked, &now, &gate).await
            } else {
                missing(&f);
                reconcile(&c, "default", &out.tracked, &now, &AlwaysGate).await
            };
            assert!(allow_policies(&f).is_empty() && out.retry);
            assert_eq!(out.redirects_outdated.contains("s1n2"), wanted.is_some());

            f.with(|s| s.sites[0].firewall_policies = policies);
            let out = reconcile(&c, "default", &out.tracked, &now, &AlwaysGate).await;
            let ports: Vec<_> = allow_policies(&f).iter().map(policy_ports).collect();
            assert_eq!(
                ports,
                wanted.map(|port| vec![port]).into_iter().collect::<Vec<_>>()
            );
            // The next pass looks whether one that it deleted is gone.
            assert!(out.redirects_outdated.is_empty() && out.retry == wanted.is_none());
        }
    }

    /// Lets every write through, after doing this.
    struct BeforeWrite<F>(F);

    #[async_trait::async_trait]
    impl<F: Fn() + Send + Sync> picket_edge::controller::dns_firewall::Gate for BeforeWrite<F> {
        async fn may_write(&self) -> Result<(), ControllerError> {
            (self.0)();
            Ok(())
        }

        fn still_open(&self) -> Result<(), ControllerError> {
            Ok(())
        }
    }

    /// The first read of a pass leaves out a zone and part of its policies, a later one gives the policies
    /// whole. What the pass wants comes from the first, so they aren't deleted as unwanted, and the edge
    /// still knows the redirected network's place in the next pass.
    #[tokio::test]
    async fn a_policy_complete_again_within_a_pass_is_not_swept_away() {
        for missing in ["description", "zone"] {
            let f = with_zone_firewall().await;
            f.with(|s| s.sites[0].move_to_zone("s1n2", "zone-hotspot"));
            let c = client(&f.config());
            let kids = kids_redirected("192.168.20.1:5335", &[]);
            let out = reconcile(&c, "default", &[], &kids, &AlwaysGate).await;
            let policies = firewall_policies(&f);
            f.with(|s| {
                let s = &mut s.sites[0];
                let zones = s.firewall_zones.as_mut().unwrap();
                zones.retain(|z| z["id"] != "zone-hotspot");
                for p in &mut s.firewall_policies {
                    if p["source"]["zoneId"] == "zone-internal" {
                        p["enabled"] = false.into();
                    } else if p["source"]["zoneId"] == "zone-hotspot" {
                        let part = if missing == "zone" { &mut p["source"] } else { p };
                        let field = if missing == "zone" { "zoneId" } else { missing };
                        part.as_object_mut().unwrap().remove(field);
                    }
                }
            });
            let whole = std::sync::Mutex::new(Some(policies.clone()));
            let gate = BeforeWrite(|| {
                if let Some(whole) = whole.lock().unwrap().take() {
                    f.with(|s| s.sites[0].firewall_policies = whole);
                }
            });
            let out = reconcile(&c, "default", &out.tracked, &kids, &gate).await;
            assert_eq!(out.error, None, "{missing}");
            assert_eq!(firewall_policies(&f), policies, "{missing}");

            let out = reconcile(&c, "default", &out.tracked, &kids, &AlwaysGate).await;
            assert_eq!(firewall_policies(&f), policies, "{missing}");
            assert!(out.external_dot_armed && out.gateway_dns_armed, "{missing}");
            assert!(out.tracked.iter().all(|t| !t.released), "{missing}");
        }
    }

    /// A network moves to another zone while its old policy comes without its zone, and the next list leaves
    /// out the new zone. The old policy's record doesn't bring the network back there.
    #[tokio::test]
    async fn a_moved_network_isnt_placed_by_its_old_policys_record() {
        let f = with_zone_firewall().await;
        f.with(|s| s.sites[0].move_to_zone("s1n2", "zone-hotspot"));
        let c = client(&f.config());
        let kids = kids_redirected("192.168.20.1:5335", &[]);
        let out = reconcile(&c, "default", &[], &kids, &AlwaysGate).await;
        let old = allow_policies(&f);
        assert_eq!(old[0]["name"], "PicketEdge:DNS-Allow4:Hotspot");

        f.with(|s| s.sites[0].move_to_zone("s1n2", "zone-dmz"));
        edit_policy(&f, "PicketEdge:DNS-Allow4:Hotspot", |p| {
            p["source"].as_object_mut().unwrap().remove("zoneId");
        });
        let out = reconcile(&c, "default", &out.tracked, &kids, &AlwaysGate).await;
        edit_policy(&f, "PicketEdge:DNS-Allow4:Hotspot", |p| *p = old[0].clone());
        f.with(|s| {
            let zones = s.sites[0].firewall_zones.as_mut().unwrap();
            zones.retain(|z| z["id"] != "zone-dmz");
        });
        reconcile(&c, "default", &out.tracked, &kids, &AlwaysGate).await;
        let left = allow_policies(&f);
        assert_eq!(left.len(), 1, "{left:?}");
        assert_eq!(left[0]["name"], "PicketEdge:DNS-Allow4:Dmz");
    }

    /// The policy is new, and a later read of the same pass gives it without its name. The edge still notes the
    /// networks it named, so the policy stays when the next list leaves out the zone.
    #[tokio::test]
    async fn a_new_policy_read_without_its_name_still_tells_the_networks() {
        let f = with_zone_firewall().await;
        f.with(|s| s.sites[0].move_to_zone("s1n2", "zone-hotspot"));
        let c = client(&f.config());
        let kids = kids_redirected("192.168.20.1:5335", &[]);
        let out = reconcile(&c, "default", &[], &kids, &AlwaysGate).await;
        let name = "PicketEdge:DNS-Allow4:Hotspot";
        f.with(|s| s.sites[0].firewall_policies.retain(|p| p["name"] != name));
        let mut tracked = out.tracked;
        tracked.retain(|t| t.name.as_deref() != Some(name));
        for drifted in ["PicketEdge:DNS-GW:Internal", "PicketEdge:DNS-Ext:Internal"] {
            edit_policy(&f, drifted, |p| p["enabled"] = false.into());
        }
        let gate = BeforeWrite(|| {
            f.with(|s| {
                let mut policies = s.sites[0].firewall_policies.iter_mut();
                if let Some(p) = policies.find(|p| p["name"] == name) {
                    p["name"] = "".into();
                }
            });
        });
        let out = reconcile(&c, "default", &tracked, &kids, &gate).await;
        assert!(out.tracked.iter().any(|t| t.released));
        edit_policy(&f, "", |p| p["name"] = name.into());
        f.with(|s| {
            let zones = s.sites[0].firewall_zones.as_mut().unwrap();
            zones.retain(|z| z["id"] != "zone-hotspot");
        });
        let policies = allow_policies(&f);
        assert_eq!(policies.len(), 1);
        reconcile(&c, "default", &out.tracked, &kids, &AlwaysGate).await;
        assert_eq!(allow_policies(&f), policies);
    }

    /// UniFi answers the create without the policy's source zone. The edge still notes the networks it
    /// named, so the policy stays when the next list hides their ids.
    #[tokio::test]
    async fn a_create_answered_without_its_zone_still_tells_the_networks() {
        let f = with_zone_firewall().await;
        f.with(|s| s.policy_replies_without_zone = true);
        let c = client(&f.config());
        let kids = kids_redirected("192.168.20.1:5335", &[]);
        let out = reconcile(&c, "default", &[], &kids, &AlwaysGate).await;
        let policies = allow_policies(&f);
        assert_eq!(policies.len(), 1);
        f.with(|s| {
            for n in &mut s.sites[0].networks {
                n.as_object_mut().unwrap().remove("external_id");
            }
        });
        reconcile(&c, "default", &out.tracked, &kids, &AlwaysGate).await;
        assert_eq!(allow_policies(&f), policies);
    }

    /// Two incomplete reads in a row: UniFi leaves out a zone twice, and at first its policies' zone too. The
    /// redirected network's policy stays, as the edge still knows which networks it was made for.
    #[tokio::test]
    async fn two_incomplete_reads_dont_close_a_redirected_networks_way() {
        let f = with_zone_firewall().await;
        f.with(|s| s.sites[0].move_to_zone("s1n2", "zone-hotspot"));
        let c = client(&f.config());
        let kids = kids_redirected("192.168.20.1:5335", &[]);
        let out = reconcile(&c, "default", &[], &kids, &AlwaysGate).await;
        assert_eq!(out.redirects_blocked, Some(vec![]));
        let policies = firewall_policies(&f);

        f.with(|s| {
            let s = &mut s.sites[0];
            let zones = s.firewall_zones.as_mut().unwrap();
            zones.retain(|z| z["id"] != "zone-hotspot");
            for p in &mut s.firewall_policies {
                if p["source"]["zoneId"] == "zone-hotspot" {
                    p["source"].as_object_mut().unwrap().remove("zoneId");
                }
            }
        });
        let out = reconcile(&c, "default", &out.tracked, &kids, &AlwaysGate).await;
        f.with(|s| s.sites[0].firewall_policies.clone_from(&policies));
        let out = reconcile(&c, "default", &out.tracked, &kids, &AlwaysGate).await;
        assert_eq!(firewall_policies(&f), policies);
        assert_eq!(out.error, None);
    }

    fn edit_policy(f: &Fixture, name: &str, change: impl FnOnce(&mut Value)) {
        f.with(|s| {
            let mut policies = s.sites[0].firewall_policies.iter_mut();
            change(policies.find(|p| p["name"] == name).unwrap());
        });
    }

    /// A field Picket doesn't know that UniFi sets in every policy, as a later version may: each policy is
    /// written once, counts as in place, and the field is named while it is there. `reportFlowEnabled`,
    /// which UniFi also sets by itself, changes nothing (#2848).
    #[tokio::test]
    async fn a_field_picket_doesnt_know_is_named_and_its_policy_counts() {
        let f = with_zone_firewall().await;
        let c = client(&f.config());
        let redirects = kids_redirected("192.168.20.1:5335", &[]);
        let none = Default::default();
        let no_fields = std::collections::BTreeSet::<String>::new();
        let mut out = dns_firewall::reconcile(
            &c,
            "default",
            &[],
            &redirects,
            &none,
            &Default::default(),
            &AlwaysGate,
        )
        .await;
        assert_eq!(firewall_policies(&f)[0]["reportFlowEnabled"], true);
        let in_place = |out: &dns_firewall::Outcome| {
            assert_eq!(out.error, None);
            assert!(!out.retry && out.external_dot_armed && out.gateway_dns_armed);
            assert_eq!(out.redirects_blocked, Some(vec![]));
            assert!(out.redirects_outdated.is_empty());
        };
        in_place(&out);
        assert_eq!(out.unknown_fields, Some(no_fields.clone()));
        let writes = f.writes_seen().len();

        f.with(|s| {
            let site = &mut s.sites[0];
            site.policy_default = Some("laterEnabled");
            for p in &mut site.firewall_policies {
                p["laterEnabled"] = true.into();
            }
        });
        let policies = firewall_policies(&f).len();
        for _ in 0..3 {
            out = dns_firewall::reconcile(
                &c,
                "default",
                &out.tracked,
                &redirects,
                &out.stuck,
                &Default::default(),
                &AlwaysGate,
            )
            .await;
            in_place(&out);
            assert_eq!(
                out.unknown_fields,
                Some(std::collections::BTreeSet::from(["laterEnabled".to_owned()]))
            );
            assert_eq!(f.writes_seen().len(), writes + policies, "one write each");
        }

        // Another change of such a policy is still put back, and the write isn't repeated.
        for _ in 0..2 {
            edit_policy(&f, "PicketEdge:DNS-GW:Internal", |p| p["enabled"] = false.into());
            out = dns_firewall::reconcile(
                &c,
                "default",
                &out.tracked,
                &redirects,
                &out.stuck,
                &Default::default(),
                &AlwaysGate,
            )
            .await;
            in_place(&out);
        }
        edit_policy(&f, "PicketEdge:DNS-GW:Internal", |p| {
            p["reportFlowEnabled"] = false.into()
        });
        out = dns_firewall::reconcile(
            &c,
            "default",
            &out.tracked,
            &redirects,
            &out.stuck,
            &Default::default(),
            &AlwaysGate,
        )
        .await;
        in_place(&out);
        assert_eq!(f.writes_seen().len(), writes + policies + 2);

        // A field known to narrow a policy still counts as a change.
        f.with(|s| s.sites[0].kept_by_put = Some("ipsecFilter"));
        edit_policy(&f, "PicketEdge:DNS-GW:Internal", |p| {
            p["ipsecFilter"] = json!("MATCH_ENCRYPTED");
        });
        out = dns_firewall::reconcile(
            &c,
            "default",
            &out.tracked,
            &redirects,
            &out.stuck,
            &Default::default(),
            &AlwaysGate,
        )
        .await;
        assert!(out.error.as_ref().unwrap().detail.contains("ipsecFilter"));
        assert!(!out.gateway_dns_armed);
        f.with(|s| s.sites[0].kept_by_put = None);

        // Gone from UniFi, or set by somebody and taken out by Picket's write.
        f.with(|s| {
            let site = &mut s.sites[0];
            site.policy_default = None;
            for p in &mut site.firewall_policies {
                p.as_object_mut().unwrap().remove("laterEnabled");
            }
        });
        edit_policy(&f, "PicketEdge:DNS-Ext:Internal", |p| {
            p["laterFilter"] = json!("X")
        });
        out = dns_firewall::reconcile(
            &c,
            "default",
            &out.tracked,
            &redirects,
            &Default::default(),
            &Default::default(),
            &AlwaysGate,
        )
        .await;
        in_place(&out);
        assert_eq!(out.unknown_fields, Some(no_fields.clone()));
    }

    /// UniFi refuses the write that would clear a field Picket doesn't know: the policy stays in place, and
    /// the write isn't repeated.
    #[tokio::test]
    async fn a_refused_write_for_an_unknown_field_leaves_the_policy_in_place() {
        let f = with_zone_firewall().await;
        let c = client(&f.config());
        let mut out = reconcile(&c, "default", &[], &Default::default(), &AlwaysGate).await;
        edit_policy(&f, "PicketEdge:DNS-GW:Internal", |p| {
            p["laterEnabled"] = true.into()
        });
        let policies = firewall_policies(&f);
        let id = policies.iter().find(|p| p["laterEnabled"] == true).unwrap()["id"]
            .as_str()
            .unwrap();
        f.with(|s| s.fail.insert(id.to_owned(), 400));
        let writes = f.writes_seen().len();
        let mut stuck = dns_firewall::Stuck::default();
        for _ in 0..2 {
            out = dns_firewall::reconcile(
                &c,
                "default",
                &out.tracked,
                &Default::default(),
                &stuck,
                &Default::default(),
                &AlwaysGate,
            )
            .await;
            assert_eq!(out.error, None);
            assert!(!out.retry && out.gateway_dns_armed);
            assert_eq!(out.unknown_fields.as_ref().unwrap().len(), 1);
            assert_eq!(f.writes_seen().len(), writes + 1);
            stuck = out.stuck.clone();
        }
    }

    /// Whatever else is set on one of Picket's policies may narrow it, so it is put back. Fields a
    /// controller lists without using them change nothing (#2479).
    #[tokio::test]
    async fn a_narrowed_policy_is_put_back() {
        let f = with_zone_firewall().await;
        let c = client(&f.config());
        let out = reconcile(&c, "default", &[], &Default::default(), &AlwaysGate).await;
        let wanted = firewall_policies(&f);
        let port_443 = json!({"type": "PORTS", "matchOpposite": false,
            "items": [{"type": "PORT_NUMBER", "value": 443}]});
        for (name, pointer, field, value) in [
            ("DNS-GW", "", "ipsecFilter", json!("MATCH_ENCRYPTED")),
            ("DNS-Ext", "", "ipsecFilter", json!("MATCH_ENCRYPTED")),
            ("DNS-App", "", "ipsecFilter", json!("MATCH_ENCRYPTED")),
            ("DNS-App", "/destination/trafficFilter", "portFilter", port_443),
            ("DNS-App", "", "connectionStateFilter", json!(["NEW"])),
            ("DNS-Ext", "", "schedule", json!({"mode": "EVERY_DAY"})),
            (
                "DNS-App",
                "/ipProtocolScope",
                "protocolFilter",
                json!({"type": "PRESET"}),
            ),
            (
                "DNS-Ext",
                "/source",
                "trafficFilter",
                json!({"type": "IP_ADDRESS"}),
            ),
            ("DNS-Ext", "/source", "laterFilter", json!({"type": "X"})),
            ("DNS-Ext", "/ipProtocolScope", "laterFilter", json!(7)),
            (
                "DNS-Ext",
                "/destination/trafficFilter/portFilter/items/0",
                "later",
                json!("X"),
            ),
        ] {
            edit_policy(&f, &format!("PicketEdge:{name}:Internal"), |p| {
                p.pointer_mut(pointer).unwrap()[field] = value;
            });
            let out = reconcile(&c, "default", &out.tracked, &Default::default(), &AlwaysGate).await;
            assert_eq!(firewall_policies(&f), wanted, "{name} {pointer} {field}");
            assert_eq!(out.error, None);
            assert!(out.external_dot_armed && out.gateway_dns_armed);
        }

        edit_policy(&f, "PicketEdge:DNS-App:Internal", |p| {
            p["ipsecFilter"] = Value::Null;
            p["schedule"] = json!({"mode": "ALWAYS"});
            p["connectionStateFilter"] = json!([]);
            p["destination"]["trafficFilter"]["portFilter"] = Value::Null;
            p["source"]["laterFilter"] = json!({"items": []});
            p["destination"]["trafficFilter"]["applicationFilter"]["matchOpposite"] = false.into();
            p["metadata"]["configurable"] = true.into();
        });
        let writes = f.writes_seen().len();
        let out = reconcile(&c, "default", &out.tracked, &Default::default(), &AlwaysGate).await;
        assert_eq!(f.writes_seen().len(), writes);
        assert!(out.external_dot_armed && out.gateway_dns_armed);
    }

    /// A field that UniFi keeps through the write is reported while it is there, its policy isn't
    /// counted on, and the write isn't repeated (#2479).
    #[tokio::test]
    async fn a_field_a_write_doesnt_remove_is_reported_and_written_once() {
        let f = with_zone_firewall().await;
        f.with(|s| s.sites[0].kept_by_put = Some("ipsecFilter"));
        let c = client(&f.config());
        let redirects = kids_redirected("192.168.20.1:5335", &[]);
        let none = Default::default();
        let mut out = dns_firewall::reconcile(
            &c,
            "default",
            &[],
            &redirects,
            &none,
            &Default::default(),
            &AlwaysGate,
        )
        .await;
        let names = ["DNS-GW", "DNS-Ext", "DNS-Allow4"].map(|n| format!("PicketEdge:{n}:Internal"));
        for name in &names {
            edit_policy(&f, name, |p| p["ipsecFilter"] = json!("MATCH_ENCRYPTED"));
        }
        let writes = f.writes_seen().len();
        for _ in 0..3 {
            out = dns_firewall::reconcile(
                &c,
                "default",
                &out.tracked,
                &redirects,
                &out.stuck,
                &Default::default(),
                &AlwaysGate,
            )
            .await;
            let e = out.error.as_ref().unwrap();
            assert_eq!(e.code, code::MISMATCH);
            assert!(e.detail.contains("ipsecFilter"), "{e:?}");
            assert!(!out.external_dot_armed && !out.gateway_dns_armed);
            let blocked = out.redirects_blocked.as_ref().unwrap();
            assert!(blocked[0].why.contains("ipsecFilter"), "{blocked:?}");
            assert_eq!(f.writes_seen().len(), writes + 3, "one write each");
        }

        // Another change is still put back.
        edit_policy(&f, &names[0], |p| p["enabled"] = false.into());
        out = dns_firewall::reconcile(
            &c,
            "default",
            &out.tracked,
            &redirects,
            &out.stuck,
            &Default::default(),
            &AlwaysGate,
        )
        .await;
        assert_eq!(f.writes_seen().len(), writes + 4);
        assert!(!out.gateway_dns_armed);

        // Gone, then back: that is a new change.
        for (value, more) in [(Value::Null, 4), (json!("MATCH_ENCRYPTED"), 7)] {
            for name in &names {
                edit_policy(&f, name, |p| p["ipsecFilter"] = value.clone());
            }
            out = dns_firewall::reconcile(
                &c,
                "default",
                &out.tracked,
                &redirects,
                &out.stuck,
                &Default::default(),
                &AlwaysGate,
            )
            .await;
            assert_eq!(out.external_dot_armed && out.gateway_dns_armed, value.is_null());
            assert_eq!(out.error.is_none(), value.is_null());
            assert_eq!(f.writes_seen().len(), writes + more);
        }
    }

    /// Later passes of the running edge remember what a write didn't change (#2479).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_edge_doesnt_repeat_a_write_that_leaves_a_field() {
        let core = MockCore::start().await;
        let d = dirs();
        let f = with_zone_firewall().await;
        let mut t = tuning(&d);
        t.controller.min_refresh = Duration::from_millis(50);
        t.controller.retry = Duration::from_millis(50);
        let (r, env) = integrated(&core, &d, &f, t).await;
        let mut want = managed("k4", "192.168.20.1:5335");
        want.generation = "gen1".into();
        reserve_and_own_nat(&core, &r, &env, &f, &want).await;
        let failed = || {
            let held = r.edge.conditions.snapshot();
            ["dns_firewall_failed", "unverified"]
                .iter()
                .all(|k| held.iter().any(|c| c.key.as_deref() == Some(*k)))
        };
        assert!(wait_until(T, || allow_policies(&f).len() == 1).await);

        let puts = || count(&f, Method::PUT);
        let before = puts();
        f.with(|s| {
            let site = &mut s.sites[0];
            site.kept_by_put = Some("ipsecFilter");
            site.nat.as_mut().unwrap()[0]["source_filter"]["ipsecFilter"] = json!("MATCH_ENCRYPTED");
        });
        edit_policy(&f, "PicketEdge:DNS-Ext:Internal", |p| {
            p["ipsecFilter"] = json!("MATCH_ENCRYPTED");
        });
        // Every pass reads: the next ones come by themselves.
        let mut cfg = f.config();
        cfg.refresh_s = 0;
        let m = core.set_config(&doc(json!({
            "secrets": {"id": env},
            "unifi": {"controller": cfg},
            "controller_authority": grant("gen1"),
            "controller_nat": [want],
            "controller_nat_rules": r.edge.state.get().applied.controller_nat_rules.values().collect::<Vec<_>>(),
        })));
        core.changed(&m);
        assert!(wait_until(T, failed).await, "{:?}", r.edge.conditions.snapshot());
        for list in ["/firewall/policies", "/nat"] {
            let reads = f.reads_of(list);
            assert!(wait_until(T, || f.reads_of(list) > reads + 3).await, "{list}");
        }
        assert_eq!(puts(), before + 2, "one write each");
        assert!(failed());
        r.shutdown().await;
    }

    /// A pass that can't read the networks leaves the policies there are. A network in no zone is
    /// named.
    #[tokio::test]
    async fn a_network_without_a_known_zone_is_reported() {
        let f = with_zone_firewall().await;
        let c = client(&f.config());
        let redirects = kids_redirected("192.168.20.1:5335", &[]);
        let out = reconcile(&c, "default", &[], &redirects, &AlwaysGate).await;
        let policies = allow_policies(&f);

        f.with(|s| s.fail.insert("/networkconf".into(), 500));
        let out = reconcile(&c, "default", &out.tracked, &redirects, &AlwaysGate).await;
        assert!(out.retry && out.error.is_some());
        assert_eq!(out.redirects_blocked, None);
        assert!(
            out.gateway_dns_armed,
            "the block policies are kept up all the same"
        );
        assert_eq!(allow_policies(&f), policies);

        // Without the order, nothing shows the policy is above a `Block All`. The key is refused for
        // every pair of zones alike, so only the first is asked about.
        f.with(|s| {
            s.fail = [("/policies/ordering".into(), 403)].into();
            s.requests.clear();
        });
        let out = reconcile(&c, "default", &out.tracked, &redirects, &AlwaysGate).await;
        let asked = f.with(|s| {
            s.requests
                .iter()
                .filter(|(_, p)| p.contains("/policies/ordering"))
                .count()
        });
        assert_eq!(asked, 1);
        let blocked = out.redirects_blocked.unwrap();
        assert_eq!(blocked[0].networks, ["Kids"], "{blocked:?}");
        assert!(blocked[0].why.contains("forbidden"), "{blocked:?}");

        f.with(|s| {
            s.fail.clear();
            s.sites[0].move_to_zone("s1n2", "none");
        });
        let out = reconcile(&c, "default", &out.tracked, &redirects, &AlwaysGate).await;
        assert_eq!(allow_policies(&f), Vec::<Value>::new());
        let blocked = out.redirects_blocked.unwrap();
        assert_eq!(blocked[0].networks, ["Kids"]);
        assert_eq!(blocked[0].zone, None);
    }

    /// UniFi's lists come back empty, half or without the ids, with status 200. The policy of a network
    /// that is still redirected stays, also after a restart, and the edge says so where the zones don't
    /// name the network. It writes nothing on such a reply, and the next good one ends the report.
    #[tokio::test]
    async fn a_list_that_hides_a_redirected_network_doesnt_close_its_way() {
        type Break = fn(&mut Site);
        let networks: [(&str, Break); 5] = [
            ("no networks", |s| s.networks.clear()),
            ("half of them", |s| s.networks.retain(|n| n["_id"] != "s1n2")),
            ("no external_id", |s| {
                for n in &mut s.networks {
                    n.as_object_mut().unwrap().remove("external_id");
                }
            }),
            ("an empty external_id", |s| {
                for n in s.networks.iter_mut().filter(|n| n["_id"] == "s1n2") {
                    n["external_id"] = "".into();
                }
            }),
            ("another network's external_id", |s| {
                for n in &mut s.networks {
                    n["external_id"] = "ext-s1n1".into();
                }
            }),
        ];
        let zones: [(&str, Break); 3] = [
            ("zones without networkIds", |s| {
                for z in s.firewall_zones.iter_mut().flatten() {
                    z.as_object_mut().unwrap().remove("networkIds");
                }
            }),
            ("its zone missing", |s| {
                s.firewall_zones
                    .as_mut()
                    .unwrap()
                    .retain(|z| z["id"] != "zone-hotspot");
            }),
            ("neither networks nor networkIds", |s| {
                s.networks.clear();
                for z in s.firewall_zones.iter_mut().flatten() {
                    z["networkIds"] = json!([]);
                }
            }),
        ];
        let all = networks
            .into_iter()
            .map(|b| (b, false))
            .chain(zones.into_iter().map(|b| (b, true)));
        for ((what, broken), reported) in all {
            let f = with_zone_firewall().await;
            f.with(|s| {
                s.sites[0].move_to_zone("s1n2", "zone-hotspot");
                // Looked at before the other's zone.
                s.sites[0].move_to_zone("s1n1", "zone-dmz");
            });
            let c = client(&f.config());
            let redirects = kids_redirected("192.168.20.1:5335", &[]);
            let out = reconcile(&c, "default", &[], &redirects, &AlwaysGate).await;
            assert_eq!(out.redirects_blocked, Some(vec![]), "{what}");
            let policy = allow_policies(&f);
            assert_eq!(policy.len(), 1, "{what}");

            let good = f.with(|s| (s.sites[0].networks.clone(), s.sites[0].firewall_zones.clone()));
            f.with(|s| broken(&mut s.sites[0]));
            // As `unifi-state.json` keeps them.
            let stored = serde_json::to_vec(&out.tracked).unwrap();
            let tracked: Vec<TrackedResource> = serde_json::from_slice(&stored).unwrap();
            let writes = f.writes_seen().len();
            let out = reconcile(&c, "default", &tracked, &redirects, &AlwaysGate).await;
            assert_eq!(allow_policies(&f), policy, "{what}");
            assert_eq!(f.writes_seen().len(), writes, "{what}");
            let blocked = out.redirects_blocked.unwrap();
            assert_eq!(!blocked.is_empty(), reported, "{what}: {blocked:?}");
            assert!(
                blocked.iter().all(|b| b.networks == ["Kids"]),
                "{what}: {blocked:?}"
            );

            // The next good reply ends the report.
            f.with(|s| (s.sites[0].networks, s.sites[0].firewall_zones) = good);
            let out = reconcile(&c, "default", &out.tracked, &redirects, &AlwaysGate).await;
            assert_eq!(out.redirects_blocked, Some(vec![]), "{what}");
            assert_eq!(allow_policies(&f), policy, "{what}");

            // Once the redirect is gone so is the policy, whatever the lists say.
            f.with(|s| broken(&mut s.sites[0]));
            reconcile(&c, "default", &out.tracked, &Default::default(), &AlwaysGate).await;
            assert_eq!(allow_policies(&f), Vec::<Value>::new(), "{what}");
        }
    }

    /// Two redirected networks of a zone, and lists that say nothing of either: the policy keeps
    /// the one that is still redirected and drops the other. A move that the zones do show is followed
    /// though the networks aren't listed.
    #[tokio::test]
    async fn a_kept_policy_lets_through_only_what_is_still_redirected() {
        let f = with_zone_firewall().await;
        let c = client(&f.config());
        let both = Redirects::new(
            "g1",
            &[
                managed("k4", "192.168.20.1:5335"),
                intent("m4", "s1n1", Family::Ipv4, Some("192.168.1.1:5335")),
            ],
            std::iter::empty(),
            std::iter::empty(),
        );
        let out = reconcile(&c, "default", &[], &both, &AlwaysGate).await;
        let ids = |f: &Fixture| {
            let p = allow_policies(f);
            assert_eq!(p.len(), 1, "{p:?}");
            let source = &p[0]["source"];
            let networks = source["trafficFilter"]["networkFilter"]["networkIds"]
                .as_array()
                .unwrap();
            (source["zoneId"].as_str().unwrap().to_owned(), networks.clone())
        };
        let internal = "zone-internal".to_owned();
        assert_eq!(
            ids(&f),
            (internal.clone(), vec![json!("ext-s1n1"), json!("ext-s1n2")])
        );

        f.with(|s| {
            for z in s.sites[0].firewall_zones.iter_mut().flatten() {
                z["networkIds"] = json!([]);
            }
        });
        let kids = kids_redirected("192.168.20.1:5335", &[]);
        let out = reconcile(&c, "default", &out.tracked, &kids, &AlwaysGate).await;
        assert_eq!(ids(&f), (internal, vec![json!("ext-s1n2")]));

        f.with(|s| {
            let s = &mut s.sites[0];
            s.move_to_zone("s1n1", "zone-internal");
            s.move_to_zone("s1n2", "zone-hotspot");
            // Not in the list, but UniFi still takes a policy that names it.
            for n in &mut s.networks {
                n["_id"] = "another".into();
            }
        });
        let out = reconcile(&c, "default", &out.tracked, &kids, &AlwaysGate).await;
        assert_eq!(out.redirects_blocked, Some(vec![]));
        assert_eq!(ids(&f), ("zone-hotspot".to_owned(), vec![json!("ext-s1n2")]));
    }

    /// A policy kept because its zone isn't listed is still held to what the redirects need: UniFi refused
    /// to take a network off it, and the redirect's port changes.
    #[tokio::test]
    async fn a_policy_kept_without_its_zone_follows_the_redirects() {
        let f = with_zone_firewall().await;
        let c = client(&f.config());
        let main = |port: u16| intent("m4", "s1n1", Family::Ipv4, Some(&format!("192.168.1.1:{port}")));
        let kids = |port: u16| managed("k4", &format!("192.168.20.1:{port}"));
        let to =
            |intents: &[NatIntent]| Redirects::new("g1", intents, std::iter::empty(), std::iter::empty());
        let networks = || {
            let p = allow_policies(&f);
            let ids = &p[0]["source"]["trafficFilter"]["networkFilter"]["networkIds"];
            (p.len(), ids.as_array().unwrap().len(), policy_ports(&p[0]))
        };
        let out = reconcile(&c, "default", &[], &to(&[main(5335), kids(5335)]), &AlwaysGate).await;
        assert_eq!(networks(), (1, 2, vec![5335]));

        let policy = format!(
            "/firewall/policies/{}",
            allow_policies(&f)[0]["id"].as_str().unwrap()
        );
        let refuse = |yes: bool| {
            f.with(|s| s.fail = yes.then(|| (policy.clone(), 400)).into_iter().collect());
        };
        refuse(true);
        let only_kids = to(&[kids(5335)]);
        let out = reconcile(&c, "default", &out.tracked, &only_kids, &AlwaysGate).await;
        assert_eq!(networks().1, 2, "refused");

        f.with(|s| {
            let zones = s.sites[0].firewall_zones.as_mut().unwrap();
            zones.retain(|z| z["id"] != "zone-internal");
        });
        refuse(false);
        let out = reconcile(&c, "default", &out.tracked, &only_kids, &AlwaysGate).await;
        assert_eq!(networks(), (1, 1, vec![5335]));

        // The redirect waits on its old port until UniFi took the new one.
        refuse(true);
        let moved = to(&[kids(5400)]);
        let out = reconcile(&c, "default", &out.tracked, &moved, &AlwaysGate).await;
        assert_eq!(networks().2, [5335]);
        assert!(out.redirects_outdated.contains("s1n2"));
        refuse(false);
        let out = reconcile(&c, "default", &out.tracked, &moved, &AlwaysGate).await;
        assert_eq!(networks(), (1, 1, vec![5400]));
        assert!(out.redirects_outdated.is_empty());
    }

    /// A list that gives one redirected network the other's id: the policy keeps naming both, and still does
    /// once the list is right again.
    #[tokio::test]
    async fn another_networks_id_is_not_taken_over() {
        let f = with_zone_firewall().await;
        let c = client(&f.config());
        let both = Redirects::new(
            "g1",
            &[
                managed("k4", "192.168.20.1:5335"),
                intent("m4", "s1n1", Family::Ipv4, Some("192.168.1.1:5335")),
            ],
            std::iter::empty(),
            std::iter::empty(),
        );
        let mut out = reconcile(&c, "default", &[], &both, &AlwaysGate).await;
        let policy = allow_policies(&f);
        let good = f.with(|s| s.sites[0].networks.clone());
        f.with(|s| {
            for n in &mut s.sites[0].networks {
                n["external_id"] = if n["_id"] == "s1n2" {
                    "ext-s1n1".into()
                } else {
                    Value::Null
                };
            }
        });
        out = reconcile(&c, "default", &out.tracked, &both, &AlwaysGate).await;
        assert_eq!(allow_policies(&f), policy);
        f.with(|s| s.sites[0].networks = good);
        reconcile(&c, "default", &out.tracked, &both, &AlwaysGate).await;
        assert_eq!(allow_policies(&f), policy);
    }

    /// A network moved, and UniFi wouldn't delete the policy in its old zone: when the zones then name no
    /// networks, the policy that stays is the one in its new zone.
    #[tokio::test]
    async fn a_leftover_policy_is_not_taken_for_the_networks_place() {
        let f = with_zone_firewall().await;
        let c = client(&f.config());
        let redirects = kids_redirected("192.168.20.1:5335", &[]);
        f.with(|s| s.sites[0].move_to_zone("s1n2", "zone-dmz"));
        let out = reconcile(&c, "default", &[], &redirects, &AlwaysGate).await;
        let old = allow_policies(&f)[0]["id"].as_str().unwrap().to_owned();
        f.with(|s| {
            s.sites[0].move_to_zone("s1n2", "zone-hotspot");
            s.fail.insert(format!("/firewall/policies/{old}"), 500);
        });
        let out = reconcile(&c, "default", &out.tracked, &redirects, &AlwaysGate).await;
        assert_eq!(allow_policies(&f).len(), 2, "the old one is left");
        f.with(|s| {
            s.fail.clear();
            for z in s.sites[0].firewall_zones.iter_mut().flatten() {
                z["networkIds"] = json!([]);
            }
        });
        reconcile(&c, "default", &out.tracked, &redirects, &AlwaysGate).await;
        let left = allow_policies(&f);
        assert_eq!(left.len(), 1);
        assert_eq!(left[0]["source"]["zoneId"], "zone-hotspot");
    }

    /// Two replies are bad at once: the zone isn't listed while the networks can't be read, or the policy
    /// comes back without its networks while the zones name none. Nobody else has them, so the policy stays.
    #[tokio::test]
    async fn a_policy_outlasts_two_bad_replies_at_once() {
        for lost_source in [false, true] {
            let f = with_zone_firewall().await;
            f.with(|s| s.sites[0].move_to_zone("s1n2", "zone-hotspot"));
            let c = client(&f.config());
            let redirects = kids_redirected("192.168.20.1:5335", &[]);
            let out = reconcile(&c, "default", &[], &redirects, &AlwaysGate).await;
            let policy = allow_policies(&f);
            f.with(|s| {
                let zones = s.sites[0].firewall_zones.as_mut().unwrap();
                if lost_source {
                    for z in zones {
                        z["networkIds"] = json!([]);
                    }
                } else {
                    zones.retain(|z| z["id"] != "zone-hotspot");
                    s.fail.insert("/networkconf".into(), 500);
                }
            });
            if lost_source {
                edit_policy(&f, "PicketEdge:DNS-Allow4:Hotspot", |p| {
                    p["source"].as_object_mut().unwrap().remove("trafficFilter");
                });
            }
            reconcile(&c, "default", &out.tracked, &redirects, &AlwaysGate).await;
            assert_eq!(allow_policies(&f), policy, "{lost_source}");
        }
    }

    /// UniFi takes the policy for a network's new zone, but won't take the network off the old one: the
    /// new zone is its place, also once the zones name no networks.
    #[tokio::test]
    async fn a_network_that_its_old_policy_still_names_stays_in_its_new_zone() {
        let f = with_zone_firewall().await;
        let c = client(&f.config());
        let both = Redirects::new(
            "g1",
            &[
                managed("k4", "192.168.20.1:5335"),
                intent("m4", "s1n1", Family::Ipv4, Some("192.168.1.1:5335")),
            ],
            std::iter::empty(),
            std::iter::empty(),
        );
        f.with(|s| {
            s.sites[0].move_to_zone("s1n1", "zone-dmz");
            s.sites[0].move_to_zone("s1n2", "zone-dmz");
        });
        let out = reconcile(&c, "default", &[], &both, &AlwaysGate).await;
        let old = allow_policies(&f)[0]["id"].as_str().unwrap().to_owned();
        f.with(|s| {
            s.sites[0].move_to_zone("s1n2", "zone-hotspot");
            s.fail.insert(format!("/firewall/policies/{old}"), 400);
        });
        let out = reconcile(&c, "default", &out.tracked, &both, &AlwaysGate).await;
        f.with(|s| {
            s.fail.clear();
            for z in s.sites[0].firewall_zones.iter_mut().flatten() {
                z["networkIds"] = json!([]);
            }
        });
        reconcile(&c, "default", &out.tracked, &both, &AlwaysGate).await;
        let mut places: Vec<(String, Value)> = allow_policies(&f)
            .iter()
            .map(|p| {
                let source = &p["source"];
                let networks = source["trafficFilter"]["networkFilter"]["networkIds"].clone();
                (source["zoneId"].as_str().unwrap().to_owned(), networks)
            })
            .collect();
        places.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            places,
            [
                ("zone-dmz".to_owned(), json!(["ext-s1n1"])),
                ("zone-hotspot".to_owned(), json!(["ext-s1n2"]))
            ]
        );
    }

    /// UniFi's list leaves out a zone that is still there: its block policies stay, and nothing is
    /// written. The edge makes no policy for a zone it doesn't see, so if one is missing the zone doesn't
    /// count as protected until it is listed again.
    #[tokio::test]
    async fn a_zone_missing_from_the_list_keeps_its_block_policies() {
        let f = with_zone_firewall().await;
        f.with(|s| {
            let zones = s.sites[0].firewall_zones.as_mut().unwrap();
            zones.push(
                json!({"id": "zone-long", "name": "Cameras, doorbells and other things",
                "networkIds": [], "metadata": {"origin": "USER_DEFINED"}}),
            );
        });
        let c = client(&f.config());
        let none = Redirects::default();
        let out = reconcile(&c, "default", &[], &none, &AlwaysGate).await;
        assert!(out.external_dot_armed && out.gateway_dns_armed);
        let policies = firewall_policies(&f);
        assert_eq!(policies.len(), 15);
        let zones = f.with(|s| s.sites[0].firewall_zones.clone());

        f.with(|s| {
            let zones = s.sites[0].firewall_zones.as_mut().unwrap();
            zones.retain(|z| z["id"] != "zone-dmz" && z["id"] != "zone-long");
        });
        let writes = f.writes_seen().len();
        let out = reconcile(&c, "default", &out.tracked, &none, &AlwaysGate).await;
        assert_eq!(firewall_policies(&f), policies);
        assert_eq!(f.writes_seen().len(), writes);
        assert_eq!(out.error, None);
        assert!(out.external_dot_armed && out.gateway_dns_armed);

        f.with(|s| {
            s.sites[0]
                .firewall_policies
                .retain(|p| p["name"] != "PicketEdge:DNS-GW:Dmz")
        });
        let out = reconcile_at(&c, &out.tracked, &none, 100, out.absent).await;
        assert_eq!(f.writes_seen().len(), writes);
        assert!(out.external_dot_armed && !out.gateway_dns_armed);
        let out = reconcile_at(&c, &out.tracked, &none, 100 + nat::UNLISTED_S, out.absent).await;
        assert_eq!(f.writes_seen().len(), writes);
        assert!(!out.gateway_dns_armed);

        f.with(|s| s.sites[0].firewall_zones = zones);
        let out = reconcile(&c, "default", &out.tracked, &none, &AlwaysGate).await;
        assert_eq!(firewall_policies(&f).len(), 15);
        assert!(out.external_dot_armed && out.gateway_dns_armed);
    }

    /// The zone isn't listed, and its policies come without their source zone: they stay.
    #[tokio::test]
    async fn policies_without_their_zone_are_not_swept_away() {
        let f = with_zone_firewall().await;
        let c = client(&f.config());
        let none = Redirects::default();
        let out = reconcile(&c, "default", &[], &none, &AlwaysGate).await;
        f.with(|s| {
            s.sites[0]
                .firewall_zones
                .as_mut()
                .unwrap()
                .retain(|z| z["id"] != "zone-dmz")
        });
        for name in ["DNS-GW", "DNS-Ext", "DNS-App"] {
            edit_policy(&f, &format!("PicketEdge:{name}:Dmz"), |p| {
                p["source"].as_object_mut().unwrap().remove("zoneId");
            });
        }
        let policies = firewall_policies(&f);
        let writes = f.writes_seen().len();
        reconcile(&c, "default", &out.tracked, &none, &AlwaysGate).await;
        assert_eq!(firewall_policies(&f), policies);
        assert_eq!(f.writes_seen().len(), writes);
    }

    /// A zone is deleted, but an administrator had given one of its policies another zone, with or without
    /// taking it over. That policy doesn't bring the zone back.
    #[tokio::test]
    async fn a_policy_moved_to_another_zone_doesnt_keep_a_deleted_one() {
        for taken_over in [true, false] {
            let f = with_zone_firewall().await;
            let c = client(&f.config());
            let none = Redirects::default();
            let out = reconcile(&c, "default", &[], &none, &AlwaysGate).await;
            edit_policy(&f, "PicketEdge:DNS-GW:Dmz", |p| {
                p["source"]["zoneId"] = "zone-internal".into();
                if taken_over {
                    p["name"] = "Ours now".into();
                }
            });
            f.with(|s| {
                let s = &mut s.sites[0];
                s.firewall_zones
                    .as_mut()
                    .unwrap()
                    .retain(|z| z["id"] != "zone-dmz");
                s.firewall_policies
                    .retain(|p| p["source"]["zoneId"] != "zone-dmz");
            });
            let mut out = reconcile(&c, "default", &out.tracked, &none, &AlwaysGate).await;
            let writes = f.writes_seen().len();
            out = reconcile(&c, "default", &out.tracked, &none, &AlwaysGate).await;
            assert_eq!(f.writes_seen().len(), writes, "{taken_over}");
            assert_eq!(out.error, None, "{taken_over}");
            assert!(out.external_dot_armed && out.gateway_dns_armed, "{taken_over}");
            let left = firewall_policies(&f)
                .iter()
                .filter(|p| p["name"] == "Ours now")
                .count();
            assert_eq!(left, usize::from(taken_over));
        }
    }

    /// The edge restarted before it could record a policy, and UniFi doesn't list its zone: the policy tells
    /// of the zone, where the others are missing. With no zone listed at all, a policy that was
    /// switched off is still put right.
    #[tokio::test]
    async fn a_policy_tells_of_its_zone_without_a_record() {
        let f = with_zone_firewall().await;
        let c = client(&f.config());
        let none = Redirects::default();
        let all = reconcile(&c, "default", &[], &none, &AlwaysGate).await;
        f.with(|s| {
            let zones = s.sites[0].firewall_zones.as_mut().unwrap();
            zones.retain(|z| z["name"] == "Gateway" || z["name"] == "External");
        });
        edit_policy(&f, "PicketEdge:DNS-App:Internal", |p| p["enabled"] = false.into());
        let out = reconcile(&c, "default", &all.tracked, &none, &AlwaysGate).await;
        assert!(out.external_dot_armed && out.gateway_dns_armed);
        assert!(firewall_policies(&f).iter().all(|p| p["enabled"] == true));

        f.with(|s| {
            let policies = &mut s.sites[0].firewall_policies;
            policies.retain(|p| {
                !p["name"].as_str().unwrap().ends_with(":Dmz") || p["name"] == "PicketEdge:DNS-GW:Dmz"
            });
        });
        let out = reconcile(&c, "default", &[], &none, &AlwaysGate).await;
        assert!(!out.external_dot_armed && out.gateway_dns_armed);
        assert_eq!(out.tracked.len(), 10);
    }

    /// The most redirected networks an edge takes, in one zone.
    #[tokio::test]
    async fn every_redirected_network_of_a_zone_is_in_its_policy() {
        let most = picket_api::unifi_nat::MAX_REDIRECTED_NETWORKS;
        let mut s = site("s1", "default", "admin");
        s.networks = (0..most)
            .map(|i| json!({"_id": format!("n{i}"), "name": format!("Net {i}"), "purpose": "corporate"}))
            .collect();
        s.enable_zone_firewall();
        let f = Fixture::start(vec![s], Duration::ZERO).await;
        let intents: Vec<NatIntent> = (0..most)
            .map(|i| {
                intent(
                    &format!("k{i}"),
                    &format!("n{i}"),
                    Family::Ipv4,
                    Some("192.0.2.1:5335"),
                )
            })
            .collect();
        let redirects = Redirects::new("g1", &intents, std::iter::empty(), std::iter::empty());
        let out = reconcile(&client(&f.config()), "default", &[], &redirects, &AlwaysGate).await;
        assert_eq!(out.redirects_blocked, Some(vec![]));
        let policies = allow_policies(&f);
        assert_eq!(policies.len(), 1);
        let ids = &policies[0]["source"]["trafficFilter"]["networkFilter"]["networkIds"];
        assert_eq!(ids.as_array().unwrap().len(), most);
    }

    /// The policy is in UniFi before the redirect is made or moved, with the old port until the
    /// rule has left it. One UniFi refuses is reported with the network, and once it is accepted
    /// the report goes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_allow_policy_precedes_the_redirect_and_a_refused_one_is_reported() {
        let core = MockCore::start().await;
        let d = dirs();
        let f = with_zone_firewall().await;
        f.with(|s| {
            s.sites[0].move_to_zone("s1n2", "zone-hotspot");
            s.refuse_firewall_policy_zone = Some("zone-hotspot".into());
        });
        let mut t = tuning(&d);
        t.controller.retry = Duration::from_millis(50);
        let (r, env) = integrated(&core, &d, &f, t).await;
        let mut want = managed("k4", "192.168.20.1:5335");
        want.generation = "gen1".into();
        want.network_name = Some("Kids".into());
        let rec = reserve_and_own_nat(&core, &r, &env, &f, &want).await;
        let report = || {
            r.edge
                .conditions
                .snapshot()
                .into_iter()
                .find(|c| c.key.as_deref() == Some("dns_firewall_redirect_blocked"))
                .and_then(|c| c.detail)
        };
        assert!(wait_until(T, || report().is_some()).await);
        let detail = report().unwrap();
        assert_eq!(detail["blocked"][0]["networks"], json!(["Kids"]), "{detail}");
        assert_eq!(detail["blocked"][0]["zone"], "Hotspot");
        assert_eq!(detail["blocked"][0]["ports"], json!([5335]));

        f.with(|s| s.refuse_firewall_policy_zone = None);
        assert!(wait_until(T, || report().is_none() && allow_policies(&f).len() == 1).await);

        // Core moves the redirect to a new port. While UniFi refuses the policy's change, the
        // redirect stays where its DNS gets through.
        let refused = format!("/{}", allow_policies(&f)[0]["id"].as_str().unwrap());
        f.with(|s| s.fail.insert(refused, 400));
        want.target = Some("192.168.20.1:5400".parse().unwrap());
        serve_nat(
            &core,
            &env,
            &f,
            std::slice::from_ref(&want),
            std::slice::from_ref(&rec),
        );
        let held = || {
            r.edge
                .state
                .get()
                .applied
                .controller_nat
                .get("k4")
                .is_some_and(|n| n.state == NatState::NoTarget)
        };
        assert!(wait_until(T, || report().is_some() && held()).await);
        assert_eq!(rules(&f)[0]["port"], "5335");
        // Nor does it move once neither list could be read for a while.
        f.with(|s| s.fail.insert("/firewall/policies".into(), 500));
        let reads = f.reads_of("/firewall/policies");
        assert!(wait_until(T, || f.reads_of("/firewall/policies") > reads + 1).await);
        f.with(|s| s.fail.insert("/nat".into(), 500));
        r.edge.controller.hint();
        assert!(wait_until(T, || !held()).await);
        f.with(|s| s.fail.remove("/nat"));
        r.edge.controller.hint();
        assert!(wait_until(T, held).await);
        assert_eq!(rules(&f)[0]["port"], "5335");
        let before = f.writes_seen().len();
        f.with(|s| s.fail.clear());
        r.edge.controller.hint();
        serve_nat(
            &core,
            &env,
            &f,
            std::slice::from_ref(&want),
            std::slice::from_ref(&rec),
        );
        assert!(wait_until(T, || rules(&f)[0]["port"] == "5400").await);
        let writes = f.writes_seen()[before..].to_vec();
        let first = |part: &str| writes.iter().position(|(_, p)| p.contains(part)).unwrap();
        assert!(first("/firewall/policies/") < first("/nat"), "{writes:?}");
        assert_eq!(policy_ports(&allow_policies(&f)[0]), [5335, 5400]);
        // Core has the new target, and nothing holds the old port.
        let moved = NatRule {
            target: want.target,
            ..rec
        };
        serve_nat(
            &core,
            &env,
            &f,
            std::slice::from_ref(&want),
            std::slice::from_ref(&moved),
        );
        assert!(wait_until(T, || policy_ports(&allow_policies(&f)[0]) == [5400]).await);
        r.shutdown().await;
    }

    /// Ordering preserves admin DoH/DoT `ALLOW` policies ahead of Picket's rules while placing
    /// Picket's rules above any broad `Block All` catch-all; drift is repaired in place via `PUT`,
    /// admin-edited policies are marked `released: true`, deleted zones are cleaned up, and a lost
    /// `POST` (502) is adopted on retry without duplicating.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn dns_firewall_ordering_drift_release_zone_removal_and_lost_create() {
        use picket_unifi::ledger::{ManagedOwner, ResourceKind, StateLedger};

        let f = with_zone_firewall().await;
        // Force multi-page pagination and seed an admin DoH/DoT ALLOW + a Block All catch-all.
        f.with(|st| {
            st.integration_page_cap = Some(2);
            let s = &mut st.sites[0];
            s.firewall_zones.as_mut().unwrap().push(json!({
                "id": "zone-iot",
                "name": "IoT",
                "networkIds": [],
                "metadata": {"origin": "USER_DEFINED"}
            }));
            s.firewall_policies.push(json!({
                "id": "admin-allow-doh",
                "enabled": true,
                "name": "Allow Test Resolver",
                "description": "",
                "index": 10_000,
                "action": {"type": "ALLOW", "allowReturnTraffic": false},
                "source": {"zoneId": "zone-internal"},
                "destination": {
                    "zoneId": "zone-external",
                    "trafficFilter": {"type": "IP_ADDRESS", "ipAddressFilter": {"items": [{"type": "IP_ADDRESS", "value": "198.51.100.53"}]}}
                },
                "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"},
                "loggingEnabled": false,
                "metadata": {"origin": "USER_DEFINED"}
            }));
            s.firewall_policies.push(json!({
                "id": "admin-block-all",
                "enabled": true,
                "name": "Block All",
                "description": "",
                "index": 10_001,
                "action": {"type": "REJECT"},
                "source": {"zoneId": "zone-internal"},
                "destination": {"zoneId": "zone-external"},
                "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"},
                "loggingEnabled": true,
                "metadata": {"origin": "USER_DEFINED"}
            }));
            s.firewall_policy_ordering.insert(
                ("zone-internal".into(), "zone-external".into()),
                (vec!["admin-allow-doh".into(), "admin-block-all".into()], vec![]),
            );
        });

        let c = client(&f.config());
        let out1 = reconcile(&c, "default", &[], &Default::default(), &AlwaysGate).await;
        assert!(out1.read_ok && out1.error.is_none(), "{out1:?}");
        // 5 target zones (Internal, Vpn, Dmz, Hotspot, IoT) * 3 = 15 managed policies.
        assert_eq!(out1.tracked.len(), 15);
        assert!(out1.untracked.is_empty());

        // Verify Internal -> External ordering is: [admin-allow-doh, DNS-Ext, DNS-App, admin-block-all].
        let ext_id = out1
            .tracked
            .iter()
            .find(|r| r.logical_key == "dns_fw:external_dns:zone-internal")
            .unwrap()
            .unifi_id
            .clone();
        let app_id = out1
            .tracked
            .iter()
            .find(|r| r.logical_key == "dns_fw:external_dpi_dns:zone-internal")
            .unwrap()
            .unifi_id
            .clone();
        let (before, after) = f.with(|st| {
            st.sites[0]
                .firewall_policy_ordering
                .get(&("zone-internal".into(), "zone-external".into()))
                .cloned()
                .unwrap()
        });
        assert_eq!(
            before,
            vec![
                "admin-allow-doh",
                ext_id.as_str(),
                app_id.as_str(),
                "admin-block-all"
            ]
        );
        assert!(after.is_empty());

        // Steady-state second pass: zero writes!
        let writes_before = f.writes_seen().len();
        let out2 = reconcile(&c, "default", &out1.tracked, &Default::default(), &AlwaysGate).await;
        assert!(out2.read_ok && out2.error.is_none());
        assert_eq!(f.writes_seen().len(), writes_before);

        // Drift on DNS-GW:Internal (loggingEnabled toggled off) + admin takeover on DNS-Ext:Internal
        // (prefix stripped) + IoT zone deleted.
        let gw_id = out2
            .tracked
            .iter()
            .find(|r| r.logical_key == "dns_fw:gateway_dns:zone-internal")
            .unwrap()
            .unifi_id
            .clone();
        f.with(|st| {
            let s = &mut st.sites[0];
            for p in &mut s.firewall_policies {
                if p["id"] == gw_id {
                    p["loggingEnabled"] = json!(false);
                }
                if p["id"] == ext_id {
                    p["name"] = json!("Admin Managed External DNS");
                }
            }
            s.firewall_zones
                .as_mut()
                .unwrap()
                .retain(|z| z["id"] != "zone-iot");
            // UniFi deletes a zone's policies with it.
            s.firewall_policies
                .retain(|p| p["source"]["zoneId"] != "zone-iot");
        });

        let none = Redirects::default();
        let out3 = reconcile_at(&c, &out2.tracked, &none, 100, out2.absent).await;
        assert_eq!(
            out3.absent.len(),
            3,
            "one list alone doesn't show that they are gone"
        );
        assert!(out3.gateway_dns_armed, "the other zones' are in place");
        let out3 = reconcile_at(&c, &out3.tracked, &none, 100 + nat::UNLISTED_S, out3.absent).await;
        assert!(out3.read_ok && out3.error.is_none() && !out3.retry, "{out3:?}");
        // IoT's 3 policies are gone -> 12 remain (including the 1 released policy).
        assert_eq!(out3.tracked.len(), 12);
        assert!(out3.untracked.is_empty(), "{:?}", out3.untracked);
        assert!(
            !firewall_policies(&f)
                .iter()
                .any(|p| p["source"]["zoneId"] == "zone-iot"),
            "none is made again for a zone that is gone"
        );
        // Drift repaired via PUT.
        let gw_after = firewall_policies(&f)
            .into_iter()
            .find(|p| p["id"] == gw_id)
            .unwrap();
        assert_eq!(gw_after["loggingEnabled"], true);
        // Released policy left untouched and not duplicated.
        let ext_tracked = out3.tracked.iter().find(|r| r.unifi_id == ext_id).unwrap();
        assert!(ext_tracked.released);
        let ext_after = firewall_policies(&f)
            .into_iter()
            .find(|p| p["id"] == ext_id)
            .unwrap();
        assert_eq!(ext_after["name"], "Admin Managed External DNS");
        assert!(
            !firewall_policies(&f)
                .iter()
                .any(|p| p["name"] == "PicketEdge:DNS-Ext:Internal"),
            "released slot must not be duplicated while live"
        );

        // Lost POST reply (502 after store) on a newly added custom zone: next pass adopts by
        // unique marker without creating a duplicate.
        f.with(|st| {
            st.lose_firewall_policy_create = true;
            st.sites[0].firewall_zones.as_mut().unwrap().push(json!({
                "id": "zone-guest",
                "name": "Guest",
                "networkIds": [],
                "metadata": {"origin": "USER_DEFINED"}
            }));
        });
        let out4 = reconcile(&c, "default", &out3.tracked, &Default::default(), &AlwaysGate).await;
        assert!(out4.error.is_some() && out4.retry);
        let out5 = reconcile(&c, "default", &out4.tracked, &Default::default(), &AlwaysGate).await;
        assert!(out5.read_ok && out5.error.is_none(), "{out5:?}");
        assert_eq!(out5.tracked.len(), 15);
        let guest_gw_count = firewall_policies(&f)
            .iter()
            .filter(|p| p["name"] == "PicketEdge:DNS-GW:Guest")
            .count();
        assert_eq!(guest_gw_count, 1, "lost create must adopt without duplicating");

        // Verify StateLedger round-trip preserves FirewallPolicy entries cleanly.
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("unifi-state.json");
        let mut ledger = StateLedger::new(ManagedOwner::Edge);
        ledger.resources = out5.tracked;
        ledger.save_atomic(&path, 0o640).unwrap();
        let loaded = StateLedger::load(&path, ManagedOwner::Edge).unwrap();
        assert_eq!(
            loaded
                .resources
                .iter()
                .filter(|r| r.kind == ResourceKind::FirewallPolicy)
                .count(),
            15
        );
    }

    /// DPI disabled, untracked `PicketEdge:` firewall policies, missing Integration API (404), and
    /// unauthorized write gating all surface accurate conditions without unsafe writes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn dns_firewall_conditions_dpi_disabled_untracked_unsupported_and_authority_gate() {
        let core = MockCore::start().await;
        let d = dirs();
        let f = with_zone_firewall().await;
        f.with(|st| {
            let s = &mut st.sites[0];
            // Disable DPI in rest/setting.
            for setting in &mut s.settings {
                if setting["key"] == "dpi" {
                    setting["enabled"] = json!(false);
                }
            }
            // Seed an untracked PicketEdge firewall policy and a PicketGuard firewall policy.
            s.firewall_policies.push(json!({
                "id": "fp-orphan-edge",
                "enabled": true,
                "name": "PicketEdge:DNS-GW:Orphan",
                "description": "PicketEdge:DNSFW[gw:zone-orphan]",
                "action": {"type": "REJECT"},
                "source": {"zoneId": "zone-internal"},
                "destination": {"zoneId": "zone-gateway"},
                "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"},
                "loggingEnabled": true,
                "metadata": {"origin": "USER_DEFINED"}
            }));
            s.firewall_policies.push(json!({
                "id": "fp-guard",
                "enabled": true,
                "name": "PicketGuard:Block GW",
                "description": "guard",
                "action": {"type": "BLOCK"},
                "source": {"zoneId": "zone-internal"},
                "destination": {"zoneId": "zone-external"},
                "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"},
                "loggingEnabled": true,
                "metadata": {"origin": "USER_DEFINED"}
            }));
        });

        // Connect the controller WITHOUT `controller_authority` first so we verify an
        // unauthorized edge completes inventory reads without mutating firewall policies.
        write_edge_json(&d.config, Some(&core), json!({}));
        core.set_config(&doc(json!({})));
        let r = start(&d, tuning(&d)).await;
        assert!(wait_until(T, || core.edge_secrets_key().is_some()).await);
        let env = core.seal_secrets(&core.edge_secrets_key().unwrap(), &[("unifi_key", "r1", KEY)]);
        let m_no_auth = core.set_config(&doc(json!({
            "secrets": {"id": env},
            "unifi": {"controller": f.config()},
            "controller_nat": [],
            "controller_nat_rules": [],
        })));
        core.changed(&m_no_auth);
        assert!(wait_until(T, || core.with(|s| s.inventories.iter().any(|i| i.complete))).await);
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            f.writes_seen().is_empty(),
            "unauthorized edge must not write firewall policies: {:?}",
            f.writes_seen()
        );

        // Grant controller_authority -> policies arm, DPI-disabled and untracked conditions fire.
        serve_nat(&core, &env, &f, &[], &[]);

        assert!(
            wait_until(T, || {
                let snap = r.edge.conditions.snapshot();
                snap.iter()
                    .any(|c| c.kind == "unifi_nat" && c.key.as_deref() == Some("dns_firewall_dpi_disabled"))
                    && snap
                        .iter()
                        .any(|c| c.kind == "unifi_nat" && c.key.as_deref() == Some("dns_firewall_untracked"))
            })
            .await,
            "{:?}",
            r.edge.conditions.snapshot()
        );
        let untracked = r
            .edge
            .conditions
            .snapshot()
            .into_iter()
            .find(|c| c.kind == "unifi_nat" && c.key.as_deref() == Some("dns_firewall_untracked"))
            .unwrap();
        assert_eq!(untracked.detail.as_ref().unwrap()["count"], 1);
        assert_eq!(
            untracked.detail.as_ref().unwrap()["resources"][0]["unifi_id"],
            "fp-orphan-edge"
        );
        // Orphan policy must not be auto-deleted; all zones' ExternalDns policies are armed so
        // `unifi_dot_managed` is active on the firewall client.
        assert!(firewall_policies(&f).iter().any(|p| p["id"] == "fp-orphan-edge"));
        assert!(
            r.edge.fw.unifi_dot_managed(),
            "unifi_dot_managed must be true while all zones' ExternalDns policies are armed"
        );

        // Revoking controller_authority clears the edge's DNS firewall conditions and reverts
        // `unifi_dot_managed` to false (fail-closed IPv6 :853).
        let m_revoke = core.set_config(&doc(json!({
            "secrets": {"id": env},
            "unifi": {"controller": f.config()},
            "controller_nat": [],
            "controller_nat_rules": [],
        })));
        core.changed(&m_revoke);
        assert!(
            wait_until(T, || {
                !r.edge.fw.unifi_dot_managed()
                    && !r.edge.conditions.snapshot().iter().any(|c| {
                        c.kind == "unifi_nat"
                            && c.key.as_deref().is_some_and(|k| k.starts_with("dns_firewall_"))
                    })
            })
            .await,
            "{:?}",
            r.edge.conditions.snapshot()
        );
        r.shutdown().await;

        // Controller without Integration API v1 (404) raises `dns_firewall_unsupported` and keeps
        // `unifi_dot_managed` false (fail-closed IPv6 :853).
        let core2 = MockCore::start().await;
        let d2 = dirs();
        let f2 = with_nat(vec![]).await;
        let (r2, env2) = integrated(&core2, &d2, &f2, tuning(&d2)).await;
        serve_nat(&core2, &env2, &f2, &[], &[]);
        assert!(
            wait_until(T, || {
                r2.edge
                    .conditions
                    .snapshot()
                    .iter()
                    .any(|c| c.kind == "unifi_nat" && c.key.as_deref() == Some("dns_firewall_unsupported"))
            })
            .await,
            "{:?}",
            r2.edge.conditions.snapshot()
        );
        assert!(
            !r2.edge.fw.unifi_dot_managed(),
            "unsupported controller must keep unifi_dot_managed false"
        );
        r2.shutdown().await;
    }

    /// DPI catalogue failures (5xx, 404, or partial app matches) never block deterministic Rules A
    /// and B and never delete or weaken existing Rule C policies; a per-zone 400 failure isolates
    /// that zone without blocking remaining zones or ordering; controller replacement preserves
    /// previous controller ledger entries; and an unconfirmed update trial defers firewall writes
    /// until confirmed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn dns_firewall_dpi_faults_zone_isolation_controller_switch_and_trial_mode() {
        use picket_edge_update::update::READY_FILE;
        use picket_unifi::ledger::{ManagedOwner, ResourceKind, StateLedger};

        // 1. DPI endpoint 500 on fresh controller: Rules A & B still arm for all 4 zones (8 rules),
        // error is reported and retry is set.
        let f = with_zone_firewall().await;
        f.with(|st| {
            st.fail.insert("dpi/applications".into(), 500);
        });
        let c = client(&f.config());
        let out_dpi_500 = reconcile(&c, "default", &[], &Default::default(), &AlwaysGate).await;
        assert!(out_dpi_500.read_ok);
        assert!(out_dpi_500.error.is_some() && out_dpi_500.retry);
        assert!(
            out_dpi_500.external_dot_armed,
            "deterministic ExternalDns policies armed across all zones despite DPI 500"
        );
        assert_eq!(
            out_dpi_500.tracked.len(),
            8,
            "all 4 zones get Rules A & B despite DPI 500"
        );

        // 2. Restore DPI -> all 12 policies (including Rule C) arm cleanly.
        f.with(|st| {
            st.fail.remove("dpi/applications");
        });
        let out_full = reconcile(
            &c,
            "default",
            &out_dpi_500.tracked,
            &Default::default(),
            &AlwaysGate,
        )
        .await;
        assert!(out_full.read_ok && out_full.error.is_none(), "{out_full:?}");
        assert_eq!(out_full.tracked.len(), 12);

        // 3. Partial DPI catalogue (only DoT present, DoH missing) AND 404 after arming:
        // existing Rule C policies must NOT be deleted or weakened, while error + retry are set.
        let writes_before = f.writes_seen().len();
        f.with(|st| {
            st.dpi_applications = Some(vec![json!({"id": 1_310_917, "name": "DNS over TLS"})]);
        });
        let out_partial = reconcile(&c, "default", &out_full.tracked, &Default::default(), &AlwaysGate).await;
        assert!(out_partial.read_ok && out_partial.error.is_some() && out_partial.retry);
        assert_eq!(
            out_partial.tracked.len(),
            12,
            "partial DPI lookup must preserve Rule C"
        );
        assert_eq!(
            f.writes_seen().len(),
            writes_before,
            "partial DPI lookup must not PUT or DELETE existing Rule C policies"
        );

        f.with(|st| {
            st.fail.insert("dpi/applications".into(), 404);
        });
        let out_404 = reconcile(
            &c,
            "default",
            &out_partial.tracked,
            &Default::default(),
            &AlwaysGate,
        )
        .await;
        assert!(out_404.read_ok && out_404.error.is_some() && out_404.retry);
        assert_eq!(out_404.tracked.len(), 12, "DPI 404 must preserve existing Rule C");
        assert_eq!(f.writes_seen().len(), writes_before);

        // 4. Per-zone 400 failure on `zone-dmz` must NOT prevent `Hotspot`, `Internal`, or `Vpn`
        // from receiving all 3 policies AND ordering above Block All.
        let f_iso = with_zone_firewall().await;
        f_iso.with(|st| {
            st.refuse_firewall_policy_zone = Some("zone-dmz".into());
            let s = &mut st.sites[0];
            s.firewall_policies.push(json!({
                "id": "admin-block-all",
                "enabled": true,
                "name": "Block All",
                "description": "",
                "index": 10_000,
                "action": {"type": "REJECT"},
                "source": {"zoneId": "zone-internal"},
                "destination": {"zoneId": "zone-external"},
                "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"},
                "loggingEnabled": true,
                "metadata": {"origin": "USER_DEFINED"}
            }));
            s.firewall_policy_ordering.insert(
                ("zone-internal".into(), "zone-external".into()),
                (vec!["admin-block-all".into()], vec![]),
            );
        });
        let c_iso = client(&f_iso.config());
        let out_iso = reconcile(&c_iso, "default", &[], &Default::default(), &AlwaysGate).await;
        assert!(out_iso.read_ok && out_iso.error.is_some() && out_iso.retry);
        assert!(
            !out_iso.external_dot_armed,
            "missing Dmz ExternalDns must keep external_dot_armed false (fail-closed IPv6 :853)"
        );
        // 3 healthy zones (Hotspot, Internal, Vpn) * 3 = 9 policies armed despite Dmz 400.
        assert_eq!(out_iso.tracked.len(), 9, "{:?}", out_iso.tracked);
        let (before_int, _) = f_iso.with(|st| {
            st.sites[0]
                .firewall_policy_ordering
                .get(&("zone-internal".into(), "zone-external".into()))
                .cloned()
                .unwrap()
        });
        assert_eq!(
            before_int.last().map(String::as_str),
            Some("admin-block-all"),
            "Internal rules must still be ordered above Block All despite Dmz 400: {before_int:?}"
        );

        // 5. Controller origin mismatch preserves previous controller's tracked ledger IDs, AND
        // trial mode defers firewall policy writes until trial confirmation.
        use picket_edge::controller::ControllerRequests;
        let core = MockCore::start().await;
        let d = dirs();
        let f_trial = with_zone_firewall().await;

        // First boot (confirmed, no controller_authority): persist secrets & config so the trial
        // restart can pass offline readiness without having written any firewall policies yet.
        write_edge_json(&d.config, Some(&core), json!({}));
        core.set_config(&doc(json!({})));
        let r1 = start(&d, tuning(&d)).await;
        assert!(wait_until(T, || core.edge_secrets_key().is_some()).await);
        let env = core.seal_secrets(&core.edge_secrets_key().unwrap(), &[("unifi_key", "r1", KEY)]);
        let m1 = core.set_config(&doc(json!({
            "secrets": {"id": env},
            "unifi": {"controller": f_trial.config()},
        })));
        core.changed(&m1);
        assert!(wait_until(T, || core.with(|s| s.inventories.iter().any(|i| i.complete))).await);
        let active_cfg_hash = r1.edge.active().config_hash.clone().unwrap();
        assert!(
            wait_until(T, || {
                r1.edge
                    .state
                    .get()
                    .configs
                    .iter()
                    .any(|c| c.hash == active_cfg_hash)
            })
            .await
        );
        assert!(f_trial.writes_seen().is_empty());
        r1.shutdown().await;

        // Pre-seed a ledger belonging to a DIFFERENT controller origin and verify it is preserved.
        let state_path = d.data.join("unifi-state.json");
        let mut old_ledger = StateLedger::new(ManagedOwner::Edge);
        old_ledger.controller_url = Some("https://127.0.0.1:1".into());
        old_ledger.site = Some("default".into());
        old_ledger.record_resource(TrackedResource {
            logical_key: "dns_fw:gateway_dns:zone-internal".into(),
            kind: ResourceKind::FirewallPolicy,
            unifi_id: "fp-old-controller".into(),
            name: Some("PicketEdge:DNS-GW:Internal".into()),
            site: Some("default".into()),
            marker: Some("gw:zone-internal".into()),
            released: false,
            networks: BTreeMap::new(),
            extra: BTreeMap::new(),
        });
        old_ledger.save_atomic(&state_path, 0o640).unwrap();

        // Enter an unconfirmed update trial before restarting the edge.
        let run_id = "2222333344445555";
        prepare_trial_handoff(&d, &active_cfg_hash, run_id);

        let m2 = core.set_config(&doc(json!({
            "secrets": {"id": env},
            "unifi": {"controller": f_trial.config()},
            "controller_authority": grant("gen1"),
        })));
        core.changed(&m2);

        let mut t = tuning(&d);
        let result_path = d.data.join("trial-fw-result.json");
        t.update_result = Some(result_path.clone());
        let r2 = start(&d, t).await;
        assert!(r2.edge.state.is_trial(), "edge must be in unconfirmed trial");
        assert!(
            wait_until(T, || d.data.join(READY_FILE).exists()).await,
            "trial candidate should pass offline readiness"
        );
        r2.edge.controller.set_requests(ControllerRequests {
            writes: Vec::new(),
            refresh: None,
            authority: Some(picket_api::unifi::ControllerAuthority {
                generation: "gen1".into(),
                url: f_trial.config().url,
            }),
            nat: Vec::new(),
            nat_rules: Vec::new(),
        });
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(
            f_trial.writes_seen().is_empty() && firewall_policies(&f_trial).is_empty(),
            "trial mode must make zero firewall policy writes: {:?}",
            f_trial.writes_seen()
        );

        // Confirm the trial -> firewall policies arm on f_trial, while old controller's ledger
        // remains preserved rather than clobbered.
        let confirmed = json!({
            "outcome": "ok",
            "result_id": run_id,
            "version": picket_api::release_version(),
        });
        std::fs::write(&result_path, confirmed.to_string()).unwrap();
        assert!(
            wait_until(T, || !r2.edge.state.is_trial()
                && firewall_policies(&f_trial).len() == 12)
            .await,
            "firewall policies must arm immediately after trial confirmation"
        );
        let preserved = StateLedger::load(&state_path, ManagedOwner::Edge).unwrap();
        assert_eq!(preserved.controller_url.as_deref(), Some("https://127.0.0.1:1"));
        assert_eq!(preserved.resources.len(), 1);
        assert_eq!(preserved.resources[0].unifi_id, "fp-old-controller");

        r2.shutdown().await;
    }

    /// An applied write whose 2xx reply carries nonempty malformed JSON must verify via read-back
    /// rather than failing immediately.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn malformed_nonempty_2xx_write_replies_verify_via_read_back() {
        let (f, c, mut h, x) = nat_setup(vec![]).await;

        // Controller write: CreateGroup with malformed 2xx body recovers ID and verifies via read-back.
        f.with(|s| s.malformed_write_reply = true);
        let done = write::apply(
            &c,
            "default",
            &create_group(
                "w-malformed-create",
                GroupKind::ClientGroup,
                "Picket:Default:malformed",
            ),
            &open,
        )
        .await
        .unwrap();
        assert!(done.verified, "{done:?}");
        assert!(done.created.is_some(), "read-back must recover created id");
        assert_eq!(f.writes_seen().len(), 1);

        // Controller write: RenameClient with malformed 2xx body verifies via read-back.
        f.with(|s| s.malformed_write_reply = true);
        let done = write::apply(
            &c,
            "default",
            &rename_client("w-malformed-rename", "aa:bb:cc:00:00:01", "Renamed"),
            &open,
        )
        .await
        .unwrap();
        assert!(done.verified, "{done:?}");
        assert_eq!(f.writes_seen().len(), 2);

        // NAT write: create with malformed 2xx body verifies via read-back without reporting failure.
        let i = managed("k-malformed", "192.168.20.1:53");
        f.with(|s| s.malformed_write_reply = true);
        let out = h.pass_one(&c, &x, &i).await;
        assert_eq!(out.results["k-malformed"].state, NatState::Verified, "{out:?}");
        assert!(out.results["k-malformed"].rule_id.is_some());

        // NAT write: remove with malformed 2xx body verifies removal via read-back.
        f.with(|s| s.malformed_write_reply = true);
        let out = h.pass(&c, &x, &[]).await;
        assert!(
            out.rules.values().all(|r| r.state == RuleState::Removed),
            "{out:?}"
        );
    }

    /// If interrupted-write recovery cannot save `state.json` at startup, later worker steps retry
    /// recovery once storage is writable instead of leaving the write stuck until expiry.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn interrupted_write_recovery_retries_after_startup_save_failure() {
        let core = MockCore::start().await;
        let d = dirs();
        write_edge_json(&d.config, Some(&core), json!({}));
        core.set_config(&doc(json!({})));
        std::fs::create_dir_all(&d.data).unwrap();
        let mut seeded = picket_edge::state::State::default();
        seeded.unifi_writes_started.push("w-interrupted".into());
        std::fs::write(d.data.join("state.json"), serde_json::to_vec(&seeded).unwrap()).unwrap();

        let mut t = tuning(&d);
        t.controller.tick = Duration::from_millis(50);
        // Startup recovery handles the seeded write; a fresh Worker below then exercises the retry
        // path while `state.json` is blocked by a directory.
        let r = start(&d, t).await;
        assert!(
            wait_until(T, || {
                r.edge
                    .state
                    .get()
                    .applied
                    .controller_writes
                    .get("w-interrupted")
                    .is_some_and(|res| {
                        res.state == WriteState::Failed
                            && res.error.as_ref().is_some_and(|e| e.code == code::INTERRUPTED)
                    })
            })
            .await
        );
        // Now simulate a fresh Worker starting while `state.json` is blocked by a directory.
        r.edge
            .state
            .update(|s| {
                s.applied.controller_writes.clear();
                s.unifi_writes_started.push("w-retry".into());
            })
            .unwrap();
        let state_path = crate::support::block_state_writes(&r.edge);

        let mut w = picket_edge::controller::Worker::new(Arc::clone(&r.edge), tuning(&d).controller);
        w.step().await;
        assert!(
            r.edge
                .state
                .get()
                .unifi_writes_started
                .iter()
                .any(|id| id == "w-retry"),
            "failed startup save leaves w-retry in unifi_writes_started"
        );
        assert!(
            !r.edge
                .state
                .get()
                .applied
                .controller_writes
                .contains_key("w-retry")
        );

        // Once state.json is writable again, the next step completes recovery.
        std::fs::remove_dir(&state_path).unwrap();
        w.step().await;
        let st = r.edge.state.get();
        assert!(!st.unifi_writes_started.iter().any(|id| id == "w-retry"));
        let res = st
            .applied
            .controller_writes
            .get("w-retry")
            .expect("recovered on retry");
        assert_eq!(res.state, WriteState::Failed);
        assert_eq!(
            res.error.as_ref().map(|e| e.code.as_str()),
            Some(code::INTERRUPTED)
        );
        r.shutdown().await;
    }

    /// Waiting NAT work or writes must not reset failed-read exponential backoff back to `min_gap`
    /// before the first complete read.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn waiting_nat_and_writes_do_not_shorten_failed_read_backoff() {
        let core = MockCore::start().await;
        let d = dirs();
        let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
        f.with(|s| {
            s.fail.insert("/api/self/sites".into(), 500);
        });
        let mut t = tuning(&d);
        t.controller.min_gap = Duration::from_millis(10);
        t.controller.coalesce = Duration::ZERO;
        t.controller.retry = Duration::from_millis(120);
        t.controller.tick = Duration::from_millis(15);
        t.controller.min_refresh = Duration::from_millis(960);

        let (r, env) = designate(&core, &d, &f, t).await;
        // Queue both a waiting write and a waiting NAT intent before any complete read succeeds.
        let controller = serde_json::to_value(f.config()).unwrap();
        let mut intent = managed("k-wait", "192.168.20.1:53");
        intent.generation = "gen1".into();
        let m = core.set_config(&doc(json!({
            "secrets": {"id": env},
            "unifi": {"controller": controller},
            "controller_authority": grant("gen1"),
            "controller_writes": [{
                "id": "w-wait",
                "generation": "gen1",
                "site": "s1",
                "op": {"rename_client": {"mac": "aa:bb:cc:00:00:01", "name": "Wait"}}
            }],
            "controller_nat": [intent],
        })));
        core.changed(&m);
        assert!(
            wait_until(T, || {
                let reqs = r.edge.controller.requests();
                !reqs.writes.is_empty() && !reqs.nat.is_empty() && f.reads_of("/api/self/sites") >= 1
            })
            .await
        );
        let start_reads = f.reads_of("/api/self/sites");
        tokio::time::sleep(Duration::from_millis(550)).await;
        let extra = f.reads_of("/api/self/sites") - start_reads;
        // With retry=120ms doubling (120 -> 240 -> 480ms), at most 3 reads fit in 550ms.
        // Without the fix, `soon()` resets backoff to min_gap=10ms on every tick (~30+ reads).
        assert!(
            extra <= 4,
            "failed-read backoff was shortened by waiting NAT/writes ({extra} reads in 550ms)"
        );
        r.shutdown().await;
    }

    /// A full neighbour table dump that adds an unknown MAC sharing an IP with a known MAC on
    /// another link emits `LinkChanged` rather than `Gained`; the controller worker still records
    /// the unknown device in `pending_macs` so when the immediate read does not yet list it, a
    /// follow-up retry read is scheduled.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn table_dump_shared_address_new_device_schedules_follow_up_read() {
        use std::net::IpAddr;
        let core = MockCore::start().await;
        let d = dirs();
        let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
        let (r, _env) = integrated(&core, &d, &f, tuning(&d)).await;
        let edge = Arc::clone(&r.edge);

        // `site("s1", ...)` already lists `known` with IP `192.168.20.10`, so seeding it on
        // link 1 triggers no extra controller read after `integrated()` completes the initial read.
        let known = picket_edge::neighbours::parse_mac("aa:bb:cc:00:00:01").unwrap();
        let unknown = picket_edge::neighbours::parse_mac("aa:bb:cc:00:00:77").unwrap();
        let shared: IpAddr = "192.168.20.10".parse().unwrap();

        let reads_before = f.reads_of("/stat/sta");
        edge.neighbours.replace_on(&[(shared, known, 1)]);

        // Full table dump keeps `known` as primary owner on link 1 while adding `unknown` on
        // link 2 with the same IP: emits `LinkChanged`, not `Gained`.
        let mut sub = edge.neighbours.subscribe();
        edge.neighbours
            .replace_on(&[(shared, unknown, 2), (shared, known, 1)]);
        assert_eq!(
            sub.try_recv().unwrap(),
            picket_edge::neighbours::NeighbourEvent::LinkChanged {
                mac: unknown,
                ip: shared
            }
        );
        // The immediate `LinkChanged` read runs once, still does not see `unknown` in the
        // controller fixture, and ONLY because `unknown` was recorded in `pending_macs` schedules
        // a second follow-up retry read at `t.retry` (well before `refresh_s`).
        assert!(
            wait_until(T, || f.reads_of("/stat/sta") >= reads_before + 2).await,
            "unknown MAC discovered via shared-IP LinkChanged must trigger a follow-up retry read (reads={}, before={reads_before})",
            f.reads_of("/stat/sta")
        );
        r.shutdown().await;
    }

    /// #768: After a multi-site read and authority revocation, the edge makes zero controller
    /// writes, NAT changes, or DNS firewall changes (even while later reads fail), keeps reading
    /// for recovery, and resumes once a single-site read succeeds and authority is restored.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn multi_site_read_stops_writes_nat_and_dns_firewall_until_recovery() {
        let core = MockCore::start().await;
        let d = dirs();
        let f = with_zone_firewall().await;
        write_edge_json(&d.config, Some(&core), json!({}));
        core.set_config(&doc(json!({})));
        let r = start(&d, tuning(&d)).await;
        assert!(wait_until(T, || core.edge_secrets_key().is_some()).await);
        let env = core.seal_secrets(&core.edge_secrets_key().unwrap(), &[("unifi_key", "r1", KEY)]);

        // Start in single-site mode with controller_authority so the edge completes read 1 and
        // arms managed DNS firewall policies.
        serve_nat(&core, &env, &f, &[], &[]);
        assert!(
            wait_until(T, || core.with(|s| s.inventories.iter().any(|i| i.complete))
                && !firewall_policies(&f).is_empty())
            .await,
            "initial single-site read and DNS firewall policies should succeed"
        );

        // Controller now reports two sites -> edge sends multi_site_unsupported read, clears cached
        // site, and Core revokes controller_authority while withholding writes/NAT.
        let second_site = f.with(|st| {
            let mut s2 = st.sites[0].clone();
            s2.id = "site2".into();
            s2.name = "branch".into();
            s2
        });
        f.with(|st| st.sites.push(second_site));
        let m_trigger_ms = core.set_config(&doc(json!({
            "secrets": {"id": env},
            "unifi": {"controller": f.config()},
            "controller_authority": grant("gen1"),
            "controller_refresh": "0123456789abcdef",
            "controller_nat": [],
            "controller_nat_rules": [],
        })));
        core.changed(&m_trigger_ms);
        assert!(
            wait_until(T, || core.with(|s| s.inventories.iter().any(|i| {
                i.error
                    .as_ref()
                    .is_some_and(|e| e.code == picket_api::unifi::MULTI_SITE)
            })))
            .await,
            "edge must report multi_site_unsupported"
        );

        // Simulate Core withholding authority (and keep a queued write + NAT intent in memory to
        // verify the edge refuses to act on them without authority).
        let m_refused = core.set_config(&doc(json!({
            "secrets": {"id": env},
            "unifi": {"controller": f.config()},
            "controller_writes": [{
                "id": "w-ms-1",
                "generation": "gen1",
                "site": "site1",
                "op": {"rename_client": {"mac": "aa:bb:cc:dd:ee:01", "name": "Blocked"}}
            }],
            "controller_nat": [{
                "key": "k-ms-1",
                "generation": "gen1",
                "edge": "edge-1",
                "network": "net1",
                "family": "ipv4",
                "target": "192.0.2.1:53"
            }],
            "controller_nat_rules": [],
        })));
        core.changed(&m_refused);
        assert!(
            wait_until(T, || !r.edge.fw.unifi_dot_managed()).await,
            "revoking authority must drop managed DNS firewall state"
        );
        let writes_at_refusal = f.writes_seen().len();
        let inv_count_at_refusal = core.with(|s| s.inventories.len());
        // Wait for at least one further recovery read attempt while still multi-site, verifying
        // reads keep running while zero mutating calls are sent to the controller.
        let m_probe_ms = core.set_config(&doc(json!({
            "secrets": {"id": env},
            "unifi": {"controller": f.config()},
            "controller_refresh": "1111111111111111",
            "controller_writes": [{
                "id": "w-ms-1",
                "generation": "gen1",
                "site": "site1",
                "op": {"rename_client": {"mac": "aa:bb:cc:dd:ee:01", "name": "Blocked"}}
            }],
            "controller_nat": [{
                "key": "k-ms-1",
                "generation": "gen1",
                "edge": "edge-1",
                "network": "net1",
                "family": "ipv4",
                "target": "192.0.2.1:53"
            }],
            "controller_nat_rules": [],
        })));
        core.changed(&m_probe_ms);
        assert!(
            wait_until(T, || core.with(|s| s.inventories.len() > inv_count_at_refusal)).await,
            "controller reads must remain active for recovery"
        );
        assert_eq!(
            f.writes_seen().len(),
            writes_at_refusal,
            "no writes, NAT or DNS firewall mutations may occur while multi-site refusal holds: {:?}",
            f.writes_seen()
        );

        // Return controller to single-site mode -> edge recovers with a complete read, then Core
        // restores authority and the queued write executes.
        f.with(|st| st.sites.truncate(1));
        let inv_before_recovery = core.with(|s| s.inventories.len());
        let m_recover_read = core.set_config(&doc(json!({
            "secrets": {"id": env},
            "unifi": {"controller": f.config()},
            "controller_refresh": "2222222222222222",
            "controller_nat": [],
            "controller_nat_rules": [],
        })));
        core.changed(&m_recover_read);
        assert!(
            wait_until(T, || core.with(|s| s
                .inventories
                .iter()
                .skip(inv_before_recovery)
                .any(|i| i.complete)))
            .await,
            "edge must complete a recovery read once single-site returns"
        );
        let m_ok = core.set_config(&doc(json!({
            "secrets": {"id": env},
            "unifi": {"controller": f.config()},
            "controller_authority": grant("gen1"),
            "controller_writes": [{
                "id": "w-ms-1",
                "generation": "gen1",
                "site": "site1",
                "op": {"rename_client": {"mac": "aa:bb:cc:dd:ee:01", "name": "Recovered"}}
            }],
            "controller_nat": [],
            "controller_nat_rules": [],
        })));
        core.changed(&m_ok);
        assert!(
            wait_until(T, || {
                r.edge
                    .state
                    .get()
                    .applied
                    .controller_writes
                    .contains_key("w-ms-1")
                    && r.edge.fw.unifi_dot_managed()
            })
            .await,
            "queued write and managed DNS firewall must resume once authority is restored"
        );
        r.shutdown().await;
    }

    /// #809 (#738 items 50 & 80): `report::have` and `report::have_in` obtain config and
    /// assignment from the exact same `ActiveState` snapshot across config activation so a status
    /// report can never combine the previous config with the new assignment.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn report_have_pairs_config_and_assignment_across_activation() {
        let core = MockCore::start().await;
        let d = dirs();
        write_edge_json(&d.config, Some(&core), json!({}));
        core.set_config(&doc(json!({})));
        let r = start(&d, tuning(&d)).await;
        let fp = r.edge.identity.fp_path();

        let make_assignment = |generation: &str, site: &str| {
            let a = picket_api::unifi::Assignment {
                site: site.into(),
                generation: generation.into(),
                ..Default::default()
            };
            let bytes = a.canonical_bytes();
            let id = picket_api::ids::object_id(&bytes);
            core.with(|s| s.objects.insert(format!("assignments/{fp}/{id}.json"), bytes));
            id
        };
        let asgn1 = make_assignment("g1", "s1");
        let asgn2 = make_assignment("g1", "s2");
        let now = jiff::Timestamp::now().as_second();
        let lease1 = json!({"id": asgn1, "observed_at": now - 10, "expires_at": now + 3600, "read_id": "r1"});
        let lease2 = json!({"id": asgn2, "observed_at": now - 5, "expires_at": now + 7200, "read_id": "r2"});

        let m1 = core.set_config(&doc(json!({
            "unifi": {"controller": {"generation": "g1"}},
            "assignment": lease1,
        })));
        core.changed(&m1);
        assert!(
            wait_until(T, || {
                picket_edge::assignment::have(&r.edge)
                    .as_ref()
                    .is_some_and(|l| l.id == asgn1 && l.read_id.as_deref() == Some("r1"))
            })
            .await,
            "initial config and assignment 1 should activate"
        );

        let active_before = r.edge.active();
        let state_before = r.edge.state.get();
        let cfg1 = active_before.config_version.clone().unwrap();

        // Activate config 2 paired with assignment 2. (Of another controller, assignment 1 would end at once.)
        let m2 = core.set_config(&doc(json!({
            "unifi": {"controller": {"generation": "g1"}}, "edge": {"id": "e-01", "name": "renamed"},
            "assignment": lease2,
        })));
        core.changed(&m2);
        assert!(
            wait_until(T, || {
                let active = r.edge.active();
                active.config_version.as_deref() != Some(cfg1.as_str())
                    && picket_edge::assignment::have(&r.edge)
                        .as_ref()
                        .is_some_and(|l| l.id == asgn2 && l.read_id.as_deref() == Some("r2"))
            })
            .await,
            "config 2 and assignment 2 should activate together"
        );
        let cfg2 = r.edge.active().config_version.clone().unwrap();
        assert_ne!(cfg1, cfg2);

        // A report built from `active_before` after activation must still pair cfg1 with asgn1,
        // never combining previous config cfg1 with new assignment asgn2.
        let before_have = picket_edge::report::have_in(&r.edge, &active_before, &state_before);
        assert_eq!(
            before_have.config.first().map(String::as_str),
            Some(cfg1.as_str())
        );
        assert_eq!(
            before_have.assignment.as_ref().map(|l| l.id.as_str()),
            Some(asgn1.as_str())
        );

        // Current report pairs cfg2 with asgn2.
        let after_have = picket_edge::report::have(&r.edge);
        assert_eq!(after_have.config.first().map(String::as_str), Some(cfg2.as_str()));
        assert_eq!(
            after_have.assignment.as_ref().map(|l| l.id.as_str()),
            Some(asgn2.as_str())
        );

        r.shutdown().await;
    }
}

// ---------------------------------------------------------------------------------------------
// `cleanup-unifi`

/// Without `--api-key-file` the cleanup signs in with the key in the edge's stored secrets, and only
/// with the revision its stored config names.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cleanup_uses_the_stored_api_key() {
    use picket_edge::controller::cleanup::build_cleanup_client;
    let core = MockCore::start().await;
    let d = dirs();
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let (r, _) = integrated(&core, &d, &f, tuning(&d)).await;
    let state = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || state
            .state
            .get()
            .configs
            .first()
            .is_some_and(|c| c.hash == core.config_id()))
        .await
    );
    r.shutdown().await;

    let layout = picket_edge::paths::DataLayout::new(d.data.clone());
    let unifi = build_cleanup_client(&layout, &Default::default()).unwrap();
    assert!(read::read(&unifi, &f.config(), "r1".into()).await.complete);

    let stored = layout.config_dir().join(format!("{}.json", core.config_id()));
    let mut cfg: Value = serde_json::from_slice(&std::fs::read(&stored).unwrap()).unwrap();
    cfg["unifi"]["controller"]["api_key_revision"] = "r2".into();
    std::fs::write(&stored, cfg.to_string()).unwrap();
    let e = build_cleanup_client(&layout, &Default::default()).unwrap_err();
    assert!(e.to_string().contains("--api-key-file"), "{e}");
}

/// UniFi gave its rules new ids. Core isn't told that a rule is gone while one of several that fit it may be it, nor
/// one that somebody changed during the cleanup, which has it under its new id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cleanup_tells_core_of_no_rule_that_may_be_there_under_a_new_id() {
    use picket_api::unifi_nat::{Family, NatRule};
    use picket_edge::controller::cleanup::{self, CleanupOptions, ClientOverrides};
    use picket_edge::paths::DataLayout;
    use picket_edge::state::{StateStore, StoredConfig};
    use picket_unifi::testkit::new_id;

    const SITE: &str = "000000000000000000000051";
    const LANS: [&str; 2] = ["0000000000000000000000a1", "0000000000000000000000a2"];
    const RULES: [&str; 2] = ["0000000000000000000000b1", "0000000000000000000000b2"];
    const COPY: &str = "0000000000000000000000b3";
    const MARKERS: [&str; 2] = ["00000000000000aa", "00000000000000bb"];
    let live = |id: &str, lan: &str, index: u32| {
        json!({"_id": id, "type": "DNAT", "description": "PicketEdge:DNS:LAN:IPv4", "enabled": true,
            "in_interface": lan, "ip_version": "IPV4", "protocol": "tcp_udp", "ip_address": "192.0.2.1",
            "port": "5353", "destination_filter": {"filter_type": "ADDRESS_AND_PORT", "port": "53"},
            "rule_index": index})
    };
    for copied in [true, false] {
        let network = |id| json!({"_id": id, "name": id, "purpose": "corporate", "enabled": true, "ip_subnet": "192.0.2.1/24"});
        let mut s = Site {
            id: SITE.into(),
            name: "default".into(),
            role: "admin".into(),
            networks: LANS.map(network).into(),
            devices: vec![
                json!({"_id": "gateway", "mac": "f0:00:00:00:00:01", "name": "Gateway", "type": "udm", "adopted": true, "state": 1}),
            ],
            ..Site::default()
        };
        let mut rules = vec![live(RULES[0], LANS[0], 1), live(RULES[1], LANS[1], 2)];
        rules.extend(copied.then(|| live(COPY, LANS[1], 3)));
        s.nat = Some(rules);
        s.to_network_11();
        let f = Fixture::start(vec![s], Duration::ZERO).await;
        if !copied {
            // Somebody edits the second rule while the first is deleted.
            f.with(|s| s.strip_on_nat = Some((Method::DELETE, new_id(RULES[1]))));
        }
        let core = MockCore::start().await;
        let d = dirs();
        write_edge_json(&d.config, Some(&core), json!({}));
        let layout = DataLayout::new(d.data.clone());
        service::ensure_data_dir(&layout.root).unwrap();
        let id = picket_edge::identity::load_or_create(&layout).unwrap();
        let hash = "a".repeat(64);
        std::fs::create_dir_all(layout.config_dir()).unwrap();
        std::fs::write(
            layout.config_dir().join(format!("{hash}.json")),
            json!({"unifi": {"controller": f.config()}}).to_string(),
        )
        .unwrap();
        let known = [0, 1].map(|i| NatRule {
            marker: MARKERS[i].into(),
            key: "k1".into(),
            generation: "gen1".into(),
            edge: "e1".into(),
            network: LANS[i].into(),
            family: Family::Ipv4,
            // Not known after a pass that couldn't read the rules.
            target: (!copied).then(|| "192.0.2.1:5353".parse().unwrap()),
            rule_id: Some(RULES[i].into()),
            ..Default::default()
        });
        StateStore::load(&layout.state_json())
            .unwrap()
            .update(|s| {
                s.configs = vec![StoredConfig { hash }];
                if copied {
                    // Written before the last change of the target.
                    let stale = known.clone().map(|r| NatRule {
                        target: Some("192.0.2.1:5300".parse().unwrap()),
                        ..r
                    });
                    s.unifi_nat = stale.into_iter().map(|r| (r.marker.clone(), r)).collect();
                }
                s.applied.controller_nat_rules = known.into_iter().map(|r| (r.marker.clone(), r)).collect();
            })
            .unwrap();
        let tracked = |i: usize| {
            json!({"logical_key": format!("nat:{}:ipv4", LANS[i]), "kind": "nat_rule", "unifi_id": RULES[i],
                "site": "default", "marker": MARKERS[i], "target": "192.0.2.1:5353"})
        };
        std::fs::write(
            layout.unifi_state_json(),
            json!({"format": 1, "owner": "edge", "controller_url": f.url(), "site": "default",
                "console": {"site_id": SITE, "gateway_mac": "f0:00:00:00:00:01"},
                "resources": [tracked(0), tracked(1)]})
            .to_string(),
        )
        .unwrap();
        let yes = CleanupOptions {
            yes: true,
            ..Default::default()
        };
        let unifi = client(&f.config());
        let report = cleanup::run_cleanup(&unifi, &layout.unifi_state_json(), &Default::default(), yes)
            .await
            .unwrap();
        assert_eq!(report.deleted_tracked_nat, 1, "copied: {copied}");
        assert_eq!(report.tracked_nat_skipped_modified.len(), usize::from(!copied));
        let to_core = || {
            let url = picket_edge::local_config::CoreUrl::parse(&core.url()).unwrap();
            picket_edge::core_client::CoreClient::new(url, &id, &core.id.fingerprint)
        };
        cleanup::tell_core(&unifi, &layout, &ClientOverrides::default(), &report, to_core)
            .await
            .unwrap();
        let told = || {
            let told = core.with(|s| s.nat_gone.pop().expect("a report"));
            told.rules.into_keys().collect::<Vec<String>>()
        };
        assert_eq!(told(), [MARKERS[0]], "copied: {copied}");
        if copied {
            // The first run took them out of the ledger, and the edge's own record lacks their target.
            let report = cleanup::run_cleanup(&unifi, &layout.unifi_state_json(), &Default::default(), yes)
                .await
                .unwrap();
            assert!(report.tracked_nat_already_gone.is_empty());
            cleanup::tell_core(&unifi, &layout, &ClientOverrides::default(), &report, to_core)
                .await
                .unwrap();
            assert_eq!(told(), [MARKERS[0]]);
        }
    }
}

/// After `cleanup-unifi --yes` core is told which rules UniFi no longer lists, and of which site.
/// None through another address or trust, and never one still listed, of another controller
/// generation, or whose id was never known. Core not answering doesn't fail the cleanup.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cleanup_tells_core_which_nat_rules_are_gone() {
    use picket_api::unifi_nat::{NatRule, RuleState};
    use picket_edge::controller::cleanup::{self, CleanupOptions, ClientOverrides};
    use picket_edge::paths::DataLayout;
    use picket_edge::state::{StateStore, StoredConfig};

    const DELETED: &str = "00000000000000aa";
    const CHANGED: &str = "00000000000000bb";
    const ABSENT: &str = "00000000000000cc";
    let live = |id: &str, description: &str| {
        json!({"_id": id, "type": "DNAT", "description": description, "in_interface": "lan1",
            "ip_version": "IPV4", "protocol": "tcp_udp", "ip_address": "192.0.2.1", "port": "5353",
            "destination_filter": {"port": "53"}, "rule_index": 1})
    };
    let mut s = site("s1", "default", "admin");
    s.nat = Some(vec![
        live("nat_deleted", "PicketEdge:DNS:LAN1:IPv4"),
        live("nat_changed", "Somebody's rule"),
    ]);
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let core = MockCore::start().await;
    core.with(|s| s.nat_left = 2);

    // What the stopped edge left on disk.
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let layout = DataLayout::new(d.data.clone());
    service::ensure_data_dir(&layout.root).unwrap();
    let id = picket_edge::identity::load_or_create(&layout).unwrap();
    let hash = "a".repeat(64);
    std::fs::create_dir_all(layout.config_dir()).unwrap();
    std::fs::write(
        layout.config_dir().join(format!("{hash}.json")),
        json!({"unifi": {"controller": f.config()}}).to_string(),
    )
    .unwrap();
    let rule = |marker: &str, id: Option<&str>, generation: &str| {
        let r = NatRule {
            marker: marker.into(),
            key: "k1".into(),
            generation: generation.into(),
            edge: "e1".into(),
            network: "lan1".into(),
            rule_id: id.map(Into::into),
            ..Default::default()
        };
        (marker.to_owned(), r)
    };
    StateStore::load(&layout.state_json())
        .unwrap()
        .update(|s| {
            s.configs = vec![StoredConfig { hash }];
            s.applied.controller_nat_rules = BTreeMap::from([
                rule(DELETED, Some("nat_deleted"), "gen1"),
                rule(CHANGED, Some("nat_changed"), "gen1"),
                rule(ABSENT, Some("nat_absent"), "gen1"),
                rule("00000000000000dd", Some("nat_elsewhere"), "gen0"),
                rule("00000000000000ee", None, "gen1"),
            ]);
        })
        .unwrap();
    let tracked = |id: &str, marker: &str| {
        json!({"logical_key": "nat:lan1:ipv4", "kind": "nat_rule", "unifi_id": id, "site": "default",
            "marker": marker, "target": "192.0.2.1:5353"})
    };
    std::fs::write(
        layout.unifi_state_json(),
        json!({"format": 1, "owner": "edge", "controller_url": f.url(), "site": "default",
            "resources": [tracked("nat_deleted", DELETED), tracked("nat_changed", CHANGED)]})
        .to_string(),
    )
    .unwrap();
    let key_file = d.config.with_file_name("api-key");
    std::fs::write(&key_file, KEY).unwrap();
    let run = async || {
        let mut c = tokio::process::Command::new(env!("CARGO_BIN_EXE_picket-edge"));
        c.args(["cleanup-unifi", "--yes", "--config"]).arg(&d.config);
        c.arg("--data-dir").arg(&d.data).arg("--runtime-dir").arg(&d.run);
        let out = c.arg("--api-key-file").arg(&key_file).output().await.unwrap();
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        (out.status.success(), text(&out.stdout), text(&out.stderr))
    };
    let told = || {
        core.with(|s| {
            let gone = s.nat_gone.pop().expect("a report");
            assert!(
                gone.rules
                    .values()
                    .all(|r| r.state == RuleState::Removed && r.edge == "e1")
            );
            assert_eq!(gone.site, "s1");
            gone.rules.into_keys().collect::<Vec<_>>()
        })
    };

    // The changed rule fails the cleanup, and core is told all the same. The list read for core lacks that rule:
    // it isn't gone for that.
    f.with(|s| s.unlisted_after = [("nat_changed".to_owned(), 3)].into());
    let (ok, out, err) = run().await;
    assert!(!ok && err.contains("Somebody's rule"), "{out}{err}");
    assert!(out.contains("Core still lists 2 NAT rule(s)"), "{out}{err}");
    assert_eq!(told(), [DELETED, ABSENT]);
    core.with(|s| assert_eq!(s.client_fps.last(), Some(&id.fingerprint)));

    // Another trust proves nothing.
    let unifi = client(&f.config());
    let yes = CleanupOptions {
        yes: true,
        ..Default::default()
    };
    let report = cleanup::run_cleanup(&unifi, &layout.unifi_state_json(), &Default::default(), yes)
        .await
        .unwrap();
    let to_core = || {
        let key = &core.id.fingerprint;
        picket_edge::core_client::CoreClient::new(
            picket_edge::local_config::CoreUrl::parse(&core.url()).unwrap(),
            &id,
            key,
        )
    };
    let elsewhere = ClientOverrides {
        pin_sha256: f.config().pin_sha256,
        ..Default::default()
    };
    let left = cleanup::tell_core(&unifi, &layout, &elsewhere, &report, to_core).await;
    assert_eq!(left.unwrap(), Some(2));
    assert!(told().is_empty());

    // More than core takes at a time: told in parts, each rule once, and core's last word counts.
    let many: BTreeMap<_, _> = (0..=picket_api::unifi_nat::MAX_NAT_RULES)
        .map(|i| {
            rule(
                &format!("{:016x}", i + 0x1000),
                Some(&format!("nat_gone_{i}")),
                "gen1",
            )
        })
        .collect();
    let all: Vec<String> = many.keys().cloned().collect();
    StateStore::load(&layout.state_json())
        .unwrap()
        .update(|s| {
            s.unifi_nat = many;
            s.applied.controller_nat_rules.clear();
        })
        .unwrap();
    core.with(|s| {
        s.nat_gone.clear();
        (s.nat_left, s.nat_left_next) = (9, Some(8));
    });
    let left = cleanup::tell_core(&unifi, &layout, &Default::default(), &report, to_core).await;
    assert_eq!(left.unwrap(), Some(8));
    let parts: Vec<Vec<String>> = core.with(|s| {
        let parts = s.nat_gone.drain(..);
        parts.map(|g| g.rules.into_keys().collect()).collect()
    });
    let sizes: Vec<usize> = parts.iter().map(Vec::len).collect();
    assert_eq!(sizes, [picket_api::unifi_nat::MAX_NAT_RULES, 1]);
    assert_eq!(parts.concat(), all);

    // Core is gone: a warning, and the cleanup succeeds.
    f.with(|s| s.sites[0].nat = Some(vec![]));
    drop(core);
    let (ok, out, err) = run().await;
    assert!(ok, "{out}{err}");
    assert!(err.contains("couldn't tell Core"), "{out}{err}");
}
