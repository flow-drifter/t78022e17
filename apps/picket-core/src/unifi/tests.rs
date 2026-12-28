use std::sync::Arc;

use picket_api::logs::{Refusal, Selected};
use picket_api::unifi::{
    Adoption, Capabilities, ClientInfo, DeviceInfo, Group, GroupKind, Network, ObjectRole, SiteInventory,
    Source, WriteOp, effective, select,
};

use super::api::{
    BindingBody, BindingChanges, ControllerBody, WriteRequest, check_binding, check_controller, preview,
    write_op,
};
use super::*;
use crate::error::CoreError;

fn profile(id: &str) -> crate::config::model::ProfileDef {
    serde_json::from_value(serde_json::json!({"id": id, "name": id, "dns_name": id})).unwrap()
}

fn model() -> Model {
    let mut m = Model::default();
    for p in ["home", "kids", "adults", "infra"] {
        m.profiles.insert(p.into(), profile(p));
    }
    for id in ["e1", "e2", "e3"] {
        let def = EdgeDef {
            id: id.into(),
            name: id.into(),
            ..EdgeDef::default()
        };
        m.edges.insert(id.into(), def);
    }
    m.secrets.insert(
        "unifi_key".into(),
        crate::config::model::SecretMeta {
            name: "unifi_key".into(),
            has_value: true,
            ..Default::default()
        },
    );
    m
}

fn mac(n: u8) -> String {
    format!("aa:00:00:00:00:{n:02x}")
}

fn site() -> SiteInventory {
    SiteInventory {
        id: "s1".into(),
        name: "default".into(),
        networks: vec![
            Network {
                id: "lan".into(),
                name: "LAN".into(),
                purpose: "corporate".into(),
                subnets: vec!["192.168.1.1/24".into()],
                enabled: true,
                ..Network::default()
            },
            Network {
                id: "iot".into(),
                name: "IoT".into(),
                purpose: "corporate".into(),
                subnets: vec!["192.168.20.1/24".into()],
                enabled: true,
                ..Network::default()
            },
            Network {
                id: "wan1".into(),
                name: "Internet".into(),
                purpose: "wan".into(),
                ..Network::default()
            },
        ],
        clients: vec![
            ClientInfo {
                mac: mac(1),
                network_id: Some("lan".into()),
                groups: vec!["g-adults".into(), "g-kids".into(), "g-unrelated".into()],
                ..ClientInfo::default()
            },
            ClientInfo {
                mac: mac(2),
                network_id: Some("lan".into()),
                ..ClientInfo::default()
            },
            ClientInfo {
                mac: mac(3),
                network_id: Some("iot".into()),
                ..ClientInfo::default()
            },
            // An offline member, known only from the group.
            ClientInfo {
                mac: mac(9),
                groups: vec!["g-kids".into()],
                ..ClientInfo::default()
            },
        ],
        devices: vec![DeviceInfo {
            mac: "dd:00:00:00:00:01".into(),
            name: "Gateway".into(),
            kind: "udm".into(),
            adoption: Adoption::Adopted,
            is_gateway: true,
            ..DeviceInfo::default()
        }],
        groups: vec![
            Group {
                id: "g-kids".into(),
                name: "Picket:Default:kids".into(),
                members: vec![mac(1), mac(9)],
            },
            Group {
                id: "g-unrelated".into(),
                name: "Printers".into(),
                members: vec![mac(1)],
            },
            Group {
                id: "g-adults".into(),
                name: "Picket:Default:Adults".into(),
                members: vec![mac(1)],
            },
        ],
        tags: vec![Group {
            id: "t-infra".into(),
            name: "Picket:Default:infra".into(),
            members: vec!["dd:00:00:00:00:01".into()],
        }],
        ..SiteInventory::default()
    }
}

fn controller(edge: &str) -> Controller {
    Controller {
        generation: "gen1".into(),
        edge: edge.into(),
        url: "https://unifi.example".into(),
        api_key_secret: "unifi_key".into(),
        trust_store: None,
        pin_sha256: None,
        refresh_s: 300,
        max_age_s: 3600,
        updated_at: String::new(),
        multi_site_refused: false,
        proven_url: "https://unifi.example".into(),
    }
}

/// e1 and e2 each with its own controller and a read of it; e3 not connected yet.
fn inputs(bindings: Vec<Binding>) -> Inputs {
    let inv = Arc::new(site());
    let snapshot = || Snapshot {
        site: "s1".into(),
        read_id: "r1".into(),
        observed_at: Timestamp::from_second(1_800_000_000).unwrap(),
        adoption: true,
        max_age_s: 3600,
        inventory: Arc::clone(&inv),
    };
    Inputs {
        now: Timestamp::from_second(1_800_000_100).unwrap(),
        controllers: ["e1", "e2"]
            .into_iter()
            .map(|e| (e.to_owned(), controller(e)))
            .collect(),
        snapshots: [("e1".to_owned(), snapshot()), ("e2".to_owned(), snapshot())].into(),
        bindings,
        nat_targets: Default::default(),
        nat_rules: Vec::new(),
        approvals: Default::default(),
    }
}

fn bind(id: &str, edge: &str, object: &str, profile: &str, additional: bool) -> Binding {
    Binding {
        id: id.into(),
        generation: "gen1".into(),
        edge: edge.into(),
        object: object.into(),
        profile: profile.into(),
        additional,
        name_at_bind: "old name".into(),
        created_at: String::new(),
        updated_at: String::new(),
    }
}

fn standard() -> Vec<Binding> {
    vec![
        bind("b1", "e1", "lan", "home", false),
        bind("b2", "e1", "lan", "kids", true),
        bind("b5", "e2", "lan", "adults", false),
    ]
}

#[test]
fn an_assignment_holds_only_what_is_bound() {
    let m = model();
    let i = inputs(standard());
    let a = issue(&i, &m, &m.edges["e1"]).unwrap();
    let a = &a.assignment;
    // Every network but the WAN; IoT unbound, so blocked.
    let ids: Vec<&str> = a.networks.iter().map(|n| n.id.as_str()).collect();
    assert_eq!(ids, ["lan", "iot"]);
    assert_eq!(a.networks[0].profile.as_deref(), Some("home"));
    assert_eq!(a.networks[0].additional, ["kids"]);
    assert_eq!(a.networks[1].profile, None);
    // The members of the group named for `kids`, offline ones too; the unrelated group and the
    // one whose name isn't exactly a profile's are left out.
    let clients: Vec<(&str, &[String])> = a
        .clients
        .iter()
        .map(|c| (c.mac.as_str(), c.profiles.as_slice()))
        .collect();
    assert_eq!(
        clients,
        [
            (mac(1).as_str(), &["kids".to_owned()][..]),
            (mac(9).as_str(), &["kids".to_owned()][..])
        ]
    );
    assert_eq!(a.devices[0].profiles, ["infra"]);
    // e2 has its own controller and its own bindings only; its groups are read alike.
    let b = issue(&i, &m, &m.edges["e2"]).unwrap().assignment;
    assert_eq!(b.networks[0].profile.as_deref(), Some("adults"));
    assert_eq!(b.clients, a.clients);
    // No controller: nothing to issue.
    assert!(issue(&i, &m, &m.edges["e3"]).is_none());
}

/// An offline client in no group has no part in the assignment: leaving it out of the inventory, its
/// name and all, changes nothing the edge gets, on whichever network the client comes back.
#[test]
fn a_client_left_out_changes_no_assignment() {
    let m = model();
    let mut listed = inputs(standard());
    let mut left_out = inputs(standard());
    let set = |i: &mut Inputs, inv: SiteInventory| {
        i.snapshots.get_mut("e1").unwrap().inventory = Arc::new(inv);
    };
    let mut inv = site();
    inv.clients[1].name = Some("Old phone".into());
    set(&mut listed, inv.clone());
    inv.clients.retain(|c| !c.groups.is_empty());
    inv.clients_left_out = 2;
    set(&mut left_out, inv);
    let with = issue(&listed, &m, &m.edges["e1"]).unwrap();
    let without = issue(&left_out, &m, &m.edges["e1"]).unwrap();
    assert_eq!(with.lease, without.lease);
    assert_eq!(with.assignment, without.assignment);
    let gets = |network| {
        let client = Source::Local {
            network: Some(network),
            mac: &mac(2),
        };
        select(&without.assignment, client, None).map(|c| c.profile)
    };
    assert_eq!(gets("lan").as_deref(), Ok("home"));
    assert_eq!(gets("iot"), Err(Refusal::NetworkUnassigned));
}

#[test]
fn network_renames_and_unrelated_memberships_keep_the_assignment() {
    let m = model();
    let before = issue(&inputs(standard()), &m, &m.edges["e1"]).unwrap();
    let mut i = inputs(standard());
    let mut inv = site();
    inv.networks[0].name = "Home LAN".into();
    inv.clients[0].name = Some("Emma's tablet".into());
    inv.clients[1].groups.push("g-unrelated".into());
    inv.groups[1].members.push(mac(2));
    i.snapshots.get_mut("e1").unwrap().inventory = Arc::new(inv);
    let after = issue(&i, &m, &m.edges["e1"]).unwrap();
    assert_eq!(before.lease.id, after.lease.id);
    // A newer read of the same content renews the lease and keeps the id.
    i.snapshots.get_mut("e1").unwrap().observed_at = Timestamp::from_second(1_800_000_600).unwrap();
    i.now = Timestamp::from_second(1_800_000_700).unwrap();
    let renewed = issue(&i, &m, &m.edges["e1"]).unwrap();
    assert_eq!(renewed.lease.id, before.lease.id);
    assert_eq!(renewed.lease.expires_at, 1_800_000_600 + 3600);
}

#[test]
fn a_replaced_network_is_never_bound_by_its_name() {
    let m = model();
    let mut i = inputs(standard());
    let mut inv = site();
    // The network is deleted and another made under the same name.
    inv.networks[0].id = "lan-2".into();
    i.snapshots.get_mut("e1").unwrap().inventory = Arc::new(inv);
    let a = issue(&i, &m, &m.edges["e1"]).unwrap().assignment;
    assert!(a.networks.iter().all(|n| n.profile.is_none()), "{a:?}");
    let s1 = i.snapshots.get("e1");
    assert_eq!(
        binding_state(&i.bindings[0], s1, &m, &i.bindings, Some("gen1")),
        BindingState::ObjectMissing
    );
    // An additional profile without the network's own doesn't apply.
    let i = inputs(standard());
    let s1 = i.snapshots.get("e1");
    let lone = vec![bind("b2", "e1", "lan", "kids", true)];
    assert_eq!(
        binding_state(&lone[0], s1, &m, &lone, Some("gen1")),
        BindingState::NeedsNetworkProfile
    );
    assert_eq!(
        binding_state(&lone[0], None, &m, &lone, Some("gen1")),
        BindingState::NoSnapshot
    );
}

fn group(id: &str, name: &str, members: &[u8]) -> Group {
    Group {
        id: id.into(),
        name: name.into(),
        members: members.iter().map(|n| mac(*n)).collect(),
    }
}

/// A site with every object of every profile of [`model`].
fn complete_site() -> SiteInventory {
    let mut inv = site();
    for list in [&mut inv.groups, &mut inv.tags] {
        list.clear();
        for p in model().profiles.keys() {
            for r in ObjectRole::ALL {
                list.push(group(&format!("{r:?}-{p}"), &r.object_name(p), &[]));
            }
        }
        list.push(group(
            "Profile-none",
            &ObjectRole::Profile.object_name(picket_api::unifi::NONE_PROFILE),
            &[],
        ));
    }
    inv
}

#[test]
fn the_plan_makes_one_object_per_profile_role_and_kind() {
    let m = model();
    let caps = Capabilities {
        groups: true,
        tags: true,
        ..Capabilities::default()
    };
    let mut inv = complete_site();
    assert_eq!(objects::plan(&inv, &caps, &m, &[]), []);
    // Missing: created, of the kind it is missing from.
    inv.tags.retain(|t| t.name != "Picket:Allow:kids");
    let create = WriteOp::CreateGroup {
        kind: GroupKind::DeviceTag,
        name: "Picket:Allow:kids".into(),
    };
    assert_eq!(objects::plan(&inv, &caps, &m, &[]), [create]);
    // A controller without device tags isn't asked for any.
    let no_tags = Capabilities {
        tags: false,
        ..caps.clone()
    };
    assert_eq!(objects::plan(&inv, &no_tags, &m, &[]), []);
    // Three of one name: one pair at a time, into the lowest id, whatever their order. The wrong
    // case is another name.
    let mut inv = complete_site();
    inv.groups.retain(|g| g.name != "Picket:Default:kids");
    for (id, name) in [
        ("c", "Picket:Default:kids"),
        ("a", "Picket:Default:kids"),
        ("b", "Picket:Default:kids"),
        ("d", "Picket:Default:Kids"),
    ] {
        inv.groups.push(group(id, name, &[1]));
    }
    let merge = WriteOp::MergeGroups {
        kind: GroupKind::ClientGroup,
        name: "Picket:Default:kids".into(),
        keep: "a".into(),
        from: "b".into(),
    };
    assert_eq!(objects::plan(&inv, &caps, &m, &[]), [merge]);
}

#[test]
fn only_a_deleted_profiles_own_objects_are_deleted() {
    let m = model();
    let caps = Capabilities {
        groups: true,
        tags: true,
        ..Capabilities::default()
    };
    let mut inv = complete_site();
    inv.groups.push(group("old", "Picket:Default:teens", &[1]));
    inv.groups.push(group("typed", "Picket:Default:teens", &[2]));
    let deletion = |id: &str, name: &str| objects::Deletion {
        edge: "e1".into(),
        generation: "gen1".into(),
        kind: GroupKind::ClientGroup,
        id: id.into(),
        name: name.into(),
        at: "2026-01-01T00:00:00Z".into(),
    };
    // Without a record of the profile, the name alone deletes nothing.
    assert_eq!(objects::plan(&inv, &caps, &m, &[]), []);
    let delete = WriteOp::DeleteGroup {
        kind: GroupKind::ClientGroup,
        id: "old".into(),
        name: "Picket:Default:teens".into(),
    };
    let teens = [deletion("old", "Picket:Default:teens")];
    assert_eq!(objects::plan(&inv, &caps, &m, &teens), [delete]);
    // Renamed since, or of a profile made again: it stays.
    let renamed = [deletion("old", "Picket:Default:tweens")];
    assert_eq!(objects::plan(&inv, &caps, &m, &renamed), []);
    let again = [deletion("Profile-kids", "Picket:Default:kids")];
    assert_eq!(objects::plan(&inv, &caps, &m, &again), []);
}

#[test]
fn a_change_of_profiles_is_checked_against_the_site() {
    let m = model();
    let caps = Capabilities {
        groups: true,
        tags: true,
        ..Capabilities::default()
    };
    let mut inv = complete_site();
    let set = |mac: String, profile: Option<&str>, allowed: &[&str]| {
        write_op(
            &WriteRequest::SetProfiles {
                mac,
                profile: profile.map(Into::into),
                allowed: allowed.iter().map(|p| (*p).into()).collect(),
            },
            &m,
            &inv,
            &caps,
        )
    };
    let op = |kind, mac: String, profile: Option<&str>, allowed: &[&str]| WriteOp::SetProfiles {
        kind,
        mac,
        profile: profile.map(Into::into),
        allowed: allowed.iter().map(|p| (*p).into()).collect(),
    };
    // Its own profile isn't allowed besides. The kind is the one DNS goes by.
    assert_eq!(
        set(mac(1), Some("home"), &["infra", "adults", "home"]).unwrap(),
        op(GroupKind::ClientGroup, mac(1), Some("home"), &["adults", "infra"])
    );
    let gateway = "dd:00:00:00:00:01".to_owned();
    assert_eq!(
        set(gateway.clone(), Some("infra"), &[]).unwrap(),
        op(GroupKind::DeviceTag, gateway, Some("infra"), &[])
    );
    for bad in [
        set(mac(1), Some("nope"), &[]),
        set(mac(1), None, &["nope"]),
        set(mac(77), Some("kids"), &[]),
    ] {
        assert!(matches!(bad, Err(CoreError::Invalid(_))), "{bad:?}");
    }
    // Not made yet: refused, never half done.
    inv.groups.retain(|g| g.name != "Picket:Allow:infra");
    let early = write_op(
        &WriteRequest::SetProfiles {
            mac: mac(1),
            profile: Some("home".into()),
            allowed: vec!["infra".into()],
        },
        &m,
        &inv,
        &caps,
    );
    assert!(
        matches!(early, Err(CoreError::ConflictCode("not_ready", _))),
        "{early:?}"
    );
}

#[test]
fn selection_from_a_built_assignment() {
    let m = model();
    let a = issue(&inputs(standard()), &m, &m.edges["e1"]).unwrap().assignment;
    let local = |network: &'static str, mac: &str| {
        select(
            &a,
            Source::Local {
                network: Some(network),
                mac,
            },
            None,
        )
    };
    assert_eq!(local("lan", &mac(2)).unwrap().profile, "home");
    assert_eq!(local("lan", &mac(1)).unwrap().selected, Selected::GroupProfile);
    assert_eq!(local("iot", &mac(3)), Err(Refusal::NetworkUnassigned));
    assert_eq!(local("iot", "dd:00:00:00:00:01").unwrap().profile, "infra");
    let e = effective(
        &a,
        Source::Local {
            network: Some("lan"),
            mac: &mac(2),
        },
    );
    assert_eq!(e.named.unwrap(), ["home", "kids"]);
}

#[test]
fn without_adoption_reports_devices_are_refused() {
    let m = model();
    let mut i = inputs(standard());
    i.snapshots.get_mut("e1").unwrap().adoption = false;
    let a = issue(&i, &m, &m.edges["e1"]).unwrap().assignment;
    assert!(!a.adoption_known);
    assert_eq!(a.devices[0].adoption, Adoption::Unknown);
    assert_eq!(
        select(
            &a,
            Source::Local {
                network: Some("lan"),
                mac: "dd:00:00:00:00:01"
            },
            None
        ),
        Err(Refusal::AdoptionUnknown)
    );
}

#[test]
fn nothing_is_issued_without_a_controller_or_snapshot() {
    let m = model();
    let mut i = inputs(standard());
    i.controllers.remove("e1");
    assert!(issue(&i, &m, &m.edges["e1"]).is_none());
    assert!(
        issue(&i, &m, &m.edges["e2"]).is_some(),
        "another edge's controller is its own"
    );
    let mut i = inputs(standard());
    i.snapshots.clear();
    assert!(issue(&i, &m, &m.edges["e1"]).is_none());
}

#[test]
fn each_integrated_edge_gets_its_own_controller() {
    let m = model();
    let mut i = inputs(vec![]);
    i.controllers.get_mut("e2").unwrap().url = "https://other.example".into();
    let (_, c1) = edge_inputs(&i, &m, &m.edges["e1"]);
    let (_, c2) = edge_inputs(&i, &m, &m.edges["e2"]);
    let (_, c3) = edge_inputs(&i, &m, &m.edges["e3"]);
    let c1 = c1.unwrap();
    assert_eq!(c1.url, "https://unifi.example");
    assert_eq!(c2.unwrap().url, "https://other.example");
    assert!(c3.is_none(), "an edge without a controller gets none");
    assert_eq!(c1.api_key, "${secret:unifi_key}");
    assert_eq!(controller_secret(&c1).as_deref(), Some("unifi_key"));
}

fn binding_body(edge: &str, object: &str, profile: &str, additional: bool) -> BindingBody {
    BindingBody {
        generation: "gen1".into(),
        id: None,
        edge: edge.into(),
        object: object.into(),
        profile: profile.into(),
        additional,
    }
}

#[test]
fn bindings_are_checked() {
    let m = model();
    let i = inputs(standard());
    let code = |r: CoreResult<Binding>| match r {
        Err(CoreError::ConflictCode(c, _)) => c.to_string(),
        Err(CoreError::Invalid(_)) => "invalid".into(),
        Err(e) => e.to_string(),
        Ok(_) => "ok".into(),
    };
    let check = |b: BindingBody| code(check_binding(&b, "x".into(), &m, &i, &i.bindings, "now"));
    assert_eq!(check(binding_body("e1", "iot", "kids", false)), "ok");
    assert_eq!(
        check(binding_body("e1", "iot", "kids", true)),
        "needs_network_profile"
    );
    assert_eq!(
        check(binding_body("e1", "lan", "adults", false)),
        "binding_exists"
    );
    assert_eq!(check(binding_body("e1", "lan", "kids", true)), "binding_exists");
    assert_eq!(check(binding_body("e1", "lan", "adults", true)), "ok");
    assert_eq!(
        check(binding_body("e1", "g-kids", "kids", false)),
        "object_missing",
        "a group isn't bound"
    );
    assert_eq!(check(binding_body("e1", "iot", "nope", false)), "invalid");
    assert_eq!(check(binding_body("e3", "lan", "kids", false)), "no_controller");
    let mut none = inputs(standard());
    none.controllers.clear();
    assert_eq!(
        code(check_binding(
            &binding_body("e1", "iot", "kids", false),
            "x".into(),
            &m,
            &none,
            &none.bindings,
            "now"
        )),
        "no_controller"
    );
    let ok = check_binding(
        &binding_body("e1", "iot", "adults", false),
        "x".into(),
        &m,
        &i,
        &i.bindings,
        "now",
    )
    .unwrap();
    assert_eq!(ok.name_at_bind, "IoT");
}

#[test]
fn a_preview_lists_what_would_change_on_the_edges_touched() {
    let m = model();
    let i = inputs(standard());
    let p = preview(
        &BindingChanges {
            upsert: vec![BindingBody {
                id: Some("b1".into()),
                ..binding_body("e1", "lan", "adults", false)
            }],
            delete: vec![],
        },
        &m,
        &i,
        "now",
    )
    .unwrap();
    assert_eq!(p.edges.len(), 1, "only e1 is touched");
    let e = &p.edges[0];
    assert_ne!(e.before, e.after);
    let changed: Vec<(&str, &str)> = e
        .changes
        .iter()
        .map(|c| (c.kind.as_str(), c.id.as_str()))
        .collect();
    // The network and its ungrouped client; the grouped client and the gateway keep theirs.
    assert_eq!(changed, [("network", "lan"), ("client", mac(2).as_str())]);
    assert_eq!(e.changes[0].after.ordinary.profile.as_deref(), Some("adults"));
    // Nothing stored: the inputs are as they were.
    assert_eq!(i.bindings, standard());
    // Deleting the network's own profile first is refused like the API refuses it.
    let mut changes = BindingChanges {
        upsert: vec![],
        delete: vec!["b1".into()],
    };
    assert!(matches!(
        preview(&changes, &m, &i, "now"),
        Err(CoreError::ConflictCode("has_additional", _))
    ));
    changes.delete.push("b2".into());
    assert!(preview(&changes, &m, &i, "now").is_ok());
    let bad = preview(
        &BindingChanges {
            upsert: vec![],
            delete: vec!["nope".into()],
        },
        &m,
        &i,
        "now",
    );
    assert!(matches!(bad, Err(CoreError::Invalid(_))));
}

#[test]
fn controller_bodies_are_checked() {
    let m = model();
    let ok = ControllerBody {
        url: "https://192.168.1.1".into(),
        api_key_secret: "unifi_key".into(),
        trust_store: None,
        pin_sha256: None,
        refresh_s: None,
        max_age_s: None,
    };
    let c = check_controller("e1", &ok, &m, "now").unwrap();
    assert_eq!((c.refresh_s, c.max_age_s), (300, 86_400));
    for (url, kept) in [
        ("https://192.0.2.1/", "https://192.0.2.1"),
        ("HTTPS://192.0.2.1.:8443", "https://192.0.2.1:8443"),
        ("https://[2001:DB8::1]:443", "https://[2001:db8::1]"),
        ("https://Console.example", "https://console.example"),
    ] {
        let b = ControllerBody {
            url: url.into(),
            ..ok.clone()
        };
        assert_eq!(check_controller("e1", &b, &m, "now").unwrap().url, kept);
    }
    for bad in [
        ControllerBody {
            url: "http://192.168.1.1".into(),
            ..ok.clone()
        },
        ControllerBody {
            url: "https://user:pw@192.168.1.1".into(),
            ..ok.clone()
        },
        ControllerBody {
            url: "https://192.168.1.1/proxy/network".into(),
            ..ok.clone()
        },
        ControllerBody {
            api_key_secret: "nope".into(),
            ..ok.clone()
        },
        ControllerBody {
            trust_store: Some("nope".into()),
            ..ok.clone()
        },
        ControllerBody {
            pin_sha256: Some("AB".repeat(32)),
            ..ok.clone()
        },
        ControllerBody {
            pin_sha256: Some("ab".repeat(32)),
            trust_store: Some("lan".into()),
            ..ok.clone()
        },
        ControllerBody {
            refresh_s: Some(10),
            ..ok.clone()
        },
        ControllerBody {
            max_age_s: Some(60),
            ..ok.clone()
        },
        ControllerBody {
            refresh_s: Some(3600),
            max_age_s: Some(3600),
            ..ok.clone()
        },
    ] {
        assert!(check_controller("e1", &bad, &m, "now").is_err(), "{bad:?}");
    }
    assert!(
        check_controller("nope", &ok, &m, "now").is_err(),
        "an unknown edge"
    );
}

/// A client is renamed as a client and a UniFi device as a device.
#[test]
fn renames_name_what_the_site_lists_of_their_kind() {
    let (m, inv, caps) = (model(), site(), Capabilities::default());
    let gateway = inv.devices[0].mac.clone();
    let client = |mac: &str, name: &str| WriteRequest::RenameClient {
        mac: mac.into(),
        name: name.into(),
    };
    let device = |mac: &str, name: &str| WriteRequest::RenameDevice {
        mac: mac.into(),
        name: name.into(),
    };
    for name in ["Attic", ""] {
        assert_eq!(
            write_op(&device(&gateway, name), &m, &inv, &caps).unwrap(),
            WriteOp::RenameDevice {
                mac: gateway.clone(),
                name: name.into()
            }
        );
    }
    for bad in [
        device(&mac(1), "Attic"),
        client(&gateway, "Attic"),
        device(&gateway, "a\nb"),
        device(&gateway, &"x".repeat(129)),
    ] {
        let e = write_op(&bad, &m, &inv, &caps);
        assert!(matches!(e, Err(CoreError::Invalid(_))), "{bad:?}: {e:?}");
    }
}

/// A write asked for while core's clock ran ahead isn't the latest one: the next is asked for as if there
/// had been none. Writes are made in the order they were asked for, whatever their dates, and it waits no
/// longer than another.
#[test]
fn a_write_dated_ahead_is_an_earlier_one() {
    let mut c = rusqlite::Connection::open_in_memory().unwrap();
    crate::db::schema::create(&mut c, &crate::db::schema::CORE).unwrap();
    c.execute_batch(
        "INSERT INTO unifi_controllers(edge_id, generation, url, api_key_secret, refresh_s, max_age_s, updated_at, proven_url)
         VALUES ('e1', 'g1', 'https://192.0.2.1', 'u1', 60, 600, '2026-06-01T00:00:00Z', 'https://192.0.2.1')",
    )
    .unwrap();
    let now: jiff::Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
    let after = |minutes| now + jiff::SignedDuration::from_mins(minutes);
    let ask = |id: &str, at| {
        let w = picket_api::unifi::ControllerWrite {
            id: id.into(),
            generation: "g1".into(),
            site: "default".into(),
            op: WriteOp::RenameClient {
                mac: mac(2),
                name: id.into(),
            },
        };
        super::store::insert_write(&c, &w, "e1", &crate::util::ts(&at)).unwrap();
    };
    ask("before", now);
    ask("ahead", after(30 * 1440));
    ask("since", after(1));
    let recent = super::store::recent_writes(&c, "e1", "g1", after(2)).unwrap();
    assert_eq!(
        recent.iter().map(|w| w.id.as_str()).collect::<Vec<_>>(),
        ["since", "before"]
    );
    let listed = |c: &rusqlite::Connection, at| {
        let writes = super::store::listed_writes(c, "e1", at).unwrap();
        writes.into_iter().map(|w| w.id).collect::<Vec<_>>()
    };
    assert_eq!(listed(&c, after(2)), ["before", "ahead", "since"]);
    let tx = c.transaction().unwrap();
    let expire = |at| super::store::expire_writes_dated_ahead(&tx, at, now).unwrap();
    assert_eq!(expire(after(14)), 0, "it can still be made");
    assert_eq!(expire(after(15)), 1);
    tx.commit().unwrap();
    assert_eq!(listed(&c, after(15)), ["since"]);
}

#[test]
fn reads_show_writes() {
    let mut inv = site();
    let rename = WriteOp::RenameClient {
        mac: mac(2),
        name: "Printer".into(),
    };
    assert!(!rename.confirmed_by(&inv));
    inv.clients[1].name = Some("Printer".into());
    assert!(rename.confirmed_by(&inv));
    let name_device = |name: &str| WriteOp::RenameDevice {
        mac: inv.devices[0].mac.clone(),
        name: name.into(),
    };
    let (known, other, cleared) = (
        name_device(&inv.devices[0].name),
        name_device("Attic"),
        name_device(""),
    );
    assert!(known.confirmed_by(&inv) && !other.confirmed_by(&inv));
    assert!(cleared.confirmed_by(&inv), "listed with its model's name");
    // In the profile's group and in no other of Picket's; someone else's group is no matter.
    let join = WriteOp::SetProfiles {
        kind: GroupKind::ClientGroup,
        mac: mac(2),
        profile: Some("kids".into()),
        allowed: vec![],
    };
    inv.groups = vec![
        group("g1", "Picket:Default:kids", &[]),
        group("g2", "Picket:Allow:home", &[2]),
        group("g3", "Printers", &[2]),
    ];
    assert!(!join.confirmed_by(&inv));
    inv.groups[0].members.push(mac(2));
    assert!(!join.confirmed_by(&inv), "still in another of Picket's");
    inv.groups[1].members.clear();
    assert!(join.confirmed_by(&inv));
    let create = WriteOp::CreateGroup {
        kind: picket_api::unifi::GroupKind::DeviceTag,
        name: "Picket:Default:kids".into(),
    };
    assert!(!create.confirmed_by(&inv));
    inv.tags.push(Group {
        id: "t-new".into(),
        name: "Picket:Default:kids".into(),
        members: vec![],
    });
    assert!(create.confirmed_by(&inv));
    let (kind, name) = (picket_api::unifi::GroupKind::DeviceTag, "Picket:Default:kids");
    let merge = WriteOp::MergeGroups {
        kind,
        name: name.into(),
        keep: "t-old".into(),
        from: "t-new".into(),
    };
    let delete = WriteOp::DeleteGroup {
        kind,
        id: "t-new".into(),
        name: name.into(),
    };
    assert!(!merge.confirmed_by(&inv) && !delete.confirmed_by(&inv));
    inv.tags.retain(|t| t.id != "t-new");
    assert!(merge.confirmed_by(&inv) && delete.confirmed_by(&inv));
}

#[test]
fn bindings_of_another_controller_generation_grant_nothing() {
    let m = model();
    let mut i = inputs(standard());
    // The same site and object ids on a console put in place of the old one.
    i.controllers.get_mut("e1").unwrap().generation = "gen2".into();
    let a = issue(&i, &m, &m.edges["e1"]).unwrap().assignment;
    assert!(a.networks.iter().all(|n| n.profile.is_none()), "{a:?}");
    // Groups and tags map by name, on whatever console holds them.
    assert_eq!(a.devices[0].profiles, ["infra"]);
    assert_eq!(
        binding_state(
            &i.bindings[0],
            i.snapshots.get("e1"),
            &m,
            &i.bindings,
            Some("gen2")
        ),
        BindingState::ControllerChanged
    );
    assert_eq!(
        binding_state(&i.bindings[0], i.snapshots.get("e1"), &m, &i.bindings, None),
        BindingState::ControllerChanged,
        "nor with no controller"
    );
    // A binding confirmed under the new generation applies; its additional profiles still need
    // the network's own profile of that generation.
    i.bindings[1].generation = "gen2".into();
    let a = issue(&i, &m, &m.edges["e1"]).unwrap().assignment;
    assert!(a.networks[0].additional.is_empty(), "{a:?}");
    i.bindings[0].generation = "gen2".into();
    let a = issue(&i, &m, &m.edges["e1"]).unwrap().assignment;
    assert_eq!(a.networks[0].profile.as_deref(), Some("home"));
    assert_eq!(a.networks[0].additional, ["kids"]);
}

#[test]
fn a_lease_is_never_renewed_by_a_longer_age_or_a_clock_set_back() {
    let m = model();
    let mut i = inputs(standard());
    let first = issue(&i, &m, &m.edges["e1"]).unwrap();
    assert_eq!(first.lease.expires_at, 1_800_000_000 + 3600);
    // A longer maximum age applies to later reads, never to the snapshot in force.
    i.controllers.get_mut("e1").unwrap().max_age_s = 86_400;
    assert_eq!(
        issue(&i, &m, &m.edges["e1"]).unwrap().lease.expires_at,
        1_800_000_000 + 3600
    );
    // A shorter one applies at once.
    i.controllers.get_mut("e1").unwrap().max_age_s = 900;
    assert_eq!(
        issue(&i, &m, &m.edges["e1"]).unwrap().lease.expires_at,
        1_800_000_000 + 900
    );
    // Core's clock set back behind the snapshot: its age can't be told, so nothing is issued.
    i.now = Timestamp::from_second(1_800_000_000 - 3600).unwrap();
    assert!(issue(&i, &m, &m.edges["e1"]).is_none());
    // The lease keeps the read's full time for activation.
    assert_eq!(first.observed_at, Timestamp::from_second(1_800_000_000).unwrap());
}

#[test]
fn disabled_networks_are_neither_offered_nor_assigned() {
    let m = model();
    let mut i = inputs(standard());
    let mut inv = site();
    inv.networks[1].enabled = false;
    i.snapshots.get_mut("e1").unwrap().inventory = Arc::new(inv);
    let a = issue(&i, &m, &m.edges["e1"]).unwrap().assignment;
    let ids: Vec<&str> = a.networks.iter().map(|n| n.id.as_str()).collect();
    assert_eq!(ids, ["lan"]);
    for object in ["iot", "wan1"] {
        let r = check_binding(
            &binding_body("e1", object, "kids", false),
            "x".into(),
            &m,
            &i,
            &i.bindings,
            "now",
        );
        assert!(
            matches!(r, Err(CoreError::ConflictCode("network_disabled", _))),
            "{object}: {r:?}"
        );
    }
    let mut b = bind("b9", "e1", "iot", "kids", false);
    b.generation = "gen1".into();
    assert_eq!(
        binding_state(&b, i.snapshots.get("e1"), &m, &i.bindings, Some("gen1")),
        BindingState::ObjectDisabled
    );
}

/// A new controller reusing the site and object ids, with every binding confirmed under it,
/// still issues another assignment id: a record's assignment never names the old controller's
/// revision, and core keeps an assignment only under the generation in force.
#[test]
fn a_new_generation_issues_another_assignment_id() {
    let m = model();
    let mut i = inputs(standard());
    let old = issue(&i, &m, &m.edges["e1"]).unwrap();
    i.controllers.get_mut("e1").unwrap().generation = "gen2".into();
    for b in &mut i.bindings {
        b.generation = "gen2".into();
    }
    let new = issue(&i, &m, &m.edges["e1"]).unwrap();
    assert_eq!(
        (old.assignment.networks.clone(), old.assignment.clients.clone()),
        (new.assignment.networks.clone(), new.assignment.clients.clone()),
        "the same policy"
    );
    assert_ne!(old.lease.id, new.lease.id, "another revision");

    let mut c = rusqlite::Connection::open_in_memory().unwrap();
    crate::db::schema::create(&mut c, &crate::db::schema::CORE).unwrap();
    let mut ctl = i.controllers["e1"].clone();
    let tx = c.transaction().unwrap();
    ctl = store::put_controller(&tx, &ctl).unwrap();
    tx.commit().unwrap();
    let mut stale = new.clone();
    stale.assignment.generation = "gen-old".into();
    assert!(matches!(
        store::keep_issued(&mut c, "e1", &stale, "2026-12-01T00:00:00Z"),
        Err(crate::error::CoreError::Conflict(_))
    ));
    let mut current = new.clone();
    current.assignment.generation.clone_from(&ctl.generation);
    store::keep_issued(&mut c, "e1", &current, "2026-12-01T00:00:00Z").unwrap();
    let kept: String = c
        .query_row("SELECT generation FROM unifi_assignments", [], |r| r.get(0))
        .unwrap();
    assert_eq!(kept, ctl.generation);
    // It is the current one until none is issued, or the controller starts anew. Its body stays.
    let current_id = |c: &rusqlite::Connection| store::edge_states(c).unwrap()["e1"].assignment_id.clone();
    assert_eq!(current_id(&c), Some(current.lease.id.clone()));
    store::keep_none(&c, "e1").unwrap();
    assert_eq!(current_id(&c), None);
    store::keep_issued(&mut c, "e1", &current, "2026-12-01T00:00:00Z").unwrap();
    let tx = c.transaction().unwrap();
    store::console_changed(&tx, i.now, "e1").unwrap();
    tx.commit().unwrap();
    assert_eq!(current_id(&c), None);
    assert!(
        store::assignment_body(&c, "e1", &current.lease.id)
            .unwrap()
            .is_some()
    );
}

/// An edge's assignment conflicts ask that edge for one read of its own controller at a time;
/// another edge's controller is asked apart; the request lapses.
#[test]
fn conflict_refreshes_are_coalesced() {
    let mut c = rusqlite::Connection::open_in_memory().unwrap();
    crate::db::schema::create(&mut c, &crate::db::schema::CORE).unwrap();
    let t0 = Timestamp::from_second(1_800_000_000).unwrap();
    let after = |s: i64| t0 + jiff::SignedDuration::from_secs(s);
    assert!(
        !store::request_conflict_refresh(&c, "e1", t0, CONFLICT_RETRY_S).unwrap(),
        "no controller"
    );
    let tx = c.transaction().unwrap();
    store::put_controller(&tx, &controller("e1")).unwrap();
    store::put_controller(&tx, &controller("e2")).unwrap();
    tx.commit().unwrap();
    assert!(store::request_conflict_refresh(&c, "e1", t0, CONFLICT_RETRY_S).unwrap());
    let first = store::refresh_request(&c, "e1", t0).unwrap().expect("asked");
    assert_eq!(
        store::refresh_request(&c, "e2", t0).unwrap(),
        None,
        "only the edge that reported the conflict"
    );
    // Another conflict on the edge moments later shares it.
    assert!(!store::request_conflict_refresh(&c, "e1", after(3), CONFLICT_RETRY_S).unwrap());
    assert_eq!(
        store::refresh_request(&c, "e1", after(3)).unwrap().as_ref(),
        Some(&first)
    );
    // Another edge's conflict asks its own controller.
    assert!(store::request_conflict_refresh(&c, "e2", after(3), CONFLICT_RETRY_S).unwrap());
    assert!(store::refresh_request(&c, "e2", after(3)).unwrap().is_some());
    // A standing conflict asks again only after the longer period.
    assert!(!store::request_conflict_refresh(&c, "e1", after(30), CONFLICT_REFRESH_S).unwrap());
    assert!(store::request_conflict_refresh(&c, "e1", after(61), CONFLICT_REFRESH_S).unwrap());
    let second = store::refresh_request(&c, "e1", after(61)).unwrap().unwrap();
    assert_ne!(second, first);
    // A clock set back never holds a request off.
    assert!(store::request_conflict_refresh(&c, "e1", t0, CONFLICT_REFRESH_S).unwrap());
    // It lapses.
    assert_eq!(
        store::refresh_request(&c, "e1", after(CONFLICT_REFRESH_KEEP_S + 1)).unwrap(),
        None
    );
}

#[test]
fn ap_guard_targets_selects_only_tested_models_and_orders_by_mac() {
    let mut i = inputs(standard());
    let mut inv = site();
    inv.devices = vec![
        picket_api::unifi::DeviceInfo {
            id: Some("gw-1".into()),
            mac: "02:00:00:00:00:01".into(),
            name: "Gateway".into(),
            model: "UDMA6A8".into(),
            kind: "udm".into(),
            architecture: Some("aarch64".into()),
            adoption: picket_api::unifi::Adoption::Adopted,
            connected: true,
            is_gateway: true,
            ips: vec!["192.0.2.1".parse().unwrap()],
            ..Default::default()
        },
        picket_api::unifi::DeviceInfo {
            id: Some("ux-b".into()),
            mac: "02:00:00:00:00:54".into(),
            name: "Studio UX".into(),
            model: "UX".into(),
            kind: "udm".into(),
            architecture: Some("aarch64".into()),
            adoption: picket_api::unifi::Adoption::Adopted,
            connected: true,
            is_gateway: false,
            ips: vec!["192.0.2.54".parse().unwrap()],
            ..Default::default()
        },
        picket_api::unifi::DeviceInfo {
            id: Some("ux-a".into()),
            mac: "02:00:00:00:00:53".into(),
            name: "Office UX".into(),
            model: "UX".into(),
            kind: "udm".into(),
            architecture: Some("aarch64".into()),
            adoption: picket_api::unifi::Adoption::Adopted,
            connected: true,
            is_gateway: false,
            ips: vec!["2001:db8::53".parse().unwrap(), "192.0.2.53".parse().unwrap()],
            ..Default::default()
        },
        // Untested AP model must be excluded.
        picket_api::unifi::DeviceInfo {
            id: Some("u6-1".into()),
            mac: "02:00:00:00:00:60".into(),
            name: "Hallway U6".into(),
            model: "U6-Pro".into(),
            kind: "uap".into(),
            architecture: Some("aarch64".into()),
            adoption: picket_api::unifi::Adoption::Adopted,
            connected: true,
            is_gateway: false,
            ips: vec!["192.0.2.60".parse().unwrap()],
            ..Default::default()
        },
        // Disconnected UX must be excluded.
        picket_api::unifi::DeviceInfo {
            id: Some("ux-off".into()),
            mac: "02:00:00:00:00:55".into(),
            name: "Offline UX".into(),
            model: "UX".into(),
            kind: "udm".into(),
            architecture: Some("aarch64".into()),
            adoption: picket_api::unifi::Adoption::Adopted,
            connected: false,
            is_gateway: false,
            ips: vec!["192.0.2.55".parse().unwrap()],
            ..Default::default()
        },
    ];
    i.snapshots.get_mut("e1").unwrap().inventory = Arc::new(inv);

    let targets = ap_guard_targets(&i, "e1").expect("fresh authorized snapshot");
    assert_eq!(targets.len(), 3);
    assert_eq!(targets[0].mac, "02:00:00:00:00:53");
    assert_eq!(targets[0].ip, std::net::Ipv4Addr::new(192, 0, 2, 53));
    assert!(targets[0].connected);
    assert_eq!(targets[1].mac, "02:00:00:00:00:54");
    assert_eq!(targets[1].ip, std::net::Ipv4Addr::new(192, 0, 2, 54));
    assert!(targets[1].connected);
    // Disconnected adopted UX remains listed with connected = false so pins/tokens survive reboots.
    assert_eq!(targets[2].mac, "02:00:00:00:00:55");
    assert!(!targets[2].connected);
    assert!(ap_guard_targets(&i, "other-edge").is_none());

    // Multi-site refusal withdraws AP guard target authority (None, not empty list).
    let mut refused = i.clone();
    refused.controllers.get_mut("e1").unwrap().multi_site_refused = true;
    assert!(ap_guard_targets(&refused, "e1").is_none());

    // Unknown adoption state withdraws AP guard target authority.
    let mut no_adoption = i.clone();
    no_adoption.snapshots.get_mut("e1").unwrap().adoption = false;
    assert!(ap_guard_targets(&no_adoption, "e1").is_none());

    // Expired snapshot withdraws AP guard target authority.
    let mut expired = i.clone();
    expired.now =
        Timestamp::from_second(expired.snapshots["e1"].expires_at(&expired.controllers["e1"])).unwrap();
    assert!(ap_guard_targets(&expired, "e1").is_none());
}

#[test]
fn known_devices_mac_for_scopes_by_edge_and_rejects_ambiguous_unscoped_id() {
    let mut ids = BTreeMap::new();
    ids.insert(("aa:bb:cc:dd:ee:01".into(), "e1".into()), "dev-1".into());
    ids.insert(("aa:bb:cc:dd:ee:02".into(), "e2".into()), "dev-1".into());
    ids.insert(("aa:bb:cc:dd:ee:03".into(), "e1".into()), "dev-2".into());
    let known = KnownDevices {
        reads: BTreeMap::new(),
        ids,
        equipment: Default::default(),
        partly_listed: Default::default(),
        list: vec![
            KnownDevice {
                id: "dev-1".into(),
                edge: "e1".into(),
                mac: "aa:bb:cc:dd:ee:01".into(),
                name: Some("Phone A".into()),
                unifi_device: false,
            },
            KnownDevice {
                id: "dev-1".into(),
                edge: "e2".into(),
                mac: "aa:bb:cc:dd:ee:02".into(),
                name: Some("Phone B".into()),
                unifi_device: false,
            },
            KnownDevice {
                id: "dev-2".into(),
                edge: "e1".into(),
                mac: "aa:bb:cc:dd:ee:03".into(),
                name: Some("Laptop".into()),
                unifi_device: false,
            },
        ],
    };
    assert_eq!(known.mac_for(Some("e1"), "dev-1"), Ok(Some("aa:bb:cc:dd:ee:01")));
    assert_eq!(known.mac_for(Some("e2"), "dev-1"), Ok(Some("aa:bb:cc:dd:ee:02")));
    // Roaming device listed only on e1 resolves unambiguously even when filtering e2's records.
    assert_eq!(known.mac_for(Some("e2"), "dev-2"), Ok(Some("aa:bb:cc:dd:ee:03")));
    assert_eq!(known.mac_for(None, "dev-2"), Ok(Some("aa:bb:cc:dd:ee:03")));
    assert_eq!(known.mac_for(None, "dev-1"), Err(AmbiguousDevice));
    assert_eq!(known.mac_for(Some("e3"), "dev-1"), Err(AmbiguousDevice));

    // e2 may have a client of its own with that ID which its inventory leaves out.
    let known = KnownDevices {
        partly_listed: ["e1".to_owned(), "e2".to_owned()].into(),
        ..known
    };
    assert_eq!(known.mac_for(Some("e2"), "dev-2"), Ok(None));
    assert_eq!(known.mac_for(Some("e1"), "dev-2"), Ok(Some("aa:bb:cc:dd:ee:03")));
    assert_eq!(
        known.id(Some("e1"), Some("aa:bb:cc:dd:ee:03")),
        Some("dev-2".into())
    );
    assert_eq!(known.id(Some("e2"), Some("aa:bb:cc:dd:ee:03")), None);
    assert_eq!(
        known.id(Some("all"), Some("aa:bb:cc:dd:ee:03")),
        Some("dev-2".into())
    );
    assert_eq!(
        known.id(Some(""), Some("aa:bb:cc:dd:ee:03")),
        Some("dev-2".into())
    );
}

/// #1552: `unifi_snapshot_stale` is raised three refresh periods after the last complete read,
/// whatever kept the next one away. A gateway reboot leaves the controller unread for up to a
/// refresh period before it, then the reboot and the Network application's start: in the field,
/// the shortest refresh (60 s, a 180 s window) raised it on some reboots, 120 s (360 s) didn't,
/// and the default 300 s gives 900 s (docs/unifi-controller.md). The window isn't widened.
#[test]
fn the_stale_window_is_three_refresh_periods_short_or_default() {
    let now = Timestamp::now();
    let raised = |refresh_s: u32, age_s: i64| {
        let c = Controller {
            refresh_s,
            max_age_s: 86_400,
            ..controller("e1")
        };
        let read = (now - jiff::SignedDuration::from_secs(age_s), 86_400);
        let mut want = BTreeSet::new();
        snapshot_alert_for_edge(&c, "e1", Some(&read), &[], now, false, &mut want).map(|s| s.kind)
    };
    let stale = Some("unifi_snapshot_stale".to_owned());
    assert_eq!(raised(60, 179), None);
    assert_eq!(raised(60, 180), stale);
    assert_eq!(raised(120, 359), None);
    assert_eq!(raised(120, 360), stale);
    let default = picket_api::unifi::DEFAULT_REFRESH_S;
    assert_eq!(raised(default, 240), None, "a reboot within the default");
    assert_eq!(raised(default, 899), None);
    assert_eq!(raised(default, 900), stale);
}

/// Right after a step core's clock may be ahead for a moment: a read that looks old raises nothing then, and
/// ends nothing.
#[test]
fn a_read_that_looks_old_after_a_step_raises_nothing() {
    let now = Timestamp::now();
    let c = controller("e1");
    let read = (now - jiff::SignedDuration::from_hours(240), 86_400);
    let key = |kind: &str| format!("{kind}:e1");
    let (expired, stale) = (key("unifi_snapshot_expired"), key("unifi_snapshot_stale"));
    for (open, stepped, raised, wanted) in [
        (None, false, true, Some(&expired)),
        (None, true, false, None),
        (Some((&stale, true)), true, false, Some(&stale)),
        (Some((&expired, true)), true, true, Some(&expired)),
        (Some((&expired, false)), true, false, Some(&expired)),
    ] {
        let open: Vec<_> = open.into_iter().map(|(k, o)| (k.clone(), o)).collect();
        let mut want = BTreeSet::new();
        let spec = snapshot_alert_for_edge(&c, "e1", Some(&read), &open, now, stepped, &mut want);
        assert_eq!(spec.is_some(), raised, "{open:?} {stepped}");
        assert_eq!(want.iter().next(), wanted, "{open:?} {stepped}");
    }
}
