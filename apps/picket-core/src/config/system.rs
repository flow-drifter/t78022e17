//! System objects (core.md §2): created at every start when missing; editable, never deletable.
//!
//! - manual feeds `manual-allow` (pre-loaded with [`MANUAL_ALLOW_FILE`]), `manual-block`,
//!   `manual-warn`, `lookup-exclude` (pre-loaded with `||local^`, `||lan^`, `||arpa^`, `||home.arpa^`) and `canaries` (the three NXDOMAIN rewrites);
//! - the scope bundle `lookup-exclude`; bundles `allow-common`, `block-common`, the warn bundle
//!   `warn-common` and the IDS bundle `ids-common` (no feeds until a preset adds some);
//! - the upstream group `cloudflare` with its upstreams, the DNSSEC audit's group by
//!   default (`dnssec.group`, #72), and `cloudflare-security`, Cloudflare's malware-blocking
//!   resolvers, a new profile's group by default.

use std::path::Path;

use anyhow::Result;
use picket_api::edge_config::Profile;
use rusqlite::Transaction;

use super::model::*;
use super::store;

pub const CLOUDFLARE_GROUP: &str = "cloudflare";
pub const CLOUDFLARE_SECURITY_GROUP: &str = "cloudflare-security";
/// The system groups by id and name; each names the group preset of its id.
const SYSTEM_GROUPS: &[(&str, &str)] = &[
    (CLOUDFLARE_GROUP, "Cloudflare"),
    (CLOUDFLARE_SECURITY_GROUP, "Cloudflare Security"),
];
/// The starter profile `init` creates (not a system object: it may be deleted).
pub const DEFAULT_PROFILE: &str = "default";

pub const SYSTEM_FEEDS: &[&str] = &[
    "manual-allow",
    "manual-block",
    "manual-warn",
    "lookup-exclude",
    "canaries",
];

const SYSTEM_BUNDLES: &[(&str, BundlePurpose, &[&str])] = &[
    ("lookup-exclude", BundlePurpose::LookupScope, &["lookup-exclude"]),
    ("allow-common", BundlePurpose::Allow, &["manual-allow"]),
    (
        "block-common",
        BundlePurpose::Block,
        &["manual-block", "canaries"],
    ),
    ("warn-common", BundlePurpose::Reference, &["manual-warn"]),
    ("ids-common", BundlePurpose::Ids, &[]),
];

/// `manual-allow`'s pre-loaded file. The name exactly: only it has the answers of RFC 7050.
pub const MANUAL_ALLOW_FILE: &str = "\
! Phones and computers ask for this name to find out whether the network has NAT64 (RFC 7050).
! Its public answers are in the reserved network 192.0.0.0/24, which address lists such as
! FireHOL level 1 block. Remove the rule to let them.
|ipv4only.arpa^
";
/// `lookup-exclude`'s pre-loaded file.
pub const LOOKUP_EXCLUDE_FILE: &str = "||local^\n||lan^\n||arpa^\n||home.arpa^\n";
/// `canaries`' pre-loaded file: NXDOMAIN whatever `block_response` is, because Firefox and Apple
/// treat 0.0.0.0 as a positive answer.
pub const CANARIES_FILE: &str = "||use-application-dns.net^$dnsrewrite=NXDOMAIN;;\n||mask.icloud.com^$dnsrewrite=NXDOMAIN;;\n||mask-h2.icloud.com^$dnsrewrite=NXDOMAIN;;\n";

/// The action a system bundle keeps.
pub fn system_bundle_action(id: &str) -> Option<BundlePurpose> {
    SYSTEM_BUNDLES.iter().find(|(b, ..)| *b == id).map(|(_, a, _)| *a)
}

/// True when `id` of `kind` is a system object (undeletable).
pub fn is_system(kind: EntityKind, id: &str) -> bool {
    match kind {
        EntityKind::Feed => SYSTEM_FEEDS.contains(&id),
        EntityKind::Bundle => system_bundle_action(id).is_some(),
        EntityKind::UpstreamGroup => SYSTEM_GROUPS.iter().any(|(g, _)| *g == id),
        _ => false,
    }
}

fn manual_feed(id: &str, name: &str) -> FeedDef {
    FeedDef {
        id: id.into(),
        name: name.into(),
        rule_policy: RulePolicy::default().resolved(true),
        system: true,
        // It sets none of its parsing settings or gates: each follows the release's defaults
        // (#70, `feed_live`).
        stored: Some(serde_json::json!({})),
        ..FeedDef::default()
    }
}

fn system_feeds() -> Vec<(FeedDef, &'static str)> {
    vec![
        (manual_feed("manual-allow", "Manual allow"), MANUAL_ALLOW_FILE),
        (manual_feed("manual-block", "Manual block"), ""),
        (manual_feed("manual-warn", "Manual warn"), ""),
        (
            manual_feed("lookup-exclude", "Lookup exclusions"),
            LOOKUP_EXCLUDE_FILE,
        ),
        (manual_feed("canaries", "Canaries"), CANARIES_FILE),
    ]
}

fn system_bundle(id: &str, purpose: BundlePurpose, feeds: &[&str]) -> BundleDef {
    let (name, description) = match id {
        "lookup-exclude" => (
            "Lookup exclusions",
            "Names to keep from lookup providers: exclude it in a provider's scope and these names are never sent to that provider. It never blocks or allows. Starts with the Lookup exclusions feed's local names (local, lan, arpa, home.arpa).",
        ),
        "allow-common" => (
            "Common allows",
            "Names answered even when a block bundle lists them, for the profiles that allow with it. Starts with the Manual allow feed, which has the name that devices look for NAT64 with (ipv4only.arpa).",
        ),
        "block-common" => (
            "Common blocks",
            "Names blocked for the profiles that block with it. Starts with the Manual block feed and the Canaries feed, which asks browsers not to turn on their own encrypted DNS by themselves, and Apple devices not to use iCloud Private Relay.",
        ),
        "warn-common" => (
            "Common warninglist",
            "Well-known names that block lists must not catch: by default, security feeds are checked against it in list safety checks. Reference data on core only: it never blocks, allows or raises alerts itself, and edges never get it. Starts with the Manual warn feed.",
        ),
        "ids-common" => (
            "Common IDS rules",
            "A Suricata rules file for a firewall's IDS, built from its Suricata feeds and served at /lists/ids-common.rules. It never blocks or allows, and edges never get it.",
        ),
        other => (other, ""),
    };
    BundleDef {
        id: id.into(),
        name: name.into(),
        description: description.into(),
        purpose,
        feeds: feeds
            .iter()
            .map(|f| BundleFeed {
                feed: (*f).into(),
                rule_types: None,
                tier: None,
            })
            .collect(),
        system: true,
        ..BundleDef::default()
    }
}

/// The starter profile `init` creates: the common allows and blocks over Cloudflare Security.
pub fn default_profile() -> ProfileDef {
    ProfileDef {
        id: DEFAULT_PROFILE.into(),
        name: "Default".into(),
        edge: Profile {
            dns_name: DEFAULT_PROFILE.into(),
            allow: vec!["allow-common".into()],
            block: vec!["block-common".into()],
            upstream_group: CLOUDFLARE_SECURITY_GROUP.into(),
            ..Profile::default()
        },
        // It sets none of its behaviour: each follows the release's defaults (#71).
        stored: Some(serde_json::json!({})),
        ..ProfileDef::default()
    }
}

/// The `cloudflare` group: the `cloudflare` group preset (#12, `config::presets`), whose members
/// it owns (`cloudflare--dot-v4a` … `cloudflare--doh-v4a`: DoT to 1.1.1.1, 1.0.0.1,
/// 2606:4700:4700::1111 and 2606:4700:4700::1001, DoH to 1.1.1.1), all operated by `cloudflare`
/// (edge.md §6). A release that changes Cloudflare's addresses changes them.
pub fn cloudflare_group() -> UpstreamGroupDef {
    system_group(CLOUDFLARE_GROUP, "Cloudflare")
}

/// A system group: the group preset of its own id, whose members it owns
/// (`cloudflare-security--dot-v4a` … for `cloudflare-security`).
fn system_group(id: &str, name: &str) -> UpstreamGroupDef {
    let mut managed = serde_json::Map::new();
    managed.insert("id".into(), serde_json::json!(id));
    managed.insert("name".into(), serde_json::json!(name));
    managed.insert("preset".into(), serde_json::json!({"id": id}));
    super::net_live::resolve_group(&managed, &serde_json::json!({}))
        .map(|(g, _, _)| g)
        .unwrap_or_default()
}

/// The `cloudflare` group's members, as `net_live::owned` builds them.
pub fn cloudflare_upstreams() -> Vec<UpstreamDef> {
    super::net_live::owned(&cloudflare_group())
}

/// Creates every missing system object inside `tx`. Returns what it created as
/// `(entity, id)` pairs. Manual files of new system feeds go to the blob store under
/// `data_dir`.
pub fn ensure(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
    data_dir: &Path,
) -> Result<Vec<(EntityKind, String)>> {
    let model = store::load_model(tx)?;
    let mut created = Vec::new();
    for (feed, file) in system_feeds() {
        if !model.feeds.contains_key(&feed.id) {
            store::write_feed(tx, &feed)?;
            store::write_manual_file(tx, now, data_dir, &feed.id, file.as_bytes())?;
            created.push((EntityKind::Feed, feed.id.clone()));
        } else if !store::has_manual_file(tx, &feed.id)? {
            // The pre-loaded file is part of the system object: it comes back too.
            store::write_manual_file(tx, now, data_dir, &feed.id, file.as_bytes())?;
            super::journal::record(
                tx,
                now,
                None,
                "system",
                EntityKind::Feed,
                &feed.id,
                &serde_json::json!({"op": "update", "file": "restored", "by": "system objects at start"}),
            )?;
        }
    }
    for (id, action, feeds) in SYSTEM_BUNDLES {
        if !model.bundles.contains_key(*id) {
            store::write_bundle(tx, &system_bundle(id, *action, feeds))?;
            created.push((EntityKind::Bundle, id.to_string()));
        }
    }
    for (id, name) in SYSTEM_GROUPS {
        if !model.upstream_groups.contains_key(*id) {
            store::write_group(tx, &system_group(id, name))?;
            created.push((EntityKind::UpstreamGroup, id.to_string()));
        }
    }
    for (kind, id) in &created {
        super::journal::record(
            tx,
            now,
            None,
            "system",
            *kind,
            id,
            &serde_json::json!({"op": "create", "by": "system objects at start"}),
        )?;
    }
    Ok(created)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::validate::{Severity, validate};

    #[test]
    fn system_objects_validate() {
        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let mut c = crate::db::open_connection(&opts, 1024).unwrap();
        let tx = c.transaction().unwrap();
        let created = ensure(&tx, jiff::Timestamp::now(), d.path()).unwrap();
        assert!(created.len() > 5 + 4);
        // Idempotent.
        assert!(ensure(&tx, jiff::Timestamp::now(), d.path()).unwrap().is_empty());
        let m = store::load_model(&tx).unwrap();
        let errors: Vec<_> = validate(&m, jiff::Timestamp::now())
            .into_iter()
            .filter(|i| i.severity == Severity::Error)
            .collect();
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(m.bundles["block-common"].feeds.len(), 2);
        // Each says what it is for (#315).
        for (id, ..) in SYSTEM_BUNDLES {
            assert!(!m.bundles[*id].description.is_empty(), "{id}");
        }
        assert_eq!(m.upstream_groups[CLOUDFLARE_GROUP].upstreams.len(), 5);
        // Its members come from the `cloudflare` group preset, owned by the group (#12).
        let member = &m.upstreams["cloudflare--dot-v6a"];
        assert_eq!(member.ip.to_string(), "2606:4700:4700::1111");
        assert_eq!(member.owner.as_deref(), Some(CLOUDFLARE_GROUP));
        assert_eq!(
            m.upstreams["cloudflare--doh-v4a"].path.as_deref(),
            Some("/dns-query")
        );
        // Cloudflare's malware-blocking resolvers, from the `cloudflare-security` group preset.
        let security = &m.upstream_groups[CLOUDFLARE_SECURITY_GROUP];
        assert_eq!(security.name, "Cloudflare Security");
        assert_eq!(security.upstreams.len(), 5);
        let member = &m.upstreams["cloudflare-security--dot-v4a"];
        assert_eq!(member.ip.to_string(), "1.1.1.2");
        assert_eq!(member.tls_host.as_deref(), Some("security.cloudflare-dns.com"));
        assert_eq!(member.operator.as_deref(), Some("cloudflare"));
        assert!(is_system(EntityKind::UpstreamGroup, CLOUDFLARE_SECURITY_GROUP));
        let lookup_exclude = store::read_manual_file(&tx, d.path(), "lookup-exclude")
            .unwrap()
            .unwrap();
        assert_eq!(lookup_exclude, LOOKUP_EXCLUDE_FILE.as_bytes());
        let allow = store::read_manual_file(&tx, d.path(), "manual-allow")
            .unwrap()
            .unwrap();
        assert_eq!(allow, MANUAL_ALLOW_FILE.as_bytes());
        let canaries = store::read_manual_file(&tx, d.path(), "canaries")
            .unwrap()
            .unwrap();
        assert!(
            String::from_utf8(canaries)
                .unwrap()
                .contains("||mask-h2.icloud.com^$dnsrewrite=NXDOMAIN;;")
        );
        tx.commit().unwrap();
    }

    #[test]
    fn a_missing_preloaded_file_comes_back() {
        // core.md §2: system objects come back at every start when missing; the pre-loaded
        // files of `lookup-exclude` and `canaries` are part of them.
        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let mut c = crate::db::open_connection(&opts, 1024).unwrap();
        let tx = c.transaction().unwrap();
        ensure(&tx, jiff::Timestamp::now(), d.path()).unwrap();
        tx.execute(
            "DELETE FROM manual_files WHERE feed_id IN ('lookup-exclude', 'canaries')",
            [],
        )
        .unwrap();
        ensure(&tx, jiff::Timestamp::now(), d.path()).unwrap();
        assert_eq!(
            store::read_manual_file(&tx, d.path(), "lookup-exclude")
                .unwrap()
                .unwrap(),
            LOOKUP_EXCLUDE_FILE.as_bytes()
        );
        assert_eq!(
            store::read_manual_file(&tx, d.path(), "canaries")
                .unwrap()
                .unwrap(),
            CANARIES_FILE.as_bytes()
        );
        // A file the admin edited is kept.
        store::write_manual_file(
            &tx,
            jiff::Timestamp::now(),
            d.path(),
            "canaries",
            b"||x.example^\n",
        )
        .unwrap();
        ensure(&tx, jiff::Timestamp::now(), d.path()).unwrap();
        assert_eq!(
            store::read_manual_file(&tx, d.path(), "canaries")
                .unwrap()
                .unwrap(),
            b"||x.example^\n"
        );
    }
}
