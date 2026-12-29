//! The resources that alert titles name.
//!
//! A title is mostly built where only the resource's ID is at hand (a bundle's build, a record's
//! effects), and the ID of most resources is a UUID, which tells an admin nothing. So a title is given
//! the resource, by the functions here, and [`Alerts`](super::Alerts) writes its name as it is when the
//! title is stored. The ID stays in the alert's dedupe key and details. Any other text built with these
//! functions has to go through [`written`] before it leaves its module.

use std::borrow::Cow;
use std::fmt;

use picket_api::reason::{Part, Reason, Resource, ResourceKind, write_reasons};
use rusqlite::{Connection, OptionalExtension};
use serde_json::{Value, json};

/// Around a resource in a title: its table, then its ID. IDs hold no control character, and one in text
/// from elsewhere (a feed's rule) is escaped when the title is stored.
const START: char = '\u{1}';
const ID: char = '\u{2}';
const END: char = '\u{3}';

/// A resource in a title ([`super::RaiseSpec::title`]).
#[derive(Clone, Copy, Debug)]
pub struct Named<'a> {
    table: &'static str,
    id: &'a str,
}

impl fmt::Display for Named<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{START}{}{ID}{}{END}", self.table, self.id)
    }
}

macro_rules! resources {
    ($($name:ident: $table:literal, $column:literal;)*) => {
        $(pub fn $name(id: &str) -> Named<'_> {
            Named { table: $table, id }
        })*

        /// The query for a name in `table`.
        fn query(table: &str) -> Option<&'static str> {
            match table {
                $($table => Some(concat!("SELECT ", $column, " FROM ", $table, " WHERE id = ?1")),)*
                _ => None,
            }
        }
    };
}

resources! {
    bundle: "bundles", "name";
    edge: "edges", "name";
    feed: "feeds", "name";
    feed_provider: "feed_providers", "name";
    forward_zone: "forward_zones", "zone";
    lookup_provider: "lookup_providers", "name";
    profile: "profiles", "name";
    proxy: "proxies", "json_extract(body_json, '$.name')";
    sqs_queue: "sqs_queues", "name";
    upstream: "upstreams", "name";
    upstream_group: "upstream_groups", "name";
}

/// The first of the resources `about` that `title` shows by its ID instead of its name.
pub(super) fn shown_id<'a>(
    c: &Connection,
    title: &str,
    about: impl IntoIterator<Item = Named<'a>>,
) -> rusqlite::Result<Option<&'a str>> {
    let outside: String = title
        .split(START)
        .map(|part| part.split_once(END).map_or(part, |(_, after)| after))
        .collect::<Vec<_>>()
        .join(" ");
    for r in about {
        let mut words = outside.split(|c: char| !(c.is_alphanumeric() || "-_.".contains(c)));
        // A name can have the ID in it, which can be any word.
        if words.any(|w| w == r.id) && !written(c, &r.to_string())?.contains(r.id) {
            return Ok(Some(r.id));
        }
    }
    Ok(None)
}

/// `title`, or another text with resources in it, with the name of each, or its ID if there is no such
/// resource (any more).
pub(crate) fn written<'a>(c: &Connection, title: &'a str) -> rusqlite::Result<Cow<'a, str>> {
    let mut out = String::new();
    let mut rest = title;
    while let Some((before, after)) = rest.split_once(START) {
        let named = after
            .split_once(END)
            .and_then(|(named, after)| Some((named.split_once(ID)?, after)))
            .and_then(|((table, id), after)| Some((name(c, table, id)?, id, after)));
        out.push_str(before);
        rest = match named {
            Some((name, id, after)) => {
                out.push_str(name?.as_deref().unwrap_or(id));
                after
            }
            None => {
                out.push(START);
                after
            }
        };
    }
    if out.is_empty() {
        return Ok(Cow::Borrowed(rest));
    }
    out.push_str(rest);
    Ok(Cow::Owned(out))
}

/// The name of `id` in `table`; `None` for another table than [`resources`] has.
fn name(c: &Connection, table: &str, id: &str) -> Option<rusqlite::Result<Option<String>>> {
    let sql = query(table)?;
    let name = c
        .prepare_cached(sql)
        .and_then(|mut q| q.query_row([id], |r| r.get::<_, Option<String>>(0)).optional());
    Some(name.map(|n| n.flatten().filter(|n| !n.is_empty())))
}

/// Longest text of an edge's reason with the names in it.
const MAX_REASON: usize = 512;

/// Longest text of core's own reason to hold a configuration, with the names in it. Its last sentence says what goes
/// on meanwhile: this has room for the longest text with [`crate::edges::publish::MAX_NAMED`] names of 128
/// characters of 4 bytes.
const MAX_HELD: usize = 4096;

/// `r`, which an edge gave, with the names of its resources: their IDs where core has no name, or
/// can't read it (`c` is `None`).
pub(crate) fn reason(c: Option<&Connection>, r: &Reason) -> String {
    reason_to(c, r, MAX_REASON)
}

/// As [`reason`], for core's own reason to hold a configuration.
pub(crate) fn held(c: Option<&Connection>, r: &Reason) -> String {
    reason_to(c, r, MAX_HELD)
}

fn reason_to(c: Option<&Connection>, r: &Reason, max: usize) -> String {
    let named = |r: &Resource| {
        let table = match r.kind {
            ResourceKind::Bundle => "bundles",
            ResourceKind::LookupProvider => "lookup_providers",
            ResourceKind::Upstream => "upstreams",
            ResourceKind::ForwardZone => "forward_zones",
        };
        name(c?, table, &r.id)?.ok().flatten()
    };
    let r = r.capped(max, crate::util::sanitize_for_message);
    let text: String = r
        .parts()
        .iter()
        .map(|p| match p {
            Part::Text(t) => t.clone(),
            Part::Resource(x) => named(x).unwrap_or_else(|| x.id.clone()),
        })
        .collect();
    crate::util::sanitize_for_message(&text, max)
}

/// Notes the resources that `r` names in an alert's `details`, where their IDs can be found.
pub(crate) fn note_resources(details: &mut Value, r: Option<&Reason>) {
    let r = r.map(|r| r.capped(MAX_REASON, crate::util::sanitize_for_message));
    let mut all: Vec<&Resource> = Vec::new();
    for x in r.iter().flat_map(Reason::resources) {
        if !all.contains(&x) {
            all.push(x);
        }
    }
    if !all.is_empty() {
        details["resources"] = json!(all);
    }
}

/// Writes the names into every reason in `detail`.
pub(crate) fn reasons_in(c: Option<&Connection>, detail: &mut Value) {
    write_reasons(detail, &|r| reason(c, r));
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "7b0c3a52-6f0e-4d0b-9a55-1f2e3d4c5b6a";

    type Resource = (&'static str, fn(&str) -> Named<'_>);

    const ALL: [Resource; 11] = [
        ("bundles", bundle),
        ("edges", edge),
        ("feeds", feed),
        ("feed_providers", feed_provider),
        ("forward_zones", forward_zone),
        ("lookup_providers", lookup_provider),
        ("profiles", profile),
        ("proxies", proxy),
        ("sqs_queues", sqs_queue),
        ("upstreams", upstream),
        ("upstream_groups", upstream_group),
    ];

    fn db() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        for (table, _) in ALL {
            c.execute_batch(&if table == "proxies" {
                format!(
                    "CREATE TABLE proxies (id TEXT, body_json TEXT);
                     INSERT INTO proxies VALUES ('{ID}', '{{\"name\": \"Name of proxies\"}}')"
                )
            } else {
                let name = if table == "forward_zones" { "zone" } else { "name" };
                format!("CREATE TABLE {table} (id TEXT, {name} TEXT); INSERT INTO {table} VALUES ('{ID}', 'Name of {table}')")
            })
            .unwrap();
        }
        c
    }

    #[test]
    fn a_title_gets_the_name_of_each_kind_of_resource() {
        let c = db();
        for (table, named) in ALL {
            assert_eq!(
                written(&c, &format!("A {} is down", named(ID))).unwrap(),
                format!("A Name of {table} is down")
            );
        }
        let two = format!("{} in {}", feed(ID), bundle(ID));
        assert_eq!(written(&c, &two).unwrap(), "Name of feeds in Name of bundles");
    }

    #[tokio::test]
    async fn the_names_are_read_from_the_tables_of_the_schema() {
        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let db = crate::db::Db::open(opts).unwrap();
        let read = db.read(|c| {
            for (_, named) in ALL {
                assert_eq!(written(c, &named(ID).to_string())?, ID);
            }
            Ok::<_, crate::error::CoreError>(())
        });
        read.await.unwrap();
    }

    #[test]
    fn a_reason_gets_the_names_of_its_resources() {
        let c = db();
        let r = Reason::from("needs ")
            .bundle(ID)
            .text(", ")
            .lookup_provider(ID)
            .text(", ")
            .resource(ResourceKind::Upstream, ID)
            .text(" and ")
            .resource(ResourceKind::ForwardZone, ID);
        assert_eq!(
            reason(Some(&c), &r),
            "needs Name of bundles, Name of lookup_providers, Name of upstreams and Name of forward_zones"
        );
        let gone = Reason::from("in ").bundle("gone");
        assert_eq!(reason(Some(&c), &gone), "in gone");
        assert_eq!(reason(None, &r), format!("needs {ID}, {ID}, {ID} and {ID}"));
    }

    #[test]
    fn text_from_outside_puts_no_name_into_a_reason() {
        let c = db();
        for said in [
            ID.to_owned(),
            bundle(ID).to_string(),
            format!(r#"[{{"kind":"bundle","id":"{ID}"}}]"#),
        ] {
            let text = reason(Some(&c), &Reason::from(said));
            assert!(text.contains(ID) && !text.contains("Name of"), "{text}");
        }
    }

    #[test]
    fn a_reason_is_bounded_with_the_names_in_it() {
        let c = db();
        let long = format!("a\nb{}", "x".repeat(400));
        c.execute("INSERT INTO bundles VALUES ('long', ?1)", [&long])
            .unwrap();
        let r = Reason::from("in ").bundle("long").text(" and ").bundle("long");
        let text = reason(Some(&c), &r);
        assert!(
            text.len() <= MAX_REASON + '…'.len_utf8() && text.ends_with('…'),
            "{text}"
        );
        assert!(text.starts_with("in a\\nbxxx"), "{text}");
        let many = (0..10_000).fold(Reason::default(), |r, _| r.bundle(ID).text(" "));
        assert!(reason(Some(&c), &many).len() <= MAX_REASON + '…'.len_utf8());
    }

    #[test]
    fn the_reasons_in_a_detail_get_names_wherever_they_are() {
        let c = db();
        let r = json!(["in ", {"kind": "bundle", "id": ID}]);
        let mut detail = json!({"reason": r, "n": 1, "bundles": {ID: {"head": "ab", "reason": r}}});
        reasons_in(Some(&c), &mut detail);
        let text = "in Name of bundles";
        assert_eq!(
            detail,
            json!({"reason": text, "n": 1, "bundles": {ID: {"head": "ab", "reason": text}}})
        );
        // Neither a text nor a list that is no reason is changed.
        for other in [json!({"reason": "in x"}), json!({"reason": [1]}), json!(null)] {
            let mut same = other.clone();
            reasons_in(Some(&c), &mut same);
            assert_eq!(same, other);
        }
    }

    #[test]
    fn a_resource_that_is_gone_keeps_its_id() {
        let c = db();
        assert_eq!(
            written(&c, &format!("Bundle {}: x", bundle("gone"))).unwrap(),
            "Bundle gone: x"
        );
    }

    #[test]
    fn text_that_only_looks_like_a_resource_stays() {
        let c = db();
        for title in [
            "plain",
            "a\u{1}b",
            "\u{1}secrets\u{2}x\u{3}",
            "\u{1}bundles\u{3}\u{2}",
        ] {
            assert_eq!(written(&c, title).unwrap(), title);
        }
    }

    #[test]
    fn an_id_shown_in_a_title_is_found() {
        let c = db();
        let found = |title: String| shown_id(&c, &title, [bundle(ID)]).unwrap().is_some();
        assert!(found(format!("Bundle {ID}: x")));
        assert!(found(format!("Feed {} in {ID}", feed(ID))));
        assert!(!found(format!("Bundle {}: x", bundle(ID))));
        assert!(!found("Bundle Name of bundles: x".into()));
        c.execute("INSERT INTO edges VALUES ('home', 'home 2')", [])
            .unwrap();
        assert_eq!(
            shown_id(&c, "Edge home 2 is offline", [edge("home")]).unwrap(),
            None
        );
    }
}
