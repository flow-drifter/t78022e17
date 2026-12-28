//! The resources that alert titles name.
//!
//! A title is mostly built where only the resource's ID is at hand (a bundle's build, a record's
//! effects), and the ID of most resources is a UUID, which tells an admin nothing. So a title is given
//! the resource, by the functions here, and [`Alerts`](super::Alerts) writes its name as it is when the
//! title is stored. The ID stays in the alert's dedupe key and details. Any other text built with these
//! functions has to go through [`written`] before it leaves its module.

use std::borrow::Cow;
use std::fmt;

use rusqlite::{Connection, OptionalExtension};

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
    lookup_provider: "lookup_providers", "name";
    profile: "profiles", "name";
    proxy: "proxies", "json_extract(body_json, '$.name')";
    sqs_queue: "sqs_queues", "name";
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
            .and_then(|((table, id), after)| Some((query(table)?, id, after)));
        out.push_str(before);
        rest = match named {
            Some((sql, id, after)) => {
                let name: Option<Option<String>> =
                    c.prepare_cached(sql)?.query_row([id], |r| r.get(0)).optional()?;
                out.push_str(name.flatten().filter(|n| !n.is_empty()).as_deref().unwrap_or(id));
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

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "7b0c3a52-6f0e-4d0b-9a55-1f2e3d4c5b6a";

    type Resource = (&'static str, fn(&str) -> Named<'_>);

    const ALL: [Resource; 9] = [
        ("bundles", bundle),
        ("edges", edge),
        ("feeds", feed),
        ("feed_providers", feed_provider),
        ("lookup_providers", lookup_provider),
        ("profiles", profile),
        ("proxies", proxy),
        ("sqs_queues", sqs_queue),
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
                format!("CREATE TABLE {table} (id TEXT, name TEXT); INSERT INTO {table} VALUES ('{ID}', 'Name of {table}')")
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
