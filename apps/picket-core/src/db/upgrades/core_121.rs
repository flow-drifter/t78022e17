//! Schema 121 to 122: Picket's defaults are kept apart from the admin's own (`config::picket`). What an install
//! has keeps its effect, and every file stays the admin's.
// until-floor: 1.0.6

use anyhow::Result;
use rusqlite::Transaction;
use serde_json::Value;

/// The feeds that releases 1.0.4 and 1.0.5 give a system bundle and that later ones give it too.
const ENTRIES: &[(&str, &str)] = &[
    ("lookup-exclude", "lookup-exclude"),
    ("allow-common", "manual-allow"),
    ("block-common", "manual-block"),
    ("warn-common", "manual-warn"),
];

/// The rules that these releases wrote into the admin's files, by their place in Picket's lists now.
const RULES: &[(&str, &str)] = &[
    ("picket--allow", "nat64-discovery"),
    ("picket--block", "firefox-dns-over-https"),
    ("picket--block", "icloud-private-relay"),
    ("picket--block", "icloud-private-relay-h2"),
    ("picket--lookup-exclude", "local"),
    ("picket--lookup-exclude", "lan"),
    ("picket--lookup-exclude", "arpa"),
    ("picket--lookup-exclude", "home-arpa"),
];

/// - A profile's upstream group is set here: a later default doesn't reach it.
/// - A default feed that a system bundle has is Picket's entry; one that it lacks is off.
/// - The rules stay in the admin's files, whether edited or not, and are off in Picket's lists.
pub fn defaults_stay_as_they_are(tx: &Transaction<'_>) -> Result<()> {
    let profiles: Vec<(String, String, String)> = tx
        .prepare("SELECT id, body_json, intent_json FROM profiles WHERE intent_json IS NOT NULL")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (id, body, intent) in profiles {
        // One that doesn't read keeps its text: the profile runs its last definition.
        let (Ok(body), Ok(mut intent)) = (
            serde_json::from_str::<Value>(&body),
            serde_json::from_str::<Value>(&intent),
        ) else {
            continue;
        };
        if let (Some(group), Some(intent)) = (body.get("upstream_group"), intent.as_object_mut()) {
            intent.insert("upstream_group".into(), group.clone());
        } else {
            continue;
        }
        tx.execute(
            "UPDATE profiles SET intent_json = ?2 WHERE id = ?1",
            (&id, serde_json::to_string(&intent)?),
        )?;
    }
    for entry in ENTRIES {
        let had = tx.execute(
            "UPDATE bundle_feeds SET picket = 1 WHERE bundle_id = ?1 AND feed_id = ?2",
            *entry,
        )?;
        if had == 0 {
            off(tx, "bundle", *entry)?;
        }
    }
    for rule in RULES {
        off(tx, "feed", *rule)?;
    }
    Ok(())
}

fn off(tx: &Transaction<'_>, kind: &str, (owner, entry): (&str, &str)) -> rusqlite::Result<usize> {
    tx.execute(
        "INSERT INTO picket_off(owner_kind, owner_id, entry_id, why) VALUES (?1, ?2, ?3, 'upgrade')",
        (kind, owner, entry),
    )
}
