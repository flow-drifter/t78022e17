//! From schema 119 (releases 1.0.2 and 1.0.3): HaGeZi's lists moved from GitHub to the author's mirror on
//! GitLab, so their `github` providers become `gitlab` ones
//! (docs/decisions/0390-hagezis-lists-moved-to-gitlab.md).
// until-floor: 1.0.4

use anyhow::{Context, Result};
use rusqlite::{Transaction, params};
use serde_json::{Map, Value, json};

/// The preset that named the GitHub repository, and names the mirror now.
const PRESET: &str = "hagezi";
/// What `github` providers of the repository set about their source.
const GITHUB_KEYS: [&str; 4] = ["owner", "repo", "branch", "token"];

/// Each provider of the repository on its default branch reads the mirror from now on. It keeps its id, its
/// feeds with their lists, history and schedule, and everything else it sets; only what the old module
/// remembered goes. The files have the same paths in the mirror's folder. Any other provider that names
/// the preset keeps its source, as settings of its own.
pub fn data(tx: &Transaction<'_>) -> Result<()> {
    let mut st = tx.prepare(
        "SELECT id, config_json, intent_json, preset_json FROM feed_providers WHERE module = 'github' ORDER BY id",
    )?;
    let rows: Vec<(String, String, Option<String>, Option<String>)> = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (id, config, intent, preset) in rows {
        let read = |s: &str| serde_json::from_str::<Value>(s).with_context(|| format!("feed provider {id}"));
        let config = read(&config)?;
        let mut intent = intent.as_deref().map(read).transpose()?;
        let named = preset
            .as_deref()
            .map(read)
            .transpose()?
            .is_some_and(|p| p["id"] == PRESET);
        if on_mirror(&config) {
            if let Some(intent) = &mut intent {
                source(intent, named);
            }
            to_gitlab(tx, &id, &config, intent.as_ref())?;
            if !named {
                // Another preset is of `github`, and such a provider had set the repository itself.
                tx.execute(
                    "UPDATE feed_providers SET preset_json = NULL WHERE id = ?1",
                    [&id],
                )?;
            }
        } else if named {
            if let Some(intent) = &mut intent {
                intent["config"] = config;
            }
            tx.execute(
                "UPDATE feed_providers SET preset_json = NULL, intent_json = ?2 WHERE id = ?1",
                params![id, intent.map(|i| i.to_string())],
            )?;
            changed(
                tx,
                &id,
                &json!({"preset": {"before": {"id": PRESET}, "after": null}}),
            )?;
        }
    }
    Ok(())
}

/// Whether the provider follows the repository's default branch, by name or not: the mirror's is the same.
fn on_mirror(config: &Value) -> bool {
    let is = |key: &str, want: &str| config[key].as_str().is_some_and(|s| s.eq_ignore_ascii_case(want));
    let branch = config["branch"].as_str();
    is("owner", "hagezi") && is("repo", "dns-blocklists") && branch.is_none_or(|b| b == "main")
}

/// What the provider sets itself: the preset gives the source to one that names it. The token was for
/// GitHub.
fn source(intent: &mut Value, named: bool) {
    let Some(intent) = intent.as_object_mut() else {
        return;
    };
    let set = intent.entry("config").or_insert_with(|| json!({}));
    if let Some(set) = set.as_object_mut() {
        set.retain(|k, _| !GITHUB_KEYS.contains(&k.as_str()));
        if !named {
            set.insert("project".into(), "hagezi/mirror".into());
            set.insert("folder".into(), "dns-blocklists".into());
        }
    }
}

fn to_gitlab(tx: &Transaction<'_>, id: &str, old: &Value, intent: Option<&Value>) -> Result<()> {
    let new =
        json!({"base_url": "https://gitlab.com", "project": "hagezi/mirror", "folder": "dns-blocklists"});
    tx.execute(
        "UPDATE feed_providers SET module = 'gitlab', config_json = ?2, intent_json = ?3 WHERE id = ?1",
        params![id, new.to_string(), intent.map(Value::to_string)],
    )?;
    // Another source: what a console read of the old one no longer applies (`feeds::store`).
    tx.execute(
        "INSERT INTO feed_run_ids(feed_id, at) VALUES (?1, '')",
        [format!("provider:{id}")],
    )?;
    let generation = tx.last_insert_rowid();
    tx.execute("DELETE FROM feed_run_ids WHERE id = ?1", [generation])?;
    // The next check begins at once, not as one after a check that Core didn't survive, and knows nothing
    // of GitHub. The lists, what is known of their changes and the last listing stay: they are the same
    // files. A download with the content of the last one is no update (`feed_state.seen_blake3`).
    tx.execute(
        "UPDATE feed_provider_state SET state_json = NULL, next_check_at = NULL, due_cause = 'edit',
             last_check_at = NULL, check_started_at = NULL, source_gen = ?2 WHERE provider_id = ?1",
        params![id, generation],
    )?;
    tx.execute(
        "UPDATE feed_state SET last_json = NULL, next_check_at = NULL
         WHERE feed_id IN (SELECT id FROM feeds WHERE provider_id = ?1)",
        [id],
    )?;
    // An install that still waits for its feeds goes on: they come from the mirror.
    tx.execute(
        "UPDATE preset_pending SET source = ?3 WHERE provider_id = ?1 AND preset_id = ?2 AND state = 'waiting'",
        params![
            id,
            PRESET,
            "gitlab\nhttps://gitlab.com/hagezi/mirror/-/tree/HEAD/dns-blocklists/#default"
        ],
    )?;
    let mut before: Map<String, Value> = old.as_object().cloned().unwrap_or_default();
    // A name of a secret may be shown, and nothing else that was ever stored there.
    before.retain(|k, v| k != "token" || v.as_str().is_some_and(|t| t.starts_with("${secret:")));
    changed(
        tx,
        id,
        &json!({"module": {"before": "github", "after": "gitlab"}, "config": {"before": before, "after": new}}),
    )
}

/// An entry in the configuration history.
fn changed(tx: &Transaction<'_>, id: &str, changes: &Value) -> Result<()> {
    tx.execute(
        "INSERT INTO config_changes(at, source_ip, entity, entity_id, diff_json)
         VALUES (strftime('%Y-%m-%dT%H:%M:%f000Z', 'now'), NULL, 'feed_provider', ?1, ?2)",
        params![
            id,
            json!({"op": "update", "changes": changes, "source": "system"}).to_string()
        ],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use rusqlite::Connection;

    use super::*;

    /// A row without a recorded intent gets one from its config when Core loads it, so it stays without.
    /// A provider that names another preset loses that one: it is of another module.
    #[test]
    fn a_provider_without_an_intent_or_with_another_preset() {
        let mut c = Connection::open_in_memory().unwrap();
        crate::db::schema::create(&mut c, &crate::db::schema::CORE).unwrap();
        let tx = c.transaction().unwrap();
        let config = r#"{"owner": "hagezi", "repo": "dns-blocklists", "branch": "main"}"#;
        let own =
            r#"{"config": {"owner": "hagezi", "repo": "dns-blocklists"}, "trigger": {"kind": "dynamic"}}"#;
        for (id, preset, intent) in [
            ("bare", r#"{"id": "hagezi"}"#, None),
            ("other", r#"{"id": "oisd-big"}"#, Some(own)),
        ] {
            tx.execute(
                "INSERT INTO feed_providers(id, name, enabled, system, module, config_json, trigger_json, files_json,
                     preset_json, intent_json) VALUES (?1, ?1, 1, 0, 'github', ?2, '{}', '[]', ?3, ?4)",
                params![id, config, preset, intent],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO feed_provider_state(provider_id, source_gen, creation_gen, next_check_at, last_check_at,
                     check_started_at, state_json) VALUES (?1, 1, 1, 'x', 'x', 'x', '{}')",
                [id],
            )
            .unwrap();
        }
        tx.execute(
            "INSERT INTO feed_run_ids(id, feed_id, at) VALUES (7, 'x', '')",
            [],
        )
        .unwrap();
        data(&tx).unwrap();
        // Each has a source generation of its own that was never given out.
        let generations: (i64, i64, i64) = tx
            .query_row(
                "SELECT min(source_gen), max(source_gen), max(creation_gen) FROM feed_provider_state",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(generations, (8, 9, 1));
        let left: i64 = tx
            .query_row(
                "SELECT count(coalesce(next_check_at, last_check_at, check_started_at, state_json))
                     FROM feed_provider_state",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(left, 0, "nothing of the last check");
        let row = |id: &str| -> (String, Value, Option<String>, Option<String>) {
            let sql =
                "SELECT module, config_json, preset_json, intent_json FROM feed_providers WHERE id = ?1";
            tx.query_row(sql, [id], |r| {
                let config: String = r.get(1)?;
                Ok((
                    r.get(0)?,
                    serde_json::from_str(&config).unwrap(),
                    r.get(2)?,
                    r.get(3)?,
                ))
            })
            .unwrap()
        };
        let mirror =
            json!({"base_url": "https://gitlab.com", "project": "hagezi/mirror", "folder": "dns-blocklists"});
        let (module, config, preset, intent) = row("bare");
        assert_eq!((module.as_str(), &config), ("gitlab", &mirror));
        assert!(preset.is_some() && intent.is_none());
        let (module, config, preset, intent) = row("other");
        assert_eq!((module.as_str(), &config, preset), ("gitlab", &mirror, None));
        let intent: Value = serde_json::from_str(&intent.unwrap()).unwrap();
        assert_eq!(
            intent["config"],
            json!({"project": "hagezi/mirror", "folder": "dns-blocklists"})
        );
        assert_eq!(intent["trigger"], json!({"kind": "dynamic"}));
    }

    /// Both the owner and the repository count. What the history says of the old source has a token only by
    /// the name of its secret.
    #[test]
    fn other_repositories_stay_and_the_history_shows_no_token() {
        let mut c = Connection::open_in_memory().unwrap();
        crate::db::schema::create(&mut c, &crate::db::schema::CORE).unwrap();
        let tx = c.transaction().unwrap();
        let mirrored = |token: &str| json!({"owner": "hagezi", "repo": "dns-blocklists", "token": token});
        let providers = [
            ("fork", json!({"owner": "someone", "repo": "dns-blocklists"})),
            ("other", json!({"owner": "hagezi", "repo": "something-else"})),
            ("named", mirrored("${secret:github}")),
            ("clear", mirrored("ghp_in_clear")),
        ];
        for (id, config) in &providers {
            tx.execute(
                "INSERT INTO feed_providers(id, name, enabled, system, module, config_json, trigger_json, files_json)
                 VALUES (?1, ?1, 1, 0, 'github', ?2, '{}', '[]')",
                params![id, config.to_string()],
            )
            .unwrap();
        }
        data(&tx).unwrap();
        for (id, config) in &providers[..2] {
            let sql = "SELECT module, config_json FROM feed_providers WHERE id = ?1";
            let (module, now): (String, String) =
                tx.query_row(sql, [id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
            assert_eq!((module.as_str(), now), ("github", config.to_string()), "{id}");
        }
        let mut st = tx
            .prepare("SELECT entity_id, diff_json FROM config_changes ORDER BY entity_id")
            .unwrap();
        let history: Vec<(String, String)> = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let token = |diff: &str| {
            let diff: Value = serde_json::from_str(diff).unwrap();
            assert_eq!(diff["changes"]["config"]["before"]["owner"], "hagezi");
            assert!(!diff.to_string().contains("ghp_in_clear"), "{diff}");
            diff["changes"]["config"]["before"]["token"].clone()
        };
        let shown: Vec<(&str, Value)> = history.iter().map(|(id, d)| (id.as_str(), token(d))).collect();
        assert_eq!(
            shown,
            [("clear", Value::Null), ("named", json!("${secret:github}"))]
        );
    }
}
