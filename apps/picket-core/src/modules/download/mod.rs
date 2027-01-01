//! Bundled download catalogue and core scheduling policy. The built-in modules are crates under
//! `providers/download/`.
pub use picket_download::*;
pub use picket_download_alphamountain as alphamountain_threat_1000;
pub use picket_download_emerging_threats as emerging_threats;
pub use picket_download_github as github;
pub use picket_download_gitlab as gitlab;
pub use picket_download_http as http;
pub use picket_download_misp as misp;

pub const MODULE_IDS: &[&str] = &[
    "alphamountain_threat_1000",
    "emerging_threats",
    "github",
    "gitlab",
    "http",
    "misp",
];

pub fn all_modules() -> Vec<std::sync::Arc<dyn DownloadModule>> {
    vec![
        std::sync::Arc::new(alphamountain_threat_1000::Module),
        std::sync::Arc::new(emerging_threats::Module),
        std::sync::Arc::new(github::Module::default()),
        std::sync::Arc::new(gitlab::Module),
        std::sync::Arc::new(http::Module),
        std::sync::Arc::new(misp::Module),
    ]
}
/// The light-lane key of all feed provider checks together, and its share: half the lane, so
/// feed checks and downloads never hold every light slot and async lookups, DNSSEC validations
/// and the other light work always have the other half (core.md §3; README §2 capped shares).
pub const FEED_SHARE_KEY: &str = "feeds";
pub const FEED_SHARE: usize = crate::scheduler::LightLane::CONCURRENCY / 2;

/// The bundled registry for the default CLI and standalone callers.
pub fn builtin() -> &'static Registry {
    static REG: std::sync::OnceLock<Registry> = std::sync::OnceLock::new();
    REG.get_or_init(|| {
        let mut registry = Registry::empty();
        for module in all_modules() {
            if let Err(error) = registry.register(module) {
                panic!("{error}")
            }
        }
        registry
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The console has to tell a setting that only a plugin knew from one of the module that the plugin replaces.
    #[test]
    fn the_uis_settings_of_each_module_are_the_codes() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ui/src/lib/built-in-settings.json");
        let settings = |id: &String| {
            let schema = builtin().get(id).unwrap().config_schema().to_value();
            let settings = schema["properties"].as_object().unwrap().keys();
            settings.cloned().collect::<std::collections::BTreeSet<_>>()
        };
        let ids = builtin().ids();
        let code: std::collections::BTreeMap<_, _> = ids.iter().map(|id| (id, settings(id))).collect();
        let code = serde_json::to_string_pretty(&code).unwrap() + "\n";
        let ui = std::fs::read_to_string(&path).unwrap_or_default();
        assert_eq!(ui, code, "write this into ui/src/lib/built-in-settings.json");
    }

    /// The directory name is the module id, and ids are unique; the `manual` module is gone
    /// (manual feeds have no provider).
    #[test]
    fn ids_match_directories() {
        let r = builtin();
        let ids = r.ids();
        assert_eq!(ids, MODULE_IDS);
        assert_eq!(
            ids,
            vec![
                "alphamountain_threat_1000",
                "emerging_threats",
                "github",
                "gitlab",
                "http",
                "misp"
            ]
        );
        for id in &ids {
            assert_eq!(r.get(id).unwrap().id(), id);
        }
        for m in all_modules() {
            assert!(m.config_schema().as_object().is_some(), "{}", m.id());
        }
        assert!(r.get("emerging_threats").unwrap().lists_files());
        assert!(r.get("github").unwrap().lists_files());
        assert!(r.get("gitlab").unwrap().lists_files());
        assert!(!r.get("http").unwrap().lists_files());
        assert!(!r.get("alphamountain_threat_1000").unwrap().lists_files());
        assert!(r.get("misp").unwrap().lists_files());
        assert!(r.get("manual").is_none());
    }

    /// Golden (F2: the default serde form of the states in `feed_state.last_json`; plan §5 step
    /// 1, unchanged after the move to jiff): 0, 3, 6 or 9 fractional digits, and read back
    /// exactly.
    #[test]
    fn golden_stored_states() {
        use picket_api::time::golden::{ROWS, ts_from_nanos};
        for r in ROWS {
            let t = ts_from_nanos(r.nanos);
            let last = LastRun {
                updated_at: t,
                version: "v1".into(),
                state: serde_json::json!({"k": 1}),
            };
            let json = serde_json::to_string(&last).unwrap();
            let want = format!(
                r#"{{"updated_at":"{}","version":"v1","state":{{"k":1}}}}"#,
                r.autosi
            );
            assert_eq!(json, want, "{}", r.name);
            assert_eq!(
                serde_json::from_str::<LastRun>(&json).unwrap(),
                last,
                "{}",
                r.name
            );

            let http = http::State {
                date_line: Some(t),
                last_full: Some(t),
                ..Default::default()
            };
            let json = serde_json::to_string(&http).unwrap();
            assert_eq!(
                json,
                format!(r#"{{"date_line":"{0}","last_full":"{0}"}}"#, r.autosi),
                "{}",
                r.name
            );
            assert_eq!(
                serde_json::from_str::<http::State>(&json).unwrap(),
                http,
                "{}",
                r.name
            );

            let gh = github::ProviderState {
                listed_head: Some("abc".into()),
                walk_failed: Some(github::WalkFailed {
                    head: "def".into(),
                    at: t,
                }),
                ..Default::default()
            };
            let json = serde_json::to_string(&gh).unwrap();
            let want = format!(
                r#"{{"listed_head":"abc","walk_failed":{{"head":"def","at":"{}"}}}}"#,
                r.autosi
            );
            assert_eq!(json, want, "{}", r.name);
            assert_eq!(
                serde_json::from_str::<github::ProviderState>(&json).unwrap(),
                gh,
                "{}",
                r.name
            );
        }
    }

    /// Golden (F12, jiff plan choice D3): a provider-wide rate limit's error text carries `until`
    /// in the storage form.
    #[test]
    fn golden_rate_limited_text() {
        use picket_api::time::golden::{ROWS, ts_from_nanos};
        for r in ROWS {
            let e = CheckError::RateLimited {
                until: ts_from_nanos(r.nanos),
            };
            assert_eq!(
                e.to_string(),
                format!("rate limited until {}", r.micros),
                "{}",
                r.name
            );
        }
    }
}
