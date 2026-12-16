//! DoH paths an edge doesn't allow, stored before the path rule, are shown as config issues.

use crate::common;
use common::bundles::{get, put_entity};
use serde_json::json;

/// edge.md §6: a DoH path an older release stored that today's rule refuses (a query, a dot
/// segment) is listed in the config issues, by upstream id with the rule, so the owner sees it
/// after the upgrade (the edge drops such an upstream). A `dns` lookup provider names a group
/// (#11), so its servers' paths are the group's upstreams'.
#[tokio::test(flavor = "multi_thread")]
async fn doh_paths_stored_before_the_path_rule_are_config_issues() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    put_entity(
        &c,
        "upstreams",
        "old-doh",
        json!({"id": "old-doh", "name": "old-doh", "protocol": "doh", "ip": "192.0.2.53", "port": 443,
               "tls_host": "dns.example", "path": "/dns-query", "operator": "me"}),
    )
    .await;
    let issues = || async {
        let (_, v) = get(&c, "/config/issues").await;
        v["items"].as_array().unwrap().clone()
    };
    assert!(
        !issues().await.iter().any(|i| i["id"] == "old-doh"),
        "a valid path: no issue"
    );
    // As an older release saved it (its rule took this): the row and the intent it resolves from.
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE upstreams SET path = '/dns-query?x=1', intent_json = replace(intent_json, '/dns-query', '/dns-query?x=1')
                 WHERE id = 'old-doh'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let now = issues().await;
    let up = now
        .iter()
        .find(|i| i["id"] == "old-doh")
        .unwrap_or_else(|| panic!("the upstream is listed: {now:?}"));
    assert_eq!(
        (up["severity"].as_str(), up["code"].as_str()),
        (Some("error"), Some("bad_path")),
        "{up}"
    );
    assert!(
        up["message"].as_str().unwrap().contains("query or fragment"),
        "{up}"
    );
}
