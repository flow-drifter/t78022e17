//! Keeps the Chrome major version in Picket's outbound `User-Agent`
//! (`picket_provider_sdk::user_agent`) current without a Picket release: at start and daily,
//! core reads which Windows stable releases Chrome is serving from Google's version-history API,
//! through its own download client (core's resolver, as feeds use it). The release with the
//! largest share of the rollout gives the major version, so an early 0.5% rollout of the next
//! one doesn't count. The edges get it in their config (`EdgeConfig.chrome_major`).
//!
//! A failed read, or an answer outside what `set_chrome_major` accepts, keeps the version named
//! now: the build's own until a read succeeds. A failure is tried again after an hour.

use std::time::Duration;

use anyhow::Context as _;
use picket_provider_sdk::user_agent::{chrome_major, set_chrome_major};
use serde::Deserialize;

use crate::modules::download::client::{Http, Req};
use crate::state::SharedState;

/// The Windows stable releases Chrome serves now, each with its share of the rollout.
pub const RELEASES_URL: &str = "https://versionhistory.googleapis.com/v1/chrome/platforms/win/channels/stable/versions/all/releases?filter=endtime=none";

const REFRESH_EVERY: Duration = Duration::from_secs(24 * 60 * 60);
const RETRY_AFTER: Duration = Duration::from_secs(60 * 60);
/// The answer is about 3 KB.
const MAX_BODY: usize = 64 << 10;

/// Reads the version at once, then daily, until shutdown.
pub fn spawn(state: SharedState) {
    tokio::spawn(async move {
        loop {
            // A read that stalls doesn't hold the state (and the data directory) past shutdown.
            let read = tokio::select! {
                biased;
                _ = state.shutdown.cancelled() => return,
                r = refresh(&state) => r,
            };
            let wait = match read {
                Ok(_) => REFRESH_EVERY,
                Err(e) => {
                    tracing::info!(
                        error = %format!("{e:#}"),
                        "cannot read Chrome's current stable version; the User-Agent keeps Chrome {}",
                        chrome_major()
                    );
                    RETRY_AFTER
                }
            };
            tokio::select! {
                _ = state.shutdown.cancelled() => return,
                _ = state.clock.sleep_until(state.clock.instant() + wait) => {}
            }
        }
    });
}

async fn refresh(state: &SharedState) -> anyhow::Result<u16> {
    let http = state.feeds.http(state.config.core_resolver().as_ref())?;
    update(&http).await
}

/// Reads Chrome's current stable major version through `http` and names it from now on.
pub async fn update(http: &Http) -> anyhow::Result<u16> {
    let resp = http.send(Req::get(RELEASES_URL.parse()?)).await?;
    anyhow::ensure!(resp.status.is_success(), "the API answered HTTP {}", resp.status);
    let body = resp.bytes_limited(MAX_BODY).await?;
    let major = stable_major(&body).context("the answer names no release")?;
    let before = chrome_major();
    anyhow::ensure!(
        set_chrome_major(major),
        "Chrome {major} is out of the accepted range"
    );
    if major != before {
        tracing::info!("the outbound User-Agent now names Chrome {major} (was {before})");
    }
    Ok(major)
}

/// The major version of the release with the largest share in a releases answer; the higher one
/// on a tie. A release with no share (not rolled out, or rolled back) doesn't count; a version
/// that doesn't parse still counts, so an unreadable leading release names nothing.
fn stable_major(body: &[u8]) -> Option<u16> {
    #[derive(Deserialize)]
    struct Releases {
        #[serde(default)]
        releases: Vec<Release>,
    }
    #[derive(Deserialize)]
    struct Release {
        version: String,
        #[serde(default)]
        fraction: f64,
    }
    let answer: Releases = serde_json::from_slice(body).ok()?;
    answer
        .releases
        .iter()
        .filter(|r| r.fraction > 0.0)
        .map(|r| {
            (
                r.fraction,
                r.version.split('.').next().and_then(|m| m.parse::<u16>().ok()),
            )
        })
        .max_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)))
        .and_then(|(_, major)| major)
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_provider_sdk::testkit::{Reply, TestServer};
    use picket_provider_sdk::user_agent::{CHROME_MAJOR, chrome_user_agent};

    fn answer(releases: &[(&str, f64)]) -> String {
        let releases: Vec<_> = releases
            .iter()
            .map(|(v, f)| serde_json::json!({"name": format!("chrome/platforms/win/channels/stable/versions/{v}/releases/1"), "version": v, "fraction": f}))
            .collect();
        serde_json::json!({ "releases": releases }).to_string()
    }

    #[test]
    fn the_largest_share_names_the_major() {
        // As the API answered while 160 rolled out to 0.5%.
        let today = answer(&[
            ("159.0.8154.108", 0.495),
            ("159.0.8154.113", 1.0),
            ("160.0.8195.44", 0.005),
            ("158.0.8127.110", 0.0),
        ]);
        assert_eq!(stable_major(today.as_bytes()), Some(159));
        assert_eq!(
            stable_major(answer(&[("160.1.2.3", 0.5), ("159.1.2.3", 0.5)]).as_bytes()),
            Some(160),
            "a tie goes to the newer one"
        );
        assert_eq!(stable_major(answer(&[]).as_bytes()), None);
        assert_eq!(
            stable_major(answer(&[("160.0.0.1", 0.0)]).as_bytes()),
            None,
            "no share"
        );
        assert_eq!(stable_major(answer(&[("x.1", 1.0)]).as_bytes()), None);
        assert_eq!(
            stable_major(answer(&[("65536.0.0.0", 0.995), ("160.0.0.1", 0.005)]).as_bytes()),
            None,
            "the leading release doesn't parse: the 0.5% one isn't promoted"
        );
        assert_eq!(
            stable_major(answer(&[("x.1", 0.5), ("160.0.0.1", 0.5)]).as_bytes()),
            Some(160),
            "a tie goes to the one that parses"
        );
        assert_eq!(stable_major(b"<html>"), None);
    }

    /// The read goes through core's download client, sends the current `User-Agent`, and names
    /// what it read, which the same client sends from its next request on; a refused or failed
    /// answer keeps the version named before.
    #[tokio::test]
    async fn an_answer_names_the_major_and_a_bad_one_keeps_it() {
        let next = CHROME_MAJOR + 2;
        let srv = TestServer::start(&["versionhistory.googleapis.com"], move |s| {
            match s.query.as_deref() {
                Some("filter=endtime=none") => Reply::ok(answer(&[(&format!("{next}.0.1.2"), 1.0)])),
                _ => Reply::status(404),
            }
        })
        .await;
        let http = Http::new(picket_download::testkit::http_options(&srv)).unwrap();
        assert_eq!(update(&http).await.unwrap(), next);
        assert_eq!(chrome_major(), next);
        let seen = srv.seen();
        assert_eq!(
            seen[0].path,
            "/v1/chrome/platforms/win/channels/stable/versions/all/releases"
        );
        assert_eq!(seen[0].all("user-agent"), [chrome_user_agent(CHROME_MAJOR)]);
        update(&http).await.unwrap();
        assert_eq!(srv.seen()[1].all("user-agent"), [chrome_user_agent(next)]);

        let srv = TestServer::start(&["versionhistory.googleapis.com"], |_| {
            Reply::ok(answer(&[("9999.0.0.1", 1.0)]))
        })
        .await;
        let http = Http::new(picket_download::testkit::http_options(&srv)).unwrap();
        assert!(update(&http).await.is_err(), "out of range");
        let srv = TestServer::start(&["versionhistory.googleapis.com"], |_| Reply::status(503)).await;
        let http = Http::new(picket_download::testkit::http_options(&srv)).unwrap();
        assert!(update(&http).await.is_err());
        assert_eq!(chrome_major(), next, "kept");
        set_chrome_major(CHROME_MAJOR);
    }
}
