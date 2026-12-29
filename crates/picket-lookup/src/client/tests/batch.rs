//! A custom provider that accepts up to 20 names in one GET.
use super::*;
use crate::{BatchSettings, HttpRequest, NoDnsClient};
use picket_provider_sdk::testkit::{MockHttp, connections};

struct Bulk;

#[async_trait::async_trait]
impl LookupModule for Bulk {
    fn id(&self) -> &'static str {
        "scripted"
    }
    fn config_schema(&self) -> schemars::Schema {
        schemars::schema_for!(BatchSettings)
    }
    fn validate(&self, _cfg: &serde_json::Value) -> Result<(), String> {
        Ok(())
    }
    fn batch_settings(&self, cfg: &Value) -> Option<BatchSettings> {
        serde_json::from_value(cfg.clone()).ok()
    }

    async fn lookup(&self, ctx: &LookupCtx, cfg: &Value, name: &str) -> Result<Answer, LookupError> {
        self.lookup_batch(ctx, cfg, &[name])
            .await?
            .remove(name)
            .ok_or_else(|| LookupError::Failed(anyhow!("missing result")))
    }

    async fn lookup_batch(
        &self,
        ctx: &LookupCtx,
        _: &Value,
        names: &[&str],
    ) -> Result<BTreeMap<String, Answer>, LookupError> {
        let req = HttpRequest {
            method: "GET".parse().unwrap(),
            url: format!("https://lookup.example/check?names={}", names.join(","))
                .parse()
                .unwrap(),
            headers: Default::default(),
            body: None,
            timeout: Duration::from_secs(1),
            max_body: 4096,
        };
        let response = ctx.http().send(req).await.unwrap();
        if response.status == 401 {
            return Err(LookupError::InvalidCredentials(anyhow!(
                "test credentials rejected"
            )));
        }
        if response.status == 429 {
            return Err(LookupError::Rejected { retry_after: None });
        }
        let listed: BTreeMap<String, bool> = serde_json::from_slice(&response.body).unwrap();
        Ok(listed
            .into_iter()
            .map(|(name, bad)| {
                let verdict = if bad { block("listed") } else { Verdict::Clean };
                (
                    name,
                    Answer {
                        verdict,
                        detail: None,
                    },
                )
            })
            .collect())
    }
}

fn make(role: Role, wait: u8, http: &Arc<MockHttp>) -> LookupClient {
    let mut reg = Registry::empty();
    reg.insert(Arc::new(Bulk));
    let conns = connections(http.clone(), Arc::new(NoDnsClient));
    let opts = ClientOptions::new(role, Arc::new(reg), Arc::new(move |_| conns.clone()));
    let mut settings = LookupSettings::default();
    settings.limits.max_inflight = 1;
    settings.limits.rps = 1;
    settings.limits.burst = 1;
    let cfg = json!({"max_size":20, "max_wait_ms":wait});
    LookupClient::new(spec("p", cfg, settings), &BTreeMap::new(), opts)
}

fn echo() -> Arc<MockHttp> {
    MockHttp::new(|req| {
        let names = req.url.query().unwrap().strip_prefix("names=").unwrap();
        let body = names
            .split(',')
            .map(|name| (name, name.starts_with("bad")))
            .collect::<BTreeMap<_, _>>();
        Ok(MockHttp::response(200, &[], &serde_json::to_vec(&body).unwrap()))
    })
}

#[tokio::test(start_paused = true)]
async fn full_edge_batch_sends_one_get_immediately_and_spends_one_token() {
    let http = echo();
    let c = make(Role::Edge, 10, &http);
    let names = (0..20).map(|i| format!("d{i}.example")).collect::<Vec<_>>();
    let start = Instant::now();
    let results = futures_util::future::join_all(names.iter().map(|name| sync(&c, name))).await;
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert!(results.iter().all(|out| source(out) == Some(Source::Call)));
    assert_eq!(c.metrics().calls, 1);
    assert_eq!(c.inflight(), 0);
    assert_eq!(http.sent().len(), 1);
    assert_eq!(
        http.sent()[0].url.query().unwrap(),
        format!("names={}", names.join(","))
    );
    assert_eq!(sync(&c, "next.example").await.result, SyncResult::LimitsExhausted);
}

#[tokio::test(start_paused = true)]
async fn edge_batch_keeps_deadlines_duplicates_late_answers_and_cache_per_name() {
    let http = echo();
    let c = make(Role::Edge, 5, &http);
    let (tx, mut rx) = mpsc::unbounded_channel();
    c.set_late_sink(Some(Arc::new(move |late| tx.send(late).unwrap())));
    let start = Instant::now();
    let (short, good, duplicate) = tokio::join!(
        biased;
        c.lookup_sync(req("Bad.Example.", Duration::from_millis(1))),
        sync(&c, "good.example"),
        sync(&c, "bad.example"),
    );
    assert!(start.elapsed() >= Duration::from_millis(5));
    assert_eq!(short.result, SyncResult::Timeout);
    assert!(short.blocks(FailMode::Closed));
    assert!(!short.blocks(FailMode::Open));
    assert!(!good.blocks(FailMode::Closed));
    assert!(duplicate.blocks(FailMode::Open));
    assert_eq!(source(&duplicate), Some(Source::Joined));
    assert_eq!(http.sent()[0].url.query(), Some("names=bad.example,good.example"));
    assert_eq!(&*rx.try_recv().unwrap().name, "bad.example");
    assert!(rx.try_recv().is_err());
    assert_eq!(source(&sync(&c, "bad.example").await), Some(Source::Ram));
    assert_eq!(source(&sync(&c, "good.example").await), Some(Source::Ram));
    assert_eq!(c.metrics().calls, 1);
}

#[tokio::test(start_paused = true)]
async fn zero_edge_window_does_not_delay_singletons() {
    let http = echo();
    let c = make(Role::Edge, 0, &http);
    let start = Instant::now();
    assert_eq!(source(&sync(&c, "good.example").await), Some(Source::Call));
    assert_eq!(start.elapsed(), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn core_batch_uses_only_eligible_names_and_maps_answers_by_name() {
    let http = MockHttp::new(|_| {
        Ok(MockHttp::response(
            200,
            &[],
            br#"{"extra.example":true,"bad.example":true,"good.example":false}"#,
        ))
    });
    let c = make(Role::Core, 10, &http);
    let start = Instant::now();
    let results = c
        .lookup_queued_batch(&[
            ("stale.example", false, GEN2),
            ("bad name", false, GEN),
            ("good.example", false, GEN),
            ("missing.example", false, GEN),
            ("bad.example", true, GEN),
            ("Good.example.", false, GEN),
        ])
        .await;
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert_eq!(http.sent().len(), 1);
    assert_eq!(
        http.sent()[0].url.query(),
        Some("names=good.example,missing.example,bad.example")
    );
    assert_eq!(results.iter().filter(|(_, charged)| *charged).count(), 1);
    assert!(matches!(
        results[0].0.result,
        AsyncResult::GenerationMoved { called: false }
    ));
    assert_eq!(results[1].0.result, AsyncResult::NameCheck);
    assert!(results[3].1, "the omitted name accounts for the failed request");
    assert!(matches!(
        results[2].0.result,
        AsyncResult::Answer {
            verdict: StoredVerdict::Clean,
            ..
        }
    ));
    assert!(matches!(
        results[3].0.result,
        AsyncResult::Error {
            kind: ErrorKind::Failed,
            ..
        }
    ));
    assert!(matches!(
        results[4].0.result,
        AsyncResult::Answer {
            verdict: StoredVerdict::Block { .. },
            ..
        }
    ));
    assert!(matches!(
        results[5].0.result,
        AsyncResult::Answer {
            source: Source::Joined,
            ..
        }
    ));
    assert_eq!(c.metrics().errors, 1);
}

#[tokio::test(start_paused = true)]
async fn core_batch_rejection_pauses_once() {
    let http = MockHttp::new(|_| Ok(MockHttp::response(429, &[], b"")));
    let c = make(Role::Core, 0, &http);
    let results = c
        .lookup_queued_batch(&[("one.example", false, GEN), ("two.example", false, GEN)])
        .await;
    assert!(
        results
            .iter()
            .all(|(out, _)| matches!(out.result, AsyncResult::Rejected { .. }))
    );
    assert_eq!(c.metrics().rejected, 1);
    assert!(matches!(c.queue_refusal(), Some(Refusal::Paused { .. })));
    let paused = c
        .lookup_queued_batch(&[("a.example", false, GEN), ("b.example", false, GEN)])
        .await;
    assert!(
        paused
            .iter()
            .all(|(out, charged)| !charged && matches!(out.result, AsyncResult::Paused { .. }))
    );
    assert_eq!(c.metrics().paused, 1);
    assert_eq!(c.inflight(), 0);
}

#[tokio::test(start_paused = true)]
async fn edge_batch_does_not_join_across_a_flush_or_settings_change() {
    for flush in [true, false] {
        let http = echo();
        let c = make(Role::Edge, 5, &http);
        let old = sync(&c, "old.example");
        tokio::pin!(old);
        assert!(futures_util::poll!(old.as_mut()).is_pending());
        assert_eq!(c.inflight(), 1);
        if flush {
            c.flush();
        } else {
            let mut settings = LookupSettings::default();
            settings.limits.max_inflight = 1;
            c.update(
                spec("p", json!({"max_size":10,"max_wait_ms":5}), settings),
                &BTreeMap::new(),
            );
        }
        assert_eq!(sync(&c, "new.example").await.result, SyncResult::LimitsExhausted);
        assert_eq!(source(&old.await), Some(Source::Call));
        assert_eq!(http.sent()[0].url.query(), Some("names=old.example"));
    }
}

#[tokio::test(start_paused = true)]
async fn core_splits_claims_at_the_current_maximum() {
    let http = echo();
    let c = make(Role::Core, 0, &http);
    c.update(
        spec(
            "p",
            json!({"max_size":2,"max_wait_ms":0}),
            LookupSettings::default(),
        ),
        &BTreeMap::new(),
    );
    // Updating the limit preserves the original one-token bucket until it refills.
    tokio::time::advance(Duration::from_secs(1)).await;
    let results = c
        .lookup_queued_batch(&[
            ("a.example", false, GEN),
            ("b.example", false, GEN),
            ("c.example", false, GEN),
            ("d.example", false, GEN),
        ])
        .await;
    assert_eq!(results.iter().filter(|(_, charged)| *charged).count(), 2);
    assert_eq!(http.sent().len(), 2);
    assert!(http.sent().iter().all(|r| r.url.query().unwrap().contains(',')));
}

#[tokio::test(start_paused = true)]
async fn edge_recovery_probes_do_not_wait_for_a_batch() {
    let http = MockHttp::new(|_| Ok(MockHttp::response(429, &[], b"")));
    let c = make(Role::Edge, 10, &http);
    assert!(matches!(
        sync(&c, "first.example").await.result,
        SyncResult::Rejected { paused: false }
    ));
    tokio::time::advance(Duration::from_secs(90)).await;
    let start = Instant::now();
    assert!(matches!(
        sync(&c, "probe.example").await.result,
        SyncResult::Rejected { paused: false }
    ));
    assert_eq!(start.elapsed(), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn edge_batch_respects_a_breaker_opened_while_collecting() {
    let http = MockHttp::new(|_| Ok(MockHttp::response(200, &[], b"{}")));
    let c = make(Role::Edge, 10, &http);
    let mut settings = LookupSettings::default();
    settings.breaker.failures = 1;
    c.update(
        spec("p", json!({"max_size":20,"max_wait_ms":10}), settings),
        &BTreeMap::new(),
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    let old = sync(&c, "old.example");
    tokio::pin!(old);
    assert!(futures_util::poll!(old.as_mut()).is_pending());
    let error = c.lookup_async("failure.example", AsyncOptions::default()).await;
    assert!(matches!(
        error.result,
        AsyncResult::Error {
            kind: ErrorKind::Failed,
            ..
        }
    ));
    assert_eq!(sync(&c, "new.example").await.result, SyncResult::BreakerOpen);
    assert!(matches!(old.await.result, SyncResult::Error { .. }));
    assert_eq!(http.sent()[1].url.query(), Some("names=old.example"));
}

#[tokio::test(start_paused = true)]
async fn edge_window_stops_if_another_call_pauses_the_provider() {
    for status in [429, 401] {
        let http = MockHttp::new(move |_| Ok(MockHttp::response(status, &[], b"")));
        let c = make(Role::Edge, 10, &http);
        c.update(
            spec(
                "p",
                json!({"max_size":20,"max_wait_ms":10}),
                LookupSettings::default(),
            ),
            &BTreeMap::new(),
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        let a = sync(&c, "a.example");
        let b = sync(&c, "b.example");
        tokio::pin!(a, b);
        assert!(futures_util::poll!(a.as_mut()).is_pending());
        assert!(futures_util::poll!(b.as_mut()).is_pending());
        c.lookup_async("other.example", AsyncOptions::default()).await;
        for result in [a.await.result, b.await.result] {
            if status == 429 {
                assert_eq!(result, SyncResult::Rejected { paused: true });
            } else {
                assert!(matches!(
                    result,
                    SyncResult::Error {
                        kind: ErrorKind::InvalidCredentials,
                        ..
                    }
                ));
            }
        }
        assert_eq!(http.sent().len(), 1);
        assert_eq!(c.metrics().calls, 1);
        assert_eq!(c.inflight(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn singleton_fallback_charges_only_the_owner_of_a_failed_flight() {
    for status in [200, 429] {
        let http = MockHttp::new(move |_| Ok(MockHttp::response(status, &[], b"{}")));
        let c = make(Role::Core, 0, &http);
        c.update(spec("p", json!({}), LookupSettings::default()), &BTreeMap::new());
        assert_eq!(c.batch_size(), 1);
        let results = c.lookup_queued_batch(&[("same.example", false, GEN); 2]).await;
        assert_eq!(http.sent().len(), 1);
        assert!(results[0].1);
        assert!(!results[1].1);
        assert_eq!(results[0].0.result, results[1].0.result);
        assert!(matches!(
            results[0].0.result,
            AsyncResult::Error { .. } | AsyncResult::Rejected { .. }
        ));
    }
}
