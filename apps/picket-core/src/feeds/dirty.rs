//! Bundles a feed change made dirty (feeds.md §3 step 4: `feed.updated` → debounced bundle
//! builds and browser-list rewrites; core.md §3: debounced 10 s). The compiler (bundles.md §2)
//! registers a [`BuildSink`]; each dirty bundle reaches it once its feeds have been quiet for
//! [`DELAY`], and at the latest [`MAX_WAIT`] after the first change of a burst.
//!
//! The set is in memory: after a restart the compiler builds every bundle whose last version
//! records an older run for a member feed than that feed's newest run that changed entries
//! (bundles.md §2 "At start"), so nothing a restart loses goes unbuilt.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwapOption;

use crate::scheduler::Debouncer;

/// Quiet time before a dirty bundle is handed to the compiler.
pub const DELAY: Duration = Duration::from_secs(10);
/// The longest a bundle waits while its feeds keep changing.
pub const MAX_WAIT: Duration = Duration::from_secs(60);

/// What the compiler receives.
pub trait BuildSink: Send + Sync + 'static {
    /// `bundle` should be rebuilt: `feeds` changed since it was marked.
    fn build(&self, bundle: &str, feeds: Vec<String>);
}

#[derive(Default)]
struct DirtyState {
    pending: BTreeMap<String, BTreeSet<String>>,
    /// Active `flush()` or debounce callbacks handing removed bundles to the build sink: while
    /// non-zero, a bundle has left `pending` but may not have reached the compiler yet.
    dispatching: usize,
}

struct DispatchFinish {
    state: Arc<Mutex<DirtyState>>,
    activity: Arc<tokio::sync::watch::Sender<u64>>,
}

impl Drop for DispatchFinish {
    fn drop(&mut self) {
        if let Ok(mut s) = self.state.lock() {
            s.dispatching = s.dispatching.saturating_sub(1);
        }
        self.activity.send_modify(|n| *n = n.wrapping_add(1));
    }
}

/// The dirty bundles and their debouncer.
#[derive(Clone)]
pub struct Dirty {
    state: Arc<Mutex<DirtyState>>,
    sink: Arc<ArcSwapOption<Box<dyn BuildSink>>>,
    debounce: Debouncer<String>,
    /// Bumped whenever `pending` or `dispatching` changes ([`Dirty::activity`]).
    activity: Arc<tokio::sync::watch::Sender<u64>>,
    /// When true, `mark` records bundles in `pending` without arming the debounce timer and any
    /// already-armed debounce timer skips removing pending entries (tests controlling when
    /// `flush()` hands dirty bundles to the compiler).
    #[cfg(any(test, feature = "testkit"))]
    debounce_paused: Arc<std::sync::atomic::AtomicBool>,
}

impl Default for Dirty {
    fn default() -> Self {
        Self::new(DELAY, MAX_WAIT)
    }
}

impl Dirty {
    pub fn new(delay: Duration, max_wait: Duration) -> Self {
        let state: Arc<Mutex<DirtyState>> = Arc::default();
        let sink: Arc<ArcSwapOption<Box<dyn BuildSink>>> = Arc::default();
        let activity = Arc::new(tokio::sync::watch::Sender::new(0));
        #[cfg(any(test, feature = "testkit"))]
        let debounce_paused = Arc::new(std::sync::atomic::AtomicBool::new(false));
        #[cfg(any(test, feature = "testkit"))]
        let paused2 = Arc::clone(&debounce_paused);
        let (st2, s2, act2) = (state.clone(), sink.clone(), activity.clone());
        let debounce = Debouncer::with_max_wait(delay, max_wait, move |bundle: String| {
            let Some(sink) = s2.load_full() else {
                tracing::debug!(bundle = %bundle, "bundle dirty; no compiler registered yet");
                return;
            };
            let feeds = st2.lock().ok().and_then(|mut s| {
                #[cfg(any(test, feature = "testkit"))]
                if paused2.load(std::sync::atomic::Ordering::Acquire) {
                    return None;
                }
                let feeds = s.pending.remove(&bundle)?;
                s.dispatching += 1;
                Some(feeds)
            });
            if let Some(feeds) = feeds {
                let _finish = DispatchFinish {
                    state: st2.clone(),
                    activity: act2.clone(),
                };
                sink.build(&bundle, feeds.into_iter().collect());
            }
        });
        Self {
            state,
            sink,
            debounce,
            activity,
            #[cfg(any(test, feature = "testkit"))]
            debounce_paused,
        }
    }

    /// Registers the compiler. Bundles already pending are triggered again rather than handed
    /// over at once: each reaches the compiler when its quiet time runs out, at most [`DELAY`]
    /// from now (sooner when its burst's [`MAX_WAIT`] ends first). [`Dirty::flush`] hands them
    /// over immediately.
    pub fn set_sink(&self, sink: Box<dyn BuildSink>) {
        self.sink.store(Some(Arc::new(sink)));
        let bundles: Vec<String> = self
            .state
            .lock()
            .map(|s| s.pending.keys().cloned().collect())
            .unwrap_or_default();
        for b in bundles {
            self.debounce.trigger(b);
        }
    }

    /// Marks `bundles` dirty because `feed` changed. Bounded by the number of bundles.
    pub fn mark(&self, bundles: &[String], feed: &str) {
        if bundles.is_empty() {
            return;
        }
        if let Ok(mut s) = self.state.lock() {
            for b in bundles {
                let feeds = s.pending.entry(b.clone()).or_default();
                if feeds.len() < 4096 {
                    feeds.insert(feed.to_string());
                }
            }
        }
        #[cfg(any(test, feature = "testkit"))]
        let skip_debounce = self.debounce_paused.load(std::sync::atomic::Ordering::Acquire);
        #[cfg(not(any(test, feature = "testkit")))]
        let skip_debounce = false;
        if !skip_debounce {
            for b in bundles {
                if !self.debounce.trigger(b.clone()) {
                    tracing::warn!(bundle = %b, "too many dirty bundles at once");
                }
            }
        }
        self.activity.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Pauses or resumes the debounce timer on [`Dirty::mark`] and already-armed debounce
    /// callbacks so tests can keep marked bundles in `pending` until explicitly handed off by
    /// [`Dirty::flush`]. Resuming re-arms the debouncer for any bundles still pending.
    #[doc(hidden)]
    #[cfg(any(test, feature = "testkit"))]
    pub fn set_debounce_paused(&self, paused: bool) {
        // Synchronize with `state` so an in-flight timer callback either completes before the
        // pause takes effect or observes `paused == true` before touching `pending`.
        let to_arm: Vec<String> = self
            .state
            .lock()
            .map(|s| {
                self.debounce_paused
                    .store(paused, std::sync::atomic::Ordering::Release);
                if paused {
                    Vec::new()
                } else {
                    s.pending.keys().cloned().collect()
                }
            })
            .unwrap_or_default();
        for b in to_arm {
            if !self.debounce.trigger(b.clone()) {
                tracing::warn!(bundle = %b, "too many dirty bundles at once");
            }
        }
    }

    /// The bundles waiting for a build, with the feeds that changed.
    pub fn pending(&self) -> BTreeMap<String, BTreeSet<String>> {
        self.state.lock().map(|s| s.pending.clone()).unwrap_or_default()
    }

    /// True when no bundle waits in the dirty set and none is being handed off to the build sink.
    pub fn idle(&self) -> bool {
        self.state
            .lock()
            .map(|s| s.pending.is_empty() && s.dispatching == 0)
            .unwrap_or(true)
    }

    /// Changes whenever what [`Dirty::pending`] or [`Dirty::idle`] reports may have changed.
    pub fn activity(&self) -> tokio::sync::watch::Receiver<u64> {
        self.activity.subscribe()
    }

    /// Takes a bundle's pending mark (a compiler that builds on its own schedule).
    pub fn take(&self, bundle: &str) -> Option<BTreeSet<String>> {
        let taken = self.state.lock().ok().and_then(|mut s| s.pending.remove(bundle));
        if taken.is_some() {
            self.activity.send_modify(|n| *n = n.wrapping_add(1));
        }
        taken
    }

    /// Hands every pending bundle to the compiler now, without waiting for its quiet time (tests
    /// that drive pending work to its end). Their timers still run out later and find nothing.
    /// Without a compiler registered, nothing moves.
    pub fn flush(&self) {
        let Some(sink) = self.sink.load_full() else { return };
        let pending = self
            .state
            .lock()
            .map(|mut s| {
                let taken = std::mem::take(&mut s.pending);
                if !taken.is_empty() {
                    s.dispatching += 1;
                }
                taken
            })
            .unwrap_or_default();
        if pending.is_empty() {
            return;
        }
        let _finish = DispatchFinish {
            state: self.state.clone(),
            activity: self.activity.clone(),
        };
        for (bundle, feeds) in pending {
            sink.build(&bundle, feeds.into_iter().collect());
        }
    }

    /// Temporarily detaches the build sink so tests can save feeds without debounced automatic
    /// dispatch racing a manual build job; dropping the guard restores the sink.
    #[cfg(any(test, feature = "testkit"))]
    pub fn suppress_dispatch(&self) -> DispatchGuard {
        let prev = self.sink.swap(None);
        DispatchGuard {
            dirty: self.clone(),
            prev,
        }
    }
}

/// Restores [`Dirty`]'s build sink when dropped after suppressing automatic dispatch in tests.
#[cfg(any(test, feature = "testkit"))]
pub struct DispatchGuard {
    dirty: Dirty,
    prev: Option<Arc<Box<dyn BuildSink>>>,
}

#[cfg(any(test, feature = "testkit"))]
impl Drop for DispatchGuard {
    fn drop(&mut self) {
        self.dirty.sink.store(self.prev.take());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Builds = Arc<Mutex<Vec<(String, Vec<String>)>>>;
    struct Recorder(Builds);
    impl BuildSink for Recorder {
        fn build(&self, bundle: &str, feeds: Vec<String>) {
            self.0.lock().unwrap().push((bundle.to_string(), feeds));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn debounced_with_a_maximum_wait() {
        let d = Dirty::new(Duration::from_secs(10), Duration::from_secs(30));
        let got = Arc::new(Mutex::new(Vec::new()));
        d.set_sink(Box::new(Recorder(got.clone())));
        d.mark(&["block-common".into()], "f1");
        tokio::time::sleep(Duration::from_secs(5)).await;
        d.mark(&["block-common".into()], "f2");
        tokio::time::sleep(Duration::from_secs(8)).await;
        assert!(
            got.lock().unwrap().is_empty(),
            "still within 10 s of the last change"
        );
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(
            got.lock().unwrap().clone(),
            vec![(
                "block-common".to_string(),
                vec!["f1".to_string(), "f2".to_string()]
            )]
        );
        // A bundle whose feeds keep changing still builds within the maximum wait.
        for _ in 0..10 {
            d.mark(&["b2".into()], "f3");
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        assert!(got.lock().unwrap().iter().any(|(b, _)| b == "b2"));
    }

    #[tokio::test(start_paused = true)]
    async fn kept_until_a_compiler_registers() {
        let d = Dirty::new(Duration::from_secs(10), Duration::from_secs(30));
        d.mark(&["b".into()], "f");
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert_eq!(d.pending().len(), 1);
        let got = Arc::new(Mutex::new(Vec::new()));
        d.set_sink(Box::new(Recorder(got.clone())));
        tokio::time::sleep(Duration::from_secs(11)).await;
        assert_eq!(got.lock().unwrap().len(), 1);
        assert!(d.pending().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn flush_hands_over_at_once_and_only_once() {
        let d = Dirty::new(Duration::from_secs(10), Duration::from_secs(30));
        let got = Arc::new(Mutex::new(Vec::new()));
        d.set_sink(Box::new(Recorder(got.clone())));
        d.mark(&["b".into()], "f");
        d.flush();
        assert_eq!(
            got.lock().unwrap().clone(),
            vec![("b".to_string(), vec!["f".to_string()])]
        );
        assert!(d.pending().is_empty());
        // Its timer runs out later and finds nothing more to hand over.
        tokio::time::sleep(Duration::from_secs(11)).await;
        assert_eq!(got.lock().unwrap().len(), 1);
    }

    /// #144 item 17: `Dirty::idle()` stays false while a bundle is being handed off to the build
    /// sink (either via `flush()` or the debounce timer), and `activity()` bumps on mark and end.
    #[tokio::test(start_paused = true)]
    async fn idle_stays_false_during_sink_dispatch_and_activity_signals_changes() {
        struct InspectSink {
            dirty: Dirty,
            saw_idle_during_build: Arc<Mutex<Vec<bool>>>,
        }
        impl BuildSink for InspectSink {
            fn build(&self, _bundle: &str, _feeds: Vec<String>) {
                self.saw_idle_during_build.lock().unwrap().push(self.dirty.idle());
            }
        }

        let d = Dirty::new(Duration::from_secs(10), Duration::from_secs(30));
        let saw_idle = Arc::new(Mutex::new(Vec::new()));
        d.set_sink(Box::new(InspectSink {
            dirty: d.clone(),
            saw_idle_during_build: saw_idle.clone(),
        }));
        let mut act = d.activity();
        act.borrow_and_update();
        assert!(d.idle());

        // `flush()` hand-off keeps `idle()` false until the sink returns.
        d.mark(&["b1".into()], "f1");
        assert!(!d.idle());
        assert!(act.has_changed().unwrap(), "mark bumps activity");
        act.borrow_and_update();
        d.flush();
        assert!(d.idle());
        assert!(act.has_changed().unwrap(), "flush end bumps activity");
        act.borrow_and_update();

        // Debounced hand-off keeps `idle()` false until the sink returns.
        d.mark(&["b2".into()], "f2");
        assert!(!d.idle());
        act.borrow_and_update();
        tokio::time::sleep(Duration::from_secs(11)).await;
        assert!(d.idle());
        assert!(act.has_changed().unwrap(), "debounce end bumps activity");
        assert_eq!(*saw_idle.lock().unwrap(), vec![false, false]);
    }

    /// Already-armed debounce timers must honor `set_debounce_paused(true)` before removing a
    /// later mark for the same bundle, and resuming re-arms dispatch for remaining pending marks.
    #[tokio::test(start_paused = true)]
    async fn armed_debounce_timer_honors_pause_for_later_mark() {
        let d = Dirty::new(Duration::from_secs(10), Duration::from_secs(30));
        let got = Arc::new(Mutex::new(Vec::new()));
        d.set_sink(Box::new(Recorder(got.clone())));

        // Arm the 10 s timer for `b`, clear the first mark, pause debounce, and add a later mark
        // before the original 10 s timer fires.
        d.mark(&["b".into()], "f1");
        d.flush();
        assert_eq!(got.lock().unwrap().len(), 1);
        assert!(d.idle());

        d.set_debounce_paused(true);
        d.mark(&["b".into()], "f2");
        assert!(!d.idle());

        // Let the already-armed 10 s timer expire: it must not remove or dispatch the later mark.
        tokio::time::sleep(Duration::from_secs(15)).await;
        assert_eq!(
            got.lock().unwrap().len(),
            1,
            "already-armed timer must not dispatch while debounce is paused"
        );
        assert!(
            d.pending().get("b").is_some_and(|fs| fs.contains("f2")),
            "later mark stays in pending while debounce is paused"
        );
        assert!(!d.idle());

        // Resuming re-arms the debouncer and dispatches the pending mark.
        d.set_debounce_paused(false);
        tokio::time::sleep(Duration::from_secs(11)).await;
        assert!(d.idle());
        assert_eq!(
            got.lock().unwrap().clone(),
            vec![
                ("b".to_string(), vec!["f1".to_string()]),
                ("b".to_string(), vec!["f2".to_string()]),
            ]
        );
    }
}
