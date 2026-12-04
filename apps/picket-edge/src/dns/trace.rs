//! Request-relative query timings. Ready paths keep their scratch spans inline. Only admitted
//! records materialize a Vec, and only a newly spawned upstream task needs an owned recorder.
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use picket_api::duration::as_micros_u64;
use picket_api::logs::{MAX_TRACE_SOURCE, MAX_TRACE_SPANS, RequestTrace, TraceSpan};
use smallvec::SmallVec;

#[derive(Default)]
struct State {
    spans: SmallVec<[TraceSpan; 6]>,
    truncated: bool,
}

impl State {
    fn next_id(&mut self) -> Option<u8> {
        if self.spans.len() >= MAX_TRACE_SPANS {
            self.truncated = true;
            return None;
        }
        u8::try_from(self.spans.len()).ok()
    }
}

pub(super) struct Recorder {
    origin: Instant,
    state: Mutex<State>,
}

impl Recorder {
    pub(super) fn new(origin: Instant) -> Self {
        Self {
            origin,
            state: Mutex::default(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn take(&self) -> RequestTrace {
        let state = std::mem::take(&mut *self.state());
        RequestTrace {
            spans: state.spans.into_vec(),
            truncated: state.truncated,
            delivery: None,
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct Trace<'a> {
    recorder: Option<&'a Recorder>,
    parent: Option<u8>,
}

impl<'a> Trace<'a> {
    pub(super) fn root(recorder: Option<&'a Recorder>) -> Self {
        Self {
            recorder,
            parent: None,
        }
    }

    pub(super) fn begin(self, operation: &'static str, source: Option<&Arc<str>>) -> Span<'a> {
        let slot = self.recorder.and_then(|r| {
            let mut state = r.state();
            let id = state.next_id()?;
            let source = source.filter(|s| {
                let fits = s.len() <= MAX_TRACE_SOURCE;
                state.truncated |= !fits;
                fits
            });
            state.spans.push(TraceSpan {
                id,
                parent: self.parent,
                operation: operation.into(),
                source: source.cloned(),
                start_us: as_micros_u64(r.origin.elapsed()),
                duration_us: 0,
                outcome: "cancelled".into(),
                role: None,
                fail_mode: None,
                cached: None,
            });
            Some((r, id))
        });
        Span { slot }
    }

    /// The resolution budget cancelled the remaining attempts. The DNS failure may still carry
    /// an earlier upstream's cause for the EDE sent to the client.
    pub(super) fn budget_expired(self) {
        if let Some(r) = self.recorder {
            for span in &mut r.state().spans {
                if span.parent == self.parent
                    && span.operation == "upstream_attempt"
                    && span.outcome == "cancelled"
                {
                    span.outcome = "budget_timeout".into();
                }
            }
        }
    }

    /// The spawned leader can outlive its initiating client. A joiner records only its wait.
    pub(super) fn detached(self) -> Option<Arc<Recorder>> {
        self.recorder.map(|r| Arc::new(Recorder::new(r.origin)))
    }

    /// Import the detached task's attempts once its result reaches the initiating request.
    pub(super) fn append_attempts(self, detached: &Recorder) {
        let Some(r) = self.recorder else { return };
        let mut state = r.state();
        let mut attempts = detached.state();
        state.truncated |= attempts.truncated;
        for mut span in attempts.spans.drain(..) {
            let Some(id) = state.next_id() else { break };
            span.id = id;
            span.parent = self.parent;
            state.spans.push(span);
        }
    }
}

pub(super) struct Span<'a> {
    slot: Option<(&'a Recorder, u8)>,
}

impl<'a> Span<'a> {
    pub(super) fn children(&self) -> Trace<'a> {
        match self.slot {
            Some((r, id)) => Trace {
                recorder: Some(r),
                parent: Some(id),
            },
            None => Trace::default(),
        }
    }

    pub(super) fn attr(&self, f: impl FnOnce(&mut TraceSpan)) {
        if let Some((r, id)) = self.slot {
            f(&mut r.state().spans[usize::from(id)]);
        }
    }

    pub(super) fn end(mut self, outcome: &'static str) {
        self.close(outcome);
    }

    fn close(&mut self, outcome: &'static str) {
        if let Some((r, id)) = self.slot.take() {
            let end = as_micros_u64(r.origin.elapsed());
            let mut state = r.state();
            let s = &mut state.spans[usize::from(id)];
            s.duration_us = end.saturating_sub(s.start_us);
            s.outcome = outcome.into();
        }
    }
}

impl Drop for Span<'_> {
    fn drop(&mut self) {
        self.close("cancelled");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_budget_cutoff_preserves_previous_errors_and_marks_the_pending_attempt() {
        let recorder = Recorder::new(Instant::now());
        let t = Trace::root(Some(&recorder));
        let oversized: Arc<str> = "s".repeat(MAX_TRACE_SOURCE + 1).into();
        t.begin("upstream_attempt", Some(&oversized)).end("connect");
        drop(t.begin("upstream_attempt", None));
        t.budget_expired();
        let kept = recorder.take();
        assert!(kept.truncated && kept.spans[0].source.is_none());
        assert_eq!(kept.spans[0].outcome, "connect");
        assert_eq!(kept.spans[1].outcome, "budget_timeout");
    }

    #[test]
    fn a_full_recorder_marks_and_keeps_the_prefix() {
        let recorder = Recorder::new(Instant::now());
        let trace = Trace::root(Some(&recorder));
        for _ in 0..MAX_TRACE_SPANS + 3 {
            trace.begin("query_filter", None).end("pass");
        }
        let kept = recorder.take();
        assert!(kept.truncated);
        assert_eq!(kept.spans.len(), MAX_TRACE_SPANS);
        assert!(kept.spans.iter().enumerate().all(|(i, s)| usize::from(s.id) == i));
        assert!(serde_json::to_vec(&kept).unwrap().len() <= picket_api::logs::MAX_TRACE_BYTES);
    }
}
