//! The signals that stop core and the edge.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::Notify;

/// SIGTERM and SIGINT, watched from before the start. tokio turns a signal's delivery on before it
/// registers the listener, and one in between reaches nobody: at the first line of a start that is no
/// moment at which a program is stopped, as it is right after one.
pub struct Stop {
    started: Arc<AtomicBool>,
    asked: Arc<Notify>,
}

impl Stop {
    /// Watches from now on. A signal before [`Stop::asked`] ends the process (exit code 0).
    pub fn watch() -> std::io::Result<Self> {
        let (mut term, mut int) = (signal(SignalKind::terminate())?, signal(SignalKind::interrupt())?);
        let stop = Self {
            started: Arc::default(),
            asked: Arc::default(),
        };
        let (started, asked) = (stop.started.clone(), stop.asked.clone());
        // A task of its own: a start can block for long.
        tokio::spawn(async move {
            tokio::select! {
                _ = term.recv() => {}
                _ = int.recv() => {}
            }
            if !started.load(Relaxed) {
                // As the signal alone would: nothing waits for what the start is doing.
                tracing::info!("stopped during the start");
                std::process::exit(0);
            }
            asked.notify_one();
        });
        Ok(stop)
    }

    /// Waits for the signal, from the end of the start on: from this call, not from the first poll, or a
    /// signal that comes while the program shuts down for another reason would cut that short.
    pub fn asked(self) -> impl Future<Output = ()> {
        self.started.store(true, Relaxed);
        async move { self.asked.notified().await }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_start_is_over_before_the_first_poll() {
        let stop = Stop::watch().unwrap();
        let started = stop.started.clone();
        assert!(!started.load(Relaxed));
        let _asked = stop.asked();
        assert!(started.load(Relaxed));
    }
}
