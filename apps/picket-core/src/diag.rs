//! Core's diagnostics (#369): every `tracing` line is redacted where it is written, so stderr
//! (journald, Docker's log) holds the same redacted text any later reader gets. Resolved secret
//! values become their references and credentials of known shapes are scrubbed
//! ([`picket_provider_sdk::secrets::redact_line`]).

use std::io::{self, Write};

use tracing_subscriber::fmt::MakeWriter;

/// The writer [`init`] gives `tracing`'s formatter: one [`Line`] per event.
#[derive(Clone, Copy, Debug, Default)]
pub struct Redacting;

impl<'a> MakeWriter<'a> for Redacting {
    type Writer = Line<io::Stderr>;

    fn make_writer(&'a self) -> Self::Writer {
        Line::new(io::stderr())
    }
}

/// One formatted event: collected, then redacted and written in one piece when dropped. The
/// formatter writes each event through its own writer, so a line is never redacted in parts.
pub struct Line<W: Write> {
    buf: Vec<u8>,
    out: W,
}

impl<W: Write> Line<W> {
    /// A line that is written to `out`.
    pub fn new(out: W) -> Self {
        Self { buf: Vec::new(), out }
    }
}

impl<W: Write> Write for Line<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<W: Write> Drop for Line<W> {
    fn drop(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        let text = picket_provider_sdk::secrets::redact_line(&String::from_utf8_lossy(&self.buf));
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a lost diagnostic line has nowhere to go"
        )]
        let _ = self
            .out
            .write_all(text.as_bytes())
            .and_then(|()| self.out.flush());
    }
}

/// Installs core's `tracing` subscriber: the `PICKET_CORE_LOG` filter (default `info`), lines
/// redacted on their way to stderr.
pub fn init() {
    let filter = tracing_subscriber::EnvFilter::try_from_env("PICKET_CORE_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    #[expect(
        clippy::let_underscore_must_use,
        reason = "global tracing subscriber may already be initialized"
    )]
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(Redacting)
        .try_init();
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    /// A shared buffer the test reads back.
    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);

    impl Write for Sink {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn events_are_redacted_before_they_are_written() {
        let sink = Sink::default();
        let make = {
            let sink = sink.clone();
            move || Line::new(sink.clone())
        };
        let subscriber = tracing_subscriber::fmt()
            .with_writer(make)
            .with_ansi(false)
            .without_time()
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(
                url = "https://ann:pw@feeds.example/list?token=t0k",
                "fetch failed"
            );
            tracing::warn!("refused: authorization: Bearer abc");
        });
        let out = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        assert!(
            !out.contains("pw@") && !out.contains("t0k") && !out.contains("abc"),
            "{out}"
        );
        assert!(
            out.contains("https://[redacted]@feeds.example/list?token=[redacted]"),
            "{out}"
        );
        assert!(out.contains("refused: authorization: [redacted]\n"), "{out}");
        assert!(out.ends_with('\n'), "{out}");
    }
}
