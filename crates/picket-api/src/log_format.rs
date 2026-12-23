//! The log's event formatter, for core and picket-edge: `tracing`'s own format, bounded.

use std::fmt;

use tracing_subscriber::fmt::format::{Format, Full, Writer};
use tracing_subscriber::fmt::time::FormatTime;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::registry::LookupSpan;

use crate::diag::{CUT, MAX_LINE};

/// `tracing`'s own format, each line cut at twice [`MAX_LINE`] as it is formatted. Whoever writes
/// the line redacts it and cuts it to [`MAX_LINE`] ([`crate::diag::capped`]).
pub struct Capped<T>(pub Format<Full, T>);

impl<S, N, T> FormatEvent<S, N> for Capped<T>
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
    T: FormatTime + Clone,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> fmt::Result {
        // A new `Writer` has no colours of its own.
        let format = self.0.clone().with_ansi(writer.has_ansi_escapes());
        capped_line(&mut writer, |w| format.format_event(ctx, Writer::new(w), event))
    }
}

/// How much of a line is formatted: past [`MAX_LINE`], so that redaction, which comes next, sees
/// whole any secret around the final cut ([`crate::diag::capped`]) and none is left in part.
const MAX_FORMATTED: usize = 2 * MAX_LINE;

/// Writes the line `format` formats to `out`, stopping `format` once the line is over
/// [`MAX_FORMATTED`] bytes: it is cut at a character boundary and ends in `…`. So text a
/// dependency logs, which a client may have chosen, is never held whole.
fn capped_line(
    out: &mut dyn fmt::Write,
    format: impl FnOnce(&mut CappedWriter<'_>) -> fmt::Result,
) -> fmt::Result {
    let mut w = CappedWriter {
        out,
        room: MAX_FORMATTED - CUT.len(),
        cut: false,
    };
    let formatted = format(&mut w);
    if w.cut { w.out.write_str(CUT) } else { formatted }
}

/// What [`capped_line`] gives its formatter: an error once the line is cut.
struct CappedWriter<'a> {
    out: &'a mut dyn fmt::Write,
    room: usize,
    cut: bool,
}

impl fmt::Write for CappedWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.cut {
            return Err(fmt::Error);
        }
        let fits = &s[..s.floor_char_boundary(self.room)];
        self.room -= fits.len();
        self.cut = fits.len() < s.len();
        self.out.write_str(fits)?;
        if self.cut { Err(fmt::Error) } else { Ok(()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diag::capped;

    #[test]
    fn a_long_line_is_cut_while_it_is_written() {
        use fmt::Write as _;
        let mut out = String::new();
        capped_line(&mut out, |w| writeln!(w, "short é")).unwrap();
        assert_eq!(out, "short é\n");

        let mut out = String::new();
        let mut pieces = 0;
        capped_line(&mut out, |w| {
            w.write_str("x")?;
            loop {
                pieces += 1;
                w.write_str("ééé")?;
            }
        })
        .unwrap();
        assert!(
            pieces <= MAX_FORMATTED / 6 + 1,
            "the formatter is stopped: {pieces}"
        );
        assert!(
            out.len() <= MAX_FORMATTED && out.len() > MAX_FORMATTED - 8,
            "{}",
            out.len()
        );
        assert!(out.ends_with("é…\n"));

        let line = capped(out);
        assert!(
            line.len() <= MAX_LINE && line.len() > MAX_LINE - 8,
            "{}",
            line.len()
        );
        assert!(line.ends_with("é…\n"));
    }
}
