//! Timestamps: RFC 3339 with microseconds, UTC (api.md §5). The adapters and parsers live in
//! `picket_provider_sdk::time`, which download modules use for their stored states too, so one
//! implementation reads and writes every stored form.

pub use picket_provider_sdk::time::*;

#[cfg(any(test, feature = "testkit"))]
#[doc(hidden)]
pub mod golden;

#[cfg(test)]
mod tests {
    use super::golden::{PARSE_OK, PARSE_REJECTED, ROWS, ts_from_nanos};
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Serialize, Deserialize)]
    struct Stored {
        #[serde(with = "micros")]
        at: Timestamp,
        #[serde(with = "micros_opt")]
        maybe: Option<Timestamp>,
    }

    fn read(at: &str) -> Result<Stored, serde_json::Error> {
        let json = serde_json::json!({ "at": at, "maybe": at });
        serde_json::from_value(json)
    }

    /// Golden (F1, F3; plan §5 step 1, unchanged after the move to jiff): the written forms,
    /// truncated to microseconds or seconds, never rounded.
    #[test]
    fn golden_written_forms() {
        for r in ROWS {
            let t = ts_from_nanos(r.nanos);
            assert_eq!(format_micros(&t), r.micros, "{}", r.name);
            assert_eq!(format_secs(&t), r.secs, "{}", r.name);
            assert_eq!(clamp_to_now(t, t), t, "{}", r.name);
            if r.nanos >= 0 {
                let secs = u64::try_from(r.nanos / 1_000_000_000).unwrap();
                let nanos = u32::try_from(r.nanos % 1_000_000_000).unwrap();
                let st = std::time::UNIX_EPOCH + std::time::Duration::new(secs, nanos);
                assert_eq!(picket_helper_api::format_rfc3339_secs(st), r.secs, "{}", r.name);
            }
        }
    }

    /// Golden (F1 through serde): the adapters write F1 and `null`, and read it back as the
    /// instant truncated to microseconds; they also read every F2 form at full precision.
    #[test]
    fn golden_serde_adapters() {
        for r in ROWS {
            let t = ts_from_nanos(r.nanos);
            let truncated = ts_from_nanos(r.nanos - r.nanos.rem_euclid(1_000));
            let json = serde_json::to_string(&Stored {
                at: t,
                maybe: Some(t),
            })
            .unwrap();
            assert_eq!(
                json,
                format!(r#"{{"at":"{0}","maybe":"{0}"}}"#, r.micros),
                "{}",
                r.name
            );
            let back: Stored = serde_json::from_str(&json).unwrap();
            assert_eq!((back.at, back.maybe), (truncated, Some(truncated)), "{}", r.name);
            let none = serde_json::to_string(&Stored { at: t, maybe: None }).unwrap();
            assert_eq!(
                none,
                format!(r#"{{"at":"{}","maybe":null}}"#, r.micros),
                "{}",
                r.name
            );
            let back: Stored = serde_json::from_str(&none).unwrap();
            assert_eq!(back.maybe, None, "{}", r.name);
            let full = read(r.autosi).unwrap();
            assert_eq!((full.at, full.maybe), (t, Some(t)), "{}", r.name);
        }
    }

    /// A text far longer than a date is none, whatever it starts with.
    #[test]
    fn a_long_text_is_no_date() {
        let date = |digits: usize| format!("2026-11-13T10:22:01.{}Z", "5".repeat(digits));
        assert!(parse_rfc3339(&date(43)).is_some(), "64 bytes");
        assert_eq!(parse_rfc3339(&date(44)), None);
    }

    /// Golden (reading RFC 3339): what the adapters accept and refuse.
    #[test]
    fn golden_parse() {
        for (input, want) in PARSE_OK {
            let got = read(input).unwrap_or_else(|e| panic!("{input:?}: {e}"));
            assert_eq!(format_micros(&got.at), *want, "{input:?}");
            assert_eq!(
                got.maybe.as_ref().map(format_micros).as_deref(),
                Some(*want),
                "{input:?}"
            );
        }
        for input in PARSE_REJECTED {
            assert!(read(input).is_err(), "{input:?}");
            let opt: Result<Option<Timestamp>, _> = micros_opt::deserialize(
                &mut serde_json::Deserializer::from_str(&serde_json::to_string(input).unwrap()),
            );
            assert!(opt.is_err(), "{input:?}");
        }
    }

    /// F2 (chrono's default serde form, kept for the JSON that always used it): the writer and
    /// the adapters against the golden table.
    #[test]
    fn autosi_writes_the_golden_form() {
        #[derive(Debug, Serialize, Deserialize)]
        struct Auto {
            #[serde(with = "autosi")]
            at: Timestamp,
            #[serde(with = "autosi_opt")]
            maybe: Option<Timestamp>,
        }
        for r in ROWS {
            let t = ts_from_nanos(r.nanos);
            assert_eq!(format_autosi(&t), r.autosi, "{}", r.name);
            let json = serde_json::to_string(&Auto {
                at: t,
                maybe: Some(t),
            })
            .unwrap();
            assert_eq!(
                json,
                format!(r#"{{"at":"{0}","maybe":"{0}"}}"#, r.autosi),
                "{}",
                r.name
            );
            let back: Auto = serde_json::from_str(&json).unwrap();
            assert_eq!((back.at, back.maybe), (t, Some(t)), "{}", r.name);
            let none = serde_json::to_string(&Auto { at: t, maybe: None }).unwrap();
            assert_eq!(none, format!(r#"{{"at":"{}","maybe":null}}"#, r.autosi));
            let back: Auto = serde_json::from_str(&none).unwrap();
            assert_eq!(back.maybe, None, "{}", r.name);
        }
        let bad: Result<Auto, _> = serde_json::from_str(r#"{"at":1,"maybe":null}"#);
        assert!(bad.is_err());
    }

    /// `parse` tells a real instant past the range from text that isn't one, and reads a leap
    /// second as `:59`.
    #[test]
    fn parse_errors_and_leap_seconds() {
        assert_eq!(parse("9999-12-31T23:59:59Z"), Err(ParseError::OutOfRange));
        assert_eq!(parse("9999-12-30T22:00:01Z"), Err(ParseError::OutOfRange));
        assert_eq!(parse("2026-11-13T10:22Z"), Err(ParseError::Invalid));
        assert_eq!(parse("2026-02-29T00:00:00Z"), Err(ParseError::Invalid));
        assert_eq!(
            parse("2026-11-13T10:22:60.5Z")
                .as_ref()
                .map(format_micros)
                .as_deref(),
            Ok("2026-11-13T10:22:59.500000Z")
        );
    }

    /// `parse` reads what the serde adapters read.
    #[test]
    fn parse_reads_like_the_adapters() {
        for (input, want) in PARSE_OK {
            assert_eq!(format_micros(&parse(input).unwrap()), *want, "{input:?}");
        }
        for input in PARSE_REJECTED {
            assert!(parse(input).is_err(), "{input:?}");
        }
    }

    /// Arithmetic with a duration from config or input saturates at jiff's range ends instead of
    /// panicking.
    #[test]
    fn arithmetic_saturates_at_the_range_ends() {
        let t = ts_from_nanos(1_794_565_321_000_000_000);
        let one = SignedDuration::from_secs(1);
        assert_eq!(
            format_micros(&saturating_add(t, one)),
            "2026-11-13T10:22:02.000000Z"
        );
        assert_eq!(
            format_micros(&saturating_sub(t, one)),
            "2026-11-13T10:22:00.000000Z"
        );
        assert_eq!(saturating_add(t, SignedDuration::MAX), Timestamp::MAX);
        assert_eq!(saturating_add(t, SignedDuration::MIN), Timestamp::MIN);
        assert_eq!(saturating_sub(t, SignedDuration::MAX), Timestamp::MIN);
        assert_eq!(saturating_sub(t, SignedDuration::MIN), Timestamp::MAX);
        // 20,000 years: chrono's range held it, jiff's (years -9999 to 9999) doesn't.
        let long = SignedDuration::from_hours(24 * 366 * 20_000);
        assert_eq!(saturating_add(t, long), Timestamp::MAX);
        assert_eq!(saturating_sub(t, long), Timestamp::MIN);
    }
}
