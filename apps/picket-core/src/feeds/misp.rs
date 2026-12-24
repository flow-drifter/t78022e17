//! What core reads from a MISP warninglist `list.json` beside picket-rules' parser (feeds.md §4):
//! the list's `type`, its `list` values, and the `picket_first_seen` map of value → date. Read with
//! [`super::json`]: strings of at most [`MAX_STRING`] bytes, nesting of at most [`MAX_DEPTH`],
//! one pass per question, never the whole document in memory. A malformed document is an
//! `InvalidData` error.

use std::io::{self, Read};

use super::json::{JsonError, Limits, Reader};

/// The longest string read (a `list` value, a date, a key).
pub const MAX_STRING: usize = 64 * 1024;
/// The deepest nesting skipped.
pub const MAX_DEPTH: usize = 64;

const LIMITS: Limits = Limits {
    depth: MAX_DEPTH,
    key: MAX_STRING,
    value_string: MAX_STRING,
    skipped_string: MAX_STRING,
    skipped_number: 64,
};

fn string<R: Read>(j: &mut Reader<R>) -> Result<String, JsonError> {
    j.text(MAX_STRING, || JsonError::Syntax("a string is too long".into()))
}

/// The list's `type` (`None` without a string `type`).
pub fn list_type<R: Read>(r: R) -> io::Result<Option<String>> {
    let mut out = None;
    Reader::new(r, LIMITS).document(|j, k| {
        if k == "type" && j.at(b'"')? {
            out = Some(string(j)?);
            Ok(())
        } else {
            j.skip(1)
        }
    })?;
    Ok(out)
}

/// Each string of `list`, in order (non-strings are skipped), and the `type`.
pub fn values<R: Read>(r: R, mut f: impl FnMut(String) -> io::Result<()>) -> io::Result<Option<String>> {
    let mut ty = None;
    Reader::new(r, LIMITS).document(|j, k| {
        match k.as_str() {
            "type" if j.at(b'"')? => ty = Some(string(j)?),
            "list" if j.at(b'[')? => j.array(|j| {
                if j.at(b'"')? {
                    f(string(j)?)
                } else {
                    Ok(j.skip(2)?)
                }
            })?,
            _ => j.skip(1)?,
        }
        Ok::<_, io::Error>(())
    })?;
    Ok(ty)
}

/// Each entry of the top-level `picket_first_seen` object: (value, date text). A non-string date
/// is handed on as an empty text (a date that can't be parsed).
pub fn first_seen<R: Read>(r: R, mut f: impl FnMut(String, String) -> io::Result<()>) -> io::Result<()> {
    Reader::new(r, LIMITS).document(|j, k| {
        if k != "picket_first_seen" || !j.at(b'{')? {
            return Ok(j.skip(1)?);
        }
        j.members(|j, key| {
            let date = if j.at(b'"')? {
                string(j)?
            } else {
                j.skip(2)?;
                String::new()
            };
            f(key, date)
        })
    })
}

/// A MISP export's `picket_feed` object (the feed's settings, feeds.md §4), if it has one.
pub fn picket_feed<R: Read>(r: R) -> io::Result<Option<serde_json::Value>> {
    let mut out = None;
    Reader::new(r, LIMITS).document(|j, k| {
        if k == "picket_feed" && j.at(b'{')? {
            out = Some(j.value(1, &mut 4096)?);
            Ok(())
        } else {
            j.skip(1)
        }
    })?;
    Ok(out)
}

/// Opens a file for one of the readers above.
pub fn open(path: &std::path::Path) -> io::Result<std::fs::File> {
    std::fs::File::open(path)
}

/// A JSON string literal of `s` (for writing MISP lists).
pub fn quote(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = r#"{"description": "x", "list": ["a.example", "b.example", 3, "cé.example"],
        "name": "n", "picket_first_seen": {"a.example": "2021-06-01", "zzz": "2022-01-01", "b.example": 7},
        "type": "hostname", "nested": {"x": [1, {"y": null}]}}"#;

    #[test]
    fn reads_type_values_and_dates() {
        assert_eq!(list_type(DOC.as_bytes()).unwrap().as_deref(), Some("hostname"));
        let mut vs = Vec::new();
        let ty = values(DOC.as_bytes(), |v| {
            vs.push(v);
            Ok(())
        })
        .unwrap();
        assert_eq!(ty.as_deref(), Some("hostname"));
        assert_eq!(vs, vec!["a.example", "b.example", "cé.example"]);
        let mut ds = Vec::new();
        first_seen(DOC.as_bytes(), |k, d| {
            ds.push((k, d));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            ds,
            vec![
                ("a.example".to_string(), "2021-06-01".to_string()),
                ("zzz".to_string(), "2022-01-01".to_string()),
                ("b.example".to_string(), String::new()),
            ]
        );
    }

    #[test]
    fn refuses_bad_documents() {
        for d in [
            "",
            "[]",
            "{",
            r#"{"a": }"#,
            r#"{"a": "x"} trailing"#,
            r#"{"a": "\ud800"}"#,
            r#"{"a": undefined}"#,
        ] {
            assert!(list_type(d.as_bytes()).is_err(), "{d:?}");
        }
        let nested = |n: usize| format!("{{\"a\": {}{}}}", "[".repeat(n), "]".repeat(n));
        assert!(list_type(nested(MAX_DEPTH).as_bytes()).is_ok());
        assert!(list_type(nested(MAX_DEPTH + 1).as_bytes()).is_err());
        let long = format!("{{\"a\": \"{}\"}}", "x".repeat(MAX_STRING + 1));
        assert!(list_type(long.as_bytes()).is_err());
        assert_eq!(list_type(r#"{"list": []}"#.as_bytes()).unwrap(), None);
        let pf = picket_feed(
            r#"{"list": [], "picket_feed": {"id": "x", "safety_check_against": ["a"], "n": 1.5, "b": true}}"#
                .as_bytes(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(pf["id"], "x");
        assert_eq!(pf["safety_check_against"][0], "a");
        assert!(picket_feed(DOC.as_bytes()).unwrap().is_none());
        assert_eq!(quote("a\"b"), "\"a\\\"b\"");
    }
}
