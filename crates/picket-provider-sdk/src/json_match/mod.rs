//! A shared JSON matcher: a JSONPath (RFC 9535) query and a [`Comparison`], each parsed once
//! from a config and evaluated on each document. `http_json` verdicts and core's SQS message
//! matches use it.
//!
//! A [`Condition`] `{path, is}` holds when **any** value the path selects passes `is`, or, without
//! `is`, when the path selects anything. A path that selects nothing, or only values of another
//! type than the comparison's, doesn't hold.
//!
//! Bounds: the documents are bounded (`http_json` reads a capped body), but a JSONPath query's
//! cost isn't bounded by the document alone. Each extra descendant segment (`..`) multiplies the
//! nodes selected by up to the document's size, each union selector repeats them (`[*,*]` twice:
//! a node list keeps duplicates), and an absolute query inside a filter (`$[?$[*]]`) is
//! evaluated again for every node filtered. Parsing isn't linear either: `serde_json_path`'s parser
//! takes about four times as long for each filter nested in another (`$[?@[?@[?@]]]`; twenty
//! levels take seconds). So, outside string literals, a path has at most [`MAX_DESCENDANTS`] `..`,
//! at most [`MAX_UNION_COMMAS`] commas between union selectors, brackets nested at most
//! [`MAX_NESTING`] deep and no `$` but its first character, checked before it is parsed. That keeps
//! parsing under a millisecond and a query's work within a small multiple of the document's
//! size.
//!
//! The same check refuses a path that ends inside a string literal: `serde_json_path` 0.7 panics
//! on one that ends in an escape (`$['\u`), its string parser being a streaming one.

pub mod compare;

use std::fmt;

use serde_json::Value;

pub use compare::{CompareError, Comparison};

/// The longest path text accepted.
pub const MAX_PATH: usize = 512;
/// The most descendant segments (`..`) in a path.
pub const MAX_DESCENDANTS: usize = 1;
/// The most commas in a path outside string literals (union selectors; this build's filter
/// functions take one argument each).
pub const MAX_UNION_COMMAS: usize = 3;
/// The deepest brackets nest in a path (`$.a[?@.b[?@ == 1]]` is 2).
pub const MAX_NESTING: usize = 4;

/// A parsed JSONPath query.
#[derive(Clone, Debug)]
pub struct JsonPath {
    text: String,
    path: serde_json_path::JsonPath,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PathError {
    #[error("path over {MAX_PATH} bytes")]
    TooLong,
    #[error("at most {MAX_DESCENDANTS} descendant segment (..)")]
    TooManyDescendants,
    #[error("at most {MAX_UNION_COMMAS} union selectors after the first")]
    TooManyUnions,
    #[error("brackets nested over {MAX_NESTING} deep")]
    TooDeep,
    #[error("$ only at the start (no absolute queries inside a filter)")]
    InnerRoot,
    #[error("unterminated string literal")]
    Unterminated,
    #[error("not a JSONPath query: {0}")]
    Invalid(String),
}

impl JsonPath {
    pub fn parse(text: &str) -> Result<Self, PathError> {
        if text.len() > MAX_PATH {
            return Err(PathError::TooLong);
        }
        check_shape(text)?;
        let path = serde_json_path::JsonPath::parse(text).map_err(|e| PathError::Invalid(e.to_string()))?;
        Ok(Self {
            text: text.to_owned(),
            path,
        })
    }

    /// The values the path selects, in document order, duplicates kept.
    pub fn select<'a>(&self, doc: &'a Value) -> Vec<&'a Value> {
        self.path.query(doc).all()
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }
}

impl PartialEq for JsonPath {
    fn eq(&self, other: &Self) -> bool {
        self.text == other.text
    }
}

impl fmt::Display for JsonPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// The module doc's bounds, read from the text before it is parsed: outside string literals,
/// counts `..` and commas, follows bracket depth, finds a `$` past the first character and a
/// string literal left open.
fn check_shape(text: &str) -> Result<(), PathError> {
    let (mut descendants, mut commas, mut depth) = (0, 0, 0usize);
    let mut quote = None;
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match (quote, c) {
            (Some(_), '\\') => {
                chars.next();
            }
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(c),
            (None, '.') if chars.peek().is_some_and(|&(_, n)| n == '.') => {
                chars.next();
                descendants += 1;
            }
            (None, ',') => commas += 1,
            (None, '[') => {
                depth += 1;
                if depth > MAX_NESTING {
                    return Err(PathError::TooDeep);
                }
            }
            (None, ']') => depth = depth.saturating_sub(1),
            (None, '$') if i > 0 => return Err(PathError::InnerRoot),
            _ => {}
        }
    }
    if quote.is_some() {
        return Err(PathError::Unterminated);
    }
    if descendants > MAX_DESCENDANTS {
        return Err(PathError::TooManyDescendants);
    }
    if commas > MAX_UNION_COMMAS {
        return Err(PathError::TooManyUnions);
    }
    Ok(())
}

/// `{path, is}`: holds when any selected value passes `is`, or, without `is`, when the path
/// selects anything.
#[derive(Clone, Debug, PartialEq)]
pub struct Condition {
    pub path: JsonPath,
    pub is: Option<Comparison>,
}

impl Condition {
    /// The first selected value that passes `is` (without `is`, the first selected).
    pub fn first<'a>(&self, doc: &'a Value) -> Option<&'a Value> {
        self.path
            .select(doc)
            .into_iter()
            .find(|v| self.is.as_ref().is_none_or(|c| c.matches(v)))
    }

    pub fn holds(&self, doc: &Value) -> bool {
        self.first(doc).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cond(path: &str, is: Option<&str>) -> Condition {
        Condition {
            path: JsonPath::parse(path).unwrap(),
            is: is.map(|t| Comparison::parse(t).unwrap()),
        }
    }

    #[test]
    fn any_selected_value() {
        let doc = json!({"categories": ["phishing", "malware"], "risk": 8, "matches": [
            {"type": "spam", "score": 2}, {"type": "malware", "score": 9}]});
        assert!(cond("$.categories[*]", Some(r#"== "malware""#)).holds(&doc));
        assert!(!cond("$.categories[*]", Some(r#"== "adware""#)).holds(&doc));
        assert!(cond("$.risk", Some(">= 7")).holds(&doc));
        assert_eq!(
            cond("$.matches[*].score", Some(">= 5")).first(&doc),
            Some(&json!(9))
        );
        assert!(cond("$.matches[?@.type == 'malware']", None).holds(&doc));
        assert!(cond("$..score", Some("> 8")).holds(&doc));
    }

    #[test]
    fn without_is_anything_selected() {
        let doc = json!({"listed": null, "empty": []});
        assert!(cond("$.listed", None).holds(&doc), "null is a value");
        assert!(!cond("$.missing", None).holds(&doc));
        assert!(!cond("$.empty[*]", None).holds(&doc));
    }

    #[test]
    fn nothing_or_other_types() {
        let doc = json!({"risk": "8", "flags": [true, "x"]});
        assert!(!cond("$.missing", Some(">= 7")).holds(&doc));
        assert!(
            !cond("$.risk", Some(">= 7")).holds(&doc),
            "a numeric string isn't a number"
        );
        assert!(!cond("$.flags[*]", Some(">= 0")).holds(&doc));
        assert!(cond("$.flags[*]", Some("== true")).holds(&doc));
    }

    #[test]
    fn refused() {
        assert!(matches!(JsonPath::parse("/risk"), Err(PathError::Invalid(_))));
        assert!(matches!(JsonPath::parse("$.a["), Err(PathError::Invalid(_))));
        assert!(
            matches!(JsonPath::parse("$[?match(@, 'a')]"), Err(PathError::Invalid(_))),
            "no regex functions"
        );
        assert_eq!(
            JsonPath::parse(&format!("$.{}", "a".repeat(MAX_PATH))).unwrap_err(),
            PathError::TooLong
        );
        assert_eq!(
            JsonPath::parse("$..a..b").unwrap_err(),
            PathError::TooManyDescendants
        );
        assert_eq!(
            JsonPath::parse("$[?@..a]..b").unwrap_err(),
            PathError::TooManyDescendants
        );
        assert_eq!(
            JsonPath::parse("$[*,*][*,*][*,*][*,*]").unwrap_err(),
            PathError::TooManyUnions
        );
        assert_eq!(JsonPath::parse("$[?$[*]]").unwrap_err(), PathError::InnerRoot);
        assert_eq!(JsonPath::parse("$[?@ == $.a]").unwrap_err(), PathError::InnerRoot);
        assert!(JsonPath::parse("$[?@[?@[?@[?@]]]]").is_ok());
        assert_eq!(
            JsonPath::parse("$[?@[?@[?@[?@[?@]]]]]").unwrap_err(),
            PathError::TooDeep
        );
        // Checked before parsing: twenty nested filters would take the parser seconds.
        let deep = format!("${}{}", "[?@".repeat(20), "]".repeat(20));
        assert_eq!(JsonPath::parse(&deep).unwrap_err(), PathError::TooDeep);
        assert_eq!(
            JsonPath::parse(&format!("${}", "[?@".repeat(20))).unwrap_err(),
            PathError::TooDeep
        );
    }

    #[test]
    fn string_literals_are_skipped() {
        for ok in [
            "$['a..b,c$']",
            r#"$["x\"..,$"]"#,
            "$[?@.t == 'a,b,c,d,e']",
            "$..a[0,1,2,3]",
            "$",
            "$['$']",
        ] {
            assert!(JsonPath::parse(ok).is_ok(), "{ok}");
        }
        for open in [
            "$['a",
            r#"$["a\""#,
            "$['\\",
            "$['\\u",
            "$[\"\\uD800\\u",
            "$[?@ == '\\u",
        ] {
            assert_eq!(
                JsonPath::parse(open).unwrap_err(),
                PathError::Unterminated,
                "{open}"
            );
        }
        // The nightly fuzz crash (#357): it panicked inside serde_json_path.
        let crash =
            "$.matches[?\r\r\r\r\r\r\r\r\r@.t9pees[?\r\r@.tyeeps[?\r\r\r\r\r\r\r\r\r@.type == '$.m\\u";
        assert_eq!(JsonPath::parse(crash).unwrap_err(), PathError::Unterminated);
        let p = JsonPath::parse("$['a..b']").unwrap();
        assert_eq!(p.select(&json!({"a..b": 1})), vec![&json!(1)]);
        assert_eq!(p.to_string(), "$['a..b']");
    }

    #[test]
    fn rfc9535_functions_without_regex() {
        let doc = json!({"m": [{"t": [1, 2]}, {"t": []}]});
        assert!(cond("$.m[?length(@.t) > 1]", None).holds(&doc));
        assert!(cond("$.m[?count(@.t[*]) == 0]", None).holds(&doc));
    }
}
