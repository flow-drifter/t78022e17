//! Why something failed, as an edge tells core. The edge knows resources by their IDs only, so a
//! reason keeps them apart from its text, and core writes their names. Text from outside (an error, a
//! file) is only ever text: no name gets into it.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Most parts [`Reason::capped`] keeps.
const MAX_PARTS: usize = 64;

/// Text with resources in it. In JSON a string or, with a resource in it, the list of its parts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(from = "Wire")]
pub struct Reason(Vec<Part>);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Part {
    Text(String),
    Resource(Resource),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resource {
    pub kind: ResourceKind,
    pub id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Bundle,
    LookupProvider,
    Upstream,
    ForwardZone,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Wire {
    Text(String),
    Parts(Vec<Part>),
}

impl From<Wire> for Reason {
    fn from(w: Wire) -> Self {
        match w {
            Wire::Text(t) => t.into(),
            Wire::Parts(p) => Self(p),
        }
    }
}

impl Reason {
    pub fn text(mut self, text: impl fmt::Display) -> Self {
        let text = text.to_string();
        match self.0.last_mut() {
            _ if text.is_empty() => {}
            Some(Part::Text(t)) => t.push_str(&text),
            _ => self.0.push(Part::Text(text)),
        }
        self
    }

    pub fn resource(mut self, kind: ResourceKind, id: &str) -> Self {
        let id = id.to_owned();
        self.0.push(Part::Resource(Resource { kind, id }));
        self
    }

    pub fn bundle(self, id: &str) -> Self {
        self.resource(ResourceKind::Bundle, id)
    }

    pub fn lookup_provider(self, id: &str) -> Self {
        self.resource(ResourceKind::LookupProvider, id)
    }

    /// `self`, then `other`.
    pub fn then(self, other: &Reason) -> Self {
        other.0.iter().fold(self, |r, p| match p {
            Part::Text(t) => r.text(t),
            Part::Resource(x) => r.resource(x.kind, &x.id),
        })
    }

    /// `all` with `between` them.
    pub fn join(all: impl IntoIterator<Item = Reason>, between: &str) -> Self {
        let mut all = all.into_iter();
        let first = all.next().unwrap_or_default();
        all.fold(first, |r, x| r.text(between).then(&x))
    }

    pub fn parts(&self) -> &[Part] {
        &self.0
    }

    /// At most `max` bytes and [`MAX_PARTS`] of it. `cut` shortens a text to what is left.
    pub fn capped(&self, max: usize, cut: impl Fn(&str, usize) -> String) -> Self {
        let (mut out, mut room) = (Self::default(), max);
        for p in self.0.iter().take(MAX_PARTS) {
            let len = match p {
                Part::Text(t) => {
                    out = out.text(cut(t, room));
                    t.len()
                }
                // Half an ID names nothing.
                Part::Resource(r) if r.id.len() > room => return out.text('…'),
                Part::Resource(r) => {
                    out = out.resource(r.kind, &r.id);
                    r.id.len()
                }
            };
            room = room.saturating_sub(len);
            if room == 0 {
                break;
            }
        }
        out
    }

    pub fn resources(&self) -> impl Iterator<Item = &Resource> {
        self.0.iter().filter_map(|p| match p {
            Part::Resource(r) => Some(r),
            Part::Text(_) => None,
        })
    }

    pub fn contains(&self, text: &str) -> bool {
        self.to_string().contains(text)
    }
}

/// The `reason` in `detail` (an event's or a condition's), if it has resources in it.
pub fn reason_of(detail: &serde_json::Value) -> Option<Reason> {
    let r = detail.get("reason").filter(|r| r.is_array())?;
    Reason::deserialize(r).ok()
}

/// Makes every `reason` in `detail` the text that `write` gives for it.
pub fn write_reasons(detail: &mut serde_json::Value, write: &impl Fn(&Reason) -> String) {
    if let Some(r) = reason_of(detail) {
        detail["reason"] = write(&r).into();
    }
    match detail {
        serde_json::Value::Object(m) => m.values_mut().for_each(|v| write_reasons(v, write)),
        serde_json::Value::Array(a) => a.iter_mut().for_each(|v| write_reasons(v, write)),
        _ => {}
    }
}

/// With the resources' IDs.
impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|p| match p {
            Part::Text(t) => f.write_str(t),
            Part::Resource(r) => f.write_str(&r.id),
        })
    }
}

impl From<String> for Reason {
    fn from(text: String) -> Self {
        Self::default().text(text)
    }
}

impl From<&str> for Reason {
    fn from(text: &str) -> Self {
        Self::default().text(text)
    }
}

impl From<Reason> for serde_json::Value {
    fn from(r: Reason) -> Self {
        serde_json::to_value(&r).unwrap_or_default()
    }
}

impl Serialize for Reason {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.resources().next().is_none() {
            s.collect_str(self)
        } else {
            self.0.serialize(s)
        }
    }
}

/// Core serves it with the names in it, as text.
impl schemars::JsonSchema for Reason {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Reason".into()
    }

    fn json_schema(g: &mut schemars::SchemaGenerator) -> schemars::Schema {
        String::json_schema(g)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_a_string_until_a_resource_is_in_it() {
        let plain = Reason::from("no ").text("space");
        assert_eq!(serde_json::to_string(&plain).unwrap(), r#""no space""#);
        let r = Reason::from("bundle ").bundle("ads").text(": ").text("timeout");
        let json = r#"["bundle ",{"kind":"bundle","id":"ads"},": timeout"]"#;
        assert_eq!(serde_json::to_string(&r).unwrap(), json);
        assert_eq!(r.to_string(), "bundle ads: timeout");
        for x in [plain, r, Reason::default()] {
            let json = serde_json::to_string(&x).unwrap();
            assert_eq!(serde_json::from_str::<Reason>(&json).unwrap(), x);
        }
    }

    #[test]
    fn text_that_looks_like_a_resource_stays_text() {
        let said = r#"{"kind":"bundle","id":"ads"}"#;
        let r: Reason = serde_json::from_value(Reason::from(said).into()).unwrap();
        assert_eq!(r.resources().count(), 0);
        assert_eq!(r.to_string(), said);
    }

    #[test]
    fn it_is_capped_in_bytes_and_parts() {
        let cut = |t: &str, max: usize| t.chars().take(max).collect::<String>();
        let r = Reason::from("abc").bundle("ads").text("def").bundle("gone");
        assert_eq!(r.capped(100, cut), r);
        assert_eq!(r.capped(7, cut), Reason::from("abc").bundle("ads").text("d"));
        assert_eq!(r.capped(5, cut), Reason::from("abc…"));
        let many = (0..1000).fold(Reason::default(), |r, _| r.bundle(""));
        assert_eq!(many.capped(100, cut).parts().len(), MAX_PARTS);
    }

    #[test]
    fn every_reason_in_a_detail_is_written() {
        let r = serde_json::json!(["in ", {"kind": "bundle", "id": "ads"}]);
        let mut detail = serde_json::json!({"list": [{"detail": {"reason": r}}], "reason": "plain", "in": r});
        write_reasons(&mut detail, &ToString::to_string);
        let written =
            serde_json::json!({"list": [{"detail": {"reason": "in ads"}}], "reason": "plain", "in": r});
        assert_eq!(detail, written);
    }

    #[test]
    fn joined_and_nested_reasons_keep_their_resources() {
        let two = Reason::join(["a", "b"].map(|b| Reason::default().bundle(b)), ", ");
        let r = Reason::from("in ").then(&two).text(".");
        assert_eq!(r.to_string(), "in a, b.");
        assert_eq!(
            r.resources().map(|x| x.id.as_str()).collect::<Vec<_>>(),
            ["a", "b"]
        );
    }
}
