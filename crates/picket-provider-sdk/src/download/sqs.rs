//! SQS message payloads delivered to download modules that opt in via
//! [`super::DownloadModule::receives_sqs_messages`].
//!
//! Hosts (`picket-core` and `picket-provider-run`) receive messages with the AWS SQS SDK, map
//! their payload fields into [`SqsMessage`] (never exposing transport tokens such as
//! `ReceiptHandle`), persist matched messages in SQLite before deleting them from SQS, and
//! attach them to [`super::Ctx::sqs`] for the check.
//!
//! Custom [`std::fmt::Debug`] implementations on [`SqsMessage`], [`SqsAttribute`], and
//! [`SqsDelivery`] omit message bodies and attribute values so tracing or error formatting cannot
//! leak queue contents. Modules must still avoid putting raw SQS payloads into error messages,
//! versions, or provider state, and producers must not place secrets in SQS messages.

use std::collections::BTreeMap;
use std::fmt;

use base64::engine::{GeneralPurpose, GeneralPurposeConfig};
use base64::{Engine as _, alphabet};
use bytes::Bytes;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Maximum decoded SQS message size (body plus message attribute names, types, and values): 1 MiB.
pub const MAX_MESSAGE_BYTES: usize = 1 << 20;

/// Maximum number of SQS `MessageAttributes` per message (AWS SQS limit).
pub const MAX_ATTRIBUTES: usize = 10;

/// Why an SQS message body could not be parsed as a JSON notification document.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SqsBodyError {
    #[error("the body isn't JSON")]
    NotJson,
    #[error("the SNS notification's Message isn't JSON")]
    SnsMessageNotJson,
}

impl SqsBodyError {
    /// Stable diagnostic text recorded in queue status when a body is unreadable.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotJson => "the body isn't JSON",
            Self::SnsMessageNotJson => "the SNS notification's Message isn't JSON",
        }
    }
}

/// Parses an SQS message body as JSON, unwrapping an SNS `"Type": "Notification"` envelope's
/// `"Message"` JSON string when present.
///
/// This is the single source of truth shared between SQS trigger condition matching (`sqs.match`)
/// and [`SqsMessage::json`].
pub fn parse_document(body: &str) -> Result<Value, SqsBodyError> {
    let v: Value = serde_json::from_str(body).map_err(|_| SqsBodyError::NotJson)?;
    if v.get("Type").and_then(Value::as_str) == Some("Notification")
        && let Some(Value::String(inner)) = v.get("Message")
    {
        return serde_json::from_str(inner).map_err(|_| SqsBodyError::SnsMessageNotJson);
    }
    Ok(v)
}

/// The typed value of one SQS or SNS message attribute.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SqsAttributeValue {
    /// `String`, `String.*`, `Number`, or `Number.*` attribute values.
    String(String),
    /// `Binary` or `Binary.*` attribute values.
    Binary(Bytes),
}

/// One SQS or SNS `MessageAttributes` entry.
///
/// [`fmt::Debug`] prints `data_type` and byte length only, never the attribute value.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqsAttribute {
    pub data_type: String,
    pub value: SqsAttributeValue,
}

impl fmt::Debug for SqsAttribute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (kind, len) = match &self.value {
            SqsAttributeValue::String(s) => ("string", s.len()),
            SqsAttributeValue::Binary(b) => ("binary", b.len()),
        };
        f.debug_struct("SqsAttribute")
            .field("data_type", &self.data_type)
            .field("kind", &kind)
            .field("bytes", &len)
            .finish()
    }
}

impl SqsAttribute {
    /// Builds a `"String"` attribute.
    pub fn string(value: impl Into<String>) -> Self {
        Self {
            data_type: "String".into(),
            value: SqsAttributeValue::String(value.into()),
        }
    }

    /// Builds a `"Binary"` attribute.
    pub fn binary(value: impl Into<Bytes>) -> Self {
        Self {
            data_type: "Binary".into(),
            value: SqsAttributeValue::Binary(value.into()),
        }
    }

    /// Builds an attribute with an explicit SQS/SNS `data_type` (e.g. `"Number"`, `"String.csv"`).
    pub fn typed(data_type: impl Into<String>, value: SqsAttributeValue) -> Self {
        Self {
            data_type: data_type.into(),
            value,
        }
    }

    /// Returns the string representation for `String`/`Number` attributes.
    pub fn as_str(&self) -> Option<&str> {
        match &self.value {
            SqsAttributeValue::String(s) => Some(s.as_str()),
            SqsAttributeValue::Binary(_) => None,
        }
    }

    /// Returns the raw bytes for `Binary` attributes.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match &self.value {
            SqsAttributeValue::Binary(b) => Some(b.as_ref()),
            SqsAttributeValue::String(_) => None,
        }
    }

    /// Encoded payload size in bytes (`data_type` + value).
    pub fn byte_len(&self) -> usize {
        let value_len = match &self.value {
            SqsAttributeValue::String(s) => s.len(),
            SqsAttributeValue::Binary(b) => b.len(),
        };
        self.data_type.len().saturating_add(value_len)
    }
}

/// One matched SQS message delivered to [`super::DownloadModule::check`].
///
/// [`fmt::Debug`] omits `body` and attribute values.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqsMessage {
    /// SQS `MessageId`.
    pub id: String,
    /// Raw UTF-8 SQS message body (may be JSON, an SNS Notification envelope, or plain text).
    pub body: String,
    /// SQS `SentTimestamp` system attribute, when provided by the queue.
    #[serde(default, with = "crate::time::autosi_opt")]
    pub sent_at: Option<Timestamp>,
    /// SQS FIFO `MessageGroupId` system attribute, when present.
    pub message_group_id: Option<String>,
    /// Host wall-clock time when the message was received and persisted.
    #[serde(with = "crate::time::autosi")]
    pub received_at: Timestamp,
    /// SQS transport `MessageAttributes` returned by `ReceiveMessage`.
    ///
    /// For SNS-to-SQS subscriptions without RawMessageDelivery, SNS places attributes inside the
    /// JSON body's `"MessageAttributes"` field instead; use [`Self::sns_attributes`],
    /// [`Self::all_attributes`], or [`Self::attribute`] to read attributes seamlessly in both
    /// delivery modes.
    pub attributes: BTreeMap<String, SqsAttribute>,
}

impl fmt::Debug for SqsMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let attr_types: Vec<(&str, &str)> = self
            .attributes
            .iter()
            .map(|(k, v)| (k.as_str(), v.data_type.as_str()))
            .collect();
        f.debug_struct("SqsMessage")
            .field("id", &self.id)
            .field("body_bytes", &self.body.len())
            .field("sent_at", &self.sent_at)
            .field("message_group_id", &self.message_group_id)
            .field("received_at", &self.received_at)
            .field("attributes", &attr_types)
            .finish()
    }
}

impl SqsMessage {
    /// Builds a message with no attributes or system metadata (useful in tests).
    pub fn new(id: impl Into<String>, body: impl Into<String>, received_at: Timestamp) -> Self {
        Self {
            id: id.into(),
            body: body.into(),
            sent_at: None,
            message_group_id: None,
            received_at,
            attributes: BTreeMap::new(),
        }
    }

    pub fn with_sent_at(mut self, sent_at: Timestamp) -> Self {
        self.sent_at = Some(sent_at);
        self
    }

    pub fn with_message_group_id(mut self, group_id: impl Into<String>) -> Self {
        self.message_group_id = Some(group_id.into());
        self
    }

    pub fn with_string_attr(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.attributes.insert(name.into(), SqsAttribute::string(value));
        self
    }

    pub fn with_attr(mut self, name: impl Into<String>, attr: SqsAttribute) -> Self {
        self.attributes.insert(name.into(), attr);
        self
    }

    /// Parses `body` with the same rule `sqs.match` uses: direct JSON, or an SNS Notification
    /// envelope's parsed `"Message"` JSON.
    pub fn json(&self) -> Result<Value, SqsBodyError> {
        parse_document(&self.body)
    }

    /// Parses raw `body` as JSON without unwrapping an SNS Notification envelope.
    pub fn raw_json(&self) -> Result<Value, SqsBodyError> {
        serde_json::from_str(&self.body).map_err(|_| SqsBodyError::NotJson)
    }

    /// When `body` is an SNS `"Type": "Notification"` JSON envelope, returns its raw `"Message"`
    /// string (useful when SNS wraps non-JSON text).
    pub fn sns_message(&self) -> Option<String> {
        let v = self.raw_json().ok()?;
        if v.get("Type").and_then(Value::as_str) == Some("Notification") {
            v.get("Message").and_then(Value::as_str).map(str::to_owned)
        } else {
            None
        }
    }

    /// Parses `"MessageAttributes"` from an SNS `"Type": "Notification"` JSON envelope, where SNS
    /// encodes each entry as `{"Type": "...", "Value": "..."}`.
    ///
    /// Returns an empty map when `body` is not an SNS Notification envelope or has no
    /// `"MessageAttributes"` object.
    pub fn sns_attributes(&self) -> BTreeMap<String, SqsAttribute> {
        let mut out = BTreeMap::new();
        let Ok(v) = self.raw_json() else {
            return out;
        };
        if v.get("Type").and_then(Value::as_str) != Some("Notification") {
            return out;
        }
        let Some(map) = v.get("MessageAttributes").and_then(Value::as_object) else {
            return out;
        };
        for (name, entry) in map {
            let Some(obj) = entry.as_object() else {
                continue;
            };
            let Some(data_type) = obj.get("Type").and_then(Value::as_str) else {
                continue;
            };
            let Some(raw_val) = obj.get("Value").and_then(Value::as_str) else {
                continue;
            };
            let is_binary = data_type == "Binary" || data_type.starts_with("Binary.");
            let value = if is_binary {
                match decode_base64(raw_val) {
                    Some(bytes) => SqsAttributeValue::Binary(Bytes::from(bytes)),
                    None => SqsAttributeValue::String(raw_val.to_owned()),
                }
            } else {
                SqsAttributeValue::String(raw_val.to_owned())
            };
            out.insert(name.clone(), SqsAttribute::typed(data_type, value));
        }
        out
    }

    /// Returns merged message attributes from both an SNS Notification envelope's
    /// `"MessageAttributes"` and SQS transport `MessageAttributes` (with SQS transport attributes
    /// taking precedence on duplicate names).
    pub fn all_attributes(&self) -> BTreeMap<String, SqsAttribute> {
        let mut attrs = self.sns_attributes();
        for (k, v) in &self.attributes {
            attrs.insert(k.clone(), v.clone());
        }
        attrs
    }

    /// Looks up a single message attribute by name, checking SQS transport `MessageAttributes`
    /// first and then an SNS Notification envelope's `"MessageAttributes"`.
    pub fn attribute(&self, name: &str) -> Option<SqsAttribute> {
        if let Some(attr) = self.attributes.get(name) {
            return Some(attr.clone());
        }
        self.sns_attributes().remove(name)
    }

    /// Total decoded payload size in bytes (`body` + SQS transport `attributes`).
    pub fn byte_len(&self) -> usize {
        self.attributes.iter().fold(self.body.len(), |acc, (k, v)| {
            acc.saturating_add(k.len()).saturating_add(v.byte_len())
        })
    }
}

/// SQS messages accumulated for this check since the previous clean check.
///
/// [`fmt::Debug`] prints message count, `truncated`, and message IDs only.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqsDelivery {
    /// Matched messages in receive order (oldest first).
    pub messages: Vec<SqsMessage>,
    /// True when per-provider pending storage limits were reached and one or more matched
    /// messages were omitted. Modules must fall back to a full reconciliation check when true.
    pub truncated: bool,
}

impl fmt::Debug for SqsDelivery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ids: Vec<&str> = self.messages.iter().map(|m| m.id.as_str()).collect();
        f.debug_struct("SqsDelivery")
            .field("count", &self.messages.len())
            .field("truncated", &self.truncated)
            .field("ids", &ids)
            .finish()
    }
}

impl SqsDelivery {
    /// A complete (non-truncated) delivery of matched messages.
    pub fn new(messages: Vec<SqsMessage>) -> Self {
        Self {
            messages,
            truncated: false,
        }
    }

    /// A truncated delivery indicating that additional messages did not fit in the pending buffer
    /// and the module should perform a full check.
    pub fn truncated(messages: Vec<SqsMessage>) -> Self {
        Self {
            messages,
            truncated: true,
        }
    }

    /// Returns `Some(&self.messages)` only when the delivery is complete (`!self.truncated`) and
    /// non-empty. `None` indicates the module should fall back to a full check.
    pub fn complete_messages(&self) -> Option<&[SqsMessage]> {
        (!self.truncated && !self.messages.is_empty()).then_some(self.messages.as_slice())
    }
}

/// Decodes an SNS JSON `"Binary"` attribute: standard base64 with its padding, white space
/// skipped. Bits left over in the last character are ignored.
fn decode_base64(input: &str) -> Option<Vec<u8>> {
    const ENGINE: GeneralPurpose = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
    );
    let text: Vec<u8> = input
        .bytes()
        .filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .collect();
    ENGINE.decode(text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Core bounds what it keeps of a queue by this size.
    #[test]
    fn a_messages_size_counts_its_body_and_attributes() {
        let m = SqsMessage {
            body: "12345".into(),
            attributes: BTreeMap::from([
                ("ab".to_owned(), SqsAttribute::string("xyz")),
                ("c".to_owned(), SqsAttribute::binary(vec![1, 2])),
            ]),
            id: String::new(),
            sent_at: None,
            message_group_id: None,
            received_at: Timestamp::UNIX_EPOCH,
        };
        assert_eq!(m.byte_len(), 5 + (2 + 6 + 3) + (1 + 6 + 2));
    }

    #[test]
    fn parses_direct_and_sns_documents() {
        let plain = parse_document(r#"{"group": "malware"}"#).unwrap();
        assert_eq!(plain["group"], "malware");

        let sns_env = json!({
            "Type": "Notification",
            "Message": r#"{"group": "phishing", "files": ["a.txt"]}"#,
            "MessageAttributes": {
                "source_revision_token": {
                    "Type": "String",
                    "Value": "11111111-11111-111-111111111"
                },
                "raw_bin": {
                    "Type": "Binary",
                    "Value": "aGVsbG8="
                }
            }
        })
        .to_string();
        let msg =
            SqsMessage::new("m1", &sns_env, Timestamp::UNIX_EPOCH).with_string_attr("sqs_only", "from-sqs");

        assert_eq!(msg.json().unwrap()["group"], "phishing");
        assert_eq!(msg.raw_json().unwrap()["Type"], "Notification");
        assert_eq!(
            msg.sns_message().as_deref(),
            Some(r#"{"group": "phishing", "files": ["a.txt"]}"#)
        );
        assert_eq!(
            msg.attribute("source_revision_token")
                .as_ref()
                .and_then(SqsAttribute::as_str),
            Some("11111111-11111-111-111111111")
        );
        assert_eq!(
            msg.attribute("raw_bin").as_ref().and_then(SqsAttribute::as_bytes),
            Some(b"hello".as_slice())
        );
        assert_eq!(
            msg.attribute("sqs_only").as_ref().and_then(SqsAttribute::as_str),
            Some("from-sqs")
        );
        let all = msg.all_attributes();
        assert_eq!(all.len(), 3);

        assert_eq!(parse_document("not json"), Err(SqsBodyError::NotJson));
        let bad_sns = json!({"Type": "Notification", "Message": "plain text"}).to_string();
        assert_eq!(parse_document(&bad_sns), Err(SqsBodyError::SnsMessageNotJson));
        let plain_sns = SqsMessage::new("m2", &bad_sns, Timestamp::UNIX_EPOCH);
        assert_eq!(plain_sns.sns_message().as_deref(), Some("plain text"));
    }

    #[test]
    fn debug_redacts_body_and_attribute_values() {
        let msg = SqsMessage::new("m-dbg", "SECRET-BODY-PAYLOAD", Timestamp::UNIX_EPOCH)
            .with_message_group_id("grp-1")
            .with_string_attr("source_revision_token", "SECRET-ATTR-VALUE");
        let dbg = format!("{msg:?}");
        assert!(dbg.contains("m-dbg"), "{dbg}");
        assert!(dbg.contains("grp-1"), "{dbg}");
        assert!(dbg.contains("source_revision_token"), "{dbg}");
        assert!(!dbg.contains("SECRET-BODY-PAYLOAD"), "{dbg}");
        assert!(!dbg.contains("SECRET-ATTR-VALUE"), "{dbg}");

        let delivery = SqsDelivery::new(vec![msg]);
        let ddbg = format!("{delivery:?}");
        assert!(ddbg.contains("m-dbg"), "{ddbg}");
        assert!(!ddbg.contains("SECRET-BODY-PAYLOAD"), "{ddbg}");
        assert_eq!(delivery.complete_messages().map(<[_]>::len), Some(1));
        assert!(SqsDelivery::truncated(vec![]).complete_messages().is_none());
        assert!(SqsDelivery::new(vec![]).complete_messages().is_none());
    }

    #[test]
    fn decodes_base64_attributes() {
        for (text, want) in [
            ("", Some(&b""[..])),
            ("aGVsbG8=", Some(b"hello")),
            (" aGVs\r\n\tbG8 = ", Some(b"hello")),
            ("aGVsbA==", Some(b"hell")),
            ("+/+/", Some(b"\xfb\xff\xbf")),
            // Bits left over in the last character.
            ("aGVsbG9=", Some(b"hello")),
            ("aGVsbB==", Some(b"hell")),
            // Padding missing, short, misplaced or too long.
            ("aGVsbG8", None),
            ("aGVsbA=", None),
            ("aGVsbA", None),
            ("aGVsbG8==", None),
            ("aGVsbA===", None),
            ("aA==aA==", None),
            ("aG=s", None),
            ("a===", None),
            ("====", None),
            ("=", None),
            // Another alphabet, and another space.
            ("-_-_", None),
            ("aGVs\u{a0}bG8=", None),
            ("aGVs\u{b}bG8=", None),
        ] {
            assert_eq!(decode_base64(text).as_deref(), want, "{text:?}");
        }
    }
}
