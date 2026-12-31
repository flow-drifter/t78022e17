//! The SQS SDK uses the feed HTTP pool and DNS resolver, with operation-specific response limits.
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::sync::Arc;

use aws_credential_types::credential_fn::provide_credentials_fn;
use aws_credential_types::provider::error::CredentialsError;
use aws_sdk_sqs::config::{
    BehaviorVersion, Credentials, IdentityCache, Region, StalledStreamProtectionConfig, retry::RetryConfig,
};
use aws_sdk_sqs::error::{ConnectorError, ProvideErrorMetadata, SdkError};
use aws_sdk_sqs::operation::delete_message_batch::DeleteMessageBatchOutput;
use aws_sdk_sqs::types::{DeleteMessageBatchRequestEntry, Message, MessageSystemAttributeName};
use aws_smithy_runtime_api::client::http::{
    HttpConnector, HttpConnectorFuture, SharedHttpConnector, http_client_fn,
};
use aws_smithy_runtime_api::client::orchestrator::{HttpRequest, HttpResponse};
use aws_smithy_types::body::SdkBody;
use futures_util::future::BoxFuture;
use jiff::Timestamp;
use picket_provider_sdk::download::sqs::{
    MAX_ATTRIBUTES, MAX_MESSAGE_BYTES, SqsAttribute, SqsAttributeValue,
};
use tracing::instrument::WithSubscriber;

use super::{DELETE_BATCH, DeleteRound, MessageIds, PollOwner, Received, SqsError, WAIT_SECONDS};
use crate::modules::download::client::{Fault, Http, HttpError, Req};
use crate::state::SharedState;

const MAX_RECEIVE_MESSAGES: u8 = 10;
const SMALL_REPLY_LIMIT: usize = 1 << 20;
// Each of the ten 1 MiB bodies can expand to six JSON bytes per input byte.
// Reserve another MiB for the envelope, IDs, receipt handles and checksums.
const RECEIVE_REPLY_LIMIT: usize = (6 * MAX_RECEIVE_MESSAGES as usize + 1) << 20;
const MAX_MESSAGE_ID: usize = 1024;
const MAX_RECEIPT_HANDLE: usize = 8192;
const MAX_GROUP_ID: usize = 128;
const MAX_ATTRIBUTE_NAME: usize = 256;
const MAX_ATTRIBUTE_TYPE: usize = 256;

type HttpProvider = Arc<dyn Fn() -> BoxFuture<'static, Result<Http, HttpError>> + Send + Sync>;
type CredsProvider = Arc<dyn Fn() -> BoxFuture<'static, Result<Credentials, SqsError>> + Send + Sync>;

/// An SQS client backed by Picket's HTTP transport, response limits, redirect refusal and
/// sanitized diagnostics (`docs/decisions/0080-sqs-on-the-aws-sdk.md`). Shared by Core and the
/// standalone provider runner.
pub struct QueueClient {
    client: aws_sdk_sqs::Client,
    queue_url: String,
}

impl QueueClient {
    /// Builds a client for a single queue with fixed credentials and a pre-built [`Http`] client.
    pub fn new(
        queue_url: String,
        region: String,
        http: Http,
        access_key_id: String,
        secret_access_key: String,
    ) -> Option<Self> {
        let http_provider: HttpProvider = Arc::new(move || {
            let http = http.clone();
            Box::pin(async move { Ok(http) })
        });
        let creds_provider: CredsProvider = Arc::new(move || {
            let creds = Credentials::new(
                access_key_id.clone(),
                secret_access_key.clone(),
                None,
                None,
                "picket",
            );
            Box::pin(async move { Ok(creds) })
        });
        Some(Self {
            client: build_client(region, http_provider, creds_provider)?,
            queue_url,
        })
    }

    /// One client per Core poll task. Each operation reads the queue's route and current credentials.
    pub(super) fn for_core(state: &SharedState, owner: Arc<PollOwner>, region: String) -> Option<Self> {
        let queue_url = owner.queue.queue_url.clone();
        let (http_state, http_owner) = (state.clone(), Arc::clone(&owner));
        let http_provider: HttpProvider =
            Arc::new(move || {
                let (state, owner) = (http_state.clone(), Arc::clone(&http_owner));
                Box::pin(async move {
                    state.feeds.queue_http(&state, owner).await.map_err(|err| {
                        Fault::Refused(format!("cannot build the SQS HTTP client: {err}")).into()
                    })
                })
            });
        let creds_state = state.clone();
        let creds_provider: CredsProvider = Arc::new(move || {
            let (state, owner) = (creds_state.clone(), Arc::clone(&owner));
            Box::pin(async move { super::creds(&state, &owner.queue).await })
        });
        Some(Self {
            client: build_client(region, http_provider, creds_provider)?,
            queue_url,
        })
    }

    /// Long-polls up to 10 messages (`WaitTimeSeconds = 20`) and validates their IDs and receipt
    /// handles before returning any of them.
    pub async fn receive(&self) -> Result<Vec<Received>, SqsError> {
        receive(&self.client, &self.queue_url).await
    }

    /// Deletes `msgs` in batches of [`DELETE_BATCH`], separating transient failures from stale
    /// receipt handles.
    pub async fn delete_all(&self, msgs: &[MessageIds]) -> DeleteRound {
        delete_all(&self.client, &self.queue_url, msgs).await
    }
}

fn build_client(region: String, http: HttpProvider, creds: CredsProvider) -> Option<aws_sdk_sqs::Client> {
    let endpoint = url::Url::parse(&format!("https://sqs.{region}.amazonaws.com/")).ok()?;
    let connector = SharedHttpConnector::new(Transport {
        http,
        endpoint: endpoint.clone(),
    });
    let credentials = provide_credentials_fn(move || {
        let creds = Arc::clone(&creds);
        async move { creds().await.map_err(CredentialsError::provider_error) }
    });
    let config = aws_sdk_sqs::Config::builder()
        .behavior_version(BehaviorVersion::v2026_12_14())
        .region(Region::new(region))
        .endpoint_url(endpoint.as_str())
        .http_client(http_client_fn(move |_, _| connector.clone()))
        .credentials_provider(credentials)
        .identity_cache(IdentityCache::no_cache())
        // Picket bounds each response and enforces the connect, head and body deadlines.
        .stalled_stream_protection(StalledStreamProtectionConfig::disabled())
        .retry_config(RetryConfig::disabled())
        .build();
    Some(aws_sdk_sqs::Client::from_conf(config))
}

#[derive(Clone)]
struct Transport {
    http: HttpProvider,
    endpoint: url::Url,
}

impl fmt::Debug for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqsTransport")
            .field("endpoint", &self.endpoint.as_str())
            .finish()
    }
}

impl HttpConnector for Transport {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let transport = self.clone();
        HttpConnectorFuture::new(async move {
            transport
                .send(request)
                .await
                .map_err(|e| ConnectorError::io(Box::new(e)))
        })
    }
}

fn build_request(endpoint: &url::Url, request: &HttpRequest) -> Result<Req, HttpError> {
    // Check the SDK's destination against the validated queue before sending any credentials.
    if request.uri() != endpoint.as_str() || request.method() != "POST" {
        return Err(Fault::Refused("unexpected SQS destination or method".into()).into());
    }
    let body = request
        .body()
        .bytes()
        .ok_or_else(|| Fault::Refused("expected a buffered SQS request".into()))?;
    let mut req = Req::post(endpoint.clone(), bytes::Bytes::copy_from_slice(body));
    for (name, value) in request.headers().iter() {
        req = req.credential(name, value)?;
    }
    Ok(req)
}

impl Transport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        let is_receive = request.headers().get("x-amz-target") == Some("AmazonSQS.ReceiveMessage");
        let req = build_request(&self.endpoint, &request)?;
        let http = (self.http)().await?;
        let mut resp = http.send_with_redirect_limit(req, 0).await?;
        let mut out = http::Response::new(());
        *out.status_mut() = resp.status;
        *out.headers_mut() = std::mem::take(&mut resp.head.headers);
        let limit = if is_receive && resp.status.is_success() {
            RECEIVE_REPLY_LIMIT
        } else {
            SMALL_REPLY_LIMIT
        };
        let body = resp.bytes_limited(limit).await?;
        HttpResponse::try_from(out.map(|()| SdkBody::from(body)))
            .map_err(|_| Fault::Refused("invalid SQS response headers".into()).into())
    }
}

// SDK error chains and protocol traces may include response bodies and signed headers. Only
// the poller's sanitized diagnostics belong in status. Suppressing the operation's subscriber
// also suppresses transport spans inside it. The poller records the resulting error outside it.
fn error<E: ProvideErrorMetadata + Error + 'static>(e: SdkError<E>) -> SqsError {
    if let Some(raw) = e.raw_response() {
        let status = raw.status().as_u16();
        let code = e.code().unwrap_or_default();
        let code = crate::util::sanitize_for_message(code, 80);
        return SqsError::Failed(if !code.is_empty() {
            format!("SQS answered HTTP {status} ({code})")
        } else if raw.status().is_success() {
            format!("unreadable SQS response (HTTP {status})")
        } else {
            format!("SQS answered HTTP {status}")
        });
    }
    let mut cause = e.source();
    while let Some(err) = cause {
        if let Some(own) = err.downcast_ref::<HttpError>() {
            return match own {
                HttpError::Http(Fault::RouteUnavailable(why)) => SqsError::RouteUnavailable(why.clone()),
                other => SqsError::Failed(other.to_string()),
            };
        }
        if let Some(own) = err.downcast_ref::<SqsError>() {
            return match own {
                SqsError::RouteUnavailable(why) => SqsError::RouteUnavailable(why.clone()),
                SqsError::Failed(why) => SqsError::Failed(why.clone()),
            };
        }
        cause = err.source();
    }
    SqsError::Failed(e.to_string())
}

fn extract_messages(raw: Option<Vec<Message>>) -> Result<Vec<Received>, SqsError> {
    let raw = raw.unwrap_or_default();
    if raw.len() > usize::from(MAX_RECEIVE_MESSAGES) {
        return Err(SqsError::Failed(format!(
            "SQS returned more than {MAX_RECEIVE_MESSAGES} messages"
        )));
    }
    let mut messages = Vec::with_capacity(raw.len());
    for message in raw {
        let (Some(id), Some(receipt)) = (message.message_id, message.receipt_handle) else {
            return Err(SqsError::Failed(
                "SQS message is missing its ID or receipt handle".into(),
            ));
        };
        if id.is_empty()
            || id.len() > MAX_MESSAGE_ID
            || receipt.is_empty()
            || receipt.len() > MAX_RECEIPT_HANDLE
        {
            return Err(SqsError::Failed(
                "SQS message has an invalid ID or receipt handle".into(),
            ));
        }
        let sys_attrs = message.attributes.unwrap_or_default();
        let sent_at = sys_attrs
            .get(&MessageSystemAttributeName::SentTimestamp)
            .and_then(|s| s.parse::<i64>().ok())
            .and_then(|ms| Timestamp::from_millisecond(ms).ok());
        let message_group_id = sys_attrs
            .get(&MessageSystemAttributeName::MessageGroupId)
            .cloned();
        if let Some(ref g) = message_group_id
            && g.len() > MAX_GROUP_ID
        {
            return Err(SqsError::Failed(
                "SQS message has an oversized MessageGroupId".into(),
            ));
        }
        let raw_attrs = message.message_attributes.unwrap_or_default();
        if raw_attrs.len() > MAX_ATTRIBUTES {
            return Err(SqsError::Failed(format!(
                "SQS message has more than {MAX_ATTRIBUTES} attributes"
            )));
        }
        let mut attributes = BTreeMap::new();
        let mut total_bytes = message.body.as_deref().map_or(0, str::len);
        for (name, val) in raw_attrs {
            if name.is_empty() || name.len() > MAX_ATTRIBUTE_NAME {
                return Err(SqsError::Failed(
                    "SQS message attribute has an invalid name".into(),
                ));
            }
            let data_type = val.data_type;
            if data_type.is_empty() || data_type.len() > MAX_ATTRIBUTE_TYPE {
                return Err(SqsError::Failed(
                    "SQS message attribute has an invalid data type".into(),
                ));
            }
            let attr_value = if let Some(s) = val.string_value {
                SqsAttributeValue::String(s)
            } else if let Some(b) = val.binary_value {
                SqsAttributeValue::Binary(bytes::Bytes::from(b.into_inner()))
            } else {
                return Err(SqsError::Failed(
                    "SQS message attribute is missing its value".into(),
                ));
            };
            let attr = SqsAttribute::typed(data_type, attr_value);
            total_bytes = total_bytes
                .saturating_add(name.len())
                .saturating_add(attr.byte_len());
            attributes.insert(name, attr);
        }
        if total_bytes > MAX_MESSAGE_BYTES {
            return Err(SqsError::Failed(format!(
                "SQS message exceeds {MAX_MESSAGE_BYTES} bytes"
            )));
        }
        messages.push(Received {
            ids: MessageIds { id, receipt },
            body: message.body,
            sent_at,
            message_group_id,
            attributes,
        });
    }
    Ok(messages)
}

pub(super) async fn receive(client: &aws_sdk_sqs::Client, queue: &str) -> Result<Vec<Received>, SqsError> {
    let output = client
        .receive_message()
        .queue_url(queue)
        .max_number_of_messages(i32::from(MAX_RECEIVE_MESSAGES))
        .wait_time_seconds(i32::from(WAIT_SECONDS))
        .message_system_attribute_names(MessageSystemAttributeName::SentTimestamp)
        .message_system_attribute_names(MessageSystemAttributeName::MessageGroupId)
        .message_attribute_names("All")
        .send()
        .with_subscriber(tracing::Dispatch::none())
        .await
        .map_err(error)?;
    extract_messages(output.messages)
}

fn collect_delete_results(chunk: &[MessageIds], output: &DeleteMessageBatchOutput, round: &mut DeleteRound) {
    for (i, msg) in chunk.iter().enumerate() {
        let id = i.to_string();
        if let Some(f) = output.failed().iter().find(|f| f.id() == id) {
            let code = crate::util::sanitize_for_message(f.code(), 64);
            if f.sender_fault() || code.to_ascii_lowercase().contains("receipthandle") {
                round.stale.push(msg.clone());
            } else {
                round.retry.push(msg.clone());
            }
            round.error = Some(if code.is_empty() {
                "an entry of a delete failed".into()
            } else {
                format!("an entry of a delete failed ({code})")
            });
        } else if !output.successful().iter().any(|s| s.id() == id) {
            round.retry.push(msg.clone());
            round.error = Some("SQS did not confirm a delete entry".into());
        }
    }
}

async fn delete(
    client: &aws_sdk_sqs::Client,
    queue: &str,
    chunk: &[MessageIds],
    round: &mut DeleteRound,
) -> Result<(), SqsError> {
    let entries = chunk
        .iter()
        .enumerate()
        .map(|(i, m)| {
            DeleteMessageBatchRequestEntry::builder()
                .id(i.to_string())
                .receipt_handle(&m.receipt)
                .build()
                .map_err(|_| SqsError::Failed("invalid SQS delete entry".into()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let output = client
        .delete_message_batch()
        .queue_url(queue)
        .set_entries(Some(entries))
        .send()
        .with_subscriber(tracing::Dispatch::none())
        .await
        .map_err(error)?;
    collect_delete_results(chunk, &output, round);
    Ok(())
}

pub(super) async fn delete_all(
    client: &aws_sdk_sqs::Client,
    queue: &str,
    msgs: &[MessageIds],
) -> DeleteRound {
    let mut round = DeleteRound::default();
    for chunk in msgs.chunks(DELETE_BATCH) {
        if let Err(e) = delete(client, queue, chunk, &mut round).await {
            round.retry.extend_from_slice(chunk);
            if e.is_route_unavailable() {
                round.route_unavailable = true;
            } else {
                round.error = Some(e.to_string());
            }
        }
    }
    round
}

#[cfg(test)]
mod tests {
    use aws_sdk_sqs::types::{BatchResultErrorEntry, DeleteMessageBatchResultEntry};
    use aws_smithy_runtime_api::http::StatusCode;
    use aws_smithy_types::error::ErrorMetadata;

    use super::*;

    #[derive(Debug)]
    struct TestServiceError {
        meta: ErrorMetadata,
    }

    impl fmt::Display for TestServiceError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "SECRET-SERVICE-TEXT")
        }
    }

    impl Error for TestServiceError {}

    impl ProvideErrorMetadata for TestServiceError {
        fn meta(&self) -> &ErrorMetadata {
            &self.meta
        }
    }

    #[test]
    fn build_request_refuses_unexpected_destination_method_or_unbuffered_body() {
        let endpoint = url::Url::parse("https://sqs.us-east-1.amazonaws.com/").unwrap();
        let mut ok = HttpRequest::new(SdkBody::from(b"{}".as_slice()));
        ok.set_method("POST").unwrap();
        ok.set_uri(endpoint.as_str()).unwrap();
        ok.headers_mut().insert("authorization", "AWS4-HMAC-SHA256 sig");
        let req = build_request(&endpoint, &ok).unwrap();
        assert_eq!(req.url, endpoint);
        assert!(req.headers.iter().all(|h| h.credential));

        let mut bad_host = HttpRequest::new(SdkBody::from(b"{}".as_slice()));
        bad_host.set_method("POST").unwrap();
        bad_host.set_uri("https://evil.example/").unwrap();
        assert!(matches!(
            build_request(&endpoint, &bad_host),
            Err(HttpError::Http(Fault::Refused(_)))
        ));

        let mut bad_path = HttpRequest::new(SdkBody::from(b"{}".as_slice()));
        bad_path.set_method("POST").unwrap();
        bad_path
            .set_uri("https://sqs.us-east-1.amazonaws.com/other")
            .unwrap();
        assert!(matches!(
            build_request(&endpoint, &bad_path),
            Err(HttpError::Http(Fault::Refused(_)))
        ));

        let mut bad_method = HttpRequest::new(SdkBody::from(b"{}".as_slice()));
        bad_method.set_method("GET").unwrap();
        bad_method.set_uri(endpoint.as_str()).unwrap();
        assert!(matches!(
            build_request(&endpoint, &bad_method),
            Err(HttpError::Http(Fault::Refused(_)))
        ));

        let mut unbuffered = HttpRequest::new(SdkBody::taken());
        unbuffered.set_method("POST").unwrap();
        unbuffered.set_uri(endpoint.as_str()).unwrap();
        assert!(matches!(
            build_request(&endpoint, &unbuffered),
            Err(HttpError::Http(Fault::Refused(_)))
        ));
    }

    #[test]
    fn error_redacts_response_bodies_and_preserves_picket_errors() {
        let raw_400 = HttpResponse::new(
            StatusCode::try_from(400).unwrap(),
            SdkBody::from("SECRET-BODY-400"),
        );
        let svc = SdkError::service_error(
            TestServiceError {
                meta: ErrorMetadata::builder()
                    .code("AccessDenied")
                    .message("SECRET-ACCOUNT-123456789012")
                    .build(),
            },
            raw_400,
        );
        assert_eq!(error(svc).to_string(), "SQS answered HTTP 400 (AccessDenied)");

        let raw_503 = HttpResponse::new(
            StatusCode::try_from(503).unwrap(),
            SdkBody::from("<html>SECRET-PROXY-DETAIL</html>"),
        );
        let plain_503 = SdkError::service_error(
            TestServiceError {
                meta: ErrorMetadata::builder().build(),
            },
            raw_503,
        );
        assert_eq!(error(plain_503).to_string(), "SQS answered HTTP 503");

        let raw_200 = HttpResponse::new(
            StatusCode::try_from(200).unwrap(),
            SdkBody::from("SECRET-HTML-BODY"),
        );
        let unreadable_200 = SdkError::<TestServiceError>::response_error(
            std::io::Error::other("SECRET-PARSE-DETAIL"),
            raw_200,
        );
        assert_eq!(
            error(unreadable_200).to_string(),
            "unreadable SQS response (HTTP 200)"
        );

        let cred_err = SdkError::<TestServiceError>::construction_failure(CredentialsError::provider_error(
            SqsError::Failed("the AWS keys' secrets have no value yet".into()),
        ));
        assert_eq!(
            error(cred_err).to_string(),
            "the AWS keys' secrets have no value yet"
        );

        let http_err = SdkError::<TestServiceError>::dispatch_failure(ConnectorError::io(Box::new(
            HttpError::from(Fault::Refused("redirects are not allowed".into())),
        )));
        assert_eq!(error(http_err).to_string(), "redirects are not allowed");
    }

    #[test]
    fn extract_messages_rejects_missing_empty_or_oversized_fields() {
        let valid = Message::builder()
            .message_id("m1")
            .receipt_handle("rh1")
            .body("{}")
            .build();
        let ok = extract_messages(Some(vec![valid.clone(); 10])).unwrap();
        assert_eq!(ok.len(), 10);
        assert_eq!(
            (
                ok[0].ids.id.as_str(),
                ok[0].ids.receipt.as_str(),
                ok[0].body.as_deref()
            ),
            ("m1", "rh1", Some("{}"))
        );

        let missing = Message::builder().message_id("m2").build();
        assert!(extract_messages(Some(vec![valid.clone(), missing])).is_err());

        let empty_id = Message::builder().message_id("").receipt_handle("rh2").build();
        assert!(extract_messages(Some(vec![valid.clone(), empty_id])).is_err());

        let empty_rh = Message::builder().message_id("m2").receipt_handle("").build();
        assert!(extract_messages(Some(vec![valid.clone(), empty_rh])).is_err());

        let long_id = Message::builder()
            .message_id("x".repeat(MAX_MESSAGE_ID + 1))
            .receipt_handle("rh2")
            .build();
        assert!(extract_messages(Some(vec![valid.clone(), long_id])).is_err());

        let long_rh = Message::builder()
            .message_id("m2")
            .receipt_handle("x".repeat(MAX_RECEIPT_HANDLE + 1))
            .build();
        assert!(extract_messages(Some(vec![valid, long_rh])).is_err());
    }

    #[test]
    fn extract_messages_keeps_system_and_message_attributes_and_enforces_limits() {
        use aws_sdk_sqs::types::MessageAttributeValue;
        use aws_smithy_types::Blob;

        let msg = Message::builder()
            .message_id("m-attr")
            .receipt_handle("rh-attr")
            .body(r#"{"group":"g1"}"#)
            .attributes(MessageSystemAttributeName::SentTimestamp, "1700000000123")
            .attributes(MessageSystemAttributeName::MessageGroupId, "group-a")
            .message_attributes(
                "source_revision_token",
                MessageAttributeValue::builder()
                    .data_type("String")
                    .string_value("rev-123")
                    .build()
                    .unwrap(),
            )
            .message_attributes(
                "bin_attr",
                MessageAttributeValue::builder()
                    .data_type("Binary")
                    .binary_value(Blob::new(vec![1_u8, 2, 3]))
                    .build()
                    .unwrap(),
            )
            .build();
        let out = extract_messages(Some(vec![msg])).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].sent_at,
            Timestamp::from_millisecond(1_700_000_000_123).ok()
        );
        assert_eq!(out[0].message_group_id.as_deref(), Some("group-a"));
        assert_eq!(
            out[0]
                .attributes
                .get("source_revision_token")
                .and_then(SqsAttribute::as_str),
            Some("rev-123")
        );
        assert_eq!(
            out[0].attributes.get("bin_attr").and_then(SqsAttribute::as_bytes),
            Some([1_u8, 2, 3].as_slice())
        );

        let oversized_body = Message::builder()
            .message_id("m-big")
            .receipt_handle("rh-big")
            .body("x".repeat(MAX_MESSAGE_BYTES + 1))
            .build();
        assert!(extract_messages(Some(vec![oversized_body])).is_err());

        let mut too_many = Message::builder()
            .message_id("m-many")
            .receipt_handle("rh-many")
            .body("{}");
        for i in 0..=MAX_ATTRIBUTES {
            too_many = too_many.message_attributes(
                format!("k{i}"),
                MessageAttributeValue::builder()
                    .data_type("String")
                    .string_value("v")
                    .build()
                    .unwrap(),
            );
        }
        assert!(extract_messages(Some(vec![too_many.build()])).is_err());
    }

    #[test]
    fn collect_delete_results_handles_empty_codes_stale_transient_and_omitted() {
        let chunk = vec![
            MessageIds {
                id: "ok".into(),
                receipt: "r0".into(),
            },
            MessageIds {
                id: "empty-code".into(),
                receipt: "r1".into(),
            },
            MessageIds {
                id: "stale".into(),
                receipt: "r2".into(),
            },
            MessageIds {
                id: "omitted".into(),
                receipt: "r3".into(),
            },
        ];
        let output = DeleteMessageBatchOutput::builder()
            .successful(DeleteMessageBatchResultEntry::builder().id("0").build().unwrap())
            .failed(
                BatchResultErrorEntry::builder()
                    .id("1")
                    .sender_fault(false)
                    .code("")
                    .build()
                    .unwrap(),
            )
            .failed(
                BatchResultErrorEntry::builder()
                    .id("2")
                    .sender_fault(true)
                    .code("ReceiptHandleIsInvalid")
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        let mut round = DeleteRound::default();
        collect_delete_results(&chunk[..2], &output, &mut round);
        assert_eq!(round.error.as_deref(), Some("an entry of a delete failed"));

        let mut round = DeleteRound::default();
        collect_delete_results(&chunk, &output, &mut round);
        let retry_ids: Vec<&str> = round.retry.iter().map(|m| m.id.as_str()).collect();
        let stale_ids: Vec<&str> = round.stale.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(retry_ids, vec!["empty-code", "omitted"]);
        assert_eq!(stale_ids, vec!["stale"]);
        assert_eq!(round.error.as_deref(), Some("SQS did not confirm a delete entry"));

        let next_message = MessageIds {
            id: "next".into(),
            receipt: "r4".into(),
        };
        let next_output = DeleteMessageBatchOutput::builder()
            .set_successful(Some(vec![]))
            .failed(
                BatchResultErrorEntry::builder()
                    .id("0")
                    .sender_fault(false)
                    .code("Throttled")
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        collect_delete_results(&[next_message], &next_output, &mut round);
        let retry_ids: Vec<_> = round.retry.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(retry_ids, ["empty-code", "omitted", "next"]);
        assert_eq!(round.stale[0].id, "stale");
        assert_eq!(
            round.error.as_deref(),
            Some("an entry of a delete failed (Throttled)")
        );
    }
}
