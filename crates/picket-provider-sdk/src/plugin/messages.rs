//! The messages between a plugin and its host, over the plugin's stdin and stdout.
//!
//! A frame is two lengths (little-endian `u32`), a header of JSON and raw bytes, which are a request's
//! body or a piece of an answer's. The plugin begins with [`Hello`], the host answers with one [`Job`],
//! and the plugin ends with its [`Outcome`]. In between it asks [`Question`]s, several at once if it
//! likes: the host answers each with [`ToPlugin::Answer`], whose value has the type that the question names.
//!
//! Those that can hold a secret have no `Debug`.
//!
//! Most types are the SDK's own, so a change to one of them can change a message. The test
//! `the_messages_of_this_protocol` holds a copy of each and fails then: raise [`PROTOCOL`]. A new field that
//! is left out without a value needs that only in a type with `deny_unknown_fields`.

use std::collections::BTreeMap;
use std::io::{Error, Read};
use std::time::Duration;

use ::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use bytes::Bytes;
use jiff::Timestamp;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::download::http::Body;
use crate::download::store::{Expect, Schedule};
use crate::download::{
    ChangeTime, CheckError, ConfigDescription, FileCheck, Header, ModuleDescription, OnRedirect,
    ProviderCheck, Req, Resp, SqsDelivery,
};
use crate::http;
use crate::lookup::{self, Answer, DnsServer, HttpResponse, LookupError};
use crate::time::{autosi, autosi_opt};

/// Raised with each change of a message. A host runs only plugins with its own.
pub const PROTOCOL: u32 = 2;
/// The largest frame from a plugin: a listing of 100,000 files has about 7 MB.
pub const MAX_TO_HOST: usize = 32 << 20;
/// The largest frame to a plugin: 16 MiB of SQS messages, escaped as JSON.
pub const MAX_TO_PLUGIN: usize = 128 << 20;
/// The most of an answer's body in one frame.
pub const PIECE: usize = 256 << 10;

/// The plugin's first frame. It stays as it is in every protocol, so that a host can tell which one a
/// plugin has.
#[derive(Debug, Serialize, Deserialize)]
pub struct Hello {
    pub picket_plugin: u32,
}

#[derive(Serialize, Deserialize)]
pub enum ToPlugin {
    Job(Box<Job>),
    /// To the question `id`.
    Answer {
        id: u64,
        answer: Value,
    },
    /// For [`Job::Lookups`].
    Lookups(Lookups),
}

/// What the host tells a plugin that serves lookups.
#[derive(Serialize, Deserialize)]
pub enum Lookups {
    /// A lookup provider that the next calls are for, or its new configuration. The number stands for its
    /// [`LookupCtx`](crate::lookup::LookupCtx).
    Provider {
        provider: u64,
        name: String,
        config: Value,
        secrets: BTreeMap<String, String>,
    },
    /// Its context is gone, and what the module kept there.
    Forget { provider: u64 },
    /// [`ToHost::Found`]
    Call {
        call: u64,
        provider: u64,
        names: Vec<String>,
        batch: bool,
        /// Until the host gives the call up.
        left: Option<Duration>,
    },
    /// The host has given the call up.
    Cancel { call: u64 },
    /// [`ToHost::Alive`]
    Ping,
}

/// What a process is started for.
#[derive(Serialize, Deserialize)]
pub enum Job {
    /// [`Outcome::Module`]
    DescribeModule,
    /// [`Outcome::Config`]
    DescribeConfig { config: Value },
    /// [`Outcome::Settings`]
    DescribeSettings { config: Value },
    /// Lookups until the host ends the process ([`Lookups`]).
    Lookups,
    /// [`Outcome::Check`]
    Check {
        ctx: Context,
        config: Value,
        #[serde(default, with = "crate::download::maybe_null")]
        state: Option<Value>,
        feeds: Vec<FileCheck>,
        select: Vec<String>,
    },
    /// [`Outcome::History`]
    History {
        ctx: Context,
        config: Value,
        file: String,
    },
    /// [`Outcome::Maintain`]
    Maintain {
        ctx: Context,
        config: Value,
        task: String,
    },
}

/// What a [`Ctx`](crate::download::Ctx) has from its start. Its staging directory is the process's working
/// directory.
#[derive(Serialize, Deserialize)]
pub struct Context {
    pub provider: String,
    pub max_download: u64,
    #[serde(with = "autosi")]
    pub now: Timestamp,
    #[serde(default, with = "autosi_opt")]
    pub last_ok: Option<Timestamp>,
    /// The most new files the host takes ([`Question::Wanted`]).
    pub new_files: Option<usize>,
    pub sqs: Option<SqsDelivery>,
    /// The secrets in the configuration by their names, for the texts that the module removes them from
    /// itself ([`redact_resolved`](crate::secrets::redact_resolved)).
    pub secrets: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
pub enum ToHost {
    Ask {
        id: u64,
        question: Question,
    },
    /// The wait or the download of the question `id` is over, or nobody reads on in its answer.
    Over {
        id: u64,
    },
    Done(Box<Outcome>),
    /// The answers to a call, by name.
    Found {
        call: u64,
        answers: Result<Vec<(String, Answer)>, LookupError>,
    },
    Alive,
}

#[derive(Serialize, Deserialize)]
pub enum Question {
    /// `Result<Head, HttpError>`. The frame has the request's body, and [`Self::More`] gets the answer's.
    Http(Request),
    /// The next piece of the answer to the request `of`: `Result<bool, HttpError>`, false at its end.
    More {
        of: u64,
    },
    /// `When`: the end of the running pause of the provider's scope.
    Held,
    /// `()`: the server asked for a pause.
    Pause(#[serde(with = "autosi")] Timestamp),
    /// [`Now`]
    Now,
    /// `bool`: the host takes this new file.
    Wanted(String),
    /// `Option<String>`: why there is no room for so many bytes more.
    Room(u64),
    /// `()`: the module has asked for the scratch folder.
    ScratchGiven,
    /// `()` when the check has its slots again after a wait, which [`ToHost::Over`] ends.
    Waiting,
    /// The same for a download.
    Downloading,
    /// `Result<_, StoreError>` with what the method of [`Store`](crate::download::store::Store) gives.
    Secret(String),
    SecretNames,
    PutSecret(String, String, Expect),
    DeleteSecret(String, Expect),
    Tasks,
    Schedule(String, Schedule),
    CancelTask(String),
    /// `Result<LookupHead, HttpError>` for a lookup provider. The frames have the bodies.
    LookupHttp {
        provider: u64,
        request: Request,
        timeout: Duration,
        max_body: usize,
    },
    /// `Result<(), DnsClientError>`. The frames have the query and its answer.
    Dns {
        provider: u64,
        server: DnsServer,
        timeout: Duration,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Outcome {
    Module(Described),
    LookupModule(DescribedLookup),
    Settings(Result<lookup::ConfigDescription, String>),
    Config(Result<ConfigDescription, String>),
    Check {
        check: Result<ProviderCheck, CheckError>,
        /// [`Ctx::listing_incomplete`](crate::download::Ctx::listing_incomplete)
        incomplete: Option<String>,
    },
    History(Result<Vec<ChangeTime>, CheckError>),
    Maintain(Result<(), CheckError>),
}

/// What a plugin says of itself.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Described {
    pub module: ModuleDescription,
    /// The plugin's own version, for the administrator.
    pub version: String,
}

/// The same of a lookup module.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DescribedLookup {
    pub module: lookup::ModuleDescription,
    pub version: String,
}

/// The head of a lookup's response.
#[derive(Debug, Serialize, Deserialize)]
pub struct LookupHead {
    pub status: u16,
    pub headers: Vec<HeaderText>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Now {
    #[serde(with = "autosi")]
    pub now: Timestamp,
    pub synced: bool,
}

/// A time, if there is one.
#[derive(Debug, Serialize, Deserialize)]
pub struct When(#[serde(with = "autosi_opt")] pub Option<Timestamp>);

/// A header's name and value, each byte of which is one character: it needn't be UTF-8.
pub type HeaderText = (String, String);

/// A [`Req`] without its body.
#[derive(Serialize, Deserialize)]
pub struct Request {
    method: String,
    url: String,
    /// With [`Header::credential`].
    headers: Vec<(HeaderText, bool)>,
    body: bool,
    on_redirect: OnRedirect,
}

/// A response's head.
#[derive(Debug, Serialize, Deserialize)]
pub struct Head {
    pub status: u16,
    pub headers: Vec<HeaderText>,
    pub url: String,
    pub redirects: usize,
}

fn header_text(name: &HeaderName, value: &HeaderValue) -> HeaderText {
    (
        name.to_string(),
        value.as_bytes().iter().copied().map(char::from).collect(),
    )
}

fn header((name, value): &HeaderText) -> Option<(HeaderName, HeaderValue)> {
    let value: Option<Vec<u8>> = value.chars().map(|c| u8::try_from(c).ok()).collect();
    let name = HeaderName::from_bytes(name.as_bytes()).ok()?;
    Some((name, HeaderValue::from_bytes(&value?).ok()?))
}

fn header_map(headers: &[HeaderText]) -> Option<HeaderMap> {
    // One name can have several values.
    let mut map = HeaderMap::new();
    for h in headers {
        let (name, value) = header(h)?;
        map.append(name, value);
    }
    Some(map)
}

impl Request {
    /// `req` and its body.
    pub fn of(req: Req) -> (Self, Bytes) {
        let request = Self {
            method: req.method.to_string(),
            url: req.url.to_string(),
            headers: req
                .headers
                .iter()
                .map(|h| (header_text(&h.name, &h.value), h.credential))
                .collect(),
            body: req.body.is_some(),
            on_redirect: req.on_redirect,
        };
        (request, req.request.body.unwrap_or_default())
    }

    /// `None` when it isn't a request.
    pub fn with_body(self, body: Bytes) -> Option<Req> {
        let headers = self.headers.iter().map(|(h, credential)| {
            let (name, mut value) = header(h)?;
            value.set_sensitive(*credential);
            Some(Header {
                name,
                value,
                credential: *credential,
            })
        });
        Some(Req {
            request: http::Request {
                method: Method::from_bytes(self.method.as_bytes()).ok()?,
                url: Url::parse(&self.url).ok()?,
                headers: headers.collect::<Option<_>>()?,
                body: self.body.then_some(body),
            },
            on_redirect: self.on_redirect,
        })
    }
}

impl LookupHead {
    pub fn of(resp: &HttpResponse) -> Self {
        Self {
            status: resp.status.as_u16(),
            headers: resp.headers.iter().map(|(n, v)| header_text(n, v)).collect(),
        }
    }

    /// The response with `body`. `None` when it isn't one.
    pub fn with_body(self, body: Bytes) -> Option<HttpResponse> {
        let head = http::Head {
            status: StatusCode::from_u16(self.status).ok()?,
            headers: header_map(&self.headers)?,
        };
        Some(HttpResponse { head, body })
    }
}

impl Head {
    pub fn of(resp: &Resp) -> Self {
        Self {
            status: resp.status.as_u16(),
            headers: resp.headers.iter().map(|(n, v)| header_text(n, v)).collect(),
            url: resp.url.to_string(),
            redirects: resp.redirects,
        }
    }

    /// The response with `body`. `None` when it isn't one.
    pub fn with_body(self, body: Body) -> Option<Resp> {
        Some(Resp {
            head: http::Head {
                status: StatusCode::from_u16(self.status).ok()?,
                headers: header_map(&self.headers)?,
            },
            url: Url::parse(&self.url).ok()?,
            redirects: self.redirects,
            body,
        })
    }
}

/// `header` and `bytes` as one frame.
pub fn frame(header: &impl Serialize, bytes: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut out = vec![0u8; 8];
    serde_json::to_writer(&mut out, header)?;
    let lengths = [out.len() - 8, bytes.len()].map(u32::try_from);
    let [Ok(head), Ok(rest)] = lengths else {
        return Err(Error::other("a message over 4 GiB"));
    };
    out.splice(..8, [head.to_le_bytes(), rest.to_le_bytes()].concat());
    out.extend_from_slice(bytes);
    Ok(out)
}

/// The two lengths a frame begins with, at most `max` together.
pub fn lengths(start: [u8; 8], max: usize) -> std::io::Result<(usize, usize)> {
    let [a, b, c, d, e, f, g, h] = start;
    let (head, rest) = (u32::from_le_bytes([a, b, c, d]), u32::from_le_bytes([e, f, g, h]));
    let (head, rest) = (head as usize, rest as usize);
    if head == 0 || head.saturating_add(rest) > max {
        return Err(Error::other(
            "something that isn't a message, or one that is too large",
        ));
    }
    Ok((head, rest))
}

/// The header and the bytes of a frame whose header has `head` bytes.
pub fn parse<T: DeserializeOwned>(frame: Vec<u8>, head: usize) -> std::io::Result<(T, Bytes)> {
    let mut frame = Bytes::from(frame);
    let bytes = frame.split_off(head.min(frame.len()));
    let header = serde_json::from_slice(&frame)
        .map_err(|e| Error::other(format!("a message that can't be read: {e}")))?;
    Ok((header, bytes))
}

/// The next frame, for blocking code.
pub fn read<T: DeserializeOwned>(from: &mut impl Read, max: usize) -> std::io::Result<(T, Bytes)> {
    let mut start = [0; 8];
    from.read_exact(&mut start)?;
    let (head, rest) = lengths(start, max)?;
    let mut frame = vec![0; head + rest];
    from.read_exact(&mut frame)?;
    parse(frame, head)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::json;

    use super::*;
    use crate::download::store::{Secret, StoreError, Task};
    use crate::download::{
        BlobFile, CheckOutcome, HttpError, LastRun, Listing, OverDownloadLimit, SqsAttribute, SqsMessage,
        StagedFile,
    };
    use crate::http::HttpError as Fault;
    use crate::lookup::{BatchSettings, DnsClientError, Expect as Expected, SelfTest, Verdict};
    use crate::upstream::UpstreamProtocol;

    /// The messages of [`PROTOCOL`], as they are sent.
    const MESSAGES: &str = include_str!("messages.txt");

    fn at() -> Timestamp {
        "2026-12-31T10:00:00.5Z".parse().unwrap()
    }

    fn context() -> Context {
        let message = SqsMessage::new("m", "{}", at())
            .with_sent_at(at())
            .with_message_group_id("g")
            .with_attr("text", SqsAttribute::string("s"))
            .with_attr("raw", SqsAttribute::binary(vec![0, 255]));
        Context {
            provider: "p".into(),
            max_download: 1,
            now: at(),
            last_ok: Some(at()),
            new_files: Some(2),
            sqs: Some(SqsDelivery {
                messages: vec![message],
                truncated: false,
            }),
            secrets: [("key".to_owned(), "k".to_owned())].into(),
        }
    }

    fn jobs() -> Vec<Job> {
        let config = json!({"url": "u"});
        vec![
            Job::DescribeModule,
            Job::DescribeConfig {
                config: config.clone(),
            },
            Job::DescribeSettings {
                config: config.clone(),
            },
            Job::Lookups,
            Job::Check {
                ctx: context(),
                config: config.clone(),
                state: Some(json!(null)),
                feeds: vec![FileCheck {
                    file: "f".into(),
                    last: Some(LastRun {
                        updated_at: at(),
                        version: "v".into(),
                        state: json!(null),
                    }),
                }],
                select: vec!["*".into()],
            },
            Job::History {
                ctx: Context {
                    last_ok: None,
                    new_files: None,
                    sqs: None,
                    ..context()
                },
                config: config.clone(),
                file: "f".into(),
            },
            Job::Maintain {
                ctx: Context {
                    sqs: None,
                    ..context()
                },
                config,
                task: "t".into(),
            },
        ]
    }

    fn lookups() -> Vec<Lookups> {
        let call = |left| Lookups::Call {
            call: 1,
            provider: 2,
            names: vec!["a.test".into()],
            batch: false,
            left,
        };
        vec![
            Lookups::Provider {
                provider: 2,
                name: "p".into(),
                config: json!({"url": "u"}),
                secrets: [("key".to_owned(), "k".to_owned())].into(),
            },
            Lookups::Forget { provider: 2 },
            call(Some(Duration::from_millis(1500))),
            call(None),
            Lookups::Cancel { call: 1 },
            Lookups::Ping,
        ]
    }

    /// The answers to a call.
    fn found() -> Vec<Result<Vec<(String, Answer)>, LookupError>> {
        let retry_after = Some(Duration::from_secs(7));
        let answer = Answer {
            verdict: Verdict::Block {
                score: Some(0.5),
                reason: "r".into(),
            },
            detail: Some(json!({"score": 9})),
        };
        let plain = |name: &str, verdict| {
            let detail = None;
            (name.to_owned(), Answer { verdict, detail })
        };
        vec![
            Ok(vec![("a.test".into(), answer), plain("b.test", Verdict::Clean)]),
            Ok(vec![plain("a.test", Verdict::Unknown)]),
            Err(LookupError::Rejected { retry_after }),
            Err(LookupError::Refused {
                retry_after: None,
                message: "m".into(),
            }),
            Err(LookupError::InvalidCredentials(anyhow::anyhow!("i"))),
            Err(LookupError::RouteUnavailable("r".into())),
            Err(LookupError::Failed(anyhow::anyhow!("inner").context("outer"))),
            Err(LookupError::Other(anyhow::anyhow!("o"))),
        ]
    }

    fn questions() -> Vec<Question> {
        let request = Req::post("https://lists.example/a".parse().unwrap(), Bytes::from("b"))
            .credential("x-key", "k")
            .unwrap();
        let schedule = Schedule::repeating(at(), Duration::from_millis(90_500));
        vec![
            Question::Http(Request::of(request).0),
            Question::Http(
                Request::of(
                    Req::get("https://lists.example/".parse().unwrap()).on_redirect(OnRedirect::Return),
                )
                .0,
            ),
            Question::More { of: 1 },
            Question::Held,
            Question::Pause(at()),
            Question::Now,
            Question::Wanted("f".into()),
            Question::Room(5),
            Question::ScratchGiven,
            Question::Waiting,
            Question::Downloading,
            Question::Secret("n".into()),
            Question::SecretNames,
            Question::PutSecret("n".into(), "v".into(), Expect::Any),
            Question::PutSecret("n".into(), "v".into(), Expect::Absent),
            Question::DeleteSecret("n".into(), Expect::Version(3)),
            Question::Tasks,
            Question::Schedule("t".into(), schedule),
            Question::CancelTask("t".into()),
            Question::LookupHttp {
                provider: 2,
                request: Request::of(Req::get("https://api.example/".parse().unwrap())).0,
                timeout: Duration::from_secs(2),
                max_body: 5,
            },
            Question::Dns {
                provider: 2,
                server: DnsServer {
                    transport: UpstreamProtocol::Dot,
                    ip: "192.0.2.1".parse().unwrap(),
                    port: 853,
                    tls_host: Some("dns.example".into()),
                    trust_store: None,
                    mozilla_roots: true,
                    path: None,
                    proxy: None,
                },
                timeout: Duration::from_secs(2),
            },
        ]
    }

    fn answers() -> Vec<Value> {
        fn answer(a: impl Serialize) -> Value {
            serde_json::to_value(a).unwrap()
        }
        let mut headers = HeaderMap::new();
        headers.append("x-a", HeaderValue::from_bytes(&[0xe4]).unwrap());
        let resp = Resp {
            head: http::Head {
                status: StatusCode::OK,
                headers,
            },
            url: "https://lists.example/a".parse().unwrap(),
            redirects: 1,
            body: Box::pin(futures_util::stream::empty()),
        };
        let io = |n| std::io::Error::from_raw_os_error(n);
        let task = Task {
            name: "t".into(),
            schedule: Schedule::once(at()),
            failures: 1,
        };
        let secret = Secret {
            value: "v".into(),
            version: 3,
        };
        vec![
            answer(Ok::<_, HttpError>(Head::of(&resp))),
            answer(Err::<Head, _>(HttpError::from(Fault::Transport("t".into())))),
            answer(HttpError::from(Fault::Timeout("t".into()))),
            answer(HttpError::from(Fault::Refused("r".into()))),
            answer(HttpError::from(Fault::RouteUnavailable("r".into()))),
            answer(HttpError::RouteChanged),
            answer(HttpError::from(Fault::TooLarge(1))),
            answer(HttpError::from(Fault::Connect("c".into()))),
            answer(HttpError::OverDownloadLimit(OverDownloadLimit(1))),
            answer(HttpError::Staging("write".into(), io(28))),
            answer(HttpError::Cancelled),
            answer(Ok::<_, HttpError>(true)),
            answer(When(Some(at()))),
            answer(When(None)),
            answer(Now {
                now: at(),
                synced: true,
            }),
            answer(Some("no room")),
            answer(()),
            answer(Ok::<_, StoreError>(Some(secret))),
            answer(Ok::<_, StoreError>(vec![task])),
            answer(StoreError::Conflict { found: Some(3) }),
            answer(StoreError::Invalid("i".into())),
            answer(StoreError::Gone),
            answer(StoreError::Unavailable("u".into())),
            answer(LookupHead {
                status: 200,
                headers: vec![("x-a".into(), "b".into())],
            }),
            answer(Ok::<_, DnsClientError>(())),
            answer(DnsClientError::Timeout),
            answer(DnsClientError::Connect("c".into())),
            answer(DnsClientError::Transport("t".into())),
            answer(DnsClientError::TooLarge),
            answer(DnsClientError::RouteUnavailable("r".into())),
        ]
    }

    fn outcomes() -> Vec<Outcome> {
        let times = vec![
            ChangeTime::Exact(at()),
            ChangeTime::Interval { lo: at(), hi: at() },
        ];
        let same = CheckOutcome::Unchanged {
            state: None,
            observed: times.clone(),
            bytes: 1,
            method: "m",
        };
        let list = StagedFile::from_blob(BlobFile {
            blake3: "b".into(),
            size: 5,
            path: "list".into(),
            version: String::new(),
            saved_at: at(),
        });
        let changed = CheckOutcome::Changed {
            updated_at: at(),
            version: "v".into(),
            state: json!(null),
            change_times: vec![],
            file: list,
            bytes: 1,
            method: "m",
        };
        let check = ProviderCheck {
            state: json!({}),
            files: vec![
                ("a".into(), Ok(same)),
                ("changed".into(), Ok(changed)),
                ("b".into(), Err(CheckError::Missing)),
                ("c".into(), Err(CheckError::NothingDownloaded)),
                ("d".into(), Err(CheckError::RouteUnavailable("r".into()))),
                (
                    "e".into(),
                    Err(CheckError::OverDownloadLimit(OverDownloadLimit(1))),
                ),
                ("f".into(), Err(anyhow::anyhow!("inner").context("outer").into())),
            ],
            listing: Some(Listing {
                files: vec!["a".into()],
                whole: true,
                adds: true,
            }),
            forget_listing: true,
            state_after_edit: Some(json!(2)),
        };
        let module = ModuleDescription {
            id: "m".into(),
            name: None,
            config_schema: json!({"type": "object"}),
            receives_sqs_messages: true,
            lists_files: true,
            fixed_file: Some("f".into()),
            default_files: vec![("f".into(), json!({}))],
            formats: vec![crate::download::FeedFormat::Plain],
            default_feed: json!({}),
            max_concurrent: 2,
            keeps_slot_while_downloading: true,
        };
        let config = ConfigDescription {
            config: json!({}),
            notice: Some("n".into()),
            location: "l".into(),
            epoch_key: "e".into(),
            pause_scope: "s".into(),
            can_list: true,
            fixed_file: None,
            default_files: vec![],
        };
        vec![
            Outcome::Module(Described {
                module,
                version: "1.0.0".into(),
            }),
            Outcome::LookupModule(DescribedLookup {
                module: lookup::ModuleDescription {
                    id: "m".into(),
                    name: None,
                    config_schema: json!({"type": "object"}),
                },
                version: "1.0.0".into(),
            }),
            Outcome::Settings(Ok(lookup::ConfigDescription {
                batch: Some(BatchSettings {
                    max_size: 2,
                    max_wait_ms: 3,
                }),
                self_test: Some(SelfTest {
                    name: "a.test".into(),
                    expect: Expected::Block,
                    cron: "0 * * * *".into(),
                }),
            })),
            Outcome::Settings(Err("no".into())),
            Outcome::Config(Ok(config)),
            Outcome::Config(Err("no".into())),
            Outcome::Check {
                check: Ok(check),
                incomplete: Some("i".into()),
            },
            Outcome::Check {
                check: Err(CheckError::RateLimited { until: at() }),
                incomplete: None,
            },
            Outcome::History(Ok(times)),
            Outcome::Maintain(Ok(())),
        ]
    }

    #[test]
    fn the_messages_of_this_protocol() {
        fn line(m: impl Serialize) -> String {
            serde_json::to_string(&m).unwrap() + "\n"
        }
        let mut now = line(Hello {
            picket_plugin: PROTOCOL,
        });
        now.extend(jobs().into_iter().map(|j| line(ToPlugin::Job(Box::new(j)))));
        now.extend(lookups().into_iter().map(|l| line(ToPlugin::Lookups(l))));
        let asked = |(id, question)| line(ToHost::Ask { id, question });
        now.extend((0..).zip(questions()).map(asked));
        now.extend(
            (0..)
                .zip(answers())
                .map(|(id, answer)| line(ToPlugin::Answer { id, answer })),
        );
        now.push_str(&line(ToHost::Over { id: 1 }));
        now.push_str(&line(ToHost::Alive));
        now.extend(
            (0..)
                .zip(found())
                .map(|(call, answers)| line(ToHost::Found { call, answers })),
        );
        now.extend(outcomes().into_iter().map(|o| line(ToHost::Done(Box::new(o)))));
        assert!(
            now == MESSAGES,
            "A message has changed: raise PROTOCOL, and make this the new messages.txt:\n{now}"
        );
    }

    /// A plugin may say its module's name. A host or a plugin from before names reads and sends the rest.
    #[test]
    fn a_name_needs_no_new_protocol() {
        #[derive(serde::Deserialize)]
        struct Before {
            id: String,
        }
        for module in [
            json!({"id": "m", "config_schema": {}}),
            json!({"id": "m", "config_schema": {}, "name": "A name"}),
        ] {
            let now: lookup::ModuleDescription = serde_json::from_value(module.clone()).unwrap();
            assert_eq!(now.name.as_deref(), module.get("name").and_then(|n| n.as_str()));
            assert_eq!(serde_json::to_value(&now).unwrap(), module);
            assert_eq!(serde_json::from_value::<Before>(module).unwrap().id, "m");
        }
    }

    /// Each can be read again as it was.
    #[test]
    fn what_is_sent_is_read() {
        for line in MESSAGES.lines().skip(1) {
            let to_plugin = ["{\"Job\"", "{\"Answer\"", "{\"Lookups\""];
            let again = if to_plugin.iter().any(|m| line.starts_with(m)) {
                serde_json::to_string(&serde_json::from_str::<ToPlugin>(line).unwrap())
            } else {
                serde_json::to_string(&serde_json::from_str::<ToHost>(line).unwrap())
            };
            assert_eq!(again.unwrap(), line);
        }
        let error = HttpError::Staging("write".into(), std::io::Error::from_raw_os_error(28));
        let text = serde_json::to_string(&error).unwrap();
        assert_eq!(
            serde_json::from_str::<HttpError>(&text).unwrap().to_string(),
            error.to_string()
        );
    }

    #[test]
    fn frames() {
        let whole = frame(&Hello { picket_plugin: 7 }, b"bytes").unwrap();
        let (hello, bytes) = read::<Hello>(&mut &whole[..], 100).unwrap();
        assert_eq!((hello.picket_plugin, &bytes[..]), (7, &b"bytes"[..]));
        assert!(read::<Hello>(&mut &whole[..], 10).is_err(), "over the limit");
        assert!(read::<Hello>(&mut &whole[..whole.len() - 1], 100).is_err(), "cut");
        assert!(lengths([255; 8], MAX_TO_HOST).is_err());
        assert!(lengths([0; 8], MAX_TO_HOST).is_err());
    }
}
