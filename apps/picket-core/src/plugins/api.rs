//! `plugins` of the UI API: the list, a plugin's log, the three steps of an upload, and the removal.

use axum::Json;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use picket_download::ctx::Ctx;
use picket_download::{HttpError, StagedFile};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::switch::Named;
use super::{MAX_FILE, Summary};
use crate::config::Actor;
use crate::error::CoreResult;
use crate::modules::plugins::Kind;
use crate::state::SharedState;
use crate::web::auth::Refused;
use crate::web::error::{ApiError, ApiJson, ApiPath, ApiQuery, ApiResult};
use crate::web::media;
use crate::web::openapi::{Components, Op, Routes};
use crate::web::protect::PeerAddr;
use crate::web::session::{self, Authenticated};

/// A plugin.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PluginView {
    pub module: String,
    pub kind: Kind,
    pub version: String,
    /// The name of the file that was uploaded.
    pub file_name: String,
    pub size: u64,
    pub uploaded_at: String,
    /// Why it can't run, and its providers wait. Null while it can.
    pub waiting: Option<String>,
    /// Core's release, if Picket has a module of this name itself: removing the plugin goes back to that.
    pub built_in: Option<String>,
    /// The built-in module runs: the plugin's file couldn't be read when Core started, or it didn't get its place
    /// back since. The alert `built_in_module` says why.
    pub set_aside: bool,
    /// Its program was removed. It is listed while a provider names the module.
    pub removed: bool,
    pub providers: Vec<Named>,
    /// Its last call that failed since Core started.
    pub last_error: Option<LastError>,
    /// Of a lookup plugin, whose process stays while it is used. Null for a download plugin, which is started for
    /// each check.
    pub process: Option<ProcessView>,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ProcessView {
    /// It ends after 10 minutes without a lookup and starts with the next one.
    pub running: bool,
    /// How often it ended unexpectedly since Core started.
    pub crashes: u32,
    /// Its own memory in bytes; null while it doesn't run.
    pub memory: Option<u64>,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct LastError {
    pub at: String,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PluginList {
    /// Plugins may be uploaded: Core was started with `--allow-plugin-uploads`.
    pub uploads_allowed: bool,
    /// The largest file, in bytes.
    pub max_size: u64,
    pub items: Vec<PluginView>,
}

async fn list(State(s): State<SharedState>) -> ApiResult<Json<PluginList>> {
    let model = s.config.model().await?;
    let rows =
        s.db.read(|c| crate::modules::plugins::rows(c).map_err(crate::error::CoreError::Other))
            .await?;
    let modules = &s.config.modules;
    let downloads = &modules.downloads;
    let items = rows
        .into_iter()
        .map(|r| {
            let program = s.plugins.programs.running(&r.identity);
            let (waiting, providers) = match r.kind {
                Kind::Download => {
                    let of_module = model.feed_providers.values().filter(|p| p.module == r.module);
                    (
                        modules.downloads.waiting(&r.module),
                        of_module.map(Named::of).collect(),
                    )
                }
                Kind::Lookup => {
                    let of_module = model.lookup_providers.values().filter(|p| p.module == r.module);
                    (
                        modules.lookups.waiting(&r.module),
                        of_module.map(super::lookup::named).collect(),
                    )
                }
            };
            let status = program
                .as_ref()
                .filter(|_| r.kind == Kind::Lookup)
                .map(|p| p.status());
            PluginView {
                waiting,
                providers,
                process: status.map(|st| ProcessView {
                    running: st.running,
                    crashes: st.crashes,
                    memory: st.memory,
                }),
                last_error: program
                    .and_then(|p| p.last_error())
                    .map(|(at, message)| LastError {
                        at: crate::util::ts(&at),
                        message,
                    }),
                built_in: (r.kind == Kind::Download && downloads.has_built_in(&r.module))
                    .then(|| picket_api::release_version().to_owned()),
                set_aside: r.kind == Kind::Download && downloads.plugin(&r.module).is_none(),
                module: r.module,
                removed: r.removed,
                kind: r.kind,
                version: r.version,
                file_name: r.file_name,
                size: r.size,
                uploaded_at: r.uploaded_at,
            }
        })
        .collect();
    Ok(Json(PluginList {
        uploads_allowed: s.plugins.allowed(),
        max_size: MAX_FILE,
        items,
    }))
}

/// The last lines that a plugin wrote since Core started, the oldest first.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PluginLog {
    pub lines: Vec<String>,
}

async fn log(State(s): State<SharedState>, ApiPath(module): ApiPath<String>) -> ApiResult<Json<PluginLog>> {
    let (identity, _) =
        super::running(&s, &module).ok_or_else(|| ApiError::not_found(format!("no plugin {module:?}")))?;
    let program = s.plugins.programs.running(&identity);
    Ok(Json(PluginLog {
        lines: program.map(|p| p.log()).unwrap_or_default(),
    }))
}

async fn built_in(
    State(s): State<SharedState>,
    ApiPath(module): ApiPath<String>,
) -> ApiResult<Json<super::go_back::GoBack>> {
    Ok(Json(super::go_back::look(&s, &module).await?))
}

/// What an upload begins with. A refusal before the file is sent can be read; one while it is sent often
/// can't, as the connection breaks.
#[derive(Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UploadRequest {
    /// The password of the account that is signed in.
    pub password: String,
    /// The file's size in bytes.
    pub size: u64,
}

impl std::fmt::Debug for UploadRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UploadRequest")
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

type Who = Option<axum::Extension<Authenticated>>;
type Peer = Option<axum::Extension<PeerAddr>>;

fn signed_in(who: Who) -> Result<Authenticated, ApiError> {
    who.map(|w| w.0)
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "unauthenticated", "sign in first"))
}

/// Runs a change to its end, also when the browser goes away meanwhile.
async fn to_its_end<T: Send + 'static>(
    change: impl Future<Output = CoreResult<T>> + Send + 'static,
) -> ApiResult<T> {
    Ok(tokio::spawn(change).await.map_err(anyhow::Error::from)??)
}

/// Checks the password as a sign-in does, with its limit on wrong ones.
async fn confirm(s: &SharedState, who: &Authenticated, peer: &Peer, password: &str) -> Result<(), Response> {
    let ip = peer
        .as_ref()
        .map_or(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), |p| {
            p.0.0.ip()
        });
    match s.auth.verify(ip, &who.identity.subject, password).await {
        Ok(_) => Ok(()),
        Err(Refused::Failed) => Err(ApiError::forbidden("the password is wrong").into_response()),
        Err(r) => Err(session::refused(r)),
    }
}

fn actor(peer: Peer) -> Actor {
    crate::web::api::actor(peer)
}

/// A permit to upload one file.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct UploadPermit {
    pub id: String,
    /// What was uploaded has to be installed by then.
    pub until: String,
}

async fn begin(
    State(s): State<SharedState>,
    peer: Peer,
    who: Who,
    ApiJson(body): ApiJson<UploadRequest>,
) -> Result<Response, ApiError> {
    let who = signed_in(who)?;
    if !s.plugins.allowed() {
        return Err(off());
    }
    if let Err(refused) = confirm(&s, &who, &peer, &body.password).await {
        return Ok(refused);
    }
    check_room(&s, body.size).await?;
    let (id, until) = super::begin(&s, who.key)?;
    let permit = UploadPermit {
        id,
        until: crate::util::ts(&until),
    };
    Ok((StatusCode::CREATED, Json(permit)).into_response())
}

fn off() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "uploads_off",
        "uploading plugins is switched off where this Picket is started",
    )
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UploadQuery {
    /// The file's name, shown in the list.
    #[schemars(length(min = 1, max = 255))]
    pub file_name: String,
}

async fn put_file(
    State(s): State<SharedState>,
    who: Who,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<UploadQuery>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> ApiResult<Json<Summary>> {
    let who = signed_in(who)?;
    media::require_file(&headers)?;
    let name = &q.file_name;
    if name.is_empty() || name.len() > 255 || name.chars().any(|c| c.is_control() || c == '/') {
        return Err(ApiError::bad_request(
            "file_name: 1 to 255 characters without / and control characters",
        ));
    }
    let until = super::receive(&s, &id, &who.key)?;
    let left = std::time::Duration::try_from(until - s.clock.now()).unwrap_or_default();
    let received = tokio::time::timeout(left, receive(&s, &headers, body)).await;
    let file = match received {
        Ok(Ok(file)) => file,
        Ok(Err(e)) => {
            s.plugins.end(&id);
            return Err(e);
        }
        Err(_) => return Err(stalled()),
    };
    // The next step runs the file. The sending took its time: the session and the permit have to count now.
    super::held(&s, &id, &who.key, |_| ())?;
    Ok(Json(super::inspect(&s, &id, &who.key, file, q.file_name).await?))
}

fn stalled() -> ApiError {
    ApiError::new(
        StatusCode::REQUEST_TIMEOUT,
        "timeout",
        "the upload stalled: try again",
    )
}

fn too_large() -> ApiError {
    ApiError::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "too_large",
        format!("a plugin's file has at most {} MiB", MAX_FILE >> 20),
    )
}

fn no_room() -> ApiError {
    ApiError::new(
        StatusCode::INSUFFICIENT_STORAGE,
        "no_room",
        "there isn't enough free space on Picket's drive for this file",
    )
}

/// Refuses a file of `size` bytes that is over the limit, or that the data drive has no room for.
async fn check_room(s: &SharedState, size: u64) -> ApiResult<()> {
    if size > MAX_FILE {
        return Err(too_large());
    }
    let (dir, free_space) = (s.data_dir.clone(), s.disk_space);
    let room = tokio::task::spawn_blocking(move || {
        let margin = crate::recovery::DEFAULT_MARGINS.0;
        free_space(&dir).is_ok_and(|(free, _)| free >= size.saturating_add(margin))
    })
    .await
    .map_err(anyhow::Error::from)?;
    if room { Ok(()) } else { Err(no_room()) }
}

/// Streams the body into `staging/`. The file goes with what this returns.
async fn receive(s: &SharedState, headers: &HeaderMap, body: axum::body::Body) -> ApiResult<StagedFile> {
    let announced = headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
    check_room(s, announced.unwrap_or(MAX_FILE)).await?;
    let failed = |e: HttpError| match e {
        HttpError::OverDownloadLimit(_) => too_large(),
        HttpError::Staging(_, e) if e.kind() == std::io::ErrorKind::StorageFull => no_room(),
        e => ApiError::from(anyhow::Error::new(e)),
    };
    let staging = s.data_dir.join("staging");
    let mut file = Ctx::stage_in(&staging, "plugin", MAX_FILE)
        .await
        .map_err(failed)?;
    let mut parts = body.into_data_stream();
    loop {
        let part = tokio::select! {
            () = s.shutdown.cancelled() => return Err(stalled()),
            part = tokio::time::timeout(crate::feeds::manual::BODY_IDLE, parts.next()) => part,
        };
        match part.map_err(|_| stalled())? {
            None => break,
            Some(Ok(bytes)) => file.write(&bytes).await.map_err(failed)?,
            Some(Err(_)) => return Err(ApiError::bad_request("the upload was interrupted")),
        }
    }
    file.finish().await.map_err(failed)
}

async fn install(
    State(s): State<SharedState>,
    peer: Peer,
    who: Who,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<StatusCode> {
    let who = signed_in(who)?;
    to_its_end(async move { super::install(&s, &id, &who.key, &actor(peer)).await }).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn cancel(
    State(s): State<SharedState>,
    who: Who,
    ApiPath(id): ApiPath<String>,
) -> ApiResult<StatusCode> {
    let who = signed_in(who)?;
    super::held(&s, &id, &who.key, |_| ())?;
    s.plugins.end(&id);
    Ok(StatusCode::NO_CONTENT)
}

/// What a removal takes.
#[derive(Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Removal {
    pub password: String,
    /// The ids of the providers that the person was told of: they wait from then on. Another one that uses
    /// the plugin stops the removal. Not needed if the module is built in too.
    #[serde(default)]
    pub providers: Vec<String>,
    /// If the module is built in too: the providers whose secrets go to another host then, by id, and that
    /// host, as the person was told. Any other move stops the removal.
    #[serde(default)]
    pub secrets_to: super::switch::Told,
}

impl std::fmt::Debug for Removal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Removal")
            .field("providers", &self.providers)
            .finish_non_exhaustive()
    }
}

async fn remove(
    State(s): State<SharedState>,
    peer: Peer,
    who: Who,
    ApiPath(module): ApiPath<String>,
    ApiJson(body): ApiJson<Removal>,
) -> Result<Response, ApiError> {
    let who = signed_in(who)?;
    if let Err(refused) = confirm(&s, &who, &peer, &body.password).await {
        return Ok(refused);
    }
    to_its_end(
        async move { super::remove(&s, &module, &body.providers, &body.secrets_to, &actor(peer)).await },
    )
    .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

fn plugin_file(c: &mut Components) -> Value {
    c.define("PluginFile", |_| {
        serde_json::json!({
            "type": "string",
            "format": "binary",
            "description": "The program, as it was built."
        })
    })
}

const WRONG: &str =
    "`forbidden`: the password is wrong (counted toward the failed-sign-in limit). Nothing changed.";
const LIMIT: &str =
    "`too_many_requests`: too many wrong passwords from this address; Retry-After says when to try again.";
const ENDED: &str = "`not_found`: the upload has ended: 15 minutes passed, the session or the password changed, or it was installed or dropped, or another upload began.";

pub fn routes() -> Routes {
    Routes::new()
        .route(
            Op::get("/plugins", "listPlugins", "The plugins, and whether one may be uploaded", "feeds")
                .ok::<PluginList>(),
            list,
        )
        .route(
            Op::get("/plugins/{module}/log", "getPluginLog", "The last lines a plugin wrote", "feeds").ok::<PluginLog>(),
            log,
        )
        .route(
            Op::get("/plugins/{module}/built-in", "getPluginGoBack", "What going back to the built-in module of this name does", "feeds").ok::<super::go_back::GoBack>(),
            built_in,
        )
        .route(
            Op::post(
                "/plugin-uploads",
                "beginPluginUpload",
                "Allow the upload of one plugin, for 15 minutes and this session. The password is checked like a sign-in: a plugin can do all that Core can",
                "feeds",
            )
            .body::<UploadRequest>()
            .status("201")
            .ok::<UploadPermit>()
            .err("403", "`uploads_off`: Core wasn't started with `--allow-plugin-uploads`. `forbidden`: the password is wrong (counted toward the failed-sign-in limit).")
            .err("413", "`too_large`: over `max_size`.")
            .err("507", "`no_room`: not enough free space on the data drive.")
            .err("429", LIMIT),
            begin,
        )
        .route_with(
            Op::put(
                "/plugin-uploads/{id}",
                "putPluginFile",
                "Send the plugin's file. Core checks it, starts it to ask what it is, and asks it about each provider of its module. Nothing is installed yet",
                "feeds",
            )
            .query::<UploadQuery>()
            .body_raw(media::FILE, plugin_file)
            .ok::<Summary>()
            .err("404", ENDED)
            .err("409", "`plugin_unusable`: it can't be used, and why. `plugin_refuses`: it refuses the settings of a provider, and why. The upload has ended. `conflict`: the permit's file was sent already.")
            .err("507", "`no_room`: not enough free space on the data drive."),
            put_file,
            |m| m.layer(DefaultBodyLimit::disable()),
        )
        .route(
            Op::delete("/plugin-uploads/{id}", "cancelPluginUpload", "Drop an upload that wasn't installed", "feeds")
                .no_content()
                .err("404", ENDED),
            cancel,
        )
        .route(
            Op::post(
                "/plugin-uploads/{id}/install",
                "installPlugin",
                "Install the uploaded plugin, in the place of the one that has its module now. Checks under way end with that one",
                "feeds",
            )
            .no_content()
            .err("404", ENDED)
            .err("409", "`plugin_refuses`: it refuses the settings of a provider that changed since. `configuration_changed`: the configuration kept changing, or the secrets of a provider would go to another host now, which the answer to the file didn't say. Nothing changed."),
            install,
        )
        .route(
            Op::delete(
                "/plugins/{module}",
                "removePlugin",
                "Remove a plugin. The providers that use it keep their settings and feeds, and wait for it. If the module is built in too, that one runs again instead",
                "feeds",
            )
            .body::<Removal>()
            .no_content()
            .err("403", WRONG)
            .err("409", "`in_use`: a provider that `providers` doesn't name uses it. Nothing changed. `built_in_refuses`: the built-in module refuses the settings of a provider, and why. `configuration_changed`: the secrets of a provider would go to another host than `secrets_to` says. Nothing changed.")
            .err("429", LIMIT),
            remove,
        )
}
