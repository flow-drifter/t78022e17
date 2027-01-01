//! `plugins` of the UI API: the list, the three steps of an upload, and the removal.

use axum::Json;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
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
use crate::web::error::{ApiError, ApiJson, ApiPath, ApiQuery, ApiResult};
use crate::web::media;
use crate::web::openapi::{Components, Op, Routes};
use crate::web::protect::PeerAddr;
use crate::web::session::Authenticated;

/// A provider that uses a plugin.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PluginProvider {
    #[serde(flatten)]
    pub provider: Named,
    /// Only a feed provider can be disabled.
    pub enabled: bool,
}

/// A plugin.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PluginView {
    pub module: String,
    /// Its name for people. Null: the module says none.
    pub name: Option<String>,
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
    /// Somebody switched it off. The built-in module of its name runs, or its providers wait.
    pub off: bool,
    /// Its program was removed. It is listed while a provider names the module.
    pub removed: bool,
    pub providers: Vec<PluginProvider>,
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
pub struct PluginList {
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
                        of_module
                            .map(|p| PluginProvider {
                                provider: Named::of(p),
                                enabled: p.enabled,
                            })
                            .collect(),
                    )
                }
                Kind::Lookup => {
                    let of_module = model.lookup_providers.values().filter(|p| p.module == r.module);
                    (
                        modules.lookups.waiting(&r.module),
                        of_module
                            .map(|p| PluginProvider {
                                provider: super::lookup::named(p),
                                enabled: true,
                            })
                            .collect(),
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
                built_in: (r.kind == Kind::Download && downloads.has_built_in(&r.module))
                    .then(|| picket_api::release_version().to_owned()),
                set_aside: r.kind == Kind::Download && !r.off && downloads.plugin(&r.module).is_none(),
                off: r.off,
                name: r.name().map(str::to_owned),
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
        max_size: MAX_FILE,
        items,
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
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UploadRequest {
    /// The file's size in bytes.
    pub size: u64,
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
    who: Who,
    ApiJson(body): ApiJson<UploadRequest>,
) -> ApiResult<(StatusCode, Json<UploadPermit>)> {
    let who = signed_in(who)?;
    check_room(&s, body.size).await?;
    let (id, until) = super::begin(&s, who.key)?;
    let until = crate::util::ts(&until);
    Ok((StatusCode::CREATED, Json(UploadPermit { id, until })))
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
    peer: Peer,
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
    Ok(Json(
        super::inspect(&s, &id, &who.key, &actor(peer), file, q.file_name).await?,
    ))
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

/// What a removal takes, and switching a plugin off.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Removal {
    /// The ids of the providers that the person was told of: they wait from then on. Another one that uses
    /// the plugin stops the removal. Not needed if the built-in module of its name runs then.
    #[serde(default)]
    pub providers: Vec<String>,
    /// If the module is built in too: the providers whose secrets go to another host then, by id, and that
    /// host, as the person was told. Any other move stops the removal.
    #[serde(default)]
    pub secrets_to: super::switch::Told,
}

async fn remove(
    State(s): State<SharedState>,
    peer: Peer,
    who: Who,
    ApiPath(module): ApiPath<String>,
    ApiJson(body): ApiJson<Removal>,
) -> ApiResult<StatusCode> {
    signed_in(who)?;
    to_its_end(
        async move { super::remove(&s, &module, &body.providers, &body.secrets_to, &actor(peer)).await },
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn switch_off(
    State(s): State<SharedState>,
    peer: Peer,
    who: Who,
    ApiPath(module): ApiPath<String>,
    ApiJson(body): ApiJson<Removal>,
) -> ApiResult<StatusCode> {
    signed_in(who)?;
    to_its_end(
        async move { super::off::off(&s, &module, &body.providers, &body.secrets_to, &actor(peer)).await },
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn look_on(
    State(s): State<SharedState>,
    who: Who,
    ApiPath(module): ApiPath<String>,
) -> ApiResult<Json<super::off::SwitchOn>> {
    signed_in(who)?;
    Ok(Json(super::off::look(&s, &module).await?))
}

/// What switching a plugin on takes.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SwitchingOn {
    /// The `build` that Core named with what switching on does.
    pub build: String,
    /// The providers whose secrets go to another host then, by id, and that host, as the person was told. Any
    /// other move stops it.
    #[serde(default)]
    pub secrets_to: super::switch::Told,
}

async fn switch_on(
    State(s): State<SharedState>,
    peer: Peer,
    who: Who,
    ApiPath(module): ApiPath<String>,
    ApiJson(body): ApiJson<SwitchingOn>,
) -> ApiResult<StatusCode> {
    signed_in(who)?;
    to_its_end(async move { super::off::on(&s, &module, &body.build, &body.secrets_to, &actor(peer)).await })
        .await?;
    Ok(StatusCode::NO_CONTENT)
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

const ENDED: &str = "`not_found`: the upload has ended: 15 minutes passed, the session ended (as it does when the password changes), or it was installed or dropped, or another upload began.";

pub fn routes() -> Routes {
    Routes::new()
        .route(
            Op::get("/plugins", "listPlugins", "The plugins", "feeds")
                .ok::<PluginList>(),
            list,
        )
        .route(
            Op::get("/plugins/{module}/built-in", "getPluginGoBack", "What going back to the built-in module of this name does", "feeds").ok::<super::go_back::GoBack>(),
            built_in,
        )
        .route(
            Op::post(
                "/plugin-uploads",
                "beginPluginUpload",
                "Allow the upload of one plugin, for 15 minutes and this session. A plugin can do all that Core can",
                "feeds",
            )
            .body::<UploadRequest>()
            .status("201")
            .ok::<UploadPermit>()
            .err("413", "`too_large`: over `max_size`.")
            .err("507", "`no_room`: not enough free space on the data drive."),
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
            .err("409", "`plugin_refuses`: it refuses the settings of a provider that changed since. `configuration_changed`: the configuration kept changing, or the secrets of a provider would go to another host now, which the answer to the file didn't say. `plugin_changed`: `stays_off` in the answer to the file isn't so any more. Nothing changed."),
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
            .err("409", "`in_use`: a provider that `providers` doesn't name uses it. Nothing changed. `built_in_refuses`: the built-in module refuses the settings of a provider, and why. `configuration_changed`: the secrets of a provider would go to another host than `secrets_to` says. Nothing changed."),
            remove,
        )
        .route(
            Op::post(
                "/plugins/{module}/off",
                "switchPluginOff",
                "Switch a plugin off. Its file and the settings stay. If the module is built in too and takes the settings, that one runs instead; else the providers wait",
                "feeds",
            )
            .body::<Removal>()
            .no_content()
            .err("409", "`in_use`: the providers would wait, and `providers` doesn't name one of them. `configuration_changed`: the secrets of a provider would go to another host than `secrets_to` says. `conflict`: it is off already, and the built-in module still can't run instead. Nothing changed."),
            switch_off,
        )
        .route(
            Op::post(
                "/plugins/{module}/on/look",
                "lookPluginSwitchOn",
                "What switching a plugin on does. Core starts it and asks it about each provider",
                "feeds",
            )
            .ok::<super::off::SwitchOn>()
            .err("409", "`plugin_unusable`: its file can't run, and why. `conflict`: it is on already."),
            look_on,
        )
        .route(
            Op::post(
                "/plugins/{module}/on",
                "switchPluginOn",
                "Switch a plugin on, as if its file was uploaded again",
                "feeds",
            )
            .body::<SwitchingOn>()
            .no_content()
            .err("409", "`plugin_unusable`: its file can't run, and why. `plugin_refuses`: it refuses the settings of a provider. `configuration_changed`: the secrets of a provider would go to another host than `secrets_to` says, or the configuration kept changing. `plugin_changed`: another build was uploaded since. `conflict`: it is on already. Else it stays off."),
            switch_on,
        )
}
