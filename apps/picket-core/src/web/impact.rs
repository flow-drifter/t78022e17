//! References and change impact (UI need A-6): `GET /references` and `POST /config/impact`.
//!
//! - **References** ([`crate::config::refs`]): what names an object and what it names, each with
//!   the field and the role, from the whole configuration.
//! - **Impact:** a proposed write is run in a transaction that is rolled back
//!   ([`crate::config::ConfigStore::preview`]), so the answer is what the write would do: the
//!   refusal it would get (with the problems it would add), or the warnings after it, the feeds
//!   a provider save would add or delete, the builds and edges it sets in motion
//!   ([`crate::edges::effects`]), and who it reaches: the profiles that are changed or reach a
//!   changed object through what they name, the clients that select those profiles, and the
//!   devices whose query records named one of them in the last three days (the query log's own
//!   count, `complete: false` when its device cap cut it), and the devices seen in those days
//!   whose configured profile it changes (`GET devices`' `configured`, before and after).

use std::collections::BTreeSet;

use axum::Json;
use axum::extract::State;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::error::{ApiError, ApiJson, ApiQuery, ApiResult};
use crate::config::model::EntityKind;
use crate::config::refs::{self, References};
use crate::config::{Issue, Model, Op, Proposed};
use crate::error::CoreError;
use crate::logs::protection::Configured;
use crate::state::SharedState;

/// How far back the devices an impact counts were seen.
pub const DEVICES_WINDOW_S: u64 = 3 * 86_400;

/// `GET references?kind&id`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct ReferencesQuery {
    /// The entity kind (`bundle`, `profile`, `lookup_provider`, …; `settings` with id
    /// `settings`).
    pub kind: EntityKind,
    pub id: String,
}

pub async fn references(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<ReferencesQuery>,
) -> ApiResult<Json<References>> {
    let m = s.config.model().await?;
    if !refs::exists(&m, q.kind, &q.id) {
        return Err(ApiError::not_found(format!("no {} {:?}", q.kind.as_str(), q.id)));
    }
    Ok(Json(refs::of(&m, q.kind, &q.id)))
}

/// `create`, `put` or `delete`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ImpactOp {
    Create,
    Put,
    Delete,
}

/// `POST config/impact`: a write as the UI would send it.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct ImpactBody {
    /// The entity kind; `settings` for a settings patch (`op: put`, `body` as `PUT settings`
    /// takes it).
    pub kind: EntityKind,
    /// The object's id (`put`, `delete`; a create takes it from `body`).
    pub id: Option<String>,
    pub op: ImpactOp,
    /// The object (`create`, `put`) or the settings patch.
    pub body: Option<Value>,
}

/// Devices seen with an affected profile.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct DevicesSeen {
    pub count: u64,
    pub window_s: u64,
    /// False when the query log's device cap cut a profile's count.
    pub complete: bool,
}

/// A seen device whose configured profile, or the reason for it, the change alters.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct DeviceChange {
    /// The device's key, as `GET devices` lists it.
    pub key: String,
    pub before: Configured,
    pub after: Configured,
}

/// The devices seen in the window whose `configured` (as `GET devices` gives it) the change alters.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct DevicesChanged {
    /// Most recently seen first.
    pub items: Vec<DeviceChange>,
    pub window_s: u64,
    /// False when the query log's device cap cut the devices read.
    pub complete: bool,
}

/// Who and what a change reaches.
#[derive(Clone, Debug, Default, Serialize, JsonSchema)]
pub struct Affected {
    /// Profiles changed, added or removed, or reaching a changed object through what they name.
    pub profiles: Vec<String>,
    /// Client entries that select one of `profiles`, or that the change itself edits.
    pub clients: Vec<String>,
    /// Devices whose records named one of `profiles` in the window; null when no profile is
    /// affected.
    pub devices_seen: Option<DevicesSeen>,
    /// Seen devices whose configured profile changes; null when the change touches no client
    /// entry, profile, network or settings (nothing that selects a device's profile).
    pub devices_changed: Option<DevicesChanged>,
    /// Edges whose configuration object changes.
    pub edges: Vec<String>,
    /// Bundles built again.
    pub builds: Vec<String>,
}

/// The refusal a write would get.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Refusal {
    /// The HTTP status the write would answer.
    pub status: u16,
    pub code: String,
    pub message: String,
}

/// What a proposed write would do; nothing was changed.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Impact {
    /// The write would be accepted.
    pub accepted: bool,
    /// Why it would be refused; null when accepted.
    pub refusal: Option<Refusal>,
    /// Refused: the problems it would add. Accepted: the warnings after it.
    pub issues: Vec<Issue>,
    pub affected: Affected,
    /// A feed provider save: the feeds it would add, and the feeds it would delete because it
    /// stops selecting their files (the write asks for `delete_unselected=true` then).
    pub feeds_added: Vec<String>,
    pub feeds_deleted: Vec<String>,
    /// Facts the page may want to say (the default profile reaching every unnamed device, …).
    pub notes: Vec<String>,
}

/// The refusal a write would answer with; an internal error is the preview's own.
fn refusal(e: CoreError) -> ApiResult<(Refusal, Vec<Issue>)> {
    let api = ApiError::from(e);
    if api.status.is_server_error() && api.status != axum::http::StatusCode::SERVICE_UNAVAILABLE {
        return Err(api);
    }
    Ok((
        Refusal {
            status: api.status.as_u16(),
            code: api.code.to_string(),
            message: api.message,
        },
        api.issues,
    ))
}

/// The objects whose stored form differs between `before` and `after`, of every kind.
fn changed(before: &Model, after: &Model) -> BTreeSet<(EntityKind, String)> {
    use EntityKind as K;
    let mut out = BTreeSet::new();
    let mut ids = |kind: K, a: Vec<String>, b: Vec<String>| {
        for id in a.into_iter().chain(b) {
            if before.entity_value(kind, &id) != after.entity_value(kind, &id) {
                out.insert((kind, id));
            }
        }
    };
    fn keys<V>(m: &std::collections::BTreeMap<String, V>) -> Vec<String> {
        m.keys().cloned().collect()
    }
    ids(K::Edge, keys(&before.edges), keys(&after.edges));
    ids(K::Listener, keys(&before.listeners), keys(&after.listeners));
    ids(
        K::Client,
        before.clients.iter().map(|c| c.name.clone()).collect(),
        after.clients.iter().map(|c| c.name.clone()).collect(),
    );
    ids(K::Proxy, keys(&before.proxies), keys(&after.proxies));
    ids(
        K::TrustStore,
        keys(&before.trust_stores),
        keys(&after.trust_stores),
    );
    ids(K::Network, keys(&before.networks), keys(&after.networks));
    ids(K::Profile, keys(&before.profiles), keys(&after.profiles));
    ids(K::Upstream, keys(&before.upstreams), keys(&after.upstreams));
    ids(
        K::UpstreamGroup,
        keys(&before.upstream_groups),
        keys(&after.upstream_groups),
    );
    ids(
        K::ForwardZone,
        keys(&before.forward_zones),
        keys(&after.forward_zones),
    );
    ids(
        K::FeedProvider,
        keys(&before.feed_providers),
        keys(&after.feed_providers),
    );
    ids(K::Feed, keys(&before.feeds), keys(&after.feeds));
    ids(K::Bundle, keys(&before.bundles), keys(&after.bundles));
    ids(
        K::LookupProvider,
        keys(&before.lookup_providers),
        keys(&after.lookup_providers),
    );
    ids(K::Secret, keys(&before.secrets), keys(&after.secrets));
    ids(K::Settings, vec!["settings".into()], vec![]);
    out
}

/// The profiles a change reaches, on either side of it: through what they name, and the
/// default profile before and after a change of `default_profile`.
fn profiles(before: &Model, after: &Model, changed: &BTreeSet<(EntityKind, String)>) -> BTreeSet<String> {
    let mut out = refs::reaching(before, EntityKind::Profile, changed);
    out.extend(refs::reaching(after, EntityKind::Profile, changed));
    let (b, a) = (&before.settings.default_profile, &after.settings.default_profile);
    if b != a {
        out.extend(b.iter().chain(a.iter()).cloned());
    }
    out
}

/// The devices seen between `from` and `to` whose configured profile differs between the models.
fn devices_changed(
    store: &crate::logs::partition::LogStore,
    before: &Model,
    after: &Model,
    from: jiff::Timestamp,
    to: jiff::Timestamp,
) -> anyhow::Result<DevicesChanged> {
    let f = crate::logs::query::DeviceFilter {
        from: Some(from),
        to: Some(to),
        ..Default::default()
    };
    let (old, complete) = crate::logs::query::devices(store, before, &f)?;
    let (new, complete_after) = crate::logs::query::devices(store, after, &f)?;
    let mut new: std::collections::HashMap<String, Configured> =
        new.into_iter().map(|d| (d.key, d.configured)).collect();
    let items = old
        .into_iter()
        .filter_map(|d| {
            let after = new.remove(&d.key)?;
            (after != d.configured).then_some(DeviceChange {
                key: d.key,
                before: d.configured,
                after,
            })
        })
        .collect();
    Ok(DevicesChanged {
        items,
        window_s: DEVICES_WINDOW_S,
        complete: complete && complete_after,
    })
}

impl ImpactBody {
    pub(super) fn proposed(self) -> ApiResult<Proposed> {
        let b = self;
        let proposed = match (b.kind, b.op) {
            (EntityKind::Settings, ImpactOp::Put) => Proposed::Settings(
                b.body
                    .ok_or_else(|| ApiError::bad_request("body: the settings patch"))?,
            ),
            (EntityKind::Settings, _) => return Err(ApiError::bad_request("settings: op put only")),
            (EntityKind::Secret, _) => {
                return Err(ApiError::bad_request(
                    "secrets: use GET references to see what names a secret",
                ));
            }
            (kind, ImpactOp::Create) => Proposed::Entity(
                kind,
                Op::Create(
                    b.body
                        .ok_or_else(|| ApiError::bad_request("body: the new object"))?,
                ),
            ),
            (kind, ImpactOp::Put) => Proposed::Entity(
                kind,
                Op::Update(
                    b.id.ok_or_else(|| ApiError::bad_request("id: the object to replace"))?,
                    b.body.ok_or_else(|| ApiError::bad_request("body: the object"))?,
                ),
            ),
            (kind, ImpactOp::Delete) => Proposed::Entity(
                kind,
                Op::Delete(b.id.ok_or_else(|| ApiError::bad_request("id: the object to delete"))?),
            ),
        };
        Ok(proposed)
    }
}

pub async fn impact(
    State(s): State<SharedState>,
    ApiJson(b): ApiJson<ImpactBody>,
) -> ApiResult<Json<Impact>> {
    let proposed = b.proposed()?;
    let preview = s.config.preview(proposed).await?;
    let (out, after) = match preview.result {
        Err(e) => {
            let (r, issues) = refusal(e)?;
            return Ok(Json(Impact {
                accepted: false,
                refusal: Some(r),
                issues,
                affected: Affected::default(),
                feeds_added: vec![],
                feeds_deleted: vec![],
                notes: vec![],
            }));
        }
        Ok(x) => x,
    };
    let before = preview.before;
    let effects = crate::edges::effects::of(&s, &before, &after).await?;
    let changed = changed(&before, &after);
    let affected_profiles = profiles(&before, &after, &changed);
    let clients: BTreeSet<String> = after
        .clients
        .iter()
        .chain(before.clients.iter())
        .filter(|c| {
            c.profile.as_ref().is_some_and(|p| affected_profiles.contains(p))
                || changed.contains(&(EntityKind::Client, c.name.clone()))
        })
        .map(|c| c.name.clone())
        .collect();
    let mut notes = Vec::new();
    for d in [&before.settings.default_profile, &after.settings.default_profile]
        .into_iter()
        .flatten()
        .collect::<BTreeSet<_>>()
    {
        if affected_profiles.contains(d) {
            notes.push(format!(
                "Profile {d} is the default: it also reaches every device no client entry names"
            ));
        }
    }
    let now = jiff::Timestamp::now();
    let from = now - jiff::SignedDuration::from_secs(crate::util::sat_i64(DEVICES_WINDOW_S));
    let devices_seen = if affected_profiles.is_empty() {
        None
    } else {
        let store = s.logs.writer().store().clone();
        let model = after.clone();
        let list: Vec<String> = affected_profiles.iter().cloned().collect();
        let (count, complete) = tokio::task::spawn_blocking(move || {
            let mut keys = BTreeSet::new();
            let mut complete = true;
            for p in list {
                let f = crate::logs::query::DeviceFilter {
                    profile: Some(p),
                    from: Some(from),
                    to: Some(now),
                    ..Default::default()
                };
                let (items, c) = crate::logs::query::devices(&store, &model, &f)?;
                complete &= c;
                keys.extend(items.into_iter().map(|d| d.key));
            }
            Ok::<_, anyhow::Error>((keys.len() as u64, complete))
        })
        .await
        .map_err(|e| ApiError::from(anyhow::anyhow!("impact devices task: {e}")))??;
        Some(DevicesSeen {
            count,
            window_s: DEVICES_WINDOW_S,
            complete,
        })
    };
    let selects = changed.iter().any(|(k, _)| {
        matches!(
            k,
            EntityKind::Client | EntityKind::Profile | EntityKind::Network | EntityKind::Settings
        )
    });
    let devices_changed = if selects {
        let store = s.logs.writer().store().clone();
        let (b, a) = (before.clone(), after.clone());
        let d = tokio::task::spawn_blocking(move || devices_changed(&store, &b, &a, from, now))
            .await
            .map_err(|e| ApiError::from(anyhow::anyhow!("impact devices task: {e}")))??;
        Some(d)
    } else {
        None
    };
    let (warnings, feeds_added, feeds_deleted) = match out {
        Some(o) => (o.warnings, o.feeds_added, o.feeds_deleted),
        None => (
            crate::config::validate::model_issues(&after)
                .into_iter()
                .filter(|i| i.severity == crate::config::validate::Severity::Warning)
                .collect(),
            vec![],
            vec![],
        ),
    };
    Ok(Json(Impact {
        accepted: true,
        refusal: None,
        issues: warnings,
        affected: Affected {
            profiles: affected_profiles.into_iter().collect(),
            clients: clients.into_iter().collect(),
            devices_seen,
            devices_changed,
            edges: effects.edges,
            builds: effects.builds,
        },
        feeds_added,
        feeds_deleted,
        notes,
    }))
}
