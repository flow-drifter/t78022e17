//! A profile's trial of one feed (#664, #961). Each operation is one configuration transaction,
//! with the profile's `base_revision` checked as a profile save checks it (`409 intent_changed`)
//! and trial-ending operations also checking the trial bundle's `bundle_revision`
//! (`409 bundle_changed`), so a stale or refused one leaves nothing changed.
//!
//! | Route | What |
//! |---|---|
//! | `POST profiles/{id}/trials` | a block bundle of the feed alone, created and put on the profile's trial |
//! | `POST profiles/{id}/trials/{bundle}/promote` | the trial bundle's feeds join a block bundle; the trial ends |
//! | `POST profiles/{id}/trials/{bundle}/keep` | the trial ends and the profile blocks with the bundle itself |
//! | `DELETE profiles/{id}/trials/{bundle}` | the trial ends |
//!
//! A bundle a start creates records the profile it was made for (`BundleDef::trial_profile`).
//! When a promotion or a stop ends that profile's trial of it, it is deleted unless something else
//! in the configuration names it; otherwise, or when the trial is kept, it becomes an ordinary
//! bundle. A bundle made otherwise, or for another profile, is never deleted here. A start and a
//! stop leave what every profile enforces as it was; keeping adds the bundle to this profile's
//! block list, and a promotion enforces the feeds for every profile blocking with the bundle they
//! join (the response's `effects` name the edges). A bundle that holds one of the feeds for fewer rule
//! types is never widened: the promotion is refused (`422`). A promotion never joins a trial's own
//! bundle, which that trial's end could delete. A profile whose stored intent can't be read is refused
//! (`409 intent_unreadable`), as a read-modify-write of it would drop what it sets.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::applies::format_info;
use crate::config::change::bundle_revision;
use crate::config::layers::REVISION_PATTERN;
use crate::config::model::{
    BundleDef, BundleFeed, BundlePurpose, EntityKind, Mode, Model, ProfileDef, RuleType,
};
use crate::config::store::{self, Actor, Committed, Effects, Op, SaveOpts};
use crate::config::{layers, profile_live};
use crate::error::CoreError;
use crate::state::SharedState;
use crate::web::api::{AcceptQuery, IntentSaveQuery, actor, parse_revision};
use crate::web::error::{ApiJson, ApiPath, ApiQuery, ApiResult, NoOtherNames};
use crate::web::openapi::{Op as Route, Routes};
use crate::web::protect::PeerAddr;

/// Query string for ending a profile's trial of one bundle (`promote`, `keep`, `stop`).
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct TrialBundleQuery {
    /// The `revision` of the profile's resolved view (`GET /profiles/{id}/resolved`) the action
    /// was decided from. Refused with `409 intent_changed` unless the profile still has it. Left
    /// out, the profile check is unconditional.
    #[schemars(regex(pattern = REVISION_PATTERN))]
    pub base_revision: Option<String>,
    /// The `revision` of the trial bundle (`GET /bundles/{bundle}`) the action was decided from.
    /// Refused with `409 bundle_changed` unless the trial bundle still has it, so edits to the
    /// trial bundle made meanwhile aren't promoted, enforced or deleted unseen. Left out, the
    /// bundle check is unconditional.
    #[schemars(regex(pattern = REVISION_PATTERN))]
    pub bundle_revision: Option<String>,
    #[serde(flatten)]
    pub accept: AcceptQuery,
    #[serde(flatten)]
    #[schemars(skip)]
    pub no_others: NoOtherNames,
}

impl TrialBundleQuery {
    fn parse(&self) -> ApiResult<(SaveOpts, Option<[u8; 16]>)> {
        let base_revision = parse_revision("base_revision", self.base_revision.as_deref())?;
        let bundle_revision = parse_revision("bundle_revision", self.bundle_revision.as_deref())?;
        Ok((
            SaveOpts {
                base_revision,
                accept_subdomains: self.accept.parse()?,
                ..SaveOpts::default()
            },
            bundle_revision,
        ))
    }
}

/// `POST profiles/{id}/trials`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrialStart {
    /// The feed to trial: core creates a block bundle of it alone and puts that on trial.
    pub feed: String,
}

/// `POST profiles/{id}/trials/{bundle}/promote`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrialPromote {
    /// The block bundle the trial bundle's feeds join (those it doesn't hold already): every
    /// profile blocking with it enforces them. Not a bundle a trial created, nor one that holds a
    /// feed of the trial for fewer rule types.
    pub into: String,
}

/// What a trial operation did.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct TrialOutcome {
    /// The profile: `profile` of `GET trial-results`.
    pub profile: String,
    /// The trial's bundle, the one a start created or the one the operation ended: `bundle` of
    /// `GET trial-results`.
    pub bundle: String,
    /// A promotion's block bundle.
    pub into: Option<String>,
    /// The trial's bundle was deleted: this profile's start created it and nothing else names it.
    pub deleted: bool,
    /// The profile's revision now, for its next conditional save (`base_revision`).
    pub revision: String,
    /// The trial bundle's revision now (`GET /bundles/{bundle}`), for a conditional bundle save
    /// or trial end (`base_revision` / `bundle_revision`); null when the bundle was deleted.
    pub bundle_revision: Option<String>,
    /// What the change sets in motion; null when it couldn't be worked out.
    pub effects: Option<Effects>,
}

enum Action {
    Start { feed: String },
    Promote { bundle: String, into: String },
    Keep { bundle: String },
    Stop { bundle: String },
}

/// A new bundle id for a trial of `feed`: `trial-<feed>-<random>`, so a later trial of the feed
/// never takes an earlier one's id, and with it that trial's results.
fn new_bundle_id(m: &Model, feed: &str) -> String {
    let base: String = format!("trial-{feed}").chars().take(52).collect();
    let base = base.trim_end_matches(['-', '_']);
    loop {
        let id = format!("{base}-{}", crate::util::random_hex(4));
        if !m.bundles.contains_key(&id) {
            return id;
        }
    }
}

/// `p`'s intent with `block` and `trial_bundles` replaced, as a save takes it; `p` has a readable
/// one.
fn profile_body(p: &ProfileDef, block: &[String], trial: &[String]) -> Value {
    let mut body = profile_live::managed_of(p);
    if let Value::Object(stored) = profile_live::stored_of(p) {
        body.extend(stored);
    }
    body.insert("block".into(), json!(block));
    body.insert("trial_bundles".into(), json!(trial));
    Value::Object(body)
}

/// The feeds of `trial` that `into` holds already, but without a rule type the trial takes and the
/// feed keeps.
fn narrower_in<'a>(m: &Model, trial: &'a BundleDef, into: &BundleDef) -> Vec<&'a str> {
    let takes = |f: &BundleFeed, t: RuleType| f.rule_types.as_ref().is_none_or(|types| types.contains(&t));
    let kept = |feed: &str, t: RuleType| {
        m.feeds.get(feed).is_some_and(|f| {
            let spec = match t {
                RuleType::Dns => &f.modes.dns,
                RuleType::Ip => &f.modes.ip,
                RuleType::Browser => &f.modes.browser,
            };
            spec.mode != Mode::Drop && format_info(f.format).produces.contains(&t)
        })
    };
    let all = [RuleType::Dns, RuleType::Ip, RuleType::Browser];
    let narrower = |f: &&BundleFeed| {
        into.feeds.iter().filter(|i| i.feed == f.feed).any(|i| {
            all.iter()
                .any(|&t| takes(f, t) && !takes(i, t) && kept(&f.feed, t))
        })
    };
    trial
        .feeds
        .iter()
        .filter(narrower)
        .map(|f| f.feed.as_str())
        .collect()
}

fn no_trial(profile: &str, bundle: &str) -> CoreError {
    CoreError::NotFound(format!("profile {profile:?} has no trial of bundle {bundle:?}"))
}

/// Runs `action` on `profile` in one transaction and publishes it.
async fn run(
    state: &SharedState,
    profile: String,
    mut opts: SaveOpts,
    expected_bundle_rev: Option<[u8; 16]>,
    actor: Actor,
    action: Action,
) -> ApiResult<Json<TrialOutcome>> {
    let modules = state.config.modules.clone();
    let clock = state.clock.clone();
    let (mut out, committed) = state
        .config
        .change_checked(move |tx| {
            let now = clock.now();
            let load = || store::load_selected(tx, None, &modules).map_err(CoreError::Other);
            let apply = |kind, op, opts| store::apply_selected(tx, now, kind, op, &actor, opts, &modules);
            let before = load()?;
            let p = before
                .profiles
                .get(&profile)
                .ok_or_else(|| CoreError::NotFound(format!("no profile {profile:?}")))?;
            // A stale request first, as a profile save checks it, before anything else is looked at.
            if opts
                .base_revision
                .is_some_and(|base| profile_live::revision(p) != base)
            {
                return Err(CoreError::ConflictCode(
                    "intent_changed",
                    "this profile changed since its settings were read: read it again and act on what it holds now".into(),
                ));
            }
            if p.stored.as_ref().is_some_and(|stored| !stored.is_object()) {
                return Err(CoreError::ConflictCode(
                    "intent_unreadable",
                    format!("profile {profile:?}'s stored settings can't be read; save it whole first"),
                ));
            }
            let (mut block, mut trial) = (p.edge.block.clone(), p.trial_bundles.clone());
            let set_trial = SaveOpts {
                set_trial_profile: true,
                ..SaveOpts::default()
            };
            let bundle = match &action {
                Action::Start { feed } => {
                    let f = before
                        .feeds
                        .get(feed)
                        .ok_or_else(|| CoreError::Invalid(format!("feed: no feed {feed:?}")))?;
                    let id = new_bundle_id(&before, feed);
                    let def = json!({
                        "id": id,
                        "name": f.name,
                        "purpose": "block",
                        "feeds": [{"feed": feed}],
                        "trial_profile": profile,
                    });
                    apply(EntityKind::Bundle, Op::Create(def), set_trial)?;
                    trial.push(id.clone());
                    id
                }
                Action::Promote { bundle, .. } | Action::Keep { bundle } | Action::Stop { bundle } => {
                    if !trial.contains(bundle) {
                        return Err(no_trial(&profile, bundle));
                    }
                    let current = before.bundles.get(bundle).map(bundle_revision);
                    if let Some(want) = expected_bundle_rev
                        && current != Some(want)
                    {
                        return Err(CoreError::ConflictCode(
                            "bundle_changed",
                            format!(
                                "trial bundle {bundle:?} changed since it was read: read it again and act on what it holds now"
                            ),
                        ));
                    }
                    opts.trial_end_revision = current;
                    trial.retain(|b| b != bundle);
                    bundle.clone()
                }
            };
            if let Action::Keep { .. } = action {
                block.push(bundle.clone());
            }
            apply(
                EntityKind::Profile,
                Op::Update(profile.clone(), profile_body(p, &block, &trial)),
                opts,
            )?;
            let into = match &action {
                Action::Promote { into, .. } => {
                    let mut target = before
                        .bundles
                        .get(into)
                        .filter(|b| {
                            b.purpose == BundlePurpose::Block && b.trial_profile.is_none() && *into != bundle
                        })
                        .cloned()
                        .ok_or_else(|| {
                            CoreError::Invalid(format!(
                                "into: {into:?} is not another block bundle, or is one a trial created"
                            ))
                        })?;
                    let ended = before.bundles.get(&bundle);
                    let narrower = ended.map_or(Vec::new(), |b| narrower_in(&before, b, &target));
                    if !narrower.is_empty() {
                        return Err(CoreError::Invalid(format!(
                            "into: {into:?} holds {} for fewer rule types than the trial: change that bundle's rule types first",
                            narrower.join(", ")
                        )));
                    }
                    let missing: Vec<_> = ended
                        .map_or(&[][..], |b| &b.feeds)
                        .iter()
                        .filter(|f| !target.feeds.iter().any(|t| t.feed == f.feed))
                        .cloned()
                        .collect();
                    if !missing.is_empty() {
                        target.feeds.extend(missing);
                        let body = serde_json::to_value(&target).map_err(|e| CoreError::Other(e.into()))?;
                        apply(
                            EntityKind::Bundle,
                            Op::Update(into.clone(), body),
                            SaveOpts {
                                accept_subdomains: opts.accept_subdomains,
                                ..SaveOpts::default()
                            },
                        )?;
                    }
                    Some(into.clone())
                }
                _ => None,
            };
            let after = load()?;
            let deleted = !matches!(action, Action::Start { .. })
                && before.bundles.contains_key(&bundle)
                && !after.bundles.contains_key(&bundle);
            let revision = after
                .profiles
                .get(&profile)
                .map(|p| layers::revision_hex(profile_live::revision(p)))
                .unwrap_or_default();
            let bundle_revision = after
                .bundles
                .get(&bundle)
                .map(|b| layers::revision_hex(bundle_revision(b)));
            let committed = Committed {
                revision: store::revision(tx)?,
                models: Arc::new((before, after)),
            };
            let out = TrialOutcome {
                profile,
                bundle,
                into,
                deleted,
                revision,
                bundle_revision,
                effects: None,
            };
            Ok::<_, CoreError>((out, committed))
        })
        .await?;
    out.effects = crate::edges::effects::committed(state, &committed).await;
    Ok(Json(out))
}

async fn start(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<PeerAddr>>,
    ApiPath(profile): ApiPath<String>,
    ApiQuery(q): ApiQuery<IntentSaveQuery>,
    ApiJson(body): ApiJson<TrialStart>,
) -> ApiResult<Json<TrialOutcome>> {
    run(
        &s,
        profile,
        q.opts()?,
        None,
        actor(peer),
        Action::Start { feed: body.feed },
    )
    .await
}

async fn promote(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<PeerAddr>>,
    ApiPath((profile, bundle)): ApiPath<(String, String)>,
    ApiQuery(q): ApiQuery<TrialBundleQuery>,
    ApiJson(body): ApiJson<TrialPromote>,
) -> ApiResult<Json<TrialOutcome>> {
    let (opts, bundle_rev) = q.parse()?;
    let action = Action::Promote {
        bundle,
        into: body.into,
    };
    run(&s, profile, opts, bundle_rev, actor(peer), action).await
}

async fn keep(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<PeerAddr>>,
    ApiPath((profile, bundle)): ApiPath<(String, String)>,
    ApiQuery(q): ApiQuery<TrialBundleQuery>,
) -> ApiResult<Json<TrialOutcome>> {
    let (opts, bundle_rev) = q.parse()?;
    run(
        &s,
        profile,
        opts,
        bundle_rev,
        actor(peer),
        Action::Keep { bundle },
    )
    .await
}

async fn stop(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<PeerAddr>>,
    ApiPath((profile, bundle)): ApiPath<(String, String)>,
    ApiQuery(q): ApiQuery<TrialBundleQuery>,
) -> ApiResult<Json<TrialOutcome>> {
    let (opts, bundle_rev) = q.parse()?;
    run(
        &s,
        profile,
        opts,
        bundle_rev,
        actor(peer),
        Action::Stop { bundle },
    )
    .await
}

const STALE: &str = "`intent_changed`: base_revision no longer matches the profile; read its resolved view again. Nothing changed.";
const STALE_BUNDLE: &str = "`intent_changed`: base_revision no longer matches the profile; `bundle_changed`: bundle_revision no longer matches the trial bundle; read them again. Nothing changed.";
const REFUSED: &str = "`validation`: the configuration after the change would be invalid. Nothing changed.";

/// The routes, with their operations (`web::openapi`).
pub fn routes() -> Routes {
    let tag = "profiles";
    Routes::new()
        .route(
            Route::post(
                "/profiles/{id}/trials",
                "startProfileTrial",
                "Trial one feed on the profile: a block bundle of the feed alone, created and put on the profile's trial bundles together; what the profile blocks doesn't change",
                tag,
            )
            .query::<IntentSaveQuery>()
            .body::<TrialStart>()
            .ok::<TrialOutcome>()
            .err("404", "`not_found`: no such profile. Nothing changed.")
            .err("409", STALE)
            .err("422", "`invalid`: no such feed, or the bundle can't hold it; `validation`: the configuration after the change would be invalid (such as too many trial bundles on the profile). Nothing changed."),
            start,
        )
        .route(
            Route::post(
                "/profiles/{id}/trials/{bundle}/promote",
                "promoteProfileTrial",
                "End the trial by adding the trial bundle's feeds to another block bundle, which every profile blocking with it then enforces; a bundle the trial's start created is deleted unless something else names it",
                tag,
            )
            .query::<TrialBundleQuery>()
            .body::<TrialPromote>()
            .ok::<TrialOutcome>()
            .err("404", "`not_found`: no such profile, or the bundle isn't on its trial. Nothing changed.")
            .err("409", STALE_BUNDLE)
            .err("422", "`invalid`: `into` isn't another block bundle, is one a trial created, or holds a feed of the trial for fewer rule types; `validation`: the configuration after the change would be invalid. Nothing changed."),
            promote,
        )
        .route(
            Route::post(
                "/profiles/{id}/trials/{bundle}/keep",
                "keepProfileTrial",
                "End the trial by blocking with the trial bundle itself on the profile; it stays as an ordinary bundle",
                tag,
            )
            .query::<TrialBundleQuery>()
            .ok::<TrialOutcome>()
            .err("404", "`not_found`: no such profile, or the bundle isn't on its trial. Nothing changed.")
            .err("409", STALE_BUNDLE)
            .err("422", REFUSED),
            keep,
        )
        .route(
            Route::delete(
                "/profiles/{id}/trials/{bundle}",
                "stopProfileTrial",
                "Stop the trial: the bundle leaves the profile's trial bundles, and is deleted if the trial's start created it and nothing else names it",
                tag,
            )
            .query::<TrialBundleQuery>()
            .ok::<TrialOutcome>()
            .err("404", "`not_found`: no such profile, or the bundle isn't on its trial. Nothing changed.")
            .err("409", STALE_BUNDLE)
            .err("422", REFUSED),
            stop,
        )
}
