//! A GitHub URL can require network discovery before choosing a provider for its file.

use std::collections::HashMap;
use std::sync::Arc;

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::{AddUrl, AddedUrl, select_file, unchanged_provider};
use crate::config::model::FeedProviderDef;
use crate::config::{Actor, EntityKind, Model, Op, store};
use crate::error::{CoreError, CoreResult};
use crate::feeds::proxy::{RouteRevision, Selection, route_changed};
use crate::feeds::{ProviderGenerations, feed_config, provider_generations, select};
use crate::modules::download::github::{self, UrlFile};
use crate::modules::download::{CheckError, client::HttpError};
use crate::settings::ResolverGroup;
use crate::state::SharedState;
use crate::web::error::{ApiError, ApiResult};

#[derive(PartialEq)]
struct Candidate {
    id: String,
    branch: Option<String>,
    proxy: Option<String>,
    revision: RouteRevision,
}

fn candidates(
    model: &Model,
    generations: &HashMap<String, ProviderGenerations>,
    url: &UrlFile,
) -> Vec<Candidate> {
    model
        .feed_providers
        .values()
        .filter(|p| {
            p.module == "github"
                && p.config["owner"]
                    .as_str()
                    .is_some_and(|o| o.eq_ignore_ascii_case(&url.owner))
                && p.config["repo"]
                    .as_str()
                    .is_some_and(|r| r.eq_ignore_ascii_case(&url.repo))
        })
        .map(|p| Candidate {
            id: p.id.clone(),
            branch: p.config["branch"].as_str().map(str::to_owned),
            proxy: p.proxy.clone(),
            revision: generations.get(&p.id).copied().unwrap_or_default().route,
        })
        .collect()
}

fn feed_id(model: &Model, provider: &str, path: &str) -> Option<String> {
    model
        .feeds
        .values()
        .find(|f| f.provider.as_deref() == Some(provider) && f.file.as_deref() == Some(path))
        .map(|f| f.id.clone())
}

fn existing(model: &Model, candidate: &Candidate, url: &UrlFile) -> Option<AddedUrl> {
    Some(AddedUrl {
        feed: Some(feed_id(model, &candidate.id, &url.path)?),
        provider: candidate.id.clone(),
        created_provider: false,
        file: url.path.clone(),
        existing: true,
        notice: url.notice.clone(),
        outcome: unchanged_provider(&model.feed_providers[&candidate.id]),
    })
}

/// Absence of repository providers leaves a new provider on the default direct route.
fn shared_proxy<'a>(mut providers: impl Iterator<Item = &'a Candidate>) -> CoreResult<Option<&'a str>> {
    let proxy = providers.next().and_then(|p| p.proxy.as_deref());
    if providers.any(|p| p.proxy.as_deref() != proxy) {
        return Err(CoreError::Invalid(
            "This repository has providers with different outbound routes. Add the file from the intended provider.".into(),
        ));
    }
    Ok(proxy)
}

fn discovery_error(error: CheckError) -> ApiError {
    if let CheckError::Failed(cause) = &error
        && matches!(cause.downcast_ref::<HttpError>(), Some(HttpError::RouteChanged))
    {
        return route_changed().into();
    }
    ApiError::new(
        StatusCode::BAD_GATEWAY,
        "upstream",
        format!("cannot resolve the repository's default branch: {error}"),
    )
}

async fn discover(
    s: &SharedState,
    repo: &[Candidate],
    url: &UrlFile,
    resolver: Option<&ResolverGroup>,
) -> ApiResult<Option<String>> {
    let Some(candidate) = repo.first() else {
        return Ok(None);
    };
    if url.branch.is_some() && repo.iter().all(|p| p.branch.is_some()) {
        return Ok(None);
    }
    let selection = Selection::Check {
        proxy: shared_proxy(repo.iter())?.map(str::to_owned),
        revision: candidate.revision,
    };
    let http = s.feeds.provider_http(s, &candidate.id, selection).await?;
    // The save rechecks this same resolver. A client prepared during an intervening
    // settings edit must not send discovery through a different one.
    if candidate.proxy.is_none() && http.options().resolver.as_ref() != resolver {
        return Err(route_changed().into());
    }
    github::default_branch(&http, &url.owner, &url.repo, None)
        .await
        .map(Some)
        .map_err(discovery_error)
}

fn new_provider(
    model: &Model,
    url: &UrlFile,
    body: AddUrl,
    default: Option<&str>,
    candidates: &[Candidate],
) -> CoreResult<FeedProviderDef> {
    let repo = format!("{}/{}", url.owner, url.repo);
    let id = body.provider.unwrap_or_else(|| {
        let mut base = select::slug(&format!("{}-{}", url.owner, url.repo), "provider");
        if let Some(branch) = &url.branch
            && !candidates.is_empty()
            && Some(branch.as_str()) != default
        {
            base = select::slug(&format!("{base}-{branch}"), "provider");
        }
        select::unique_id(&base, &|id| model.feed_providers.contains_key(id))
    });
    let config = config_of(url);
    Ok(FeedProviderDef {
        id,
        name: body.name.unwrap_or(repo),
        module: "github".into(),
        // It sets its repository; everything else follows the defaults (#70).
        stored: Some(json!({ "config": config })),
        config,
        proxy: shared_proxy(candidates.iter())?.map(str::to_owned),
        ..Default::default()
    })
}

/// The repository of `url`, as a new provider sets it.
fn config_of(url: &UrlFile) -> Value {
    let mut config = json!({"owner": url.owner, "repo": url.repo});
    if let Some(branch) = &url.branch {
        config["branch"] = json!(branch);
    }
    config
}

pub(super) async fn add(
    s: &SharedState,
    url: UrlFile,
    body: AddUrl,
    template: Value,
    actor: Actor,
) -> ApiResult<AddedUrl> {
    let (model, generations, _) = feed_config(s).await?;
    let repo = candidates(&model, &generations, &url);
    // An explicitly pinned feed already identifies its provider without discovery.
    if url.branch.is_some()
        && let Some(added) = repo
            .iter()
            .filter(|p| p.branch == url.branch)
            .find_map(|p| existing(&model, p, &url))
    {
        return Ok(added);
    }
    // Core's resolver as it runs now (#11): the group's members, not the reference (the
    // feeds' snapshot holds no upstreams). The save checks core.db still resolves to it.
    let resolved = s.config.core_resolver();
    let default = discover(s, &repo, &url, resolved.as_ref()).await?;
    let direct_resolver = repo
        .first()
        .filter(|p| p.proxy.is_none() && default.is_some())
        .map(|_| resolved.clone());
    let modules = s.config.modules.clone();
    let new = json!({"id": "new", "name": "new", "module": "github", "config": config_of(&url)});
    crate::config::feed_live::ask_about(&modules, &new).await;
    let clock = s.clock.clone();
    let mut added = s
        .config
        .change_when(
            move |tx| {
                let before = store::load_selected(tx, None, &modules)?;
                // Validate the entire repository membership, including other providers that could
                // make the route ambiguous. Proxy edits and same-ID recreations advance the revision.
                if candidates(&before, &provider_generations(tx)?, &url) != repo
                    || direct_resolver
                        .as_ref()
                        .is_some_and(|r| *r != crate::config::shared::core_resolver(&before))
                {
                    return Err(route_changed());
                }
                let branch = url.branch.as_ref().or(default.as_ref());
                let mut matching = repo
                    .iter()
                    .filter(|p| p.branch.as_ref().or(default.as_ref()) == branch);
                if let Some(added) = matching.clone().find_map(|p| existing(&before, p, &url)) {
                    return Ok(added);
                }
                shared_proxy(matching.clone())?;
                let found = matching.next();
                let mut provider = match found {
                    Some(p) => before.feed_providers[&p.id].clone(),
                    None => new_provider(&before, &url, body, default.as_deref(), &repo)?,
                };
                select_file(&before, &mut provider, &url.path, Some(template));
                // Its intent (#70): what it inherits stays inherited.
                let data = crate::config::feed_live::provider_body(&provider)?;
                let op = match found {
                    Some(_) => Op::Update(provider.id.clone(), data),
                    None => Op::Create(data),
                };
                let mut outcome = store::apply_selected(
                    tx,
                    clock.now(),
                    EntityKind::FeedProvider,
                    op,
                    &actor,
                    Default::default(),
                    &modules,
                )?;
                let after = store::load_selected(tx, None, &modules)?;
                let feed = feed_id(&after, &provider.id, &url.path);
                outcome.models = Some(Arc::new((before, after)));
                Ok(AddedUrl {
                    provider: provider.id,
                    created_provider: found.is_none(),
                    file: url.path,
                    feed,
                    existing: false,
                    notice: url.notice,
                    outcome,
                })
            },
            |added| !added.existing,
        )
        .await?;
    added.outcome = crate::edges::effects::fill(s, added.outcome).await;
    Ok(added)
}
