//! A feed provider's check over git alone, the same for `github` and `gitlab`.
//!
//! - **The head** of the branch: one `ls-refs`. A file last checked at it is `Unchanged`, and if that is all of them
//!   and the listing is the head's too, this is the whole check.
//! - **The listing and every file's blob id:** the head's commit and trees (a `fetch` with `filter blob:none`). Then, for a
//!   preset, whose repository it is ([`Host::account`]). Nothing is used before that is known, and what comes later is
//!   asked for by an id of that head.
//! - **A file with another blob id:** its content by its blob id. Then the times of the changes, from as many commits as it
//!   takes ([`DEPTHS`]), which are read once for all files. Times that can't be had don't hold a list back.
//! - **No API**, so no limit of an API: GitHub's and GitLab's are low for an address without a token.
//! - **Nothing is kept of a repository.** Some are one commit, rewritten at each push, so that an older commit is of no
//!   use, and the trees of the head are small.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use serde_json::Value;

use picket_provider_sdk::download::http::{HttpError, Resp};
use picket_provider_sdk::download::{
    ChangeTime, CheckError, CheckOutcome, Ctx, FileCheck, HISTORY_CHANGES, HISTORY_DAYS, Listing,
    OverDownloadLimit, ProviderCheck, SourceFile, StagedFile, SyncStageWriter, glob,
};
use picket_provider_sdk::time;

use crate::pack::{self, Asked, Changes, MAX_ANSWER, MAX_ENTRIES, Oid, PackError, Snapshot};
use crate::{
    FileState, Known, MAX_LS_REFS, MissingAt, NotThere, OtherAccount, ProviderState, Remote, WALK_RETRY,
    WalkFailed, check_path, failed, pktline,
};

/// How many commits are read for the times of a file's changes: the next number if the last one wasn't enough. A busy
/// repository has 200 a day, and its list changes with few of them.
const DEPTHS: [u32; 3] = [50, 1000, 5000];

/// The longest that the times of a check's changes may take.
const TIMES: Duration = Duration::from_secs(60);

/// Answers with commits and trees are unpacked one at a time in the process, whatever checks run: each can take
/// [`pack::MAX_ANSWER`] and what it unpacks to.
static UNPACKING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

/// A provider's repository.
pub struct Repository {
    pub remote: Remote,
    /// `None`: the default branch.
    pub branch: Option<String>,
    /// The folder that the files' paths are in.
    pub folder: Option<String>,
    /// For a preset's repository.
    pub known: Option<Known>,
    /// The host's rate-limit answers ([`Ctx::send_with`]).
    pub cooldown: fn(&Resp, Timestamp) -> Option<Timestamp>,
}

/// What differs between the hosts.
#[async_trait::async_trait]
pub trait Host: Sync {
    fn repository(&self) -> &Repository;

    /// The number of the account that the repository belongs to now.
    async fn account(&self, ctx: &Ctx) -> Result<u64, CheckError>;

    /// Why git isn't to be asked now.
    fn held(&self, _now: Timestamp) -> Option<CheckError> {
        None
    }

    /// Hears of each answer of git's, before its body is read.
    fn answered(&self, _resp: &Resp, _now: Timestamp) {}
}

impl From<PackError> for CheckError {
    fn from(e: PackError) -> Self {
        // An error of the staged file, such as the download limit, is in there too.
        anyhow::Error::new(e).into()
    }
}

/// The pack's error in a check's.
fn pack_error(e: &CheckError) -> Option<&PackError> {
    match e {
        CheckError::Failed(e) => e.downcast_ref(),
        _ => None,
    }
}

/// The same error for another file.
fn again(e: &CheckError) -> CheckError {
    match e {
        CheckError::RateLimited { until } => CheckError::RateLimited { until: *until },
        CheckError::RouteUnavailable(why) => CheckError::RouteUnavailable(why.clone()),
        e => failed(e),
    }
}

/// Work on the disk or the processor, off the runtime's threads.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, PackError> + Send + 'static,
) -> Result<T, CheckError> {
    let done = tokio::task::spawn_blocking(work).await;
    Ok(done.map_err(|e| failed(format!("reading git's answer failed: {e}")))??)
}

/// The file `want` from git's `answer`, on a blocking thread.
fn unpacked(answer: &SourceFile, want: Oid, mut list: SyncStageWriter) -> Result<StagedFile, PackError> {
    let from = std::io::BufReader::new(std::fs::File::open(answer.path())?);
    pack::blob(from, want, |chunk| list.write(chunk))?;
    Ok(list.finish()?)
}

/// One check of a repository.
struct Reader<'a> {
    ctx: &'a Ctx,
    host: &'a dyn Host,
    at: &'a Repository,
    /// The server doesn't have an object of the head any more.
    gone: AtomicBool,
}

impl<'a> Reader<'a> {
    fn new(ctx: &'a Ctx, host: &'a dyn Host) -> Self {
        Self {
            ctx,
            host,
            at: host.repository(),
            gone: AtomicBool::new(false),
        }
    }

    /// The answer to a request with the command in `body`, not read yet.
    async fn ask(&self, body: Vec<u8>) -> Result<Resp, CheckError> {
        let (ctx, remote) = (self.ctx, &self.at.remote);
        if let Some(held) = self.host.held(ctx.clock().now()) {
            return Err(held);
        }
        let req = remote.post(body)?;
        let sent = async {
            let resp = ctx.send_with(req, self.at.cooldown).await?;
            self.host.answered(&resp, ctx.clock().now());
            Ok(resp)
        };
        let resp = remote.answer(sent).await?;
        if resp.is_html() {
            return Err(failed(format!(
                "{}: a web page came in the place of git's answer",
                remote.what
            )));
        }
        Ok(resp)
    }

    /// The branch's head.
    async fn head(&self) -> Result<String, CheckError> {
        let branch = self.at.branch.as_deref();
        let answer = self.ask(pktline::ls_refs_request(branch)).await?;
        let answer = self.ctx.bytes_limited(answer, MAX_LS_REFS).await?;
        let name = branch.map_or_else(|| "HEAD".to_owned(), |b| format!("refs/heads/{b}"));
        pktline::find_ref(&answer, &name)
            .map_err(|e| failed(format!("git ls-refs: {e}")))?
            .ok_or_else(|| failed(format!("the repository has no {name}")))
    }

    /// The error with the repository's name, and [`Self::gone`] set if it says so.
    fn note(&self, e: CheckError) -> CheckError {
        let what = &self.at.remote.what;
        let why = match pack_error(&e) {
            Some(PackError::Refused(why)) => why,
            Some(PackError::Io(_)) | None => return e,
            Some(PackError::TooLarge(_) | PackError::Bad(_)) => {
                return match e {
                    CheckError::Failed(e) => CheckError::Failed(e.context(what.clone())),
                    e => e,
                };
            }
        };
        if why.contains("not our ref") {
            self.gone.store(true, Ordering::Relaxed);
        }
        failed(format!("{what}: {e}"))
    }

    /// What `read` makes of the head's newest `depth` commits.
    async fn commits<T: Send + 'static>(
        &self,
        head: Oid,
        depth: u32,
        read: impl FnOnce(&Snapshot) -> Result<T, PackError> + Send + 'static,
    ) -> Result<T, CheckError> {
        let resp = self.ask(pack::request(&head.to_string(), Some(depth))).await?;
        let answer = match self.ctx.bytes_limited(resp, MAX_ANSWER).await {
            Ok(answer) => answer,
            Err(HttpError::Http(picket_provider_sdk::http::HttpError::TooLarge(_))) => {
                return Err(self.note(PackError::TooLarge("32 MiB of commits and folders").into()));
            }
            Err(e) => return Err(e.into()),
        };
        // Git ends without a word at a `filter` that the server doesn't allow.
        if answer.is_empty() {
            return Err(failed(format!(
                "{}: git gave an empty answer. The server has to allow git's partial clone (uploadpack.allowFilter), by which Picket reads a repository's folders without its files",
                self.at.remote.what
            )));
        }
        let one = UNPACKING.acquire().await.map_err(failed)?;
        // Held by the work itself, which goes on if the check is cancelled.
        blocking(move || {
            let _one = one;
            read(&Snapshot::read(&answer, head)?)
        })
        .await
        .map_err(|e| self.note(e))
    }

    /// The path in the repository.
    fn path(&self, file: &str) -> String {
        match &self.at.folder {
            Some(folder) => format!("{folder}/{file}"),
            None => file.to_owned(),
        }
    }

    /// Goes on from what the head's commit alone gave to as many commits as `asked` takes, or as can be had with these
    /// `depths`. Each answer is read for all files that still need more.
    async fn times<'f>(
        &self,
        head: Oid,
        files: impl Iterator<Item = (&'f Wanted, &'f mut Changes)>,
        depths: &[u32],
    ) -> Result<(), CheckError> {
        let mut files: Vec<_> = files.collect();
        for depth in depths {
            files.retain(|(_, changes)| changes.cut.is_some());
            if files.is_empty() {
                break;
            }
            let wanted: Vec<Wanted> = files.iter().map(|(w, _)| (*w).clone()).collect();
            let read = move |s: &Snapshot| wanted.iter().map(|w| s.changes(&w.path, &w.asked)).collect();
            let more: Vec<Changes> = self.commits(head, *depth, read).await?;
            for ((_, changes), more) in files.iter_mut().zip(more) {
                **changes = more;
            }
        }
        Ok(())
    }

    /// The file with the blob id `want`.
    async fn download(&self, want: Oid) -> Result<StagedFile, CheckError> {
        let (ctx, resp) = (self.ctx, self.ask(pack::request(&want.to_string(), None)).await?);
        // What can't be compressed gets a little larger.
        let most = ctx.max_download + ctx.max_download / 1000 + (64 << 10);
        let answer = match ctx.download(resp, most).await {
            Ok(answer) => answer,
            Err(HttpError::Http(picket_provider_sdk::http::HttpError::TooLarge(_))) => {
                return Err(CheckError::OverDownloadLimit(OverDownloadLimit(ctx.max_download)));
            }
            Err(e) => return Err(e.into()),
        };
        let list = ctx
            .stage_sync()
            .map_err(|e| CheckError::from(anyhow::Error::new(e)))?;
        blocking(move || unpacked(&answer, want, list))
            .await
            .map_err(|e| self.note(e))
    }

    /// What a file's new content is for Core.
    fn changed(
        &self,
        head: &str,
        f: &FileCheck,
        blob: &str,
        file: StagedFile,
        changes: &Changes,
    ) -> CheckOutcome {
        let mut change_times: Vec<ChangeTime> = f.last.as_ref().map_or_else(Vec::new, |l| {
            let new = changes.times.iter().filter(|t| **t > l.updated_at);
            new.map(|t| ChangeTime::Exact(*t)).collect()
        });
        if change_times.is_empty()
            && f.last.is_some()
            && let Some(lo) = self.ctx.last_ok
        {
            change_times.push(ChangeTime::Interval { lo, hi: self.ctx.now });
        }
        // Without a change among the commits read, it was no later than the oldest of them. So it is for a branch that went
        // back to an old commit.
        let newest = changes.times.iter().max().copied();
        let updated_at = newest.or(changes.cut).or(changes.before);
        CheckOutcome::Changed {
            updated_at: updated_at.unwrap_or(self.ctx.now),
            version: blob.to_owned(),
            state: file_state(head, blob).unwrap_or(Value::Null),
            change_times,
            bytes: file.size() + 4096,
            file,
            method: "download",
        }
    }

    /// The files of `wanted` with their content and the times of their changes. After a rate limit, or without a route, the
    /// files left get that without a request.
    async fn lists(
        &self,
        head: &str,
        head_id: Oid,
        feeds: &[FileCheck],
        mut wanted: Vec<(Wanted, Oid, Changes)>,
    ) -> Vec<(usize, Result<CheckOutcome, CheckError>)> {
        let times = async |wanted: &mut Vec<(Wanted, Oid, Changes)>| {
            let files = wanted.iter_mut().map(|(w, _, changes)| (&*w, changes));
            let read = self.times(head_id, files, &DEPTHS[..2]);
            let failed = match tokio::time::timeout(TIMES, read).await {
                Ok(read) => read.err(),
                Err(_) => Some(failed("it takes too long")),
            };
            if let Some(e) = failed {
                tracing::info!(provider = %self.ctx.provider_id, error = %e, "the times of the lists' changes can't be read");
            }
        };
        // Whether the content is older than the last one has to be known before it is taken.
        let no_older = self.at.known.filter(|k| k.no_older);
        if no_older.is_some() {
            times(&mut wanted).await;
        }
        let mut results = Vec::new();
        let mut files = Vec::new();
        let mut limited: Option<CheckError> = None;
        for (w, blob, changes) in wanted {
            let newest = changes.times.iter().max().copied();
            let last = feeds[w.feed]
                .last
                .as_ref()
                .filter(|l| l.version != blob.to_string());
            // Before the oldest commit that was read, which says enough only if that is as old as the last content.
            let unknown =
                newest.is_none() && last.zip(changes.cut).is_some_and(|(l, cut)| cut > l.updated_at);
            if no_older.is_some() && unknown {
                let e = "whether the list is older than the one in use can't be read from the repository's commits";
                results.push((w.feed, Err(failed(e))));
                continue;
            }
            let older = Known::older(no_older.as_ref(), &feeds[w.feed], &blob.to_string(), newest);
            let file = match (older, &limited) {
                (Some(older), _) => {
                    results.push((w.feed, Ok(older)));
                    continue;
                }
                (None, Some(e)) => Err(again(e)),
                (None, None) => self.download(blob).await,
            };
            match file {
                Ok(file) => files.push((file, (w, blob, changes))),
                Err(e) => {
                    if matches!(
                        e,
                        CheckError::RateLimited { .. } | CheckError::RouteUnavailable(_)
                    ) {
                        limited = Some(again(&e));
                    }
                    results.push((w.feed, Err(e)));
                }
            }
        }
        let (files, mut wanted): (Vec<StagedFile>, Vec<_>) = files.into_iter().unzip();
        if no_older.is_none() {
            times(&mut wanted).await;
        }
        for (file, (w, blob, changes)) in files.into_iter().zip(wanted) {
            let changed = self.changed(head, &feeds[w.feed], &blob.to_string(), file, &changes);
            results.push((w.feed, Ok(changed)));
        }
        results
    }

    /// The check at `head`.
    async fn check_at(
        &self,
        head: &str,
        before: &ProviderState,
        feeds: &[FileCheck],
        select: &[String],
    ) -> Result<ProviderCheck, CheckError> {
        let mut state = before.clone();
        if state.missing.head != head {
            state.missing = MissingAt {
                head: head.to_owned(),
                files: BTreeSet::new(),
            };
        }
        let mut results: Vec<Option<Result<CheckOutcome, CheckError>>> = Vec::new();
        let mut todo: Vec<(usize, Option<String>)> = Vec::new();
        for (i, f) in feeds.iter().enumerate() {
            let last = f
                .last
                .as_ref()
                .and_then(|l| serde_json::from_value::<FileState>(l.state.clone()).ok());
            results.push(if last.as_ref().is_some_and(|s| s.head == head) {
                Some(Ok(CheckOutcome::unchanged(1024, "ls-refs")))
            } else if state.missing.files.contains(&f.file) {
                Some(Err(CheckError::Missing))
            } else {
                todo.push((i, last.map(|s| s.blob)));
                None
            });
        }
        let list = before.listed_head.as_deref() != Some(head);
        if todo.is_empty() && !list {
            return Ok(finished(&state, feeds, results, None));
        }
        let wanted = todo.iter().map(|(i, last)| Wanted {
            feed: *i,
            path: self.path(&feeds[*i].file),
            asked: asked(self.ctx, &feeds[*i], last.as_deref()),
        });
        let waits = before
            .walk_failed
            .as_ref()
            .filter(|w| w.head == head && self.ctx.now - w.at < WALK_RETRY);
        let read = match waits {
            // An answer over a limit is over it at this head again.
            Some(_) => Err(PackError::TooLarge("Picket reads. It is asked again at the next push").into()),
            None => self.tip(head, feeds, select, wanted.collect()).await,
        };
        let tip = match read {
            Ok(tip) => tip,
            Err(e) => {
                for (i, _) in &todo {
                    results[*i] = Some(Err(again(&e)));
                }
                let too_large = matches!(pack_error(&e), Some(PackError::TooLarge(_)));
                if too_large {
                    self.ctx.listing_incomplete(format!("{e:#}"));
                    if waits.is_none() {
                        state.walk_failed = Some(WalkFailed {
                            head: head.to_owned(),
                            at: self.ctx.now,
                        });
                    }
                }
                // Nothing in the check succeeded: the provider's check failed as a whole.
                if !too_large && !results.iter().any(|r| matches!(r, Some(Ok(_)))) {
                    return Err(e);
                }
                return Ok(finished(&state, feeds, results, None));
            }
        };
        // Nothing of a preset's repository is used before this. What the last checks took counts for nothing if it is
        // somebody else's now.
        if let Some(known) = &self.at.known {
            known.check(&self.at.remote.what, self.host.account(self.ctx).await?)?;
        }
        if tip.listed == Listed::Named {
            self.ctx.listing_incomplete(format!(
                "{} has more than {MAX_ENTRIES} files and folders where the patterns reach: only files named in full are found",
                self.at.remote.what
            ));
        }
        // Also if only named files were found: that is the same until the next push, while a file that couldn't be read is
        // asked for again.
        state.walk_failed = None;
        state.listed_head = Some(head.to_owned());
        let mut lists = Vec::new();
        for ((i, last), (w, changes)) in todo.iter().zip(tip.changes) {
            results[*i] = match tip.files.get(&feeds[*i].file) {
                None => {
                    state.missing.files.insert(feeds[*i].file.clone());
                    Some(Err(CheckError::Missing))
                }
                Some(blob) if Some(blob.to_string()) == *last => Some(Ok(CheckOutcome::Unchanged {
                    state: file_state(head, &blob.to_string()),
                    observed: vec![],
                    bytes: 1024 + tip.bytes / todo.len() as u64,
                    method: "tree",
                })),
                Some(blob) => {
                    lists.push((w, *blob, changes));
                    None
                }
            };
        }
        for (i, result) in self.lists(head, tip.head, feeds, lists).await {
            results[i] = Some(result);
        }
        let named = tip.listed == Listed::Named;
        let listing = list.then(|| Listing {
            files: tip.files.into_keys().collect(),
            whole: tip.listed == Listed::Whole,
            adds: named,
        });
        let listing = listing.filter(|l| !named || !l.files.is_empty());
        Ok(finished(&state, feeds, results, listing))
    }

    /// The head's files, and what its commit alone says of the changes `wanted`.
    async fn tip(
        &self,
        head: &str,
        feeds: &[FileCheck],
        select: &[String],
        wanted: Vec<Wanted>,
    ) -> Result<Tip, CheckError> {
        let id = Oid::parse(head).ok_or_else(|| {
            failed(format!(
                "{} names its commits by SHA-256, which Picket doesn't read",
                self.at.remote.what
            ))
        })?;
        let (folder, select) = (self.at.folder.clone(), select.to_vec());
        let paths: Vec<String> = wanted.iter().map(|w| feeds[w.feed].file.clone()).collect();
        let read = move |s: &Snapshot| {
            let folder = folder.as_deref();
            // Where a pattern or a feed's path can reach.
            let reach = |dir: &[&str]| {
                let under = format!("{}/", dir.join("/"));
                select.iter().any(|p| glob::may_reach(p, dir)) || paths.iter().any(|p| p.starts_with(&under))
            };
            let mut found = (s.files(folder, |_| true), Listed::Whole);
            if matches!(found.0, Err(PackError::TooLarge(_))) {
                found = (s.files(folder, reach), Listed::Reached);
            }
            if matches!(found.0, Err(PackError::TooLarge(_))) {
                let names = select.iter().filter_map(|p| glob::literal(p));
                let names = names
                    .map(std::borrow::Cow::into_owned)
                    .chain(paths.iter().cloned());
                found = (s.named(folder, names), Listed::Named);
            }
            let changes = wanted.into_iter().map(|w| {
                let changes = s.changes(&w.path, &w.asked)?;
                Ok((w, changes))
            });
            let changes = changes.collect::<Result<Vec<_>, PackError>>()?;
            Ok((found.0?, found.1, changes))
        };
        let (files, listed, changes) = self.commits(id, 1, read).await?;
        let files = files.ok_or_else(|| {
            failed(format!(
                "{} has no folder {:?}",
                self.at.remote.what,
                self.at.folder.as_deref().unwrap_or_default()
            ))
        })?;
        Ok(Tip {
            head: id,
            bytes: 1024 + files.keys().map(|f| f.len() as u64 + 28).sum::<u64>(),
            files,
            listed,
            changes,
        })
    }
}

/// A feed's file, and what to look for in the commits.
#[derive(Clone)]
struct Wanted {
    /// Its number among the files checked.
    feed: usize,
    /// Its path in the repository.
    path: String,
    asked: Asked,
}

/// Which of a repository's files were found.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Listed {
    Whole,
    /// All that a pattern can select.
    Reached,
    /// Too many for that: those that a feed has or a pattern names in full.
    Named,
}

/// What the head's commit and trees say.
struct Tip {
    head: Oid,
    /// Path → blob id.
    files: BTreeMap<String, Oid>,
    listed: Listed,
    changes: Vec<(Wanted, Changes)>,
    /// About what the listing took of the network.
    bytes: u64,
}

fn file_state(head: &str, blob: &str) -> Option<Value> {
    let state = FileState {
        head: head.to_owned(),
        blob: blob.to_owned(),
    };
    serde_json::to_value(state).ok()
}

/// The changes of a file since its last one, which had the blob id `blob`, with a day of slack for clocks; at a first
/// check only the newest.
fn asked(ctx: &Ctx, f: &FileCheck, blob: Option<&str>) -> Asked {
    let last = f.last.as_ref();
    let since = last.map(|l| {
        let lo = ctx.last_ok.map_or(l.updated_at, |t| t.min(l.updated_at));
        time::saturating_sub(lo, SignedDuration::from_hours(24))
    });
    Asked {
        last: blob.and_then(Oid::parse),
        since,
        most: if last.is_some() { 100 } else { 1 },
        first: true,
    }
}

/// What a check found, with the provider's state after it.
fn finished(
    state: &ProviderState,
    feeds: &[FileCheck],
    results: Vec<Option<Result<CheckOutcome, CheckError>>>,
    listing: Option<Listing>,
) -> ProviderCheck {
    let results = results
        .into_iter()
        .map(|r| r.unwrap_or_else(|| Err(failed("no result"))));
    ProviderCheck {
        state: serde_json::to_value(state).unwrap_or(Value::Null),
        state_after_edit: state.after_edit(),
        files: feeds.iter().map(|f| f.file.clone()).zip(results).collect(),
        listing,
        ..Default::default()
    }
}

/// Checks a provider's files.
pub async fn check(
    ctx: &Ctx,
    host: &dyn Host,
    state: Option<&Value>,
    feeds: &[FileCheck],
    select: &[String],
) -> Result<ProviderCheck, CheckError> {
    let before: ProviderState = state
        .and_then(|s| serde_json::from_value(s.clone()).ok())
        .unwrap_or_default();
    let reader = Reader::new(ctx, host);
    let head = reader.head().await?;
    let first = reader.check_at(&head, &before, feeds, select).await;
    if !reader.gone.load(Ordering::Relaxed) {
        return first;
    }
    // A push has rewritten the branch since: the whole check is done at the new head, once.
    match reader.head().await {
        Ok(now) if now != head => {
            drop(first);
            // What it said of its listing isn't true of this one.
            drop(ctx.take_listing_incomplete());
            Reader::new(ctx, host)
                .check_at(&now, &before, feeds, select)
                .await
        }
        _ => first,
    }
}

/// The times of a file's changes for a new feed: of the last [`HISTORY_DAYS`] days, or the newest
/// [`HISTORY_CHANGES`] of them. An error if the commits that can be read don't go back so far: the host takes fewer
/// changes for all there were.
pub async fn history(ctx: &Ctx, host: &dyn Host, file: &str) -> anyhow::Result<Vec<ChangeTime>> {
    check_path(file).map_err(|e| anyhow::anyhow!(e))?;
    let reader = Reader::new(ctx, host);
    let wanted = Wanted {
        feed: 0,
        path: reader.path(file),
        asked: Asked {
            last: None,
            since: Some(ctx.now - SignedDuration::from_hours(24 * HISTORY_DAYS)),
            most: HISTORY_CHANGES,
            // It can be a rewritten history.
            first: false,
        },
    };
    let mut changes = Changes {
        cut: Some(ctx.now),
        ..Changes::default()
    };
    let read = async {
        let head = reader.head().await?;
        let head = Oid::parse(&head).ok_or_else(|| failed("not a SHA-1 commit"))?;
        reader
            .times(head, std::iter::once((&wanted, &mut changes)), &DEPTHS)
            .await?;
        match &reader.at.known {
            Some(known) => known.check(&reader.at.remote.what, host.account(ctx).await?),
            None => Ok(()),
        }
    };
    read.await.map_err(|e| anyhow::Error::new(for_now(e, ctx.now)))?;
    if let Some(cut) = changes.cut {
        anyhow::bail!("the commits that were read go back to {cut} only");
    }
    Ok(changes.times.into_iter().map(ChangeTime::Exact).collect())
}

/// An error for a feed's history. The host does without one for good, except after a rate limit: then it asks again at the
/// next check. So that is what an error becomes that says nothing of the history, such as an answer that doesn't come.
fn for_now(e: CheckError, now: Timestamp) -> CheckError {
    match e {
        CheckError::Failed(e) if !e.is::<PackError>() && !e.is::<NotThere>() && !e.is::<OtherAccount>() => {
            tracing::info!(error = %e, "a list's history can't be read now");
            CheckError::RateLimited { until: now }
        }
        e => e,
    }
}

#[cfg(test)]
mod tests;
