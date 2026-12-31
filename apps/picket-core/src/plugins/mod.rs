//! Plugins that people upload, replace and remove (docs/decisions/0410-uploading-plugins.md).
//!
//! An upload has three steps ([`api`]). Somebody who is signed in gets a **permit** for one file. The
//! **file** goes into `staging/`, is checked, and says what it is and what it makes of the providers; that
//! already runs it. Then somebody **installs** it ([`switch`]). A permit counts for the session that asked
//! for it, for [`PERMIT`], and until somebody gets another one; what was uploaded goes with it.

pub mod api;
pub mod go_back;
pub mod lookup;
pub mod off;
pub mod switch;

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use jiff::Timestamp;
use picket_download::StagedFile;
use picket_download::process::{AnyModule, DescribedLookup, LogLine, Program};

use crate::config::Actor;
use crate::diag::{BUFFER, Severity, plugin_line};
use crate::error::{CoreError, CoreResult};
use crate::modules::built_in::Decision;
use crate::modules::plugins::{Kind, Row};
use crate::modules::programs::{Programs, check_program};
use crate::state::SharedState;
use crate::web::session::{Check, Key, Limits};
use switch::{Changed, Moved, Named, Said, Told, Upload};

/// How long a permit counts, until the installation.
pub const PERMIT: Duration = Duration::from_secs(15 * 60);
/// The largest file.
pub const MAX_FILE: u64 = 200 << 20;

/// What the uploaded file is, and what installing it does.
#[derive(Clone, Debug, serde::Serialize, schemars::JsonSchema)]
pub struct Summary {
    pub module: String,
    /// Its name for people. Null: the module says none.
    pub name: Option<String>,
    pub kind: Kind,
    pub version: String,
    pub file_name: String,
    pub size: u64,
    /// The version it replaces.
    pub replaces: Option<String>,
    /// Core's release, if Picket has a module of this name itself: the plugin takes its place.
    pub built_in: Option<String>,
    /// This very file is installed and runs: there is nothing to do, and the permit is used up.
    pub already_installed: bool,
    /// The plugin of this module is switched off, and this one stays off until somebody switches it on.
    pub stays_off: bool,
    /// It has a lower version than the one that runs now.
    pub older: bool,
    /// The providers that use the module.
    pub providers: Vec<Named>,
    /// Those that get other settings, as its defaults differ. They are checked again at once.
    pub changed: Vec<Changed>,
    /// Those that read from another host then, also without another setting. What `secrets` names can go
    /// there.
    pub moved: Vec<Moved>,
    /// Those that keep their settings, although its defaults differ, and why.
    pub kept: Vec<Said>,
}

enum Step {
    /// Nothing was sent yet.
    File,
    /// The one file of the permit is on its way, or looked at.
    Sending,
    Ready {
        file: StagedFile,
        upload: Box<Uploaded>,
        /// [`Summary::stays_off`], as the person was told.
        stays_off: bool,
    },
}

/// A file that was looked at, by the kind of its module.
enum Uploaded {
    Download(Upload),
    Lookup(lookup::Upload),
}

struct Permit {
    id: String,
    session: Key,
    until: Timestamp,
    step: Step,
}

/// The plugins of a running core.
pub struct Plugins {
    pub programs: Programs,
    permit: Mutex<Option<Permit>>,
    /// One change at a time.
    changing: tokio::sync::Mutex<()>,
    /// What this start decided about plugins with the name of a built-in module, until it is stored.
    decisions: Mutex<Vec<Decision>>,
}

impl Plugins {
    pub fn new(programs: Programs, decisions: Vec<Decision>) -> Self {
        Self {
            programs,
            permit: Mutex::default(),
            changing: tokio::sync::Mutex::default(),
            decisions: Mutex::new(decisions),
        }
    }

    pub fn decisions(&self) -> Vec<Decision> {
        let mut decisions = self.decisions.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut decisions)
    }

    fn permit(&self) -> MutexGuard<'_, Option<Permit>> {
        self.permit.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ends the permit `id` and removes what was uploaded with it.
    fn end(&self, id: &str) {
        let mut permit = self.permit();
        if permit.as_ref().is_some_and(|p| p.id == id) {
            *permit = None;
        }
    }
}

/// The permit `id` of `session`, if both still count.
fn held<T>(state: &SharedState, id: &str, session: &Key, f: impl FnOnce(&mut Permit) -> T) -> CoreResult<T> {
    let limits = Limits::of(&state.settings());
    let ended = matches!(
        state.auth.sessions.check_key(session, limits, false),
        Check::Ended
    );
    let now = state.clock.now();
    match state.plugins.permit().as_mut() {
        Some(p) if !ended && p.id == id && p.session == *session && now < p.until => Ok(f(p)),
        _ => Err(CoreError::NotFound("this upload has ended: start again".into())),
    }
}

/// Takes the permit's one file: returns until when it has to be here.
fn receive(state: &SharedState, id: &str, session: &Key) -> CoreResult<Timestamp> {
    held(state, id, session, |p| {
        let first = matches!(p.step, Step::File);
        if first {
            p.step = Step::Sending;
        }
        first.then_some(p.until)
    })?
    .ok_or_else(|| CoreError::Conflict("a permit is for one file: start again".into()))
}

/// A permit for `session`, which counts now.
pub fn begin(state: &SharedState, session: Key) -> CoreResult<(String, Timestamp)> {
    let now = state.clock.now();
    let until = picket_api::time::saturating_add(
        now,
        jiff::SignedDuration::try_from(PERMIT).unwrap_or(jiff::SignedDuration::MAX),
    );
    let id = crate::util::random_hex(16);
    // The newest one counts, so that a session that ended with one doesn't hold others up.
    *state.plugins.permit() = Some(Permit {
        id: id.clone(),
        session,
        until,
        step: Step::File,
    });
    let (s, ends) = (Arc::downgrade(state), id.clone());
    tokio::spawn(async move {
        tokio::time::sleep(PERMIT).await;
        if let Some(s) = s.upgrade() {
            s.plugins.end(&ends);
        }
    });
    Ok((id, until))
}

/// Checks the uploaded `file` and asks it what it is. Whatever is wrong with it ends the permit.
pub async fn inspect(
    state: &SharedState,
    id: &str,
    session: &Key,
    actor: &Actor,
    file: StagedFile,
    file_name: String,
) -> CoreResult<Summary> {
    let r = look_at(state, id, session, actor, file, file_name).await;
    let ends = r.as_ref().map_or(true, |(s, _)| s.already_installed);
    if ends {
        state.plugins.end(id);
    }
    let (summary, ready) = r?;
    if !ends {
        held(state, id, session, |p| p.step = ready)?;
    }
    Ok(summary)
}

/// Journals that the uploaded `file` runs now, if the permit `id` still counts after the wait for the database.
/// What the file can do, it can do from its first start, also if nobody installs it.
async fn journal_start(
    state: &SharedState,
    id: &str,
    session: &Key,
    actor: &Actor,
    file: &StagedFile,
    file_name: &str,
) -> CoreResult<()> {
    let (now, actor, blake3) = (state.clock.now(), actor.clone(), file.blake3().to_owned());
    let (s, id, session) = (state.clone(), id.to_owned(), *session);
    let diff = serde_json::json!({"op": "start", "file": file_name, "size": file.size(), "blake3": blake3});
    state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            held(&s, &id, &session, |_| ())?;
            switch::journal(&tx, now, &actor, "plugin_upload", &blake3, diff)?;
            tx.commit()?;
            Ok::<_, CoreError>(())
        })
        .await?;
    // The name last: whoever chose it can make the log take what follows for a credential, and leave it out.
    tracing::info!(
        size = file.size(),
        blake3 = file.blake3(),
        file = file_name,
        "an uploaded plugin is started"
    );
    Ok(())
}

async fn look_at(
    state: &SharedState,
    permit: &str,
    session: &Key,
    actor: &Actor,
    file: StagedFile,
    file_name: String,
) -> CoreResult<(Summary, Step)> {
    let path = file.path().to_owned();
    tokio::task::spawn_blocking(move || {
        use std::os::unix::fs::PermissionsExt;
        check_program(&path)?;
        let only_core = std::fs::Permissions::from_mode(0o500);
        std::fs::set_permissions(&path, only_core)
            .map_err(|e| format!("the uploaded file can't be made executable: {e}"))
    })
    .await
    .map_err(anyhow::Error::from)?
    .map_err(unusable)?;
    journal_start(state, permit, session, actor, &file, &file_name).await?;
    let nameless = Arc::new(Nameless::default());
    let log = nameless.clone();
    let program = Program::new(file.path()).logged_by(Arc::new(move |line: LogLine<'_>| log.take(line.text)));
    let described = program.describe_any().await.map_err(|e| {
        nameless.stays_nameless();
        unusable(e)
    })?;
    let (id, kind) = match &described {
        AnyModule::Download(d) => (d.module.id.clone(), Kind::Download),
        AnyModule::Lookup(d) => (d.module.id.clone(), Kind::Lookup),
    };
    nameless.name(&id, kind);
    let modules = &state.config.modules;
    if modules.lookups.contains(&id) && modules.lookups.plugin(&id).is_none() {
        return Err(unusable(format!(
            "{id:?} is the name of a built-in lookup module: give the plugin another one"
        )));
    }
    // A plugin takes the place of a built-in module only if it is of the same kind.
    if kind == Kind::Lookup && modules.downloads.has_built_in(&id) {
        return Err(unusable(format!(
            "{id:?} is the name of a built-in download module: give the plugin another one"
        )));
    }
    let row = row_of(state, &id).await?;
    of_the_same_kind(row.as_ref(), &id, kind)?;
    let row = row.filter(|r| !r.removed);
    match described {
        AnyModule::Download(d) => look_at_download(state, file, file_name, d, program, row).await,
        AnyModule::Lookup(d) => look_at_lookup(state, file, file_name, d, program, row).await,
    }
}

/// The lines of an upload, whose module isn't known until the plugin has said it.
#[derive(Default)]
struct Nameless(Mutex<UploadLog>);

#[derive(Default)]
struct UploadLog {
    module: Option<(String, Kind)>,
    /// Those before that.
    lines: Vec<String>,
    /// It never said its module.
    refused: bool,
}

impl Nameless {
    fn log(&self) -> MutexGuard<'_, UploadLog> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn take(&self, line: &str) {
        let mut log = self.log();
        match &log.module {
            Some((module, kind)) => plugin_line(module, "", Severity::Info, line, *kind == Kind::Lookup),
            None if log.refused => refused_line(line),
            None => log.lines.push(line.to_owned()),
        }
    }

    fn name(&self, module: &str, kind: Kind) {
        let mut log = self.log();
        for line in std::mem::take(&mut log.lines) {
            plugin_line(module, "", Severity::Info, &line, kind == Kind::Lookup);
        }
        log.module = Some((module.to_owned(), kind));
    }

    /// Its lines can say why, those that still come too.
    fn stays_nameless(&self) {
        let mut log = self.log();
        std::mem::take(&mut log.lines)
            .iter()
            .for_each(|l| refused_line(l));
        log.refused = true;
    }
}

/// It may have been a lookup plugin, so stderr doesn't get it ([`plugin_line`]).
fn refused_line(line: &str) {
    let line = format!("the refused upload wrote: {line}");
    BUFFER.push(Severity::Info, module_path!(), &line);
}

async fn row_of(state: &SharedState, module: &str) -> CoreResult<Option<Row>> {
    let module = module.to_owned();
    let rows = state
        .db
        .read(|c| crate::modules::plugins::rows(c).map_err(CoreError::Other))
        .await?;
    Ok(rows.into_iter().find(|r| r.module == module))
}

fn of_the_same_kind(row: Option<&Row>, module: &str, kind: Kind) -> CoreResult<()> {
    if row.is_none_or(|r| r.kind == kind) {
        return Ok(());
    }
    Err(unusable(format!(
        "{module:?} is the name of a plugin for other providers (feeds or lookups): give this one another name"
    )))
}

async fn look_at_lookup(
    state: &SharedState,
    file: StagedFile,
    file_name: String,
    described: DescribedLookup,
    program: Program,
    row: Option<Row>,
) -> CoreResult<(Summary, Step)> {
    picket_lookup::plugin::check_module(&described.module).map_err(unusable)?;
    let upload = lookup::Upload {
        identity: file.blake3().to_owned(),
        module: described.module,
        version: described.version,
        file_name,
        size: file.size(),
    };
    let runner = Arc::new(Asked(program));
    let plan = lookup::plan(state, &upload.identity, &upload.module, runner).await?;
    if let Some(said) = plan.refused.first() {
        return Err(switch::refused(said));
    }
    let stays_off = row.as_ref().is_some_and(|r| r.off);
    let waits = state.config.modules.lookups.waiting(&upload.module.id).is_some();
    let version = &upload.version;
    let summary = Summary {
        already_installed: installed(state, row.as_ref(), &upload.identity, waits).await?,
        older: older(row.as_ref(), version),
        replaces: row.map(|r| r.version),
        module: upload.module.id.clone(),
        name: upload.module.name.clone(),
        built_in: None,
        stays_off,
        kind: Kind::Lookup,
        version: version.clone(),
        file_name: upload.file_name.clone(),
        size: upload.size,
        changed: plan.changed,
        moved: vec![],
        providers: plan.providers,
        kept: plan.kept,
    };
    let upload = Box::new(Uploaded::Lookup(upload));
    Ok((
        summary,
        Step::Ready {
            file,
            upload,
            stays_off,
        },
    ))
}

/// An uploaded file that isn't installed yet: it answers questions about settings only.
struct Asked(Program);

#[async_trait::async_trait]
impl picket_lookup::plugin::Runner for Asked {
    async fn describe(
        &self,
        config: &serde_json::Value,
    ) -> Result<picket_lookup::plugin::ConfigDescription, String> {
        self.0.describe_settings(config).await
    }
    async fn lookup(
        &self,
        _: &picket_lookup::LookupCtx,
        _: &serde_json::Value,
        _: &[&str],
        _: bool,
    ) -> Result<std::collections::BTreeMap<String, picket_lookup::Answer>, picket_lookup::LookupError> {
        let why = anyhow::anyhow!("the plugin isn't installed yet");
        Err(picket_lookup::LookupError::Other(why))
    }
}

fn older(row: Option<&Row>, version: &str) -> bool {
    let numbers = picket_version::release_numbers;
    row.and_then(|r| Some(numbers(version)? < numbers(&r.version)?))
        .unwrap_or(false)
}

/// Whether this very file is installed and runs. Uploaded again, it repairs one that was damaged since the start.
async fn installed(state: &SharedState, row: Option<&Row>, identity: &str, waits: bool) -> CoreResult<bool> {
    if waits || row.is_none_or(|r| r.identity != identity) {
        return Ok(false);
    }
    let (programs, identity) = (state.plugins.programs.clone(), identity.to_owned());
    let whole = tokio::task::spawn_blocking(move || programs.check(&identity).is_ok()).await;
    Ok(whole.map_err(anyhow::Error::from)?)
}

async fn look_at_download(
    state: &SharedState,
    file: StagedFile,
    file_name: String,
    described: picket_download::process::Described,
    program: Program,
    row: Option<Row>,
) -> CoreResult<(Summary, Step)> {
    let module = described.module.id.clone();
    let mut upload = Upload {
        identity: file.blake3().to_owned(),
        described,
        file_name,
        size: file.size(),
        told: Told::new(),
    };
    let downloads = &state.config.modules.downloads;
    let stays_off = row.as_ref().is_some_and(|r| r.off);
    // Not one that the built-in module stands in for, unless somebody chose that.
    let row = row.filter(|r| r.off || downloads.plugin(&module).is_some());
    let plan = switch::plan(state, &upload.identity, &upload.described, Arc::new(program)).await?;
    if let Some(said) = plan.refused.first() {
        return Err(switch::refused(said));
    }
    upload.told = switch::telling(&plan.moved);
    let version = &upload.described.version;
    let runs = matches!(downloads.runnable(&module), Some(Ok(_))) && downloads.plugin(&module).is_some();
    let summary = Summary {
        already_installed: installed(state, row.as_ref(), &upload.identity, !runs).await?,
        older: if stays_off {
            let installed = row.as_ref().map(|r| r.version.as_str());
            installed.is_some_and(|i| {
                picket_version::compare_versions(version, i) == Some(std::cmp::Ordering::Less)
            })
        } else {
            let installed = row.as_ref().map(|r| r.version.as_str());
            switch::is_older(version, installed, downloads, &module)
        },
        replaces: row.map(|r| r.version),
        built_in: downloads
            .has_built_in(&module)
            .then(|| picket_api::release_version().to_owned()),
        module,
        name: upload.described.module.name.clone(),
        stays_off,
        kind: Kind::Download,
        version: version.clone(),
        file_name: upload.file_name.clone(),
        size: upload.size,
        changed: plan.changed,
        moved: plan.moved,
        providers: plan.providers,
        kept: plan.kept,
    };
    let upload = Box::new(Uploaded::Download(upload));
    Ok((
        summary,
        Step::Ready {
            file,
            upload,
            stays_off,
        },
    ))
}

fn unusable(why: String) -> CoreError {
    CoreError::ConflictCode("plugin_unusable", why)
}

/// Installs what was uploaded with the permit `id`, which ends.
pub async fn install(state: &SharedState, id: &str, session: &Key, actor: &Actor) -> CoreResult<()> {
    let _one = state.plugins.changing.lock().await;
    let step = held(state, id, session, |p| {
        std::mem::replace(&mut p.step, Step::Sending)
    })?;
    state.plugins.end(id);
    let Step::Ready {
        file,
        upload,
        stays_off,
    } = step
    else {
        return Err(CoreError::Conflict("the file wasn't uploaded yet".into()));
    };
    let (module, version, identity) = match upload.as_ref() {
        Uploaded::Download(u) => (&u.described.module.id, &u.described.version, &u.identity),
        Uploaded::Lookup(u) => (&u.module.id, &u.version, &u.identity),
    };
    // Another upload may have taken the name since this one was looked at.
    let kind = match upload.as_ref() {
        Uploaded::Download(_) => Kind::Download,
        Uploaded::Lookup(_) => Kind::Lookup,
    };
    let row = row_of(state, module).await?;
    of_the_same_kind(row.as_ref(), module, kind)?;
    // One that is switched off has its file too, also while the built-in module runs.
    let off = row.filter(|r| r.off).map(|r| r.identity);
    if off.is_some() != stays_off {
        let how = if stays_off {
            "isn't switched off any more"
        } else {
            "is switched off now"
        };
        return Err(CoreError::ConflictCode(
            "plugin_changed",
            format!("the plugin {module:?} {how}: upload the file again to see what that changes"),
        ));
    }
    let old = running(state, module).map(|(old, _)| old).or(off);
    let (programs, id, new) = (state.plugins.programs.clone(), module.clone(), identity.clone());
    let installed = tokio::task::spawn_blocking(move || programs.adopt(file.path(), &id, &new))
        .await
        .map_err(anyhow::Error::from)??;
    let by = switch::By::Upload(actor.clone());
    let done = match upload.as_ref() {
        Uploaded::Download(u) => switch::install(state, u, installed.clone(), &by)
            .await
            .map(|_| ()),
        Uploaded::Lookup(u) => lookup::install(state, u, installed.clone(), &by).await,
    };
    if let Err(e) = done {
        // It can fail after the commit too, and the same build can have been there before. If that isn't
        // known, the next start looks.
        let identity = identity.clone();
        let named = state.db.read(move |c| {
            let sql = "SELECT EXISTS (SELECT 1 FROM plugins WHERE identity = ?1 AND NOT removed)";
            Ok::<bool, CoreError>(c.query_row(sql, [&identity], |r| r.get(0))?)
        });
        if named.await.unwrap_or(true) {
            state.plugins.programs.in_place(&installed);
        } else {
            installed.retire();
        }
        return Err(e);
    }
    state.plugins.programs.in_place(&installed);
    if let Some(old) = old.filter(|o| o != identity) {
        state.plugins.programs.retire(&old);
    }
    tracing::info!(module, version, "a plugin was installed");
    Ok(())
}

/// The build that is the plugin `module` now, and whether it can't run.
fn running(state: &SharedState, module: &str) -> Option<(String, bool)> {
    let modules = &state.config.modules;
    if let Some(p) = modules.downloads.plugin(module) {
        return Some((p.identity().to_owned(), p.waiting().is_some()));
    }
    let p = modules.lookups.plugin(module)?;
    Some((p.identity().to_owned(), p.waiting().is_some()))
}

/// Removes the plugin `module`; see [`switch::remove`].
pub async fn remove(
    state: &SharedState,
    module: &str,
    expected: &[String],
    told: &Told,
    actor: &Actor,
) -> CoreResult<Vec<Named>> {
    let _one = state.plugins.changing.lock().await;
    let old = running(state, module);
    let waiting = if state.config.modules.lookups.plugin(module).is_some() {
        lookup::remove(state, module, expected, actor).await?
    } else {
        switch::remove(state, module, expected, told, actor).await?
    };
    if let Some((old, _)) = old {
        state.plugins.programs.retire(&old);
    }
    tracing::info!(module, "a plugin was removed");
    Ok(waiting)
}

/// Removes the files that no row names: an upload or a removal was cut short.
pub async fn clean(state: &SharedState) {
    let _one = state.plugins.changing.lock().await;
    let programs = state.plugins.programs.clone();
    let cleaned = state
        .db
        .read(move |c| {
            let rows = crate::modules::plugins::rows(c)?;
            let kept: Vec<String> = rows
                .into_iter()
                .filter(|r| !r.removed)
                .map(|r| r.identity)
                .collect();
            programs.keep_only(&kept)
        })
        .await;
    if let Err(e) = cleaned {
        tracing::warn!(error = %format!("{e:#}"), "cannot remove plugins that aren't in use");
    }
}
