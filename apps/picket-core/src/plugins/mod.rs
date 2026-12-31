//! Plugins that people upload, replace and remove (docs/decisions/0410-uploading-plugins.md).
//!
//! An upload has three steps ([`api`]). The password gives a **permit** for one file. The **file** goes
//! into `staging/`, is checked, and says what it is and what it makes of the providers; that already runs
//! it, so nothing of this happens without the password. Then somebody **installs** it ([`switch`]). A
//! permit counts for the session that asked for it, for [`PERMIT`], and until somebody gets another one;
//! what was uploaded goes with it.

pub mod api;
pub mod go_back;
pub mod switch;

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use jiff::Timestamp;
use picket_download::StagedFile;
use picket_download::process::Program;

use crate::config::Actor;
use crate::error::{CoreError, CoreResult};
use crate::modules::built_in::Decision;
use crate::modules::programs::{Programs, check_program};
use crate::state::SharedState;
use crate::web::session::{Check, Key, Limits};
use switch::{Changed, Moved, Named, Said, Upload};

/// How long a permit counts, from the password to the installation.
pub const PERMIT: Duration = Duration::from_secs(15 * 60);
/// The largest file.
pub const MAX_FILE: u64 = 200 << 20;

/// What the uploaded file is, and what installing it does.
#[derive(Clone, Debug, serde::Serialize, schemars::JsonSchema)]
pub struct Summary {
    pub module: String,
    pub version: String,
    pub file_name: String,
    pub size: u64,
    /// The version it replaces.
    pub replaces: Option<String>,
    /// Core's release, if Picket has a module of this name itself: the plugin takes its place.
    pub built_in: Option<String>,
    /// This very file is installed and runs: there is nothing to do, and the permit is used up.
    pub already_installed: bool,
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
    Ready(StagedFile, Box<Upload>),
}

struct Permit {
    id: String,
    session: Key,
    until: Timestamp,
    step: Step,
}

/// The plugins of a running core.
pub struct Plugins {
    /// `run --allow-plugin-uploads`.
    allowed: bool,
    pub programs: Programs,
    permit: Mutex<Option<Permit>>,
    /// One change at a time.
    changing: tokio::sync::Mutex<()>,
    /// What this start decided about plugins with the name of a built-in module, until it is stored.
    decisions: Mutex<Vec<Decision>>,
}

impl Plugins {
    pub fn new(allowed: bool, programs: Programs, decisions: Vec<Decision>) -> Self {
        Self {
            allowed,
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

    pub fn allowed(&self) -> bool {
        self.allowed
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
        _ => Err(CoreError::NotFound(
            "this upload has ended: start again with the password".into(),
        )),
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
    .ok_or_else(|| CoreError::Conflict("a permit is for one file: start again with the password".into()))
}

/// A permit for `session`, whose password was checked just now.
pub fn begin(state: &SharedState, session: Key) -> CoreResult<(String, Timestamp)> {
    if !state.plugins.allowed {
        return Err(CoreError::Forbidden(
            "uploading plugins is switched off where this Picket is started".into(),
        ));
    }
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
    file: StagedFile,
    file_name: String,
) -> CoreResult<Summary> {
    let r = look_at(state, file, file_name).await;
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

async fn look_at(state: &SharedState, file: StagedFile, file_name: String) -> CoreResult<(Summary, Step)> {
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
    let program = Program::new(file.path());
    let described = program.describe_module().await.map_err(unusable)?;
    let module = described.module.id.clone();
    let modules = &state.config.modules;
    if modules.lookups.get(&module).is_some() {
        return Err(unusable(format!(
            "{module:?} is the name of a built-in lookup module: give the plugin another one"
        )));
    }
    let mut upload = Upload {
        identity: file.blake3().to_owned(),
        described,
        file_name,
        size: file.size(),
        told: vec![],
    };
    let id = module.clone();
    let row = state
        .db
        .read(move |c| crate::modules::plugins::rows(c).map_err(CoreError::Other))
        .await?
        .into_iter()
        .find(|r| r.module == id && !r.removed)
        // Not one that the built-in module stands in for.
        .filter(|_| modules.downloads.plugin(&module).is_some());
    let plan = switch::plan(state, &upload.identity, &upload.described, Arc::new(program)).await?;
    if let Some(said) = plan.refused.first() {
        return Err(switch::refused(said));
    }
    let sending = plan.moved.iter().filter(|m| !m.secrets.is_empty());
    upload.told = sending.map(|m| m.provider.id.clone()).collect();
    let version = &upload.described.version;
    let downloads = &state.config.modules.downloads;
    let same = matches!(downloads.runnable(&module), Some(Ok(_)))
        && downloads.plugin(&module).is_some()
        && row.as_ref().is_some_and(|r| r.identity == upload.identity);
    // Uploaded again, it repairs a file that was damaged since the start.
    let (programs, identity) = (state.plugins.programs.clone(), upload.identity.clone());
    let whole = same
        && tokio::task::spawn_blocking(move || programs.check(&identity).is_ok())
            .await
            .map_err(anyhow::Error::from)?;
    let summary = Summary {
        already_installed: whole,
        older: switch::is_older(
            version,
            row.as_ref().map(|r| r.version.as_str()),
            downloads,
            &module,
        ),
        replaces: row.map(|r| r.version),
        built_in: downloads
            .has_built_in(&module)
            .then(|| picket_api::release_version().to_owned()),
        module,
        version: version.clone(),
        file_name: upload.file_name.clone(),
        size: upload.size,
        changed: plan.changed,
        moved: plan.moved,
        providers: plan.providers,
        kept: plan.kept,
    };
    Ok((summary, Step::Ready(file, Box::new(upload))))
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
    let Step::Ready(file, upload) = step else {
        return Err(CoreError::Conflict("the file wasn't uploaded yet".into()));
    };
    let module = upload.described.module.id.clone();
    let old = state.config.modules.downloads.plugin(&module);
    let (programs, identity) = (state.plugins.programs.clone(), upload.identity.clone());
    let installed = tokio::task::spawn_blocking(move || programs.adopt(file.path(), &identity))
        .await
        .map_err(anyhow::Error::from)??;
    if let Err(e) = switch::install(state, &upload, installed.clone(), Some(actor)).await {
        // It can fail after the commit too, and the same build can have been there before. If that isn't
        // known, the next start looks.
        let named = state.db.read(move |c| {
            let sql = "SELECT EXISTS (SELECT 1 FROM plugins WHERE identity = ?1 AND NOT removed)";
            Ok::<bool, CoreError>(c.query_row(sql, [&upload.identity], |r| r.get(0))?)
        });
        if !named.await.unwrap_or(true) {
            installed.retire();
        }
        return Err(e);
    }
    if let Some(old) = old.filter(|o| o.identity() != upload.identity) {
        state.plugins.programs.retire(old.identity());
    }
    tracing::info!(
        module,
        version = upload.described.version,
        "a plugin was installed"
    );
    Ok(())
}

/// Removes the plugin `module`; see [`switch::remove`].
pub async fn remove(
    state: &SharedState,
    module: &str,
    expected: &[String],
    actor: &Actor,
) -> CoreResult<Vec<Named>> {
    let _one = state.plugins.changing.lock().await;
    let old = state.config.modules.downloads.plugin(module);
    let waiting = switch::remove(state, module, expected, actor).await?;
    if let Some(old) = old {
        state.plugins.programs.retire(old.identity());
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
