//! The files of the plugins (`plugins/<BLAKE3 of the file>` in the data directory). A file is written
//! once and never changed, so its name says what is in it. A backup leaves them out.
//!
//! A row of the table `plugins` names its file. Files that no row names are an upload that ended early,
//! or a plugin that was replaced: they go at the start, or once the last check that runs one has ended.

use std::collections::{BTreeMap, HashMap};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use anyhow::{Context, Result};
use jiff::Timestamp;
use picket_download::process::lookups::{LookupProgram, Status};
use picket_download::process::{PROTOCOL, Program};
use picket_download::{ChangeTime, CheckError, ConfigDescription, Ctx, FileCheck, ProviderCheck, Runner};
use picket_lookup::plugin::Runner as LookupRunner;
use picket_lookup::{Answer, LookupCtx, LookupError};
use picket_provider_sdk::secrets::redact_resolved;
use serde_json::Value;

use crate::clock::Clock;

/// The folder of the files in the data directory.
pub const DIR: &str = "plugins";

/// Those in use, by build. All uses of a build share one, whose file it is.
type Running = Arc<Mutex<HashMap<String, Weak<Installed>>>>;

/// A plugin's file that is in its place, and what became of running it.
pub struct Installed {
    program: Program,
    /// The process that stays, of a lookup module.
    lookups: LookupProgram,
    path: PathBuf,
    identity: String,
    clock: Arc<Clock>,
    /// The file goes with the last use of it.
    retired: AtomicBool,
    running: Running,
    last_error: Mutex<Option<(Timestamp, String)>>,
}

impl Installed {
    fn new(path: PathBuf, identity: String, clock: Arc<Clock>, running: Running) -> Self {
        let (file, whole) = (path.clone(), identity.clone());
        // Refuses to run a file that isn't the one that was uploaded.
        let program =
            Program::new(&path).checked_by(move || check_file(&file, &whole).map_err(|fault| fault.why));
        Self {
            lookups: LookupProgram::new(program.clone()),
            program,
            path,
            identity,
            clock,
            retired: AtomicBool::new(false),
            running,
            last_error: Mutex::default(),
        }
    }

    pub fn log(&self) -> Vec<String> {
        self.program.log()
    }

    /// How the process of a lookup module does.
    pub fn status(&self) -> Status {
        self.lookups.status()
    }

    /// The last call that failed, and when.
    pub fn last_error(&self) -> Option<(Timestamp, String)> {
        self.last_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Removes the file once nothing runs it any more: it was replaced or removed.
    pub fn retire(&self) {
        self.retired.store(true, Ordering::Release);
    }

    fn noted<T, E: std::fmt::Display>(&self, r: Result<T, E>) -> Result<T, E> {
        if let Err(e) = &r {
            self.note(&e.to_string());
        }
        r
    }

    fn note(&self, error: &str) {
        let mut last = self.last_error.lock().unwrap_or_else(PoisonError::into_inner);
        *last = Some((self.clock.now(), redact_resolved(error)));
    }
}

impl std::fmt::Debug for Installed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Installed").field(&self.path).finish()
    }
}

impl Drop for Installed {
    fn drop(&mut self) {
        if !self.retired.load(Ordering::Acquire) {
            return;
        }
        // Held, so that no upload puts the file there again between the look and the removal.
        let running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        let again = running.get(&self.identity).is_some_and(|i| i.strong_count() > 0);
        if !again
            && let Err(e) = std::fs::remove_file(&self.path)
            && e.kind() != ErrorKind::NotFound
        {
            tracing::warn!(path = %self.path.display(), error = %e, "cannot remove a replaced plugin; the next start does");
        }
    }
}

#[async_trait::async_trait]
impl Runner for Installed {
    async fn describe(&self, config: &Value) -> Result<ConfigDescription, String> {
        // A refusal is an answer, no failure of the plugin.
        self.program.describe(config).await
    }

    async fn check(
        &self,
        ctx: &Ctx,
        config: &Value,
        state: Option<&Value>,
        feeds: &[FileCheck],
        select: &[String],
    ) -> Result<ProviderCheck, CheckError> {
        self.noted(self.program.check(ctx, config, state, feeds, select).await)
    }

    async fn history(&self, ctx: &Ctx, config: &Value, file: &str) -> Result<Vec<ChangeTime>> {
        let r = self.program.history(ctx, config, file).await;
        self.noted(r)
    }

    async fn maintain(&self, ctx: &Ctx, config: &Value, task: &str) -> Result<()> {
        let r = self.program.maintain(ctx, config, task).await;
        self.noted(r)
    }
}

#[async_trait::async_trait]
impl LookupRunner for Installed {
    async fn describe(&self, config: &Value) -> Result<picket_lookup::plugin::ConfigDescription, String> {
        self.program.describe_settings(config).await
    }

    async fn lookup(
        &self,
        ctx: &LookupCtx,
        config: &Value,
        names: &[&str],
        batch: bool,
    ) -> Result<BTreeMap<String, Answer>, LookupError> {
        let r = self.lookups.lookup(ctx, config, names, batch).await;
        let (why, asked) = match &r {
            Err(LookupError::Failed(e) | LookupError::Other(e)) => (e.to_string(), true),
            Err(LookupError::RouteUnavailable(why)) => (why.clone(), false),
            // What the provider refuses is no failure of the plugin.
            _ => return r,
        };
        match self.lookups.end_of_log(&why) {
            Some(log) => self.note(&format!("{why}{log}")),
            None if asked => self.note(&why),
            None => {}
        }
        r
    }

    fn failing(&self) -> Option<String> {
        self.lookups.failing()
    }

    fn paused_until(&self) -> Option<tokio::time::Instant> {
        self.lookups.paused_until()
    }
}

/// The BLAKE3 of a file's content, in hex.
pub fn identity_of(path: &Path) -> std::io::Result<String> {
    let mut hash = blake3::Hasher::new();
    let mut file = std::fs::File::open(path)?;
    let mut part = vec![0; 256 << 10];
    loop {
        match file.read(&mut part)? {
            0 => return Ok(hash.finalize().to_hex().to_string()),
            n => hash.update(part.get(..n).unwrap_or_default()),
        };
    }
}

/// Why a plugin can't run.
#[derive(Clone, Debug)]
pub struct Fault {
    /// A sentence without its full stop.
    pub why: String,
    /// Its file is there, but can't be read now.
    pub may_pass: bool,
}

impl Fault {
    pub fn lasting(why: impl Into<String>) -> Self {
        Self {
            why: why.into(),
            may_pass: false,
        }
    }
}

fn check_file(path: &Path, identity: &str) -> Result<(), Fault> {
    match identity_of(path) {
        Ok(found) if found == identity => Ok(()),
        Ok(_) => Err(Fault::lasting("the plugin's file is damaged")),
        Err(e) if e.kind() == ErrorKind::NotFound => Err(Fault::lasting("the plugin's file isn't there")),
        Err(e) => Err(Fault {
            why: format!("the plugin's file can't be read: {e}"),
            may_pass: true,
        }),
    }
}

/// The folder of the plugins' files.
#[derive(Clone)]
pub struct Programs {
    dir: PathBuf,
    clock: Arc<Clock>,
    running: Running,
}

impl Programs {
    pub fn new(data_dir: &Path, clock: Arc<Clock>) -> Self {
        Self {
            dir: data_dir.join(DIR),
            clock,
            running: Arc::default(),
        }
    }

    fn installed(&self, identity: &str, running: &mut HashMap<String, Weak<Installed>>) -> Arc<Installed> {
        running.retain(|_, i| i.strong_count() > 0);
        // A check still runs a build that was removed, and here it is again.
        if let Some(i) = running.get(identity).and_then(Weak::upgrade) {
            i.retired.store(false, Ordering::Release);
            return i;
        }
        let i = Arc::new(Installed::new(
            self.path(identity),
            identity.to_owned(),
            self.clock.clone(),
            self.running.clone(),
        ));
        running.insert(identity.to_owned(), Arc::downgrade(&i));
        i
    }

    /// The build `identity`, if something can run it.
    pub fn running(&self, identity: &str) -> Option<Arc<Installed>> {
        let running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        running.get(identity)?.upgrade()
    }

    /// Removes the file of the build `identity` once nothing runs it any more.
    pub fn retire(&self, identity: &str) {
        match self.running(identity) {
            Some(i) => i.retire(),
            // It couldn't run, so nothing does.
            None => {
                if let Err(e) = std::fs::remove_file(self.path(identity))
                    && e.kind() != ErrorKind::NotFound
                {
                    tracing::warn!(error = %e, "cannot remove a plugin's file; the next start does");
                }
            }
        }
    }

    /// A restored backup can name anything: only a hash is a file's name here.
    fn path(&self, identity: &str) -> PathBuf {
        let hash = blake3::Hash::from_hex(identity).is_ok();
        self.dir.join(if hash { identity } else { "unknown" })
    }

    /// Whether the file of the build `identity` is there and whole.
    pub fn check(&self, identity: &str) -> Result<(), Fault> {
        check_file(&self.path(identity), identity)
    }

    /// The file of the build `identity`, or why it can't run. Nothing is started.
    pub fn find(&self, identity: &str, protocol: u32) -> Result<Arc<Installed>, Fault> {
        self.check(identity)?;
        if protocol != PROTOCOL {
            return Err(Fault::lasting(format!(
                "the plugin was built for another Picket (protocol {protocol}, this one has {PROTOCOL}): build it again with the SDK of {} and upload it",
                picket_api::release_version()
            )));
        }
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(self.installed(identity, &mut running))
    }

    /// Puts the uploaded file `staged` in its place, durably. Until a row names it, the next start removes
    /// it.
    pub fn adopt(&self, staged: &Path, identity: &str) -> Result<Arc<Installed>> {
        use std::os::unix::fs::PermissionsExt;
        crate::util::ensure_dir(&self.dir)?;
        std::fs::set_permissions(staged, std::fs::Permissions::from_mode(0o500))
            .context("make the plugin's file executable")?;
        std::fs::File::open(staged)
            .and_then(|f| f.sync_all())
            .context("write the plugin's file")?;
        let path = self.path(identity);
        // With the lock, so that a build that was replaced doesn't take this file along.
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        std::fs::rename(staged, &path).context("store the plugin's file")?;
        let installed = self.installed(identity, &mut running);
        drop(running);
        *installed
            .last_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        crate::util::fsync_dir(&self.dir)?;
        Ok(installed)
    }

    /// Removes every file but those of `builds`.
    pub fn keep_only(&self, builds: &[String]) -> Result<()> {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e).context("read the plugins' folder"),
        };
        for entry in entries {
            let entry = entry.context("read the plugins' folder")?;
            if !builds.iter().any(|b| entry.file_name() == b.as_str()) {
                crate::recovery::remove_any(&entry.path())?;
            }
        }
        Ok(())
    }
}

/// Refuses a file that can't be a program for this machine, before it is started: a sentence.
pub fn check_program(path: &Path) -> Result<(), String> {
    let mut head = [0_u8; 20];
    let read = std::fs::File::open(path).and_then(|mut f| f.read_exact(&mut head));
    match read {
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Err(NO_PROGRAM.into()),
        Err(e) => return Err(format!("the uploaded file can't be read: {e}")),
        Ok(()) => {}
    }
    // The magic number, 64 bits, little-endian; then an executable (2 or 3, position-independent).
    let kind = u16::from_le_bytes([head[16], head[17]]);
    if !head.starts_with(b"\x7fELF\x02\x01") || !matches!(kind, 2 | 3) {
        return Err(NO_PROGRAM.into());
    }
    let name = |machine: u16| match machine {
        62 => "x86-64".to_owned(),
        183 => "arm64".to_owned(),
        other => format!("another processor (ELF machine {other})"),
    };
    let machine = u16::from_le_bytes([head[18], head[19]]);
    let here = if cfg!(target_arch = "aarch64") { 183 } else { 62 };
    if machine != here {
        return Err(format!(
            "the plugin is built for {}, and this machine has {}: upload the file for {}",
            name(machine),
            name(here),
            name(here)
        ));
    }
    Ok(())
}

const NO_PROGRAM: &str = "the uploaded file is no Linux program";

#[cfg(test)]
mod tests {
    use super::*;

    fn head(kind: u16, machine: u16) -> Vec<u8> {
        let mut h = b"\x7fELF\x02\x01\x01".to_vec();
        h.resize(16, 0);
        h.extend(kind.to_le_bytes());
        h.extend(machine.to_le_bytes());
        h
    }

    #[test]
    fn only_a_program_for_this_processor_passes() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("file");
        let check = |content: &[u8]| {
            std::fs::write(&path, content).unwrap();
            check_program(&path)
        };
        let (here, other) = if cfg!(target_arch = "aarch64") {
            (183, 62)
        } else {
            (62, 183)
        };
        check(&head(3, here)).unwrap();
        check(&head(2, here)).unwrap();
        assert!(
            check(&head(3, other))
                .unwrap_err()
                .contains("upload the file for")
        );
        for no in [&b""[..], b"#!/bin/sh\necho hello world\n", &head(1, here)] {
            assert_eq!(check(no).unwrap_err(), NO_PROGRAM);
        }
        check_program(&std::env::current_exe().unwrap()).unwrap();
    }

    /// A check still runs the build that was removed while somebody uploads it again.
    #[test]
    fn an_old_use_and_a_new_one_share_the_file() {
        let d = tempfile::tempdir().unwrap();
        let programs = Programs::new(d.path(), Arc::default());
        let staged = d.path().join("staged");
        let adopt = || {
            std::fs::write(&staged, "a program").unwrap();
            programs.adopt(&staged, &identity_of(&staged).unwrap()).unwrap()
        };
        let old = adopt();
        old.retire();
        let new = adopt();
        let identity = new.identity.clone();
        drop(old);
        programs.check(&identity).unwrap();
        // Removed once more, while a check that began before still runs it.
        let check = new.clone();
        programs.retire(&identity);
        drop(new);
        programs.check(&identity).unwrap();
        drop(check);
        assert!(programs.check(&identity).unwrap_err().why.contains("isn't there"));
    }

    #[test]
    fn only_a_hash_names_a_file() {
        let d = tempfile::tempdir().unwrap();
        let programs = Programs::new(d.path(), Arc::default());
        std::fs::create_dir(d.path().join(DIR)).unwrap();
        let other = d.path().join("secrets.key");
        std::fs::write(&other, "key").unwrap();
        programs.retire("../secrets.key");
        assert!(other.exists());
    }

    #[test]
    fn a_file_is_kept_while_it_is_whole_and_named() {
        let d = tempfile::tempdir().unwrap();
        let programs = Programs::new(d.path(), Arc::default());
        let staged = d.path().join("staged");
        std::fs::write(&staged, "a program").unwrap();
        let identity = identity_of(&staged).unwrap();
        assert!(
            programs
                .find(&identity, PROTOCOL)
                .unwrap_err()
                .why
                .contains("isn't there")
        );
        let installed = programs.adopt(&staged, &identity).unwrap();
        assert!(!staged.exists());
        programs.find(&identity, PROTOCOL).unwrap();
        let old = programs.find(&identity, PROTOCOL + 1).unwrap_err();
        assert!(old.why.contains("build it again"), "{old:?}");
        std::fs::write(d.path().join(DIR).join("left"), "x").unwrap();
        programs.keep_only(std::slice::from_ref(&identity)).unwrap();
        assert_eq!(std::fs::read_dir(d.path().join(DIR)).unwrap().count(), 1);
        let path = programs.path(&identity);
        installed.retire();
        drop(installed);
        assert!(!path.exists());
        std::fs::write(&path, "another").unwrap();
        assert!(
            programs
                .find(&identity, PROTOCOL)
                .unwrap_err()
                .why
                .contains("damaged")
        );
    }
}
