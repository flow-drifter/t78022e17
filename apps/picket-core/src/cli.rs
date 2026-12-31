//! The command line (core.md §13).
//!
//! ```text
//! picket-core init [--data-dir DIR] [--web-port N] [--downloads-port N] [--metrics-port N]
//!                  [--edge-port N] [--lanca-zones Z,…]
//! picket-core run [--data-dir DIR]
//! picket-core identity [--data-dir DIR]
//! picket-core probe URL --expect-identity SHA256:…
//! picket-core passwd [--data-dir DIR] [--generate]
//! picket-core reset-listeners [--data-dir DIR] [--web-addresses A,…]
//! picket-core edges add [--data-dir DIR] --name N --key SHA256:…
//! picket-core backup [--data-dir DIR] --output FILE
//! picket-core recover [--data-dir DIR] --archive FILE
//! picket-core retry-upgrade [--data-dir DIR]
//! picket-core check-feed [--format FORMAT] [--strict-hostnames] FILE
//! picket-core openapi
//! ```

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Parser, Subcommand};

use crate::error::ExitError;

pub const DEFAULT_DATA_DIR: &str = "/var/lib/picket-core";

#[derive(Debug, Parser)]
#[command(
    name = "picket-core",
    version = picket_api::release_version(),
    about = "Picket's management app"
)]
pub struct Cli {
    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Debug, Clone, clap::Args)]
pub struct DataDir {
    /// The data directory.
    #[arg(long, env = "PICKET_CORE_DATA_DIR", default_value = DEFAULT_DATA_DIR)]
    pub data_dir: PathBuf,
}

#[derive(Debug, Subcommand)]
pub enum Cmd {
    /// Create an instance: identity, LAN CA, core.db, the first admin password.
    Init {
        #[command(flatten)]
        dir: DataDir,
        /// `web.port` (default 8443).
        #[arg(long)]
        web_port: Option<u16>,
        /// Additional reachable IP literals, comma-separated (default none).
        #[arg(long, value_delimiter = ',')]
        web_addresses: Option<Vec<String>>,
        /// `downloads.port` (default 8444).
        #[arg(long)]
        downloads_port: Option<u16>,
        /// Turns the metrics export on, on this port (`metrics.port`; off by default).
        #[arg(long)]
        metrics_port: Option<u16>,
        /// `edge_api.port` (default 7443).
        #[arg(long)]
        edge_port: Option<u16>,
        /// `lanca.zones`, comma-separated (default home.arpa).
        #[arg(long, value_delimiter = ',')]
        lanca_zones: Option<Vec<String>>,
    },
    /// The service entry point; refuses to start without the marker.
    Run {
        #[command(flatten)]
        dir: DataDir,
        /// Tests only: bind every port to 0 instead of the configured ones (the bound addresses
        /// are in the start log line), so parallel test runs never race for a port.
        #[arg(long, hide = true)]
        any_port: bool,
        /// Let administrators upload plugins in the console: programs that can do all that core can.
        /// Those that are installed run without this too.
        #[arg(long, env = "PICKET_ALLOW_PLUGIN_UPLOADS", value_parser = clap::builder::FalseyValueParser::new())]
        allow_plugin_uploads: bool,
    },
    /// Print core's identity fingerprint, offline.
    Identity {
        #[command(flatten)]
        dir: DataDir,
    },
    /// Connect to a core's edge port and compare its identity (exit 0 match, 3 another identity,
    /// 4 no TLS server certificate seen).
    Probe {
        /// `https://<ip>:7443`
        url: String,
        #[arg(long)]
        expect_identity: String,
    },
    /// Set a new admin password, offline (recovery). Reads it from the terminal (twice) or one
    /// line of stdin.
    Passwd {
        #[command(flatten)]
        dir: DataDir,
        /// Generate a random password and print it.
        #[arg(long)]
        generate: bool,
    },
    /// Put every HTTP port's setting back to its default, offline (recovery): the administration
    /// port then listens on 8443 on every address with the LAN CA's certificate. The edge port
    /// is left as it is, as the edges know it, but listens on every address again; an HTTP port
    /// whose default it holds takes the next free port instead. The names and addresses the
    /// console answers to (`web.names`, `web.addresses`) go back to their defaults too. Prints
    /// what it set. While an accepted backup waits to be installed, its settings are reset.
    ResetListeners {
        #[command(flatten)]
        dir: DataDir,
        /// The IP literals clients reach core at that aren't its own, comma-separated: in a
        /// container, the host's (default none).
        #[arg(long, value_delimiter = ',')]
        web_addresses: Option<Vec<String>>,
    },
    /// Write a backup of the instance, offline (core stopped): a .tar.zst file holding key
    /// material, to keep as private as the data directory (decision record 0240).
    Backup {
        #[command(flatten)]
        dir: DataDir,
        /// The file to write; it must not exist.
        #[arg(long)]
        output: PathBuf,
    },
    /// Validate a backup and accept it to replace the instance, offline (core stopped): the next
    /// `picket-core run` installs it, keeping the state it replaces for 7 days (decision record
    /// 0240). Run as the service user. Exits 1 when the backup is refused, 75 while core is
    /// running, or 78 when the release is unsupported/blocked or an install was interrupted.
    Recover {
        #[command(flatten)]
        dir: DataDir,
        /// The backup file (`picket-core backup`, or Manage → Backup and recovery in the UI).
        #[arg(long)]
        archive: PathBuf,
    },
    /// Allow the next start to retry this release after a rollback. Run offline after fixing
    /// the startup failure.
    RetryUpgrade {
        #[command(flatten)]
        dir: DataDir,
    },
    /// Manage edges offline.
    Edges {
        #[command(subcommand)]
        cmd: EdgesCmd,
    },
    /// Read a feed offline with the ingestion parser and print its parse summary.
    CheckFeed {
        file: PathBuf,
        /// The input format.
        #[arg(long, default_value = "adblock", value_parser = parse_setting::<picket_rules::formats::Format>)]
        format: picket_rules::formats::Format,
        /// How bare names match: exact, or subdomains for the name and what is below it.
        #[arg(long, default_value = "exact", value_parser = parse_setting::<picket_rules::formats::DomainsAs>)]
        domains_as: picket_rules::formats::DomainsAs,
        /// What a line that is only an address or a CIDR block does: keep or ignore.
        #[arg(long, default_value = "keep", value_parser = parse_setting::<picket_rules::formats::BareIps>)]
        bare_ips: picket_rules::formats::BareIps,
        /// Block names with an invalid xn-- label as they are written.
        #[arg(long)]
        literal_punycode: bool,
        /// Read ||name^ with $all, $document or $popup as a DNS rule too.
        #[arg(long)]
        all_as_dns: bool,
        /// The same for those with $important.
        #[arg(long)]
        important_all_as_dns: bool,
        /// Read hosts rows as those of a provider's list, not of a manual feed.
        #[arg(long)]
        downloaded: bool,
        /// Require IDNA2008 for literal hostnames.
        #[arg(long)]
        strict_hostnames: bool,
    },
    /// Print the release version and compiled upgrade floor, separated by a space.
    ReleaseInfo,
    /// Print the UI API's OpenAPI document (as `/api/ui/v1/openapi.json` serves it) to stdout,
    /// without an instance: `ui/scripts/update-openapi.sh` writes `ui/src/api/openapi.json` from it.
    Openapi,
}

#[derive(Debug, Subcommand)]
pub enum EdgesCmd {
    /// Register an edge by name and key (from `picket-edge key`).
    Add {
        #[command(flatten)]
        dir: DataDir,
        #[arg(long)]
        name: String,
        #[arg(long)]
        key: String,
    },
}

fn parse_setting<T: serde::de::DeserializeOwned>(name: &str) -> Result<T, String> {
    serde_json::from_value(serde_json::Value::String(name.into())).map_err(|e| e.to_string())
}

fn dispatch_with_modules(cli: Cli, modules: crate::modules::Catalogues) -> Result<(), ExitError> {
    match cli.cmd {
        Cmd::Init {
            dir,
            web_port,
            web_addresses,
            downloads_port,
            metrics_port,
            edge_port,
            lanca_zones,
        } => {
            let out = crate::instance::init(&crate::instance::InitOptions {
                data_dir: dir.data_dir.clone(),
                web_port,
                web_addresses,
                downloads_port,
                metrics_port,
                edge_port,
                lanca_zones,
                #[cfg(feature = "testkit")]
                stop_after: None,
            })?;
            let mut o = std::io::stdout().lock();
            #[expect(clippy::let_underscore_must_use, reason = "best-effort CLI output write")]
            let _ = writeln!(o, "Created a picket-core instance in {}", dir.data_dir.display());
            if out.restarted {
                #[expect(clippy::let_underscore_must_use, reason = "best-effort CLI output write")]
                let _ = writeln!(o, "(an interrupted init was cleaned up first)");
            }
            #[expect(clippy::let_underscore_must_use, reason = "best-effort CLI output write")]
            let _ = writeln!(
                o,
                "Identity: {}{}",
                out.fingerprint,
                if out.identity_preplaced {
                    " (pre-placed)"
                } else {
                    ""
                }
            );
            #[expect(clippy::let_underscore_must_use, reason = "best-effort CLI output write")]
            let _ = writeln!(
                o,
                "First admin password (user admin), shown once; also in {}:",
                dir.data_dir.join(crate::instance::INITIAL_PASSWORD).display()
            );
            #[expect(clippy::let_underscore_must_use, reason = "best-effort CLI output write")]
            let _ = writeln!(o, "{}", out.password);
            Ok(())
        }
        Cmd::Run {
            dir,
            any_port,
            allow_plugin_uploads,
        } => {
            reexec_with_env(&dir.data_dir)?;
            let opts = crate::run::StartOptions {
                any_port,
                modules,
                plugin_uploads: allow_plugin_uploads,
                ..Default::default()
            };
            run_service(crate::run::run_with(dir.data_dir, opts))
        }
        Cmd::Identity { dir } => {
            let fp =
                crate::identity::fingerprint_from_cert_file(&crate::identity::identity_dir(&dir.data_dir))
                    .map_err(|e| {
                        ExitError::new(1, format!("no identity in {}: {e:#}", dir.data_dir.display()))
                    })?;
            println!("{fp}");
            Ok(())
        }
        Cmd::Probe { url, expect_identity } => {
            if picket_api::ids::parse_fingerprint(&expect_identity).is_none() {
                return Err(ExitError::new(
                    2,
                    "--expect-identity must be a SHA256:… fingerprint",
                ));
            }
            let r = runtime()?.block_on(crate::edge_api::probe(
                &url,
                &expect_identity,
                Duration::from_secs(10),
            ));
            match &r {
                crate::edge_api::ProbeResult::Match => println!("match: {expect_identity}"),
                crate::edge_api::ProbeResult::Other(fp) => eprintln!("another identity: {fp}"),
                crate::edge_api::ProbeResult::NoCert(why) => {
                    eprintln!("no TLS server certificate seen: {why}")
                }
            }
            match r.exit_code() {
                0 => Ok(()),
                c => Err(ExitError::new(c, String::new())),
            }
        }
        Cmd::Passwd { dir, generate } => passwd(&dir.data_dir, generate),
        Cmd::ResetListeners { dir, web_addresses } => reset_listeners(&dir.data_dir, web_addresses),
        Cmd::Backup { dir, output } => backup(&dir.data_dir, &output),
        Cmd::Recover { dir, archive } => recover(&dir.data_dir, &archive, &modules),
        Cmd::RetryUpgrade { dir } => retry_upgrade(&dir.data_dir),
        Cmd::Edges {
            cmd: EdgesCmd::Add { dir, name, key },
        } => edges_add(&dir.data_dir, &name, &key, &modules),
        Cmd::CheckFeed {
            file,
            format,
            domains_as,
            bare_ips,
            literal_punycode,
            all_as_dns,
            important_all_as_dns,
            downloaded,
            strict_hostnames,
        } => {
            use picket_rules::formats::{ParseConfig, ReadOptions, parse_feed};
            let cfg = ParseConfig {
                read: ReadOptions {
                    domains_as,
                    bare_ips,
                    strict_hostnames,
                    literal_punycode,
                    all_as_dns,
                    important_all_as_dns,
                    downloaded,
                },
                ..ParseConfig::new(format, domains_as, crate::clock::host_now())
            };
            let mut notices = picket_rules::formats::ParseStats::default();
            let mut stats = parse_feed(
                || std::fs::File::open(&file).map(std::io::BufReader::new),
                &cfg,
                |entry| {
                    if let Some(reason) = crate::psl::rule_notice(&entry.rule) {
                        notices.notice(entry.line_no, reason, &entry.raw);
                    }
                    // Without an instance, a tag in the form of a profile's may be one.
                    let is_tag = |t: &str| t.starts_with(&picket_api::unifi::profile_ctag(""));
                    for reason in crate::feeds::ingest::client_notices(&entry.rule, is_tag) {
                        notices.notice(entry.line_no, reason, &entry.raw);
                    }
                },
            )
            .map_err(|e| ExitError::failed(format!("{}: {e}", file.display())))?;
            // These reasons are distinct from the parser's own notices.
            stats.notices.extend(notices.notices);
            stats.notice_samples.extend(notices.notice_samples);
            stats.notice_samples.sort_by_key(|sample| sample.line_no);
            let mut summary = serde_json::json!(&stats);
            if stats.notices.contains_key("UndelegatedTld") {
                summary["root_snapshot"] = crate::psl::root_version().into();
            }
            if stats.notices.contains_key("UnknownPublicSuffix") {
                summary["suffix_snapshot"] = crate::psl::suffix_version().into();
            }
            let mut output = std::io::stdout().lock();
            serde_json::to_writer(&mut output, &summary).map_err(|e| ExitError::failed(e.to_string()))?;
            writeln!(output).map_err(|e| ExitError::failed(e.to_string()))?;
            if stats.errors > 0 {
                return Err(ExitError::failed(format!("{} parse errors", stats.errors)));
            }
            Ok(())
        }
        Cmd::ReleaseInfo => {
            println!(
                "{} {}",
                picket_api::release_version(),
                crate::instance::UPGRADE_FLOOR
            );
            Ok(())
        }
        Cmd::Openapi => {
            let mut o = std::io::stdout().lock();
            o.write_all(crate::web::openapi::document_pretty().as_bytes())
                .and_then(|()| o.flush())
                .map_err(|e| ExitError::new(1, format!("write the document: {e}")))
        }
    }
}

/// How long a stopping run waits for its tasks and blocking jobs.
const RUNTIME_SHUTDOWN: std::time::Duration = std::time::Duration::from_secs(10);

pub(crate) fn run_service(service: impl Future<Output = Result<(), ExitError>>) -> Result<(), ExitError> {
    let rt = runtime()?;
    // A failed trial also needs a bounded shutdown so the supervisor can
    // restart core for rollback, even if a blocking job never returns.
    let stopped = rt.block_on(service);
    rt.shutdown_timeout(RUNTIME_SHUTDOWN);
    stopped
}

fn runtime() -> Result<tokio::runtime::Runtime, ExitError> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(crate::dnssec::validator::STACK)
        .thread_name("picket-core")
        .build()
        .map_err(|e| ExitError::new(1, format!("cannot start the runtime: {e}")))
}

/// How glibc's allocator runs in core, as in the units and the image: four arenas and a fixed threshold, so
/// freed large blocks go back to the system (docs/benchmarks/core-build-settings.md).
const ALLOCATOR: [(&str, &str); 2] = [("MALLOC_ARENA_MAX", "4"), ("MALLOC_MMAP_THRESHOLD_", "1048576")];

/// SQLite spills to `<data_dir>/tmp` (`SQLITE_TMPDIR`), and glibc runs as in [`ALLOCATOR`]. The units set all of
/// it; when something is missing (a manual start), `run` re-executes itself once with it set, since it is read
/// at process start.
fn reexec_with_env(data_dir: &Path) -> Result<(), ExitError> {
    use std::os::unix::process::CommandExt;
    let tmp = data_dir.join("tmp");
    let want_tmp = tmp.to_string_lossy().into_owned();
    let tmp_ok = std::env::var("SQLITE_TMPDIR").is_ok_and(|v| v == want_tmp);
    let unset = ALLOCATOR.map(|(name, value)| (std::env::var_os(name).is_none(), name, value));
    if (tmp_ok && !unset.iter().any(|(unset, ..)| *unset)) || std::env::var_os("PICKET_CORE_REEXEC").is_some()
    {
        return Ok(());
    }
    // Without the marker there is nothing to re-execute for: report it now.
    crate::instance::require_instance(data_dir)?;
    let exe = std::env::current_exe().map_err(|e| ExitError::new(1, format!("current_exe: {e}")))?;
    let mut cmd = std::process::Command::new(exe);
    cmd.args(std::env::args_os().skip(1))
        .env("PICKET_CORE_REEXEC", "1")
        .env("SQLITE_TMPDIR", &want_tmp);
    for (_, name, value) in unset.into_iter().filter(|(unset, ..)| *unset) {
        cmd.env(name, value);
    }
    let err = cmd.exec();
    Err(ExitError::new(
        1,
        format!("cannot re-execute with SQLITE_TMPDIR set: {err}"),
    ))
}

fn read_password_tty() -> Result<String, ExitError> {
    let read_hidden = |prompt: &str| -> Result<String, ExitError> {
        eprint!("{prompt}");
        #[expect(clippy::let_underscore_must_use, reason = "best-effort prompt flush")]
        let _ = std::io::stderr().flush();
        let stdin = std::io::stdin();
        let old = rustix::termios::tcgetattr(&stdin)
            .map_err(|e| ExitError::new(1, format!("disable terminal echo: {e}")))?;
        let mut quiet = old.clone();
        quiet.local_modes.remove(rustix::termios::LocalModes::ECHO);
        rustix::termios::tcsetattr(&stdin, rustix::termios::OptionalActions::Now, &quiet)
            .map_err(|e| ExitError::new(1, format!("disable terminal echo: {e}")))?;
        let mut line = String::new();
        let r = stdin.lock().read_line(&mut line);
        #[expect(clippy::let_underscore_must_use, reason = "best-effort terminal echo restore")]
        let _ = rustix::termios::tcsetattr(&stdin, rustix::termios::OptionalActions::Now, &old);
        eprintln!();
        r.map_err(|e| ExitError::new(1, format!("read the password: {e}")))?;
        Ok(line.trim_end_matches(['\n', '\r']).to_string())
    };
    let a = read_hidden("New admin password: ")?;
    let b = read_hidden("Again: ")?;
    if a != b {
        return Err(ExitError::new(1, "the passwords differ; nothing was changed"));
    }
    Ok(a)
}

/// The live directory can hold a partial install or an unconfirmed trial.
/// Offline edits would disappear when startup restores the parked copy.
fn lock_offline(dir: &Path) -> Result<(crate::instance::DataDirLock, crate::recovery::State), ExitError> {
    use crate::recovery::Phase;

    crate::instance::require_marker(dir)?;
    let lock = crate::instance::lock_data_dir(dir)?;
    crate::instance::require_marker(dir)?;
    let journal = crate::recovery::read_state(dir)
        .map_err(|e| ExitError::failed(format!("cannot check instance recovery: {e:#}")))?;
    if journal
        .current
        .as_ref()
        .is_some_and(|op| matches!(op.phase, Phase::Installing | Phase::Starting | Phase::RollingBack))
    {
        return Err(ExitError::config(
            "instance recovery was interrupted. Start a compatible core to finish recovery first",
        ));
    }
    Ok((lock, journal))
}

/// Refuses an offline edit (`edit`, as a gerund) while an accepted recovery waits to be installed:
/// the next start replaces core.db with the backup's, so the edit would be lost though the
/// command reported success.
fn refuse_while_accepted(journal: &crate::recovery::State, edit: &str) -> Result<(), ExitError> {
    match journal
        .current
        .as_ref()
        .filter(|op| op.phase == crate::recovery::Phase::Accepted)
    {
        Some(op) => Err(ExitError::config(format!(
            "instance recovery {} is accepted and waiting to be installed, and it replaces core.db. \
             Start core to install it before {edit}; nothing was changed",
            op.id
        ))),
        None => Ok(()),
    }
}

fn retry_upgrade(dir: &Path) -> Result<(), ExitError> {
    let (_lock, mut state) = lock_offline(dir)?;
    let target = picket_api::release_version();
    // Rollback may have persisted the final step just before core stopped.
    state.settle();
    if state.current.is_some() {
        return Err(ExitError::config(
            "finish the pending recovery before retrying an upgrade",
        ));
    }
    if !state.blocked_upgrades.remove(target) {
        return Err(ExitError::config(format!(
            "no rolled-back upgrade to {target} awaits a retry"
        )));
    }
    crate::recovery::write_state(dir, &state)
        .map_err(|e| ExitError::failed(format!("cannot allow retry of {target}: {e:#}")))?;
    println!("The next start of {target} can retry the upgrade.");
    Ok(())
}

fn passwd(data_dir: &Path, generate: bool) -> Result<(), ExitError> {
    let (_lock, _) = lock_offline(data_dir)?;
    // core.db only: metrics.db's publication and sync are start's, and must not block this. The
    // data directory, which this command writes to, is the last workspace for its check.
    crate::db::schema::check_core_using(data_dir, &[data_dir.to_path_buf()])?;
    let pw = if generate {
        crate::util::random_password(crate::instance::PASSWORD_LEN)
    } else if std::io::stdin().is_terminal() {
        read_password_tty()?
    } else {
        let mut line = String::new();
        std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| ExitError::new(1, format!("read the password: {e}")))?;
        line.trim_end_matches(['\n', '\r']).to_string()
    };
    crate::web::auth::check_new_password(&pw)
        .map_err(|e| ExitError::new(1, format!("{e}; nothing was changed")))?;
    let hash = crate::web::auth::hash_password(&pw).map_err(|e| ExitError::new(1, format!("{e:#}")))?;
    let opts = crate::db::DbOptions::core(data_dir);
    let conn = crate::db::open_connection(&opts, 2048).map_err(|e| ExitError::new(1, format!("{e:#}")))?;
    conn.execute(
        "INSERT INTO ui_account(name, password_argon2id, changed_at, initial_password) VALUES (?1, ?2, ?3, 0)
         ON CONFLICT(name) DO UPDATE SET password_argon2id = excluded.password_argon2id, changed_at = excluded.changed_at, initial_password = 0",
        rusqlite::params![crate::instance::ADMIN, hash, crate::clock::host_now_ts()],
    )
    .map_err(|e| ExitError::new(1, format!("cannot store the password: {e}")))?;
    if let Err(e) = conn.execute(
        "INSERT INTO config_changes(at, source_ip, entity, entity_id, diff_json) VALUES (?1, NULL, 'account', ?2, ?3)",
        rusqlite::params![crate::clock::host_now_ts(), crate::instance::ADMIN, r#"{"op":"update","password":"<redacted>","source":"cli"}"#],
    ) {
        eprintln!("warning: cannot record password change in config_changes: {e}");
    }
    crate::web::auth::remove_initial_password(data_dir);
    if generate {
        println!("{pw}");
    } else {
        eprintln!("The admin password was changed.");
    }
    Ok(())
}

/// The settings `reset-listeners` puts back to their defaults: every HTTP port's, the edge port's
/// bind address, and what the console's `Host` allowlist takes. `edge_api.port` stays (edges are
/// set up with it).
pub const LISTENER_KEYS: &[&str] = &[
    "web.port",
    "web.bind",
    "web.tls",
    "web.cert_file",
    "web.key_file",
    "web.names",
    "web.addresses",
    "downloads.port",
    "downloads.bind",
    "downloads.http_port",
    "metrics.enabled",
    "metrics.port",
    "metrics.bind",
    "edge_api.bind",
];

/// The administration and downloads ports `reset-listeners` sets next to the kept edge port:
/// their defaults, but for one the edge port holds, which takes the first port above its default
/// that no other listener has.
fn recovery_ports(edge: u16) -> (u16, u16) {
    let defaults = [
        picket_api::edge_api::DEFAULT_WEB_PORT,
        crate::settings::DEFAULT_DOWNLOADS_PORT,
    ];
    let mut taken = vec![edge];
    taken.extend(defaults);
    let mut pick = |default: u16| {
        if default != edge {
            return default;
        }
        let mut p = default;
        while taken.contains(&p) {
            p = p.checked_add(1).unwrap_or(1024);
        }
        taken.push(p);
        p
    };
    (pick(defaults[0]), pick(defaults[1]))
}

/// `reset-listeners`: the stored rows of [`LISTENER_KEYS`] removed, so the next start listens as
/// a fresh instance does but on the edge port it had ([`recovery_ports`]), and the change
/// journalled as the CLI's. While an accepted recovery waits to be installed, the edit goes to its
/// core.db: the next start replaces the live one with it.
fn reset_listeners(data_dir: &Path, web_addresses: Option<Vec<String>>) -> Result<(), ExitError> {
    let (_lock, journal) = lock_offline(data_dir)?;
    let accepted = journal
        .current
        .as_ref()
        .filter(|op| op.phase == crate::recovery::Phase::Accepted);
    let dir = accepted.map_or_else(
        || data_dir.to_path_buf(),
        |op| crate::recovery::candidate_dir(data_dir, &op.id).join(crate::recovery::archive::DATA),
    );
    // core.db only, with its directory as the last workspace, as for `passwd`.
    crate::db::schema::check_core_using(&dir, std::slice::from_ref(&dir))?;
    let opts = crate::db::DbOptions::core(&dir);
    let mut conn =
        crate::db::open_connection(&opts, 2048).map_err(|e| ExitError::new(1, format!("{e:#}")))?;
    let s = crate::config::store::with_tx(&mut conn, |tx| {
        let current = crate::settings::load(tx).map_err(crate::error::CoreError::Other)?;
        let (web, downloads) = recovery_ports(current.edge_api.port);
        let defaults = crate::settings::Settings::default();
        let mut patch: serde_json::Map<String, serde_json::Value> = LISTENER_KEYS
            .iter()
            .map(|k| ((*k).to_string(), serde_json::Value::Null))
            .collect();
        if web != defaults.web.port {
            patch.insert("web.port".into(), web.into());
        }
        if downloads != defaults.downloads.port {
            patch.insert("downloads.port".into(), downloads.into());
        }
        if let Some(addresses) = &web_addresses {
            patch.insert("web.addresses".into(), serde_json::json!(addresses));
        }
        // Core's default name can be one these settings don't allow (the edges' name covers it, or
        // it is too long): the names set are then the only valid ones, and stay.
        let mut unnamed = current;
        unnamed.web.names.clear();
        if crate::settings::validate(&unnamed)
            .iter()
            .any(|(k, _)| matches!(k.as_str(), "edge_dns.name" | "lanca.zones"))
        {
            patch.remove("web.names");
        }
        crate::config::store::apply_settings(
            tx,
            crate::clock::host_now(),
            &serde_json::Value::Object(patch),
            &crate::config::Actor::cli(),
            false,
        )
    })
    .map_err(|e| ExitError::new(1, format!("cannot reset the listeners: {e}")))?;
    println!(
        "The listeners{} are reset: administration on port {}, downloads on port {}, \
         both on every address with the LAN CA's certificate; metrics off; the edge API on port {} \
         (kept) on every address. The console answers to {} and to this host's own addresses. \
         Start core to apply.",
        accepted.map_or_else(String::new, |op| format!(
            " of the accepted backup (recovery {})",
            op.id
        )),
        s.web.port,
        s.downloads.port,
        s.edge_api.port,
        [s.web_names(), s.web.addresses.clone()].concat().join(", ")
    );
    Ok(())
}

fn output_parent(output: &Path) -> &Path {
    output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn backup(data_dir: &Path, output: &Path) -> Result<(), ExitError> {
    backup_with_margins(data_dir, output, crate::recovery::DEFAULT_MARGINS)
}

fn backup_with_margins(data_dir: &Path, output: &Path, margins: (u64, u64)) -> Result<(), ExitError> {
    let (_lock, _) = lock_offline(data_dir)?;
    // core.db alone: a backup leaves metrics.db out. Its check may use the output's directory
    // for recovery stand-ins when neither usual workspace can take them.
    crate::db::schema::check_core_using(data_dir, &[output_parent(output).to_path_buf()])?;
    crate::recovery::check_snapshot_room(data_dir, margins)
        .map_err(|room| ExitError::failed(format!("cannot take the backup: {}", room.shortage_message())))?;
    let written = crate::recovery::backup::snapshot(&crate::recovery::backup::Origin {
        data_dir: data_dir.to_path_buf(),
        store_root: data_dir.to_path_buf(),
        core: None,
    })
    .map_err(|e| ExitError::failed(format!("cannot take the backup: {e:#}")))
    .and_then(|snap| {
        let n = write_backup_output(output, |w| snap.write(w))?;
        Ok((n, snap.manifest.clone()))
    });
    // The snapshot is gone; its directory goes too. The lock is held, so no other backup uses it.
    if let Err(e) = crate::recovery::remove_any(&crate::recovery::work_dir(data_dir)) {
        eprintln!("warning: cannot remove the backup's work directory: {e:#}");
    }
    let (n, manifest) = written?;
    println!(
        "Wrote {} ({} MiB): instance {}, {} files. It holds core's keys and secrets.key: keep it as private as the data directory.",
        output.display(),
        n >> 20,
        crate::recovery::archive::diagnostic_id(&manifest.instance_id),
        manifest.entries
    );
    Ok(())
}

fn write_backup_output(
    output: &Path,
    write: impl FnOnce(&mut std::io::BufWriter<std::fs::File>) -> anyhow::Result<u64>,
) -> Result<u64, ExitError> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(output)
        .map_err(|e| ExitError::failed(format!("cannot create {}: {e}", output.display())))?;
    let written = (|| -> anyhow::Result<u64> {
        let mut w = std::io::BufWriter::with_capacity(256 * 1024, f);
        let n = write(&mut w)?;
        let f = w.into_inner().map_err(std::io::IntoInnerError::into_error)?;
        f.sync_all()?;
        // The file's name too, before success is reported.
        crate::util::fsync_dir(output_parent(output))?;
        Ok(n)
    })();
    match written {
        Ok(n) => Ok(n),
        Err(e) => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort removal of a partial file"
            )]
            let _ = std::fs::remove_file(output);
            Err(ExitError::failed(format!(
                "cannot write {}: {e:#}",
                output.display()
            )))
        }
    }
}

fn recover(data_dir: &Path, archive: &Path, modules: &crate::modules::Catalogues) -> Result<(), ExitError> {
    let (_lock, mut st) = lock_offline(data_dir)?;
    let fail = |e: anyhow::Error| ExitError::failed(format!("{e:#}"));
    st.settle();
    if let Some(op) = &st.current {
        return Err(ExitError::failed(format!(
            "recovery {} is under way ({:?}); start core to let it finish",
            op.id, op.phase
        )));
    }
    st.require_unblocked_release()?;
    // What stays local is carried between databases of one schema only.
    if crate::db::schema::is_earlier(data_dir, &crate::db::schema::CORE)? {
        crate::db::schema::check_core_using(data_dir, &[data_dir.to_path_buf()])?;
    }
    let size = std::fs::metadata(archive)
        .map_err(|e| ExitError::failed(format!("cannot read {}: {e}", archive.display())))?
        .len();
    // Recorded once its validation ends: a recover that stops midway leaves only its candidate,
    // which the next start removes, and nothing for that start to resume.
    let received_at = crate::clock::host_now_ts();
    let id = crate::recovery::new_id();
    let out = crate::recovery::candidate_dir(data_dir, &id);
    let margins = crate::recovery::DEFAULT_MARGINS;
    let mut room = |more: u64| -> Result<(), crate::recovery::archive::Refusal> {
        let m = crate::recovery::margin_for(more, margins);
        if crate::recovery::has_room(data_dir, more, m) {
            Ok(())
        } else {
            Err(crate::recovery::archive::Refusal::Disk(m >> 20))
        }
    };
    let r = crate::recovery::candidate::validate(archive, &out, &Default::default(), modules, &mut room);
    let mut missing = Vec::new();
    let (mut op, accepted) = match r {
        Ok(m) => {
            let db = out.join(crate::recovery::archive::DATA).join("core.db");
            let settings = rusqlite::Connection::open(&db)
                .map_err(anyhow::Error::from)
                .and_then(|c| crate::settings::load(&c))
                .map_err(fail)?;
            missing = crate::web::missing_here(&settings);
            let mut op = crate::recovery::Operation::new(id, "cli", crate::recovery::Phase::Accepted, size);
            op.backup = Some(crate::recovery::BackupInfo::from_manifest(&m));
            op.accepted_at = Some(op.updated_at.clone());
            (op, true)
        }
        Err(e) => {
            let mut op = crate::recovery::Operation::new(id, "cli", crate::recovery::Phase::Rejected, size);
            op.error = Some(crate::recovery::bound_diagnostic(&e.to_string()));
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort removal of a refused candidate"
            )]
            let _ = crate::recovery::remove_any(&out);
            (op, false)
        }
    };
    op.received_at = received_at;
    st.current = Some(op.clone());
    st.settle();
    crate::recovery::write_state(data_dir, &st).map_err(fail)?;
    // `recovery/` may come from an earlier, interrupted run that never synced its entry here.
    crate::util::fsync_dir(data_dir).map_err(fail)?;
    if accepted {
        println!(
            "Accepted the backup of instance {} taken {}. The next start of core installs it \
             (`sudo systemctl start picket-core`, or start its container) and keeps the state it replaces for 7 days.",
            op.backup.as_ref().map_or_else(
                || "?".to_string(),
                |b| crate::recovery::archive::diagnostic_id(&b.instance_id)
            ),
            op.backup.as_ref().map_or_else(
                || "?".to_string(),
                |b| crate::recovery::archive::diagnostic_id(&b.created_at)
            ),
        );
        if !missing.is_empty() {
            eprintln!(
                "warning: core can't start here with the backup's listener settings: {}. Before you \
                 start core, run `picket-core reset-listeners --data-dir {}` {}: it resets the \
                 backup's listeners, so that they listen on every address.",
                missing.join("; "),
                data_dir.display(),
                crate::instance::AS_CORES_USER
            );
        }
        Ok(())
    } else {
        Err(ExitError::failed(format!(
            "the backup was refused; nothing changed: {}",
            op.error.unwrap_or_default()
        )))
    }
}

fn edges_add(
    data_dir: &Path,
    name: &str,
    key: &str,
    modules: &crate::modules::Catalogues,
) -> Result<(), ExitError> {
    let (_lock, journal) = lock_offline(data_dir)?;
    // Installing an accepted recovery replaces `edges` with the backup's, so an edge added here
    // would disappear on the next start (docs/decisions/0240-instance-backup-and-restart-recovery.md).
    refuse_while_accepted(&journal, "adding an edge")?;
    // core.db only, with the data directory as the last workspace, as for `passwd`.
    crate::db::schema::check_core_using(data_dir, &[data_dir.to_path_buf()])?;
    let key = crate::edges::normalize_key(key).map_err(|e| ExitError::new(2, e.to_string()))?;
    // The edge's intent (#71): every setting inherits.
    let edge = serde_json::json!({"name": name, "key": key});
    let opts = crate::db::DbOptions::core(data_dir);
    let mut conn =
        crate::db::open_connection(&opts, 2048).map_err(|e| ExitError::new(1, format!("{e:#}")))?;
    let modules = &crate::modules::plugins::with_stored(&conn, modules, None, crate::clock::host_now())
        .map_err(|e| ExitError::new(1, format!("{e:#}")))?;
    let body = edge;
    let out = crate::config::store::with_tx(&mut conn, |tx| {
        let out = crate::config::store::apply_selected(
            tx,
            crate::clock::host_now(),
            crate::config::model::EntityKind::Edge,
            crate::config::Op::Create(body),
            &crate::config::Actor::cli(),
            Default::default(),
            modules,
        )?;
        tx.execute("DELETE FROM edge_pending WHERE key_sha256 = ?1", [&key])?;
        Ok(out)
    })
    .map_err(|e| ExitError::new(1, format!("cannot add the edge: {e}")))?;
    println!("{}", out.id);
    Ok(())
}

/// Run the full CLI with the catalogues linked by the application.
pub fn main_with_modules(modules: crate::modules::Catalogues) -> std::process::ExitCode {
    // Everything core creates holds the argon2 hash, configuration, secrets or logs: owner-only,
    // whatever umask the process was started with (a container, a manual start). Directories
    // get 0750 explicitly where they are created (security.md §4, storage.md §2).
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    crate::diag::init();
    let cli = Cli::parse();
    match dispatch_with_modules(cli, modules) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            if !e.message.is_empty() {
                eprintln!("picket-core: {}", e.message);
            }
            std::process::ExitCode::from(e.code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_flag_uses_release_version() {
        let err = Cli::try_parse_from(["picket-core", "--version"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
        assert_eq!(
            err.to_string(),
            format!("picket-core {}\n", picket_api::release_version())
        );
    }

    /// The kept edge port never collides with the HTTP ports `reset-listeners` sets.
    #[test]
    fn recovery_ports_step_around_the_edge_port() {
        assert_eq!(recovery_ports(7443), (8443, 8444));
        assert_eq!(recovery_ports(8443), (8445, 8444));
        assert_eq!(recovery_ports(8444), (8443, 8445));
    }

    /// Corrupt bind-address rows fail closed in `load_refs`, and `reset-listeners` clears them so
    /// core can start again.
    #[test]
    fn unreadable_bind_address_blocks_load_refs_and_reset_listeners_recovers() {
        for key in ["web.bind", "downloads.bind", "metrics.bind", "edge_api.bind"] {
            let dir = tempfile::tempdir().unwrap();
            crate::instance::init(&crate::instance::InitOptions {
                data_dir: dir.path().to_path_buf(),
                web_port: None,
                web_addresses: None,
                downloads_port: None,
                metrics_port: None,
                edge_port: None,
                lanca_zones: None,
                stop_after: None,
            })
            .unwrap();
            let opts = crate::db::DbOptions::core(dir.path());
            {
                let conn = crate::db::open_connection(&opts, 2048).unwrap();
                conn.execute(
                    "INSERT INTO settings(key, value_json) VALUES (?1, '\"not-an-ip\"')",
                    [key],
                )
                .unwrap();
                let err = crate::config::shared::load_refs(&conn).unwrap_err().to_string();
                assert!(
                    err.contains(key),
                    "load_refs must refuse corrupt {key}: got {err}"
                );
            }
            reset_listeners(dir.path(), None).unwrap();
            let conn = crate::db::open_connection(&opts, 2048).unwrap();
            crate::config::shared::load_refs(&conn)
                .unwrap_or_else(|e| panic!("reset-listeners should recover {key}: {e}"));
        }
    }

    #[test]
    fn offline_backup_checks_data_volume_headroom_and_preserves_instance() {
        let data = tempfile::tempdir().unwrap();
        let dest = tempfile::tempdir().unwrap();
        let init = crate::instance::init(&crate::instance::InitOptions {
            data_dir: data.path().to_path_buf(),
            ..Default::default()
        })
        .unwrap();
        let output = dest.path().join("backup.tar.zst");

        // Insufficient room on the data volume fails before creating the output or leaving work dirs.
        let err = backup_with_margins(data.path(), &output, (u64::MAX / 4, u64::MAX / 4)).unwrap_err();
        assert_eq!(err.code, 1);
        assert!(err.message.contains("data volume"), "{}", err.message);
        assert!(err.message.contains("free margin"), "{}", err.message);
        assert!(!err.message.contains("cannot write"), "{}", err.message);
        assert!(
            !output.exists(),
            "output file must not be created on headroom shortage"
        );
        assert!(
            !crate::recovery::work_dir(data.path()).exists(),
            "snapshot work dir must not be created when headroom check fails"
        );
        assert_eq!(
            crate::instance::require_marker(data.path()).unwrap().instance_id,
            init.marker.instance_id
        );

        // With room available, backing up to a separate destination directory succeeds and enforces create_new.
        backup_with_margins(data.path(), &output, crate::recovery::DEFAULT_MARGINS).unwrap();
        assert!(output.is_file());
        let saved = std::fs::read(&output).unwrap();
        let second = backup_with_margins(data.path(), &output, crate::recovery::DEFAULT_MARGINS).unwrap_err();
        assert!(second.message.contains("cannot create"), "{}", second.message);
        assert_eq!(
            std::fs::read(&output).unwrap(),
            saved,
            "existing output file must stay untouched"
        );
    }

    #[test]
    fn offline_backup_output_write_failure_cleans_up_partial_file() {
        let dest = tempfile::tempdir().unwrap();
        let output = dest.path().join("partial.tar.zst");
        let err = write_backup_output(&output, |w| {
            w.write_all(b"partial-archive-bytes")?;
            w.flush()?;
            anyhow::bail!("simulated output storage full")
        })
        .unwrap_err();
        assert_eq!(err.code, 1);
        assert!(err.message.contains("cannot write"), "{}", err.message);
        assert!(
            err.message.contains("simulated output storage full"),
            "{}",
            err.message
        );
        assert!(
            !output.exists(),
            "partial output file must be removed after a write failure"
        );
    }
}
