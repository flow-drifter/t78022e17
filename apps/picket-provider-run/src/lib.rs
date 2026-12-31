//! picket-provider-run: one download or lookup module run on its own, outside Picket (#324),
//! on the services core gives it: the module's config checked and its secrets resolved as core
//! does, its HTTP client (and a lookup module's DNS server client) on core's route through the
//! configured proxy, the same trust stores, staging and size cap. A download module's lines are
//! kept in SQLite with the date each was first seen, to be imported into a Picket feed later
//! (README.md).
//!
//! A build registers its modules and calls [`main_with_modules`], as core's and the edge's do.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "test code may use convenience path/clock checks"
    )
)]

pub mod config;
mod db;
mod download;
mod lines;
mod lookup;
mod sqs;
mod store;

use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use clap::{Parser, Subcommand, ValueEnum};
use picket_core::clock::{Clock, ManualTime};
use picket_core::modules::Catalogues;
use picket_download::FeedFormat;
use picket_download::client::HttpOptions;
use tokio_util::sync::CancellationToken;

pub use config::Env;

#[derive(Debug, Parser)]
#[command(name = "picket-provider-run", version = picket_api::release_version(), about = "Run a Picket download or lookup module on its own")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// One download check: prints each file's outcome, its version, and a changed file's staged
    /// path, size and line count.
    Check {
        /// The module's id, or the path of a plugin (with a slash: `./my-plugin`).
        #[arg(long)]
        module: String,
        /// The run's configuration (README "cfg.json").
        #[arg(long)]
        config: PathBuf,
        /// Where changed files are left. Default: the system's temporary directory.
        #[arg(long)]
        stage_dir: Option<PathBuf>,
    },
    /// Checks once, on an interval (`--every`), or on SQS triggers (`sqs` in `cfg.json`),
    /// recording every line in a SQLite file.
    Collect {
        /// As for `check`.
        #[arg(long)]
        module: String,
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        db: PathBuf,
        /// Also keep each file's current content in this directory, under its own name.
        #[arg(long)]
        files_dir: Option<PathBuf>,
        /// Check again this long after each check started (`30m`, `1h`, `1d`). Cannot be combined
        /// with an `sqs` trigger in the config. Without `--every` or `sqs`, runs one check.
        #[arg(long, value_parser = parse_interval)]
        every: Option<Duration>,
    },
    /// Loads an existing list into the database: a plain, hosts or adblock list, or a Picket file
    /// export.
    Import {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        file: String,
        /// Which lines are comments.
        #[arg(long)]
        format: LineFormat,
        /// The date of lines without a `picket-first-seen` directive before them.
        #[arg(long, value_parser = lines::parse_date)]
        first_seen: Option<jiff::Timestamp>,
        path: PathBuf,
    },
    /// Writes a file Picket's feed import takes, to standard output.
    Export {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        file: String,
        /// Only lines first seen at or after this date.
        #[arg(long, value_parser = lines::parse_date)]
        since: Option<jiff::Timestamp>,
        /// Only lines first seen before this date.
        #[arg(long, value_parser = lines::parse_date)]
        until: Option<jiff::Timestamp>,
        /// Only lines the provider still listed at or after this date.
        #[arg(long, value_parser = lines::parse_date)]
        seen_since: Option<jiff::Timestamp>,
    },
    /// Looks names up: prints each verdict, its detail and the time it took.
    Lookup {
        #[arg(long)]
        module: String,
        #[arg(long)]
        config: PathBuf,
        /// How long one lookup may take.
        #[arg(long, value_parser = parse_interval, default_value = "10s")]
        timeout: Duration,
        #[arg(required = true)]
        names: Vec<String>,
    },
    /// Runs the module's self-test once.
    Selftest {
        #[arg(long)]
        module: String,
        #[arg(long)]
        config: PathBuf,
        #[arg(long, value_parser = parse_interval, default_value = "10s")]
        timeout: Duration,
    },
}

/// A line format: which lines are comments.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum LineFormat {
    Adblock,
    Hosts,
    Plain,
    Suricata,
}

impl From<LineFormat> for FeedFormat {
    fn from(f: LineFormat) -> Self {
        match f {
            LineFormat::Adblock => FeedFormat::Adblock,
            LineFormat::Hosts => FeedFormat::Hosts,
            LineFormat::Plain => FeedFormat::Plain,
            LineFormat::Suricata => FeedFormat::Suricata,
        }
    }
}

/// `90s`, `30m`, `1h`, `1d`.
fn parse_interval(s: &str) -> Result<Duration> {
    let (n, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = n
        .parse()
        .map_err(|_| anyhow!("{s:?}: expected a number and s, m, h or d"))?;
    let per = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => bail!("{s:?}: expected a number and s, m, h or d"),
    };
    let secs = n.checked_mul(per).ok_or_else(|| anyhow!("{s:?} is too long"))?;
    if secs == 0 {
        bail!("{s:?}: must be longer than zero");
    }
    Ok(Duration::from_secs(secs))
}

/// The modules a build links and the services they run on.
pub struct Runner {
    modules: Catalogues,
    /// The HTTP client's base options (timeouts; extra roots and host overrides in tests).
    http: HttpOptions,
    env: Env,
    clock: Arc<Clock>,
    shutdown: CancellationToken,
}

impl Runner {
    /// `modules` on the process's environment and the default client options.
    pub fn new(modules: Catalogues) -> Self {
        Self {
            modules,
            http: HttpOptions::default(),
            env: Arc::new(|k: &str| std::env::var_os(k)),
            clock: Arc::new(Clock::new()),
            shutdown: CancellationToken::new(),
        }
    }

    /// The HTTP client's base options: the route and roots of the run's config apply on top.
    pub fn with_http_options(mut self, http: HttpOptions) -> Self {
        self.http = http;
        self
    }

    /// Where secrets are read: `PICKET_SECRET_<NAME>` and `PICKET_SECRET_<NAME>_FILE`.
    pub fn with_env(mut self, env: Env) -> Self {
        self.env = env;
        self
    }

    /// Drives wall-clock timestamps and scheduled sleeps from `time` instead of the host clock.
    pub fn with_time(mut self, time: ManualTime) -> Self {
        self.clock = Arc::new(Clock::with_time(Some(time)));
        self
    }

    /// Cancelled to stop: a check under way, and `collect`'s schedule.
    pub fn shutdown(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    /// Runs `command`, writing what it reports to `out`.
    pub async fn run(&self, command: Command, out: &mut (dyn Write + Send)) -> Result<()> {
        match command {
            Command::Check {
                module,
                config,
                stage_dir,
            } => download::check(self, &module, &config, stage_dir, out).await,
            Command::Collect {
                module,
                config,
                db,
                files_dir,
                every,
            } => download::collect(self, &module, &config, &db, files_dir, every, out).await,
            Command::Import {
                db,
                file,
                format,
                first_seen,
                path,
            } => lines::import(&db, &file, format.into(), first_seen, &path, out),
            Command::Export {
                db,
                file,
                since,
                until,
                seen_since,
            } => lines::export(&db, &file, since, until, seen_since, out),
            Command::Lookup {
                module,
                config,
                timeout,
                names,
            } => lookup::lookup(self, &module, &config, &names, timeout, out).await,
            Command::Selftest {
                module,
                config,
                timeout,
            } => lookup::selftest(self, &module, &config, timeout, out).await,
        }
    }
}

/// Writes one line of a command's report.
fn say(out: &mut (dyn Write + Send), line: std::fmt::Arguments<'_>) -> Result<()> {
    writeln!(out, "{line}")?;
    out.flush()?;
    Ok(())
}

/// The command line with `modules`: what a build's `main` calls. SIGINT and SIGTERM stop a
/// check under way and `collect`'s schedule.
pub fn main_with_modules(modules: Catalogues) -> std::process::ExitCode {
    let filter = tracing_subscriber::EnvFilter::try_from_env("PICKET_PROVIDER_RUN_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
    #[expect(
        clippy::let_underscore_must_use,
        reason = "global tracing subscriber may already be initialized"
    )]
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
    let cli = Cli::parse();
    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("picket-provider-run: cannot start: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let runner = Runner::new(modules);
    let shutdown = runner.shutdown();
    let result = rt.block_on(async {
        tokio::spawn(async move {
            stopped().await;
            shutdown.cancel();
        });
        runner.run(cli.command, &mut std::io::stdout()).await
    });
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("picket-provider-run: {}", download::error_text(&e));
            std::process::ExitCode::FAILURE
        }
    }
}

/// SIGINT or SIGTERM (a container's stop).
async fn stopped() {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut term), Ok(mut int)) = (signal(SignalKind::terminate()), signal(SignalKind::interrupt()))
    else {
        return std::future::pending().await;
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intervals() {
        assert_eq!(parse_interval("90s").unwrap(), Duration::from_secs(90));
        assert_eq!(parse_interval("1h").unwrap(), Duration::from_secs(3600));
        assert_eq!(parse_interval("2d").unwrap(), Duration::from_secs(172_800));
        for bad in ["", "1", "h", "0m", "1w", "-1h", "1.5h"] {
            assert!(parse_interval(bad).is_err(), "{bad:?}");
        }
    }
}
