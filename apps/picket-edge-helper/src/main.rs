//! picket-edge-helper (edge-firewall.md §4, edge.md §15).

use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, OnceLock};

use anyhow::{Context, bail};
use clap::{Parser, Subcommand, ValueEnum};
use notify::{RecursiveMode, Watcher};
use picket_api::diag_relay::{self, Relay};
use picket_api::helper::DEFAULT_SOCKET;
use picket_edge_helper::backend::RealBackend;
use picket_edge_helper::engine::{self, Cmd, Engine};
use picket_edge_helper::iptables::Platform;
use picket_edge_helper::server::{self, Server, ServerConfig};
use picket_edge_helper::shared::Shared;
use picket_edge_helper::{cli, fast, users};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{oneshot, watch};

/// UniFi's udapi state file: re-provisioning writes it (edge-unifi.md §4).
const UDAPI_STATE: &str = "/data/udapi-config/ubios-udapi-server/ubios-udapi-server.state";
/// Present on UniFi OS (as for `picket-edge-update install`'s platform default, edge-unifi.md §2).
const UDAPI_DIR: &str = "/data/udapi-config/ubios-udapi-server";

#[derive(Parser)]
#[command(
    name = "picket-edge-helper",
    version = picket_api::release_version(),
    about = "Picket's ipset and iptables helper"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum PlatformArg {
    Unifi,
    Debian,
}

#[derive(Subcommand)]
enum Command {
    /// Service entry point (picket-edge-helper.service).
    Run {
        /// <helper_dir>: rules.json and, from a stop to the next start, snap.json.
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
        /// The edge's user (name or UID); it and root may connect.
        #[arg(long, default_value = "picket")]
        edge_user: String,
        /// The socket's group; default: the edge user's primary group.
        #[arg(long)]
        socket_group: Option<String>,
        /// Jump placement; default: unifi if UniFi's udapi directory exists, else debian.
        #[arg(long, value_enum)]
        platform: Option<PlatformArg>,
    },
    /// Emergency: remove Picket's firewall rules and stop repairing them until `enable` (kept
    /// across restarts).
    Disable {
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Re-add Picket's firewall rules after `disable`.
    Enable {
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Local DNS recovery without core or the UniFi controller: `on` lets port-53 traffic skip
    /// every nat rule (UniFi's and Picket's DNS redirects included) until `off` (kept across
    /// restarts).
    DnsBypass {
        #[arg(value_enum)]
        state: OnOff,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum OnOff {
    On,
    Off,
}

/// Where `run`'s diagnostic lines go when stderr isn't a terminal: the edge's relay socket, else
/// stderr (picket_api::diag_relay). Unset for `disable` and `enable`, whose callers read their
/// stderr, and for a run on a terminal.
static RELAY: OnceLock<Relay> = OnceLock::new();

/// Whether `cmd` relays its diagnostics: only the service does.
fn relays(cmd: &Command) -> bool {
    matches!(cmd, Command::Run { .. })
}

/// One relayed line: the helper's name, one space, then the event as `tracing` formatted it
/// (whose level is right-aligned, so `INFO` but not `ERROR` starts with a space).
fn relay_line(event: &[u8]) -> Vec<u8> {
    let mut line = b"picket-edge-helper: ".to_vec();
    line.extend_from_slice(event.trim_ascii_start());
    line
}

/// The `tracing` writer: each event is formatted into one buffer, written when dropped.
#[derive(Clone, Copy)]
struct RelayWriter;

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for RelayWriter {
    type Writer = RelayLine;

    fn make_writer(&'a self) -> RelayLine {
        RelayLine(Vec::new())
    }
}

/// One event's text.
struct RelayLine(Vec<u8>);

impl std::io::Write for RelayLine {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for RelayLine {
    fn drop(&mut self) {
        if let Some(relay) = RELAY.get() {
            relay.send(&relay_line(&self.0));
            return;
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "nowhere left to report a failed stderr write"
        )]
        let _ = std::io::Write::write_all(&mut std::io::stderr().lock(), &self.0);
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if relays(&cli.cmd) {
        let relay = Relay::new(diag_relay::DEFAULT_SOCKET);
        if relay.relays() {
            RELAY.get_or_init(|| relay);
        }
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(RelayWriter)
        .with_ansi(RELAY.get().is_none() && std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .without_time() // journald or the edge stamps each line
        .init();
    if let Some(relay) = RELAY.get() {
        // Panics go the same way, not straight to stderr.
        std::panic::set_hook(Box::new(move |info| {
            relay.send(format!("picket-edge-helper: {}", diag_relay::panic_text(info)).as_bytes());
        }));
    }
    let res = match cli.cmd {
        Command::Run {
            state_dir,
            socket,
            edge_user,
            socket_group,
            platform,
        } => run(&state_dir, &socket, &edge_user, socket_group.as_deref(), platform),
        Command::Disable { socket } => control(&socket, "disable"),
        Command::Enable { socket } => control(&socket, "enable"),
        Command::DnsBypass { state, socket } => control(
            &socket,
            match state {
                OnOff::On => picket_api::helper::kind::DNS_BYPASS_ON,
                OnOff::Off => picket_api::helper::kind::DNS_BYPASS_OFF,
            },
        ),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            match RELAY.get() {
                Some(relay) => relay.send(format!("picket-edge-helper: {e:#}\n").as_bytes()),
                None => eprintln!("picket-edge-helper: {e:#}"),
            }
            ExitCode::FAILURE
        }
    }
}

fn control(socket: &Path, what: &str) -> anyhow::Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let r = rt.block_on(cli::control(socket, what))?;
    let pending_disable = what == "disable" && !r.pending.is_empty();
    let state = if pending_disable {
        "disable pending"
    } else if r.conditions.helper_disabled {
        "disabled"
    } else {
        "enabled"
    };
    println!(
        "firewall {state}; dns bypass {}; rules_ok={}",
        if r.conditions.dns_bypass { "on" } else { "off" },
        r.rules_ok
    );
    if !r.pending.is_empty() {
        println!("pending (retried every 2 s): {}", r.pending.join(", "));
    }
    println!("{}", serde_json::to_string_pretty(&r.conditions)?);
    if pending_disable {
        bail!("Firewall cleanup is unconfirmed. Keep the helper running and retry disable.");
    }
    Ok(())
}

/// `<helper_dir>` must be a directory nobody else can write to: its rules and snapshot drive
/// the host firewall. So it is a real directory (not a symlink), owned by this user or root,
/// and not writable by group or others; the owner of a directory can replace the files in it.
fn check_state_dir(dir: &Path) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(md) => {
            if !md.is_dir() {
                bail!("{} is not a directory", dir.display());
            }
            match private_dir_problem(
                md.uid(),
                md.permissions().mode(),
                rustix::process::geteuid().as_raw(),
            ) {
                Some(why) => bail!("{} {why}", dir.display()),
                None => Ok(()),
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => std::fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .with_context(|| format!("cannot create {}", dir.display())),
        Err(e) => Err(e).with_context(|| format!("cannot read {}", dir.display())),
    }
}

/// Why a directory with owner `uid` and `mode` isn't private to this process (effective uid
/// `euid`), if it isn't: group or others may write to it, or it belongs to neither this user
/// nor root.
fn private_dir_problem(uid: u32, mode: u32, euid: u32) -> Option<String> {
    if mode & 0o022 != 0 {
        return Some("is writable by group or others; expected 0700".into());
    }
    if uid != euid && uid != 0 {
        return Some(format!("is owned by uid {uid}, neither this user nor root"));
    }
    None
}

/// inotify on UniFi's state file (watching its directory, as UniFi may replace the file).
fn watch_udapi(etx: SyncSender<Cmd>) -> Option<notify::RecommendedWatcher> {
    let path = Path::new(UDAPI_STATE);
    let dir = path.parent()?;
    if !std::fs::metadata(dir).is_ok_and(|m| m.is_dir()) {
        return None;
    }
    let name = path.file_name()?.to_owned();
    let mut w = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
        if let Ok(ev) = res
            && ev.paths.iter().any(|p| p.file_name() == Some(name.as_os_str()))
        {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort channel send; receiver may have dropped"
            )]
            let _ = etx.try_send(Cmd::Trigger);
        }
    })
    .map_err(|e| tracing::warn!(error = %e, "inotify unavailable; relying on the 2 s check"))
    .ok()?;
    w.watch(dir, RecursiveMode::NonRecursive)
        .map_err(|e| tracing::warn!(error = %e, "cannot watch UniFi's state file"))
        .ok()?;
    Some(w)
}

/// Resolves the firewall placement platform from an explicit `--platform` override or by probing
/// the UniFi marker directory. Treats only `NotFound`, `NotADirectory`, or a non-directory entry
/// as absence (selecting Debian); propagates permission or I/O errors so a UniFi host never
/// silently falls back to Debian firewall hooks.
fn detect_platform_with(platform: Option<PlatformArg>, marker: &Path) -> anyhow::Result<Platform> {
    match platform {
        Some(PlatformArg::Unifi) => Ok(Platform::Unifi),
        Some(PlatformArg::Debian) => Ok(Platform::Debian),
        None => match std::fs::metadata(marker) {
            Ok(m) if m.is_dir() => Ok(Platform::Unifi),
            Ok(_) => Ok(Platform::Debian),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                Ok(Platform::Debian)
            }
            Err(e) => Err(anyhow::Error::new(e)).with_context(|| {
                format!(
                    "detecting host platform via {}: cannot inspect UniFi marker",
                    marker.display()
                )
            }),
        },
    }
}

fn run(
    state_dir: &Path,
    socket: &Path,
    edge_user: &str,
    socket_group: Option<&str>,
    platform: Option<PlatformArg>,
) -> anyhow::Result<()> {
    check_state_dir(state_dir)?;
    let platform = detect_platform_with(platform, Path::new(UDAPI_DIR))?;
    let (edge_uid, edge_gid) = match users::lookup_user(edge_user) {
        Some((u, g)) => (Some(u), g),
        None => {
            tracing::warn!(
                user = edge_user,
                "edge user not found; only root may connect until it exists"
            );
            (None, None)
        }
    };
    let gid = match socket_group {
        Some(g) => users::lookup_group(g),
        None => edge_gid.or_else(|| users::lookup_group("picket")),
    };

    let b = Arc::new(RealBackend::new(state_dir.to_path_buf()));
    let shared = Shared::new();
    let listener = server::bind(socket, gid).with_context(|| format!("cannot bind {}", socket.display()))?;

    // Start-up step 1 (edge-firewall.md §5), before READY=1.
    let mut engine = Engine::new(b.clone(), shared.clone(), platform);
    let rep = engine.startup();
    tracing::info!(
        platform = ?platform,
        rules_ok = rep.rules_ok,
        disabled = engine.disabled(),
        pending = ?rep.pending,
        "start-up done"
    );
    let (etx, erx) = sync_channel::<Cmd>(engine::CMD_QUEUE);
    let engine_thread = std::thread::Builder::new()
        .name("engine".into())
        .spawn(move || engine::run(engine, erx))?;
    let fast = fast::spawn(b.clone(), shared.clone(), etx.clone()).context("cannot start fast worker")?;
    // The gateway's own traffic (#729): its own thread, so a slow engine pass never delays the
    // management watchdog, and the reverse.
    {
        let gb: Arc<dyn picket_edge_helper::backend::Backend> = b.clone();
        let gs = shared.clone();
        std::thread::Builder::new()
            .name("gateway".into())
            .spawn(move || {
                picket_edge_helper::gateway::run(
                    gb,
                    gs,
                    Box::new(picket_edge_helper::gateway::watchdog::TcpProber {
                        timeout: std::time::Duration::from_secs(3),
                    }),
                );
            })?;
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .enable_all()
        .build()?;
    rt.block_on(async {
        let listener = tokio::net::UnixListener::from_std(listener)?;
        let (stop_tx, stop_rx) = watch::channel(false);
        let _watcher = if platform == Platform::Unifi {
            watch_udapi(etx.clone())
        } else {
            None
        };
        let cfg = ServerConfig {
            edge_user: Some(edge_user.to_string()),
            edge_uid,
            ..ServerConfig::default()
        };
        let srv = Server::new(b.clone(), shared.clone(), etx.clone(), fast.clone(), cfg);
        let serving = tokio::spawn(srv.serve(listener, stop_rx.clone()));
        tokio::spawn(server::watchdog(
            fast.clone(),
            shared.clone(),
            b.clone(),
            stop_rx.clone(),
        ));
        #[expect(clippy::let_underscore_must_use, reason = "best-effort systemd notification")]
        let _ = sd_notify::notify(&[sd_notify::NotifyState::Ready]);

        let mut term = signal(SignalKind::terminate())?;
        let mut int = signal(SignalKind::interrupt())?;
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
        tracing::info!("stopping");
        #[expect(clippy::let_underscore_must_use, reason = "best-effort systemd notification")]
        let _ = sd_notify::notify(&[sd_notify::NotifyState::Stopping]);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort channel send; receiver may have dropped"
        )]
        let _ = stop_tx.send(true);
        #[expect(clippy::let_underscore_must_use, reason = "best-effort server shutdown wait")]
        let _ = serving.await;
        // The engine writes the snapshot, then exits.
        let (tx, rx) = oneshot::channel();
        let etx2 = etx.clone();
        #[expect(clippy::let_underscore_must_use, reason = "best-effort background task")]
        let _ = tokio::task::spawn_blocking(move || etx2.send(Cmd::Shutdown(tx))).await;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort wait for engine shutdown acknowledgment"
        )]
        let _ = rx.await;
        anyhow::Ok(())
    })?;
    drop(etx);
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort worker thread join during shutdown"
    )]
    let _ = engine_thread.join();
    #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
    let _ = std::fs::remove_file(socket);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Issue #601: the state directory is refused unless only this user (or root) can replace
    /// what is in it, and a symlink to a directory doesn't stand in for one.
    #[test]
    fn the_state_directory_must_be_a_private_real_directory() {
        let t = tempfile::tempdir().unwrap();
        let own = t.path().join("own");
        check_state_dir(&own).unwrap();
        assert_eq!(
            std::fs::metadata(&own).unwrap().permissions().mode() & 0o777,
            0o700,
            "created private"
        );
        check_state_dir(&own).unwrap();
        let link = t.path().join("link");
        std::os::unix::fs::symlink(&own, &link).unwrap();
        assert!(check_state_dir(&link).is_err(), "a symlink is refused");
        let open = t.path().join("open");
        std::fs::DirBuilder::new().mode(0o777).create(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(check_state_dir(&open).is_err(), "group or others may write");
        // Root's own directories pass on ownership (a foreign owner needs another uid to set up).
        if rustix::process::geteuid().as_raw() != 0 {
            let root_owned = Path::new("/");
            if std::fs::metadata(root_owned).unwrap().uid() == 0 {
                check_state_dir(root_owned).unwrap();
            }
        }
        // The owner rule itself: this user or root, never another user, whatever the mode.
        assert_eq!(private_dir_problem(881, 0o40700, 881), None);
        assert_eq!(private_dir_problem(0, 0o40700, 881), None);
        assert!(private_dir_problem(1000, 0o40700, 881).is_some_and(|w| w.contains("uid 1000")));
        assert!(private_dir_problem(1000, 0o40700, 0).is_some_and(|w| w.contains("uid 1000")));
        assert!(private_dir_problem(881, 0o40770, 881).is_some_and(|w| w.contains("writable")));
    }

    #[test]
    fn only_the_service_relays_its_diagnostics() {
        let cmd = |args: &[&str]| Cli::try_parse_from(args).unwrap().cmd;
        assert!(relays(&cmd(&["picket-edge-helper", "run", "--state-dir", "/x"])));
        assert!(!relays(&cmd(&["picket-edge-helper", "disable"])));
        assert!(!relays(&cmd(&["picket-edge-helper", "enable"])));
    }

    #[test]
    fn a_relayed_line_has_one_space_before_any_level() {
        assert_eq!(relay_line(b" INFO a: b\n"), b"picket-edge-helper: INFO a: b\n");
        assert_eq!(relay_line(b"ERROR a: b\n"), b"picket-edge-helper: ERROR a: b\n");
    }

    #[test]
    fn version_flag_uses_release_version() {
        let Err(err) = Cli::try_parse_from(["picket-edge-helper", "--version"]) else {
            panic!("expected --version to exit with DisplayVersion");
        };
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
        assert_eq!(
            err.to_string(),
            format!("picket-edge-helper {}\n", picket_api::release_version())
        );
    }

    #[test]
    fn detect_platform_reports_unreadable_unifi_marker() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(
            detect_platform_with(None, &d.path().join("missing")).unwrap(),
            Platform::Debian
        );
        assert_eq!(detect_platform_with(None, d.path()).unwrap(), Platform::Unifi);
        let regular_file = d.path().join("not-a-dir");
        std::fs::write(&regular_file, b"").unwrap();
        assert_eq!(
            detect_platform_with(None, &regular_file).unwrap(),
            Platform::Debian
        );
        assert_eq!(
            detect_platform_with(None, &regular_file.join("child")).unwrap(),
            Platform::Debian
        );
        let loop_marker = d.path().join("loop");
        std::os::unix::fs::symlink(&loop_marker, &loop_marker).unwrap();
        let err = detect_platform_with(None, &loop_marker).unwrap_err();
        assert!(
            err.to_string().contains("cannot inspect UniFi marker"),
            "unexpected error: {err:#}"
        );
        assert_eq!(
            detect_platform_with(Some(PlatformArg::Debian), &loop_marker).unwrap(),
            Platform::Debian
        );
        assert_eq!(
            detect_platform_with(Some(PlatformArg::Unifi), &loop_marker).unwrap(),
            Platform::Unifi
        );
    }

    #[test]
    fn run_cli_accepts_explicit_platform_flag() {
        for (flag, expected) in [("unifi", Platform::Unifi), ("debian", Platform::Debian)] {
            let cli = Cli::try_parse_from([
                "picket-edge-helper",
                "run",
                "--platform",
                flag,
                "--state-dir",
                "/var/lib/picket-helper",
            ])
            .unwrap();
            let Command::Run { platform, .. } = cli.cmd else {
                panic!("expected run subcommand");
            };
            assert_eq!(
                detect_platform_with(platform, Path::new("/nonexistent/udapi")).unwrap(),
                expected
            );
        }
    }
}
