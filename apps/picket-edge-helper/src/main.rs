//! picket-edge-helper (edge-firewall.md §4, edge.md §15).

use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, OnceLock};

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use picket_edge_helper::backend::RealBackend;
use picket_edge_helper::engine::{self, Cmd, Engine};
use picket_edge_helper::iptables;
use picket_edge_helper::server::{self, Server, ServerConfig};
use picket_edge_helper::shared::Shared;
use picket_edge_helper::watch::{self, LockWatch};
use picket_edge_helper::{cli, fast, users};
use picket_helper_api::diag_relay::{self, Relay};
use picket_helper_api::helper::DEFAULT_SOCKET;
use picket_helper_api::names;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{oneshot, watch as tokio_watch};

#[derive(Parser)]
#[command(
    name = "picket-edge-helper",
    version = picket_helper_api::release_version(),
    about = "Picket's ipset and iptables helper"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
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
    /// Uninstall, with the service stopped: remove Picket's firewall rules, chains and ipsets from
    /// the kernel. Run by `picket-edge-update uninstall`.
    Remove {
        /// <helper_dir>, whose rules.json names the protected interfaces.
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Uninstall, before the bypass goes: wait until UniFi no longer redirects DNS to this gateway's
    /// edge.
    WaitRedirectsGone {
        #[arg(long)]
        state_dir: PathBuf,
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
    /// Service entry point (picket-edge-names.service): read the names of new connections with
    /// Suricata and pass them to the edge, until it closes the connection.
    ReadNames {
        #[arg(long, default_value = names::DEFAULT_SOCKET)]
        socket: PathBuf,
        /// The edge's user (name or UID), who must be listening there.
        #[arg(long, default_value = "picket")]
        edge_user: String,
        #[arg(long)]
        suricata: PathBuf,
    },
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum OnOff {
    On,
    Off,
}

/// Where `run`'s diagnostic lines go when stderr isn't a terminal: the edge's relay socket, else
/// stderr (picket_helper_api::diag_relay). Unset for `disable` and `enable`, whose callers read their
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
        } => run(&state_dir, &socket, &edge_user, socket_group.as_deref()),
        Command::Disable { socket } => control(&socket, "disable"),
        Command::Enable { socket } => control(&socket, "enable"),
        Command::WaitRedirectsGone { state_dir } => wait_redirects_gone(&state_dir),
        Command::Remove { state_dir, socket } => remove(&state_dir, &socket),
        Command::DnsBypass { state, socket } => control(
            &socket,
            match state {
                OnOff::On => picket_helper_api::helper::kind::DNS_BYPASS_ON,
                OnOff::Off => picket_helper_api::helper::kind::DNS_BYPASS_OFF,
            },
        ),
        Command::ReadNames {
            socket,
            edge_user,
            suricata,
        } => read_names(socket, &edge_user, suricata),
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

fn read_names(socket: PathBuf, edge_user: &str, suricata: PathBuf) -> anyhow::Result<()> {
    use rustix::mm::{MlockAllFlags, mlockall};
    let (edge_uid, _) =
        users::lookup_user(edge_user).with_context(|| format!("there is no user {edge_user}"))?;
    // What passes through must not reach a swap device. Suricata does the same for itself.
    mlockall(MlockAllFlags::CURRENT | MlockAllFlags::FUTURE | MlockAllFlags::ONFAULT)
        .context("can't keep the memory out of swap")?;
    picket_edge_helper::names::run(&picket_edge_helper::names::Options {
        socket,
        edge_uid,
        suricata,
        dir: std::env::temp_dir(),
        frozen: picket_edge_helper::names::FROZEN,
    })
}

fn dns_bypass_pending(pending: &[String]) -> bool {
    pending.iter().any(|p| {
        p.starts_with("bypass")
            || p.starts_with("nat4:")
            || p.starts_with("nat6:")
            || p.starts_with("save4:")
            || p.starts_with("save6:")
            || p.starts_with("restore6:")
            || p == "persist"
    })
}

fn control_verdict(
    what: &str,
    r: &picket_helper_api::helper::ApplyResponse,
) -> (&'static str, &'static str, Option<&'static str>) {
    let pending_disable = what == picket_helper_api::helper::kind::DISABLE && !r.pending.is_empty();
    let pending_bypass = matches!(
        what,
        picket_helper_api::helper::kind::DNS_BYPASS_ON | picket_helper_api::helper::kind::DNS_BYPASS_OFF
    ) && dns_bypass_pending(&r.pending);
    let fw_state = if pending_disable {
        "disable pending"
    } else if r.conditions.helper_disabled {
        "disabled"
    } else {
        "enabled"
    };
    let bypass_state = if pending_bypass {
        if r.conditions.dns_bypass {
            "on pending"
        } else {
            "off pending"
        }
    } else if r.conditions.dns_bypass {
        "on"
    } else {
        "off"
    };
    let err = if pending_disable {
        Some("Firewall cleanup is unconfirmed. Keep the helper running and retry disable.")
    } else if pending_bypass {
        Some("DNS bypass change is unconfirmed. Keep the helper running and retry dns-bypass.")
    } else {
        None
    };
    (fw_state, bypass_state, err)
}

fn control(socket: &Path, what: &str) -> anyhow::Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let r = rt.block_on(cli::control(socket, what))?;
    let (state, bypass_state, err) = control_verdict(what, &r);
    println!(
        "firewall {state}; dns bypass {bypass_state}; rules_ok={}",
        r.rules_ok
    );
    if !r.pending.is_empty() {
        println!("pending (retried every 2 s): {}", r.pending.join(", "));
    }
    println!("{}", serde_json::to_string_pretty(&r.conditions)?);
    if let Some(msg) = err {
        bail!("{msg}");
    }
    if what == picket_helper_api::helper::kind::DNS_BYPASS_ON {
        match read_guard_tables() {
            Ok((raw, nat)) => {
                if let Some(warning) = guard_warning(&raw, &nat) {
                    eprintln!("{warning}");
                }
            }
            Err(e) => eprintln!("warning: could not check for the Picket egress guard: {e}"),
        }
    }
    Ok(())
}

/// How long to wait for UniFi to take deleted redirects out of the kernel. It sends the gateway no
/// new configuration while its requests to its cloud wait for an answer, which took 160 s where a
/// firewall drops them (#2193).
const REDIRECTS_GONE: std::time::Duration = std::time::Duration::from_secs(240);

fn wait_redirects_gone(state_dir: &Path) -> anyhow::Result<()> {
    let b = Arc::new(RealBackend::new(state_dir.to_path_buf()));
    let deadline = std::time::Instant::now() + REDIRECTS_GONE;
    loop {
        let left = Engine::new(b.clone(), Shared::new()).redirects_left();
        if left == Ok(Vec::new()) {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            bail!(
                "{}",
                match left {
                    Err(e) => format!("can't tell whether UniFi still redirects DNS to the edge: {e}"),
                    Ok(rules) => format!(
                        "NAT rules still redirect DNS to a port of this gateway, the edge's or another \
                         DNS server's:\n{}",
                        rules.join("\n")
                    ),
                }
            );
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

fn remove(state_dir: &Path, socket: &Path) -> anyhow::Result<()> {
    if std::os::unix::net::UnixStream::connect(socket).is_ok() {
        bail!("the helper is running and would put its rules back; stop picket-edge-helper.service first");
    }
    let b = Arc::new(RealBackend::new(state_dir.to_path_buf()));
    let left = Engine::new(b, Shared::new()).remove();
    if !left.is_empty() {
        bail!("not everything could be removed: {}", left.join("; "));
    }
    println!("removed Picket's firewall rules, chains and ipsets");
    Ok(())
}

/// The gateway's IPv4 `*raw` and `*nat` tables, as `iptables-save` prints them.
fn read_guard_tables() -> anyhow::Result<(String, String)> {
    let save = |table: &str| -> anyhow::Result<String> {
        let out = iptables::exec::run(
            "iptables-save",
            &["-t", table],
            None,
            std::time::Duration::from_secs(15),
            32 << 20,
        )?;
        Ok(iptables::exec::save_text(out.stdout))
    };
    Ok((save("raw")?, save("nat")?))
}

/// What `dns-bypass on` adds when the Picket egress guard's rules are in the gateway's firewall:
/// its Layer 1 chain hooked into `*raw OUTPUT` and dropping (enforce mode; monitor mode only logs),
/// or the exemption from its Layer 2 SNAT backstop in `*nat POSTROUTING`, hooked once the backstop
/// is enabled, even before its SNAT rules are provisioned in UniFi. Either can stop what the
/// gateway's own resolver forwards, so the bypass may help only clients that ask an outside
/// resolver. The guard shares no code with the helper: its rules are how the helper knows it is
/// there.
fn guard_warning(raw: &str, nat: &str) -> Option<String> {
    let jumps = |text: &str, chain: &str, target: &str| {
        text.lines().any(|line| {
            let t: Vec<&str> = line.split_whitespace().collect();
            t.get(..2) == Some(&["-A", chain][..]) && t.windows(2).any(|w| w == ["-j", target])
        })
    };
    let mut layers = Vec::new();
    if jumps(raw, "OUTPUT", "PICKET-EGRESS") && jumps(raw, "PICKET-EGRESS", "DROP") {
        layers.push("Layer 1: PICKET-EGRESS in *raw OUTPUT, enforcing");
    }
    if jumps(nat, "POSTROUTING", "PICKET-EGRESS-NAT") {
        layers.push("Layer 2: PICKET-EGRESS-NAT in *nat POSTROUTING, its SNAT backstop's exemption");
    }
    if layers.is_empty() {
        return None;
    }
    Some(format!(
        "warning: the Picket egress guard is active ({}). It can also block what the gateway's own \
         resolver forwards, so clients that use the gateway for DNS may still get no answers; clients \
         that query an outside resolver directly do. Until the edge is back, give clients an \
         outside resolver (the network's DHCP DNS server in UniFi), or lift the guard: \
         systemctl stop picket-unifi-guard-check.timer picket-unifi-guard-check.service \
         picket-unifi-guard-watch.service, then /data/picket-unifi-guard/picket-unifi-guard \
         unprovision-unifi, /data/picket-unifi-guard/picket-unifi-guard remove, and only if that \
         succeeds systemctl disable --now picket-unifi-guard.service picket-unifi-guard-check.timer \
         picket-unifi-guard-watch.service (its README's Picket's local DNS recovery section says \
         how to restore it).",
        layers.join("; ")
    ))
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

fn run(state_dir: &Path, socket: &Path, edge_user: &str, socket_group: Option<&str>) -> anyhow::Result<()> {
    check_state_dir(state_dir)?;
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

    // Arm firewall change watchers before start-up so no external rewrite between startup() and
    // entering the engine loop is missed.
    let (etx, erx) = sync_channel::<Cmd>(engine::CMD_QUEUE);
    let udapi_watcher = watch::watch_udapi(Path::new(watch::UDAPI_STATE), shared.clone(), etx.clone());
    let lock_watcher = if iptables::exec::iptables_uses_legacy() {
        Some(LockWatch::new(
            PathBuf::from(watch::XTABLES_LOCK),
            shared.clone(),
            etx.clone(),
        ))
    } else {
        tracing::info!("iptables-restore does not use the legacy backend; relying on 2 s re-assert");
        None
    };

    // Start-up pass, before READY=1.
    let mut engine = Engine::new(b.clone(), shared.clone());
    let rep = engine.startup()?;
    tracing::info!(
        rules_ok = rep.rules_ok,
        disabled = engine.disabled(),
        pending = ?rep.pending,
        lock_watch = lock_watcher.as_ref().is_some_and(LockWatch::is_healthy),
        "start-up done"
    );
    let engine_thread = std::thread::Builder::new()
        .name("engine".into())
        .spawn(move || engine::run_with_watcher(engine, erx, lock_watcher))?;
    let fast = fast::spawn(b.clone(), shared.clone(), etx.clone()).context("cannot start fast worker")?;

    // tokio turns a signal's delivery on before it registers the listener, and a thread that passes on one
    // in between reaches nobody. So this is done before the runtime with other threads is there.
    let (mut term, mut int) = {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()?;
        let _in = rt.enter();
        (signal(SignalKind::terminate())?, signal(SignalKind::interrupt())?)
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .enable_all()
        .build()?;
    rt.block_on(async {
        let listener = tokio::net::UnixListener::from_std(listener)?;
        let (stop_tx, stop_rx) = tokio_watch::channel(false);
        let cfg = ServerConfig {
            edge_user: Some(edge_user.to_string()),
            edge_uid,
            ..ServerConfig::default()
        };
        // Its own sockets: a dump lists whole sets, and the engine never waits for one.
        let listing = Arc::new(RealBackend::new(state_dir.to_path_buf()));
        let srv = Server::new(listing, shared.clone(), etx.clone(), fast.clone(), cfg);
        let serving = tokio::spawn(srv.serve(listener, stop_rx.clone()));
        tokio::spawn(server::watchdog(
            fast.clone(),
            shared.clone(),
            b.clone(),
            stop_rx.clone(),
        ));
        #[expect(clippy::let_underscore_must_use, reason = "best-effort systemd notification")]
        let _ = sd_notify::notify(&[sd_notify::NotifyState::Ready]);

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
    drop(udapi_watcher);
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
    fn dns_bypass_warns_when_the_egress_guard_blocks_the_gateways_resolver() {
        let raw = "*raw\n:OUTPUT ACCEPT [0:0]\n:PICKET-EGRESS - [0:0]\n-A OUTPUT -j PICKET-EGRESS\n\
                   -A PICKET-EGRESS -j PICKET-EGRESS-BASE\n-A PICKET-EGRESS -j DROP\nCOMMIT\n";
        // Monitor mode logs and accepts instead of dropping: the gateway's resolver isn't blocked.
        let monitor = "*raw\n:PICKET-EGRESS - [0:0]\n-A OUTPUT -j PICKET-EGRESS\n\
                       -A PICKET-EGRESS -j LOG --log-prefix \"PICKET-EGRESS-MON: \"\n-A PICKET-EGRESS -j ACCEPT\nCOMMIT\n";
        let nat = "*nat\n:POSTROUTING ACCEPT [0:0]\n-A POSTROUTING -j PICKET-EGRESS-NAT\n\
                   -A POSTROUTING -j UBIOS_POSTROUTING_USER_HOOK\nCOMMIT\n";
        let none = "*raw\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n";

        let both = guard_warning(raw, nat).expect("both layers");
        assert!(both.contains("Layer 1") && both.contains("Layer 2"), "{both}");
        assert!(both.contains("unprovision-unifi"), "{both}");
        // Disabled once lifted, not only stopped: a reboot would put the guard back.
        assert!(
            both.contains("only if that succeeds systemctl disable --now picket-unifi-guard.service"),
            "{both}"
        );
        let l1 = guard_warning(raw, "*nat\nCOMMIT\n").expect("layer 1");
        assert!(l1.contains("Layer 1") && !l1.contains("Layer 2"), "{l1}");
        let l2 = guard_warning(none, nat).expect("layer 2");
        assert!(!l2.contains("Layer 1") && l2.contains("Layer 2"), "{l2}");

        assert_eq!(guard_warning(monitor, "*nat\nCOMMIT\n"), None);
        let monitor_l2 = guard_warning(monitor, nat).expect("layer 2 whatever layer 1's mode");
        assert!(!monitor_l2.contains("Layer 1"), "{monitor_l2}");

        // No guard; a chain only declared, or a lookalike target, isn't its hook.
        assert_eq!(guard_warning(none, "*nat\nCOMMIT\n"), None);
        assert_eq!(
            guard_warning(
                "*raw\n:PICKET-EGRESS - [0:0]\n-A OUTPUT -j PICKET-EGRESS-LOG\nCOMMIT\n",
                "*nat\n-A PREROUTING -j PICKET-EGRESS-NAT\nCOMMIT\n"
            ),
            None
        );
    }

    #[test]
    fn version_flag_uses_release_version() {
        let Err(err) = Cli::try_parse_from(["picket-edge-helper", "--version"]) else {
            panic!("expected --version to exit with DisplayVersion");
        };
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
        assert_eq!(
            err.to_string(),
            format!("picket-edge-helper {}\n", picket_helper_api::release_version())
        );
    }

    #[test]
    fn dns_bypass_control_verdict_errors_when_bypass_or_nat_work_is_pending() {
        use picket_helper_api::helper::{ApplyResponse, Conditions, kind};
        let resp = |dns_bypass: bool, pending: &[&str]| ApplyResponse {
            ok: true,
            rules_ok: true,
            pending: pending.iter().map(|s| (*s).to_string()).collect(),
            conditions: Conditions {
                dns_bypass,
                ..Default::default()
            },
        };
        for tag in [
            "bypass4:lock_timeout",
            "bypass_filter6:unconfirmed",
            "nat4:exec_timeout",
            "nat6:lock_timeout",
            "save6:exec_timeout",
            "restore6:lock_timeout",
            "persist",
        ] {
            let (_, bypass_state, err) = control_verdict(kind::DNS_BYPASS_ON, &resp(true, &[tag]));
            assert_eq!(bypass_state, "on pending", "{tag}");
            assert!(err.is_some(), "expected error for {tag}");
            let (_, bypass_state, err) = control_verdict(kind::DNS_BYPASS_OFF, &resp(false, &[tag]));
            assert_eq!(bypass_state, "off pending", "{tag}");
            assert!(err.is_some(), "expected error for {tag}");
        }
        // Clean completion or unrelated pending work (e.g. address read) confirms dns-bypass.
        let (_, bypass_state, err) = control_verdict(kind::DNS_BYPASS_ON, &resp(true, &[]));
        assert_eq!(bypass_state, "on");
        assert!(err.is_none());
        let (_, bypass_state, err) =
            control_verdict(kind::DNS_BYPASS_OFF, &resp(false, &["addresses:exec_timeout"]));
        assert_eq!(bypass_state, "off");
        assert!(err.is_none());
    }
}
