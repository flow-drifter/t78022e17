//! The CLI (edge.md §15). Every subcommand takes `--config`, `--data-dir` and `--runtime-dir`
//! as `run` does, so it reaches the edge they name.

use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};

use crate::admin::{self, CallError};
use crate::core_client::CoreClient;
use crate::local_config::{self, CoreUrl, SsdSetting};
use crate::paths::{self, DataLayout};
use crate::service::{self, Options, Tuning};
use crate::tls::{self, CoreVerifier, Pin};
use crate::{diag, identity};

#[derive(Parser, Debug)]
#[command(
    name = "picket-edge",
    version = picket_api::release_version(),
    about = "Picket's DNS filtering edge"
)]
pub struct Cli {
    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Args, Debug, Clone)]
pub struct Common {
    /// edge.json (default: /data/picket/etc/edge.json).
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,
    /// Overrides edge.json's data_dir.
    #[arg(long, global = true)]
    pub data_dir: Option<PathBuf>,
    /// Holds the admin socket edge.sock.
    #[arg(long, global = true, default_value = paths::DEFAULT_RUNTIME_DIR)]
    pub runtime_dir: PathBuf,
}

impl Common {
    fn options(&self) -> Options {
        Options {
            config: self.config.clone(),
            data_dir: self.data_dir.clone(),
            runtime_dir: self.runtime_dir.clone(),
        }
    }
    fn socket(&self) -> PathBuf {
        self.runtime_dir.join(paths::ADMIN_SOCKET)
    }
}

#[derive(Subcommand, Debug)]
pub enum Cmd {
    /// Service entry point; also a development edge.
    Run {
        #[command(flatten)]
        common: Common,
    },
    /// Pin core's key; prints this edge's key. Without --core-key or --yes it shows the key core
    /// presents and asks y/N: compare it first with `picket-core identity` on core's host. It doesn't
    /// ask when that key is the pinned one: only core's address changes then.
    Setup {
        #[command(flatten)]
        common: Common,
        /// Core's edge API, an IP literal URL such as https://192.168.1.20:7443.
        #[arg(long)]
        core: Option<String>,
        /// Pin this key without connecting or asking (SHA256:…, from `picket-core identity` on
        /// core's host): unattended provisioning that still checks who answers.
        #[arg(long)]
        core_key: Option<String>,
        /// Reissue this edge's certificate with this name (same key).
        #[arg(long)]
        name: Option<String>,
        /// Trust whatever key answers at --core without asking: pins whoever holds that address
        /// now, so only for a network path already trusted. Prefer --core-key.
        #[arg(long)]
        yes: bool,
        /// Where the edge keeps its bulky data: a folder on the SSD, `none` for no SSD, or `auto`
        /// for the SSD that `picket-edge-update install` finds on UniFi. On its own it changes
        /// only this. Run `/data/picket/bin/current/picket-edge-update install` afterwards (before the
        /// first install: `./picket-edge-update install` in the unpacked release).
        #[arg(long, value_name = "PATH|none|auto")]
        ssd_dir: Option<String>,
    },
    /// Print this edge's key fingerprint (paste it into the core UI).
    Key {
        #[command(flatten)]
        common: Common,
    },
    /// Versions, core session, listeners, bundles, memory, spool, firewall.
    Status {
        #[command(flatten)]
        common: Common,
        /// Print the raw JSON.
        #[arg(long)]
        json: bool,
    },
    /// Full ladder trace with bundle versions and the deciding rule; works offline.
    Explain {
        #[command(flatten)]
        common: Common,
        name: String,
        #[arg(long = "type")]
        qtype: Option<String>,
        /// The client address to explain the name for (IPv6 link-local may carry `%IFACE`).
        #[arg(long, value_name = "IP[%IFACE]", value_parser = parse_explain_client)]
        client: Option<String>,
        /// Ingress interface name or index for the client query (needed for link-local IPv6).
        #[arg(long, value_name = "IFACE")]
        interface: Option<String>,
        /// Named profile DNS name (as in a DoH path or DoT name).
        #[arg(long)]
        profile: Option<String>,
    },
    /// Install the release core offers.
    Update {
        #[command(flatten)]
        common: Common,
        /// Only show what core offers.
        #[arg(long)]
        check: bool,
    },
    /// No flag: the DNS cache and every lookup RAM tier.
    FlushCache {
        #[command(flatten)]
        common: Common,
        #[arg(long)]
        dns: bool,
        /// Every RAM tier, or one provider's.
        #[arg(long, num_args = 0..=1, default_missing_value = "*", value_name = "PROVIDER")]
        lookups: Option<String>,
    },
    /// List or revoke temporary allows.
    Allows {
        #[command(flatten)]
        common: Common,
        #[command(subcommand)]
        action: Option<AllowsCmd>,
    },
    /// Records how the service's run ended, from systemd's environment: the unit's
    /// `ExecStopPost`. The next start reads it (#56).
    #[command(hide = true)]
    NoteExit {
        #[command(flatten)]
        common: Common,
    },
    /// The key core seals this edge's secrets to.
    SecretsKey {
        #[command(flatten)]
        common: Common,
        #[command(subcommand)]
        action: SecretsKeyCmd,
    },
    /// Preview or remove Picket-managed UniFi resources before uninstalling this edge.
    CleanupUnifi {
        #[command(flatten)]
        common: Common,
        /// Actually delete the listed UniFi resources (default is read-only preview).
        #[arg(long)]
        yes: bool,
        /// Also delete untracked PicketEdge: firewall policies and NAT rules (and unknown
        /// Picket:Default:/Allow: objects when combined with --include-profile-objects).
        #[arg(long)]
        include_untracked: bool,
        /// Also delete Picket:Default:* and Picket:Allow:* client groups and device tags matching
        /// known profiles from this edge's stored config (opt-in; wipes client/device memberships).
        #[arg(long)]
        include_profile_objects: bool,
        /// Override controller URL (defaults to stored edge config or unifi-state.json).
        #[arg(long)]
        controller_url: Option<String>,
        /// Read the UniFi API key from this file instead of the stored secrets envelope.
        #[arg(long)]
        api_key_file: Option<PathBuf>,
        /// Trust any TLS certificate on a loopback controller (or plain HTTP to loopback).
        #[arg(long)]
        insecure_tls: bool,
        /// Override controller TLS leaf certificate SHA-256 pin (64 lowercase hex digits).
        #[arg(long)]
        pin_sha256: Option<String>,
    },
    /// Preview or remove picket-unifi-guard from the access points this edge installed it on.
    RemoveApGuards {
        #[command(flatten)]
        common: Common,
        /// Actually remove it (default is a preview that contacts only the UniFi controller).
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum SecretsKeyCmd {
    /// Make a new key (also the way out of an unreadable one); core seals the edge's secrets to
    /// it once the edge reports it. The key before is kept until the next rotation.
    Rotate,
}

#[derive(Subcommand, Debug)]
pub enum AllowsCmd {
    List,
    Revoke { id: String },
}

fn parse_explain_client(raw: &str) -> std::result::Result<String, String> {
    crate::dns::explain::parse_client(raw).map(|_| raw.to_owned())
}

/// How long a stop waits for blocking work that is still running.
const RUNTIME_SHUTDOWN: std::time::Duration = std::time::Duration::from_secs(2);

/// The binary's entry point.
pub fn main() -> ExitCode {
    main_with_modules(crate::modules::builtin_lookups())
}

/// Run the complete CLI with the application's synchronous lookup catalogue.
pub fn main_with_modules(modules: picket_lookup::Registry) -> ExitCode {
    main_with(Tuning {
        lookup_registry: Some(Arc::new(modules)),
        diag_on_ssd: true,
        ..Default::default()
    })
}

/// Run the complete CLI, `run` with `tuning`.
pub fn main_with(tuning: Tuning) -> ExitCode {
    diag::init_tracing();
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Run { common } => {
            let workers = std::thread::available_parallelism()
                .map(std::num::NonZeroUsize::get)
                .unwrap_or(1)
                .min(4);
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(workers)
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("picket-edge: can't start the runtime: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let code = rt.block_on(service::run(common.options(), tuning));
            // Everything to be kept is saved. Dropping the runtime would wait for a read on a drive
            // that hangs, and nobody gets DNS until systemd kills the edge.
            rt.shutdown_timeout(RUNTIME_SHUTDOWN);
            u8::try_from(code).map_or(ExitCode::FAILURE, ExitCode::from)
        }
        // Never fails the unit's stop: a note it can't write is said on stderr (the journal).
        Cmd::NoteExit { common } => {
            if let Err(e) = note_exit(&common) {
                eprintln!("picket-edge note-exit: {}", diag::cap_chain(&e));
            }
            ExitCode::SUCCESS
        }
        other => {
            let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("picket-edge: can't start the runtime: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match rt.block_on(dispatch(other)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!(
                        "picket-edge: {}",
                        diag::cap_to(format_args!("{e:#}"), diag::MAX_JOURNAL)
                    );
                    ExitCode::FAILURE
                }
            }
        }
    }
}

/// `note-exit`: `exit.json` in the data directory (`--data-dir`, else edge.json's).
fn note_exit(common: &Common) -> Result<()> {
    let data_dir = match &common.data_dir {
        Some(d) => d.clone(),
        None => service::resolve(&common.options())?.2,
    };
    crate::oom::note_exit(&DataLayout::new(&data_dir), &crate::oom::ExitNote::from_env())
        .map(|_| ())
        .with_context(|| format!("writing {}", DataLayout::new(&data_dir).exit_note().display()))
}

async fn dispatch(cmd: Cmd) -> Result<()> {
    match cmd {
        Cmd::Run { .. } | Cmd::NoteExit { .. } => unreachable_run(),
        Cmd::Setup {
            common,
            core,
            core_key,
            name,
            yes,
            ssd_dir,
        } => {
            // Not `stdin().lock()`: that guard would be held across setup's awaits. `Stdin` locks
            // only for each read.
            let mut input = std::io::BufReader::new(std::io::stdin());
            setup(&common, core, core_key, name, yes, ssd_dir, &mut input).await
        }
        Cmd::Key { common } => key(&common),
        Cmd::Status { common, json } => status(&common, json).await,
        Cmd::Explain {
            common,
            name,
            qtype,
            client,
            interface,
            profile,
        } => {
            let v = remote(
                &common,
                "explain",
                json!({
                    "name": name,
                    "type": qtype,
                    "client": client,
                    "interface": interface,
                    "profile": profile,
                }),
                "explain",
            )
            .await?;
            print_json(&v);
            Ok(())
        }
        Cmd::Update { common, check } => {
            // Shows the offered version, then asks before installing it (edge.md §14 When).
            let v = remote(&common, "update", json!({"check": true}), "update").await?;
            print_json(&v);
            if check || !v["installable"].as_bool().unwrap_or(false) {
                return Ok(());
            }
            let offered = v["offered"].as_str().unwrap_or("?").to_owned();
            // The stdin guard is a temporary: it drops before the await below.
            if !confirm(
                &format!("Install picket-edge {offered}? [y/N] "),
                &mut std::io::stdin().lock(),
            )? {
                return Ok(());
            }
            let v = remote(&common, "update", json!({"check": false}), "update").await?;
            print_json(&v);
            Ok(())
        }
        Cmd::FlushCache { common, dns, lookups } => {
            let v = remote(
                &common,
                "flush",
                json!({"dns": dns, "lookups": lookups}),
                "flush-cache",
            )
            .await?;
            let what: Vec<String> = [
                v["dns"]
                    .as_bool()
                    .unwrap_or(false)
                    .then(|| "DNS cache".to_owned()),
                v["lookups"].as_str().map(|p| {
                    if p == "*" {
                        "every lookup RAM tier".to_owned()
                    } else {
                        format!("lookup RAM tier of {p}")
                    }
                }),
            ]
            .into_iter()
            .flatten()
            .collect();
            println!("flushed: {}", what.join(", "));
            Ok(())
        }
        Cmd::Allows { common, action } => match action.unwrap_or(AllowsCmd::List) {
            AllowsCmd::List => {
                let v = remote(&common, "allows.list", json!({}), "allows").await?;
                let list = v.as_array().cloned().unwrap_or_default();
                if list.is_empty() {
                    println!("no active temporary allows");
                }
                for a in list {
                    println!(
                        "{}  {}  {}  {}  until {}",
                        a["allow_id"].as_str().unwrap_or("?"),
                        a["kind"].as_str().unwrap_or("?"),
                        a["device_name"].as_str().or(a["device"].as_str()).unwrap_or("?"),
                        a["target"].as_str().unwrap_or("?"),
                        a["expires_at"].as_str().unwrap_or("?"),
                    );
                }
                Ok(())
            }
            AllowsCmd::Revoke { id } => {
                remote(&common, "allows.revoke", json!({"id": id}), "allows revoke").await?;
                println!("revoked {id}");
                Ok(())
            }
        },
        Cmd::SecretsKey {
            common,
            action: SecretsKeyCmd::Rotate,
        } => {
            let v = remote(&common, "secrets-key.rotate", json!({}), "secrets-key rotate").await?;
            println!(
                "new secrets key {}; core seals this edge's secrets to it once it hears of it",
                v["key"].as_str().map_or("?", picket_api::ids::short_id)
            );
            Ok(())
        }
        Cmd::CleanupUnifi {
            common,
            yes,
            include_untracked,
            include_profile_objects,
            controller_url,
            api_key_file,
            insecure_tls,
            pin_sha256,
        } => {
            cleanup_unifi(
                &common,
                crate::controller::cleanup::CleanupOptions {
                    yes,
                    include_untracked,
                    include_profile_objects,
                },
                crate::controller::cleanup::ClientOverrides {
                    controller_url,
                    api_key_file,
                    insecure_tls,
                    pin_sha256,
                },
            )
            .await
        }
        Cmd::RemoveApGuards { common, yes } => remove_ap_guards(&common, yes).await,
    }
}

fn print_profile_dry_run(
    kind: &str,
    known: &[(String, String)],
    untracked: &[(String, String)],
    opts: crate::controller::cleanup::CleanupOptions,
) {
    let known_tag = if opts.include_profile_objects {
        format!("delete profile {kind}")
    } else {
        format!("keep profile {kind} (pass --include-profile-objects to delete)")
    };
    for (id, name) in known {
        println!("  [dry-run] {known_tag}: _id={id} name={name:?}");
    }
    let untracked_tag = if opts.include_profile_objects && opts.include_untracked {
        format!("delete untracked profile {kind}")
    } else {
        format!("untracked profile {kind} (pass --include-profile-objects --include-untracked to delete)")
    };
    for (id, name) in untracked {
        println!("  [dry-run] {untracked_tag}: _id={id} name={name:?}");
    }
}

fn print_cleanup_dry_run(
    report: &crate::controller::cleanup::CleanupReport,
    opts: crate::controller::cleanup::CleanupOptions,
) {
    for r in &report.tracked_firewall_to_delete {
        println!(
            "  [dry-run] delete tracked firewall_policy: id={} name={:?}",
            r.unifi_id,
            r.name.as_deref().unwrap_or(&r.logical_key)
        );
    }
    for r in &report.tracked_firewall_already_gone {
        println!(
            "  [dry-run] prune already-absent tracked firewall_policy: id={}",
            r.unifi_id
        );
    }
    for r in &report.tracked_firewall_skipped_modified {
        println!(
            "  [skip] tracked firewall_policy id={} lost its Picket marker (modified externally; will not delete)",
            r.unifi_id
        );
    }
    for r in &report.tracked_firewall_released {
        println!(
            "  [skip] released firewall_policy id={} (handed over to administrator; will not delete)",
            r.unifi_id
        );
    }
    for r in &report.tracked_nat_to_delete {
        println!(
            "  [dry-run] delete tracked nat_rule: _id={} name={:?}",
            r.unifi_id,
            r.name.as_deref().unwrap_or(&r.logical_key)
        );
    }
    for r in &report.tracked_nat_already_gone {
        println!(
            "  [dry-run] prune already-absent tracked nat_rule: _id={}",
            r.unifi_id
        );
    }
    for r in &report.tracked_nat_skipped_modified {
        println!(
            "  [skip] tracked nat_rule _id={} isn't the redirect Picket recorded (its prefix or a redirect setting differs, or the record is incomplete; will not delete)",
            r.unifi_id
        );
    }
    for r in &report.tracked_nat_released {
        println!(
            "  [skip] released nat_rule _id={} (handed over to administrator; will not delete)",
            r.unifi_id
        );
    }
    let untracked_tag = if opts.include_untracked {
        "delete untracked"
    } else {
        "untracked (pass --include-untracked to delete)"
    };
    for u in &report.untracked_firewall {
        println!(
            "  [dry-run] {untracked_tag} {}: id={} name={:?}",
            u.kind, u.unifi_id, u.name
        );
    }
    for u in &report.untracked_nat {
        println!(
            "  [dry-run] {untracked_tag} {}: _id={} name={:?}",
            u.kind, u.unifi_id, u.name
        );
    }
    print_profile_dry_run(
        "client_group",
        &report.known_profile_groups,
        &report.untracked_profile_groups,
        opts,
    );
    print_profile_dry_run(
        "device_tag",
        &report.known_profile_tags,
        &report.untracked_profile_tags,
        opts,
    );

    let has_any = !report.tracked_firewall_to_delete.is_empty()
        || !report.tracked_firewall_already_gone.is_empty()
        || !report.tracked_firewall_skipped_modified.is_empty()
        || !report.tracked_firewall_released.is_empty()
        || !report.untracked_firewall.is_empty()
        || !report.tracked_nat_to_delete.is_empty()
        || !report.tracked_nat_already_gone.is_empty()
        || !report.tracked_nat_skipped_modified.is_empty()
        || !report.tracked_nat_released.is_empty()
        || !report.untracked_nat.is_empty()
        || !report.known_profile_groups.is_empty()
        || !report.untracked_profile_groups.is_empty()
        || !report.known_profile_tags.is_empty()
        || !report.untracked_profile_tags.is_empty();
    if has_any {
        println!("Dry-run only (nothing deleted). Re-run with `--yes` to apply.");
    } else {
        println!("No Picket-managed UniFi resources found.");
    }
}

fn print_cleanup_applied(
    report: &crate::controller::cleanup::CleanupReport,
    opts: crate::controller::cleanup::CleanupOptions,
) {
    for r in &report.tracked_firewall_skipped_modified {
        eprintln!(
            "WARNING: skipped tracked firewall_policy id={} (marker missing; modified externally)",
            r.unifi_id
        );
    }
    for r in &report.tracked_firewall_released {
        println!(
            "Skipped released firewall_policy id={} (handed over to administrator).",
            r.unifi_id
        );
    }
    for r in &report.tracked_nat_skipped_modified {
        eprintln!(
            "WARNING: skipped tracked nat_rule _id={} (not the redirect Picket recorded: its prefix or a redirect setting differs, or the record is incomplete)",
            r.unifi_id
        );
    }
    for r in &report.tracked_nat_released {
        println!(
            "Skipped released nat_rule _id={} (handed over to administrator).",
            r.unifi_id
        );
    }
    if !opts.include_untracked && !report.untracked_firewall.is_empty() {
        eprintln!(
            "WARNING: {} untracked PicketEdge firewall policy(ies) remain (pass --include-untracked --yes to delete):",
            report.untracked_firewall.len()
        );
        for u in &report.untracked_firewall {
            eprintln!("  {}: id={} name={:?}", u.kind, u.unifi_id, u.name);
        }
    }
    if !opts.include_untracked && !report.untracked_nat.is_empty() {
        eprintln!(
            "WARNING: {} untracked PicketEdge NAT rule(s) remain (pass --include-untracked --yes to delete):",
            report.untracked_nat.len()
        );
        for u in &report.untracked_nat {
            eprintln!("  {}: _id={} name={:?}", u.kind, u.unifi_id, u.name);
        }
    }
    println!(
        "Cleaned up {} tracked firewall policy(ies), {} untracked firewall policy(ies), {} tracked NAT rule(s), {} untracked NAT rule(s), {} profile group(s) (+{} untracked), {} device tag(s) (+{} untracked).",
        report.deleted_tracked_firewall,
        report.deleted_untracked_firewall,
        report.deleted_tracked_nat,
        report.deleted_untracked_nat,
        report.deleted_profile_groups,
        report.deleted_untracked_profile_groups,
        report.deleted_profile_tags,
        report.deleted_untracked_profile_tags,
    );
}

/// Not advice for everyone: an edge that goes on, or is linked to another Core by now, stays registered.
const DISMISS_IN_CORE: &str = "If you are removing this edge from Core: check in UniFi that they are gone, \
     delete the edge in Core, then dismiss any that Core's Networks page still lists.";

async fn cleanup_unifi(
    common: &Common,
    opts: crate::controller::cleanup::CleanupOptions,
    overrides: crate::controller::cleanup::ClientOverrides,
) -> Result<()> {
    if opts.yes {
        refuse_while_running(common, "cleanup-unifi --yes").await?;
    }
    let (_, local, layout) = layout_for(common)?;
    if overrides.controller_url.is_none() && crate::controller::cleanup::nothing_to_clean(&layout)? {
        println!("This edge has no UniFi controller and tracks nothing in UniFi.");
        return Ok(());
    }
    let client = crate::controller::cleanup::build_cleanup_client(&layout, &overrides)?;
    let state_path = layout.unifi_state_json();
    let known_profiles = crate::controller::cleanup::load_stored_known_profiles(&layout);
    let report = crate::controller::cleanup::run_cleanup(&client, &state_path, &known_profiles, opts).await?;

    println!("UniFi site: {}", report.site);
    if report.firewall_endpoint_unavailable {
        eprintln!(
            "WARNING: UniFi controller firewall policy endpoint returned 404; preserving tracked firewall policy entries in {}",
            state_path.display()
        );
    }
    if report.nat_endpoint_unavailable {
        eprintln!(
            "WARNING: UniFi controller NAT endpoint returned 404; preserving tracked NAT entries in {}",
            state_path.display()
        );
    }
    if opts.yes {
        print_cleanup_applied(&report, opts);
        let core = || {
            let url = local.core_url.clone().context("this edge has no core_url")?;
            let key = local.core_key.clone().context("this edge has no core_key")?;
            CoreClient::new(url, &identity::load_existing(&layout)?, &key)
        };
        // Core only keeps rules listed that are gone: no reason to stop an uninstall.
        let told = crate::controller::cleanup::tell_core(&client, &layout, &overrides, &report, core).await;
        match told {
            Ok(None)
                if report.tracked_nat_to_delete.is_empty() && report.tracked_nat_already_gone.is_empty() => {}
            Ok(None) => {
                println!("This edge has no record of having reported these rules to Core. {DISMISS_IN_CORE}")
            }
            Ok(Some(0)) => println!("Told Core that this edge's NAT rules are gone."),
            Ok(Some(n)) => println!(
                "Core still lists {n} NAT rule(s) of this edge that weren't proven gone. {DISMISS_IN_CORE}"
            ),
            Err(e) => eprintln!(
                "WARNING: couldn't tell Core which NAT rules are gone: {}. {DISMISS_IN_CORE}",
                diag::cap_chain(&e)
            ),
        }
    } else {
        print_cleanup_dry_run(&report, opts);
    }
    if let Some(why) = crate::controller::cleanup::unfinished(&report, opts, &state_path)? {
        bail!("{why}");
    }
    Ok(())
}

/// The running edge would put back what these commands remove.
async fn refuse_while_running(common: &Common, what: &str) -> Result<()> {
    if admin::call(&common.socket(), "status", json!({})).await.is_ok() {
        bail!(
            "picket-edge is still running (admin socket {} answered); \
             stop picket-edge.service before running `{what}`",
            common.socket().display()
        );
    }
    Ok(())
}

async fn remove_ap_guards(common: &Common, yes: bool) -> Result<()> {
    if yes {
        refuse_while_running(common, "remove-ap-guards --yes").await?;
    }
    let (_, local, layout) = layout_for(common)?;
    let aps = crate::ap_guard::remove::run(&layout, &local.ap_guard, yes).await?;
    if aps.is_empty() {
        println!("This edge has picket-unifi-guard on no access point.");
    }
    let mut failed = 0;
    for ap in &aps {
        let name = ap.name.as_deref().unwrap_or("access point");
        match &ap.result {
            Ok(()) if yes => println!("  removed picket-unifi-guard from {name} ({})", ap.mac),
            Ok(()) => println!("  [dry-run] remove picket-unifi-guard from {name} ({})", ap.mac),
            Err(why) => {
                failed += 1;
                println!(
                    "  can't remove picket-unifi-guard from {name} ({}): {why}",
                    ap.mac
                );
            }
        }
    }
    if aps.len() > failed {
        println!(
            "  Bluetooth, which the guard turned off, stays off on an access point until it is restarted."
        );
    }
    if failed > 0 {
        bail!("{failed} access point(s) can't be cleaned");
    }
    Ok(())
}

fn unreachable_run() -> Result<()> {
    bail!("run is handled before dispatch")
}

/// Calls the running edge; a command it doesn't know is reported as not available yet.
async fn remote(common: &Common, cmd: &str, args: Value, what: &str) -> Result<Value> {
    match admin::call(&common.socket(), cmd, args).await {
        Ok(v) => Ok(v),
        Err(CallError::Remote(e)) if e.code == "unknown_command" => Err(anyhow!(
            "{what} isn't available yet: the running edge doesn't implement it"
        )),
        Err(e) => Err(anyhow!("{e}")),
    }
}

fn print_json(v: &Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

fn layout_for(common: &Common) -> Result<(PathBuf, local_config::LocalConfig, DataLayout)> {
    let (config, local, data_dir) = service::resolve(&common.options())?;
    Ok((config, local, DataLayout::new(data_dir)))
}

/// `key`: prints this edge's fingerprint, creating the identity at first use.
fn key(common: &Common) -> Result<()> {
    let (_, _, layout) = layout_for(common)?;
    service::ensure_data_dir(&layout.root)?;
    let id = identity::load_or_create(&layout)?;
    println!("{}", id.fingerprint);
    Ok(())
}

/// `setup` (api.md §1 First-time setup). Seeing a fingerprint proves only which key answered at
/// `--core`'s address, so the prompt says what to compare it with; `--core-key` pins one obtained
/// elsewhere without connecting, and `--yes` trusts whoever answers (README "Enrolling an edge").
/// `--ssd-dir` without core's address or key or a name changes only `ssd_dir`.
pub async fn setup(
    common: &Common,
    core: Option<String>,
    core_key: Option<String>,
    name: Option<String>,
    yes: bool,
    ssd_dir: Option<String>,
    input: &mut dyn BufRead,
) -> Result<()> {
    let (config_path, local, layout) = layout_for(common)?;
    let ssd = ssd_dir.map(|v| SsdSetting::from_flag(&v, &local)).transpose()?;
    if ssd.is_some() && core.is_none() && core_key.is_none() && name.is_none() {
        local_config::write_setup(&config_path, None, ssd.as_ref())?;
        println!("Set ssd_dir in {}", config_path.display());
        println!("{SSD_DIR_NEXT}");
        return Ok(());
    }
    service::ensure_data_dir(&layout.root)?;
    let id = match &name {
        Some(n) => identity::reissue(&layout, n)?,
        None => identity::load_or_create(&layout)?,
    };
    let url = match core.as_deref() {
        Some(u) => CoreUrl::parse(u)?,
        None => local.core_url.clone().ok_or_else(|| {
            anyhow!(
                "--core https://<core IP>:7443 is needed (no core_url in {})",
                config_path.display()
            )
        })?,
    };
    let mut same_core = false;
    let pin = match core_key {
        Some(k) => {
            if picket_api::ids::parse_fingerprint(k.trim()).is_none() {
                bail!("--core-key {k:?} isn't a SHA256:… fingerprint");
            }
            k.trim().to_owned()
        }
        None => {
            let fp = tofu_fingerprint(&url, &id).await?;
            println!("Core at {} presents key {fp}", url.text);
            // Only the Core that has the key can present it.
            same_core = local.core_key.as_deref() == Some(fp.as_str());
            if same_core {
                println!("This key is already pinned: it is the same Core.");
            } else if local.core_key.is_some() {
                println!(
                    "WARNING: edge.json pins another key ({}).",
                    local.core_key.as_deref().unwrap_or("")
                );
            }
            if yes && !same_core {
                println!("Trusted without comparing it (--yes).");
            } else if !same_core {
                println!(
                    "Compare it with `picket-core identity` on core's host (with the Debian package: \
                     `sudo -u picket-core picket-core identity`), or with \"Core fingerprint\" in core's \
                     UI over verified HTTPS, under Administration → Instance identity: anyone answering at \
                     this address could show a key here."
                );
                if !confirm("Trust this key? [y/N] ", input)? {
                    bail!("not trusted; edge.json unchanged");
                }
            }
            fp
        }
    };
    local_config::write_setup(&config_path, Some((&url, &pin)), ssd.as_ref())?;
    println!("Pinned core key {pin} in {}", config_path.display());
    println!("This edge's key: {}", id.fingerprint);
    if same_core {
        println!("If this edge is still registered in Core, there is nothing to approve.");
    } else {
        println!(
            "Register it in the core UI (UniFi Devices → New gateway), or approve it under Pending keys there once \
             the fingerprint listed there matches this one (its claimed name proves nothing)."
        );
    }
    if admin::edge_answers(&common.socket()) {
        // edge.json is read at start.
        println!("picket-edge is running: restart it to use the new settings.");
    }
    if ssd.is_some() {
        println!("{SSD_DIR_NEXT}");
    }
    Ok(())
}

/// How a changed `ssd_dir` takes effect. `install` restarts the edge only if its unit changed.
const SSD_DIR_NEXT: &str = "Run `/data/picket/bin/current/picket-edge-update install` as root to prepare the \
     SSD directory and update the units (before the first install: `./picket-edge-update install` in the \
     unpacked release). If it doesn't say it restarted picket-edge.service, run \
     `systemctl restart picket-edge.service`.";

fn confirm(prompt: &str, input: &mut dyn BufRead) -> Result<bool> {
    print!("{prompt}");
    std::io::stdout().flush().ok();
    let mut line = String::new();
    input.read_line(&mut line)?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes" | "YES" | "Yes"))
}

/// Connects to core unpinned and returns the fingerprint of the key that signed the handshake:
/// recorded only once that signature verified, so a key is never taken on sight (api.md §1).
pub async fn tofu_fingerprint(url: &CoreUrl, id: &identity::Identity) -> Result<String> {
    let verifier = CoreVerifier::new(Pin::Tofu);
    let cfg = tls::client_config(id, Arc::clone(&verifier))?;
    let conn = tls::connect(url.addr, cfg, Duration::from_secs(10)).await;
    // Core may refuse our (not yet approved) client key after we verified it: the verified
    // fingerprint still stands.
    match (verifier.verified_fingerprint(), conn) {
        (Some(fp), _) => Ok(fp),
        (None, Err(e)) => Err(e).context("connecting to core"),
        (None, Ok(_)) => Err(anyhow!("core's handshake didn't prove its key")),
    }
}

/// `status`: a readable summary, or `--json`.
async fn status(common: &Common, raw: bool) -> Result<()> {
    let v = remote(common, "status", json!({}), "status").await?;
    if raw {
        print_json(&v);
        return Ok(());
    }
    let s = |p: &str| v.pointer(p).and_then(Value::as_str).unwrap_or("-").to_owned();
    let n = |p: &str| v.pointer(p).and_then(Value::as_u64);
    println!(
        "picket-edge {}  boot {}  up {}s",
        s("/edge_version"),
        s("/boot"),
        n("/up_ms").unwrap_or(0) / 1000
    );
    println!("name {}  key {}", s("/name"), s("/fingerprint"));
    println!("firmware {}", s("/firmware"));
    println!(
        "config file {}  data_dir {}  runtime_dir {}  ssd_dir {}",
        s("/paths/config"),
        s("/paths/data_dir"),
        s("/paths/runtime_dir"),
        s("/paths/ssd_dir")
    );
    println!("config {}  ready_version {}", s("/config"), s("/ready_version"));
    println!(
        "core {} ({}){}",
        s("/core/state"),
        s("/core/core_url"),
        v.pointer("/core/last_error")
            .and_then(Value::as_str)
            .map(|e| format!("  last error: {e}"))
            .unwrap_or_default()
    );
    let listeners = v
        .pointer("/listeners")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    println!("listeners {}", listeners.len());
    for l in &listeners {
        let f = |k: &str| l.get(k).and_then(Value::as_str).unwrap_or("-").to_owned();
        println!(
            "  {} {} {} {}{}",
            f("id"),
            f("proto"),
            f("bind"),
            f("state"),
            l.get("error")
                .and_then(Value::as_str)
                .map(|e| format!(": {e}"))
                .unwrap_or_default()
        );
    }
    let bundles = v
        .pointer("/bundles")
        .and_then(Value::as_object)
        .map_or(0, |m| m.len());
    println!("bundles {bundles}");
    println!(
        "memory rss {}  accounted {} of {} ({} lingering)  available {}  unit {}",
        fmt_bytes(n("/memory/rss")),
        fmt_bytes(n("/memory/accounted")),
        fmt_bytes(n("/memory/budget")),
        fmt_bytes(n("/memory/lingering")),
        fmt_bytes(n("/memory/mem_available")),
        fmt_bytes(n("/memory/cgroup"))
    );
    let num = |p: &str| {
        v.pointer(p)
            .filter(|x| !x.is_null())
            .map_or("-".to_owned(), Value::to_string)
    };
    println!(
        "memory pressure some {}% (10 s) {}% (60 s)  full {}% (10 s)  events high {} max {} oom_kill {}",
        num("/memory/pressure/some_avg10"),
        num("/memory/pressure/some_avg60"),
        num("/memory/pressure/full_avg10"),
        num("/memory/events/high"),
        num("/memory/events/max"),
        num("/memory/events/oom_kill"),
    );
    if let Some(at) = v.pointer("/oom_kill/at").and_then(Value::as_str) {
        println!(
            "killed for want of memory: found {at} ({}{}){}",
            v.pointer("/oom_kill/source")
                .and_then(Value::as_str)
                .unwrap_or("-"),
            v.pointer("/oom_kill/during")
                .and_then(Value::as_str)
                .map(|c| format!(", activating config {}", picket_api::ids::short_id(c)))
                .unwrap_or_default(),
            if v.pointer("/oom_kill/delivered") == Some(&Value::Bool(false)) {
                ", not reported to core yet"
            } else {
                ""
            }
        );
    }
    if v.pointer("/closed") == Some(&Value::Bool(true)) {
        println!("closed: NO DNS is answered, on purpose, until a config runs (see start_fallback below)");
    }
    if let Some(f) = v.pointer("/failed_starts").filter(|f| !f.is_null()) {
        let text = |k: &str| f.get(k).and_then(Value::as_str).unwrap_or("-");
        println!(
            "starts from disk not lived through: {} in a row (last: {}, {})",
            f.get("crashes").map(Value::to_string).unwrap_or_default(),
            text("cause"),
            text("at")
        );
    }
    if let Some(k) = v.pointer("/killed").filter(|k| !k.is_null()) {
        println!(
            "activation attempts not lived through: {} on config {} (last: {})",
            k.get("kills").map(Value::to_string).unwrap_or_default(),
            k.get("config")
                .and_then(Value::as_str)
                .map(picket_api::ids::short_id)
                .unwrap_or("-"),
            k.get("cause").and_then(Value::as_str).unwrap_or("-")
        );
    }
    println!("{}", fmt_swap(&v));
    println!(
        "logs to {}  spool {} ({} segments, {} buffered)  dropped {}",
        if s("/spool/mode") == "spool" {
            "the spool"
        } else {
            "core from memory"
        },
        fmt_bytes(n("/spool/bytes")),
        n("/spool/segments").unwrap_or(0),
        n("/spool/buffered").unwrap_or(0),
        v.pointer("/spool/dropped")
            .map(Value::to_string)
            .unwrap_or_default()
    );
    println!(
        "firewall {}",
        if v.pointer("/firewall").is_none_or(Value::is_null) {
            "-".into()
        } else {
            v["firewall"].to_string()
        }
    );
    if let Some(ssd) = v.pointer("/ssd").filter(|x| !x.is_null()) {
        println!("ssd {}", ssd);
    }
    for c in v
        .pointer("/conditions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
    {
        println!(
            "condition {}{} since {}{}",
            c["kind"].as_str().unwrap_or("?"),
            c["key"].as_str().map(|k| format!("[{k}]")).unwrap_or_default(),
            c["since"].as_str().unwrap_or("?"),
            c.get("detail").map(|d| format!(": {d}")).unwrap_or_default()
        );
    }
    Ok(())
}

fn fmt_bytes(b: Option<u64>) -> String {
    match b {
        None => "-".into(),
        Some(b) if b >= 1 << 30 => format!("{:.1} GiB", b as f64 / (1u64 << 30) as f64),
        Some(b) if b >= 1 << 20 => format!("{:.1} MiB", b as f64 / (1u64 << 20) as f64),
        Some(b) => format!("{} KiB", b / 1024),
    }
}

fn fmt_swap_backing(used: Option<u64>, size: Option<u64>) -> String {
    match (used, size) {
        (None, None) => "-".into(),
        (Some(0), Some(0)) => "none".into(),
        (u, s) => format!("{} / {}", fmt_bytes(u), fmt_bytes(s)),
    }
}

fn fmt_swap(v: &Value) -> String {
    let n = |p: &str| v.pointer(p).and_then(Value::as_u64);
    let disk_used = n("/memory/swap/disk/used");
    let disk_size = n("/memory/swap/disk/size");
    let zram_used = n("/memory/swap/zram/used");
    let zram_size = n("/memory/swap/zram/size");
    let zram_mem = n("/memory/swap/zram/mem_used");
    if disk_used.is_none()
        && disk_size.is_none()
        && zram_used.is_none()
        && zram_size.is_none()
        && zram_mem.is_none()
    {
        return "swap -".into();
    }
    let zram_ram = zram_mem
        .map(|b| format!(" ({} RAM)", fmt_bytes(Some(b))))
        .unwrap_or_default();
    format!(
        "swap disk {}  zram {}{}",
        fmt_swap_backing(disk_used, disk_size),
        fmt_swap_backing(zram_used, zram_size),
        zram_ram
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `cleanup-unifi` and `remove-ap-guards` remove, a running edge would put back.
    #[tokio::test]
    async fn the_cleanups_are_refused_while_the_edge_runs() {
        // A short path: the admin socket's has a limit.
        let dir = tempfile::tempdir_in(picket_api::socket_test_base()).unwrap();
        let config = dir.path().join("edge.json");
        std::fs::write(&config, br#"{"ap_guard": {"enabled": false}}"#).unwrap();
        let common = Common {
            config: Some(config),
            data_dir: Some(dir.path().join("data")),
            runtime_dir: dir.path().join("run"),
        };
        std::fs::create_dir_all(dir.path().join("data")).unwrap();
        std::fs::create_dir_all(&common.runtime_dir).unwrap();
        assert!(
            refuse_while_running(&common, "remove-ap-guards --yes")
                .await
                .is_ok()
        );
        let tuning = crate::service::Tuning {
            interfaces: Some(crate::dns::interfaces::Interfaces::simulated(Default::default())),
            neighbours: Some(crate::neighbours::Neighbours::new()),
            clock: Some(crate::clock::Clock::fixed(true)),
            service: Some(false),
            ..Default::default()
        };
        let edge = crate::service::start(common.options(), tuning, |_| {})
            .await
            .unwrap();
        for refused in [
            refuse_while_running(&common, "remove-ap-guards --yes").await,
            remove_ap_guards(&common, true).await,
            cleanup_unifi(
                &common,
                crate::controller::cleanup::CleanupOptions {
                    yes: true,
                    ..Default::default()
                },
                Default::default(),
            )
            .await,
        ] {
            assert!(refused.unwrap_err().to_string().contains("still running"));
        }
        edge.shutdown().await;
        assert!(
            refuse_while_running(&common, "remove-ap-guards --yes")
                .await
                .is_ok()
        );
    }

    #[test]
    fn parses_every_subcommand_with_common_flags() {
        let c = Cli::parse_from([
            "picket-edge",
            "run",
            "--config",
            "./dev/edge.json",
            "--data-dir",
            "./dev/edge",
            "--runtime-dir",
            "./dev/run",
        ]);
        let Cmd::Run { common } = c.cmd else { panic!() };
        assert_eq!(common.runtime_dir, PathBuf::from("./dev/run"));
        let c = Cli::parse_from(["picket-edge", "flush-cache", "--lookups"]);
        let Cmd::FlushCache { lookups, dns, .. } = c.cmd else {
            panic!()
        };
        assert_eq!(lookups.as_deref(), Some("*"));
        assert!(!dns);
        let c = Cli::parse_from([
            "picket-edge",
            "flush-cache",
            "--lookups",
            "am-rt",
            "--runtime-dir",
            "/tmp/r",
        ]);
        let Cmd::FlushCache { lookups, common, .. } = c.cmd else {
            panic!()
        };
        assert_eq!(lookups.as_deref(), Some("am-rt"));
        assert_eq!(common.runtime_dir, PathBuf::from("/tmp/r"));
        let c = Cli::parse_from([
            "picket-edge",
            "explain",
            "ads.example.com",
            "--type",
            "AAAA",
            "--client",
            "192.168.1.5",
            "--profile",
            "kids",
        ]);
        assert!(matches!(c.cmd, Cmd::Explain { .. }));
        let c = Cli::parse_from([
            "picket-edge",
            "setup",
            "--core",
            "https://10.0.0.2:7443",
            "--yes",
            "--name",
            "ucg",
        ]);
        assert!(matches!(
            c.cmd,
            Cmd::Setup {
                yes: true,
                ssd_dir: None,
                ..
            }
        ));
        let c = Cli::parse_from(["picket-edge", "setup", "--ssd-dir", "none"]);
        assert!(matches!(c.cmd, Cmd::Setup { ssd_dir: Some(d), .. } if d == "none"));
        let c = Cli::parse_from(["picket-edge", "allows", "revoke", "a-19"]);
        assert!(matches!(
            c.cmd,
            Cmd::Allows {
                action: Some(AllowsCmd::Revoke { .. }),
                ..
            }
        ));
        assert!(
            Cli::try_parse_from(["picket-edge", "explain", "x.example", "--client", "not-an-ip"]).is_err()
        );
        assert!(
            Cli::try_parse_from([
                "picket-edge",
                "explain",
                "x.example",
                "--client",
                "192.0.2.5%br10"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from(["picket-edge", "explain", "x.example", "--client", "fe80::1%"]).is_err()
        );
        let c = Cli::parse_from([
            "picket-edge",
            "explain",
            "x.example",
            "--client",
            "fe80::1%br20",
            "--interface",
            "br20",
        ]);
        assert!(matches!(
            c.cmd,
            Cmd::Explain {
                client: Some(ref cl),
                interface: Some(ref iface),
                ..
            } if cl == "fe80::1%br20" && iface == "br20"
        ));
        let c = Cli::parse_from(["picket-edge", "update", "--check"]);
        assert!(matches!(c.cmd, Cmd::Update { check: true, .. }));
        let c = Cli::parse_from(["picket-edge", "key"]);
        let Cmd::Key { common } = c.cmd else { panic!() };
        assert_eq!(common.runtime_dir, PathBuf::from("/run/picket"));
    }

    #[test]
    fn version_flag_uses_release_version() {
        let err = Cli::try_parse_from(["picket-edge", "--version"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
        assert_eq!(
            err.to_string(),
            format!("picket-edge {}\n", picket_api::release_version())
        );
    }

    #[test]
    fn formats_swap_summary_for_status() {
        // Older edge or unreadable /proc/swaps.
        assert_eq!(fmt_swap(&json!({"memory": {}})), "swap -");
        assert_eq!(
            fmt_swap(&json!({"memory": {"swap": {
                "disk": {"size": null, "used": null},
                "zram": {"size": null, "used": null, "mem_used": null},
            }}})),
            "swap -"
        );
        // No swap configured.
        assert_eq!(
            fmt_swap(&json!({"memory": {"swap": {
                "disk": {"size": 0, "used": 0},
                "zram": {"size": 0, "used": 0, "mem_used": null},
            }}})),
            "swap disk none  zram none"
        );
        // Mixed SSD + idle zram with mm_stat.
        assert_eq!(
            fmt_swap(&json!({"memory": {"swap": {
                "disk": {"size": 2_040_109_465u64, "used": 1_181_116_006u64},
                "zram": {"size": 1_503_238_553u64, "used": 0, "mem_used": 12_288},
            }}})),
            "swap disk 1.1 GiB / 1.9 GiB  zram 0 KiB / 1.4 GiB (12 KiB RAM)"
        );
        // Zram-only without mm_stat.
        assert_eq!(
            fmt_swap(&json!({"memory": {"swap": {
                "disk": {"size": 0, "used": 0},
                "zram": {"size": 1_503_238_553u64, "used": 536_870_912u64, "mem_used": null},
            }}})),
            "swap disk none  zram 512.0 MiB / 1.4 GiB"
        );
    }
}
