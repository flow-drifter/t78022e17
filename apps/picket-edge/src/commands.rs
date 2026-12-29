//! The admin commands this build answers (edge.md §15): `status`, `allows.list`,
//! `allows.revoke`, `flush`, `update`, `secrets-key.rotate` (and `explain`, registered by the
//! DNS data path).

use std::sync::Arc;

use serde_json::{Value, json};

use crate::admin::{AdminError, AdminRegistry};
use crate::edge::Edge;
use crate::report;
use crate::storage::SsdState;
use crate::sysinfo;

/// Registers the built-in commands.
pub fn register(reg: &AdminRegistry) {
    reg.register("status", |edge, _args| async move { Ok(status(&edge)) });
    reg.register("allows.list", |edge, _args| async move {
        serde_json::to_value(edge.allows.list()).map_err(AdminError::internal)
    });
    reg.register("allows.revoke", |edge, args| async move {
        let id = args
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= 128)
            .ok_or_else(|| AdminError::bad_args("allows.revoke needs an id"))?
            .to_owned();
        let ids = vec![id.clone()];
        // An IP allow's set entries follow at once (edge.md §12).
        let b = Arc::clone(&edge.bypass);
        let ended = b.revoke(&edge, &ids, "cli").await.map_err(AdminError::internal)?;
        if ended.is_empty() {
            return Err(AdminError::new("not_found", format!("no active allow {id}")));
        }
        Ok(json!({"revoked": id}))
    });
    reg.register("update", |edge, args| async move {
        let install = !args.get("check").and_then(Value::as_bool).unwrap_or(true);
        crate::release::update_command(&edge, install)
            .await
            .map_err(AdminError::internal)
    });
    reg.register("flush", |edge, args| async move {
        let dns = args.get("dns").and_then(Value::as_bool).unwrap_or(false);
        let lookups = args.get("lookups").and_then(Value::as_str).map(str::to_owned);
        let (dns, lookups) = if !dns && lookups.is_none() {
            (true, Some("*".to_owned()))
        } else {
            (dns, lookups)
        };
        let h = edge.hooks.requests();
        if dns {
            h.flush_dns(&edge).await.map_err(AdminError::internal)?;
        }
        match lookups.as_deref() {
            Some("*") => h.flush_all_lookups(&edge).await.map_err(AdminError::internal)?,
            Some(p) => h.flush_lookups(&edge, p).await.map_err(AdminError::internal)?,
            None => {}
        }
        Ok(json!({"dns": dns, "lookups": lookups}))
    });
    // A new secrets key (decision record 0131): the one before is kept, so the envelope core
    // sealed to it still opens until core seals one to the new key, which it does once the next
    // heartbeat reports it.
    reg.register("secrets-key.rotate", |edge, _args| async move {
        let layout = edge.layout.clone();
        let keys = tokio::task::spawn_blocking(move || crate::identity::rotate_secrets_key(&layout))
            .await
            .map_err(AdminError::internal)?
            .map_err(AdminError::internal)?;
        let id = keys.current.as_ref().map(|k| k.report().id);
        edge.secrets.set_keys(keys);
        edge.heartbeat_now.notify_one();
        Ok(json!({"key": id}))
    });
}

/// Each listener with the certificate it serves now: a certificate changes without a listener pass,
/// so its state isn't kept with the listeners'.
fn listeners(edge: &Edge) -> Vec<Value> {
    edge.dns
        .listeners
        .status()
        .iter()
        .map(|l| {
            let mut v = json!(l);
            if let Some(slot) = edge.dns.certs.slot(&l.id) {
                v["tls"] = slot.status();
            }
            v
        })
        .collect()
}

/// `picket-edge status`: versions, core session, listeners, bundles, memory, spool, firewall.
pub fn status(edge: &Edge) -> Value {
    let state = edge.state.get();
    let active = edge.active();
    let have = report::have(edge);
    // The activation as `have` reports it (`reverting` is the bundle manager's, #153 §3.7).
    let mut convergence = crate::edge::ConvergenceStatus::clone(&edge.convergence.load());
    convergence.activation.clone_from(&have.activation);
    let ship = edge.log_control.status.load();
    let (mem_total, mem_available) = sysinfo::meminfo();
    let (accounted, lingering) = edge.bundles.accounted(edge);
    let swap = picket_api::host::this_swap();
    let ssd = match edge.storage.ssd_state() {
        SsdState::NotConfigured => json!(null),
        SsdState::Unknown => json!({"state": "unknown"}),
        SsdState::Passing => json!({"state": "passing"}),
        SsdState::Failing(f) => json!({"state": "failing", "reason": f.as_str()}),
    };
    let mut status = json!({
        "edge_version": picket_api::release_version(),
        "boot": edge.boot,
        "up_ms": edge.up_ms(),
        "firmware": edge.firmware,
        "name": edge.identity.name,
        "fingerprint": edge.identity.fingerprint,
        "paths": {
            "config": edge.config_path,
            "data_dir": edge.layout.root,
            "runtime_dir": edge.runtime_dir,
            "ssd_dir": edge.storage.ssd.as_ref().map(|s| &s.root),
        },
        "versions": active.versions.as_deref(),
        "config": active.config_version.as_deref().map(picket_api::ids::short_id),
        "ready_version": state.ready_version,
        "core": &**edge.session.load(),
        "convergence": convergence,
        "listeners": listeners(edge),
        "upstreams": edge.dns.pool.status(),
        "dns_cache": {
            "entries": edge.dns.resolver.cache.len(),
            "bytes": edge.dns.resolver.cache.weight(),
        },
        "lookup_providers": edge.dns.lookups.ids(),
        "secrets": {
            "key": edge.secrets.report().map(|k| k.id),
            "envelope": edge.secrets.held().envelope.clone(),
            "revisions": edge.secrets.held().revisions.clone(),
            "in_progress": edge.secrets.in_progress(),
        },
        "bundles": have.bundles,
        "verdict_sets": have.verdict_sets,
        // Since the edge started (#153 §7).
        "activations": edge.bundles.counts(),
        // Attempts on the current targets the edge didn't live through, and the last kill for
        // memory it found (#56).
        "killed": state.killed,
        "oom_kill": state.oom_kill,
        // Starts from disk it didn't live through ([`crate::starts`]).
        "failed_starts": state.failed_starts,
        // It answers no DNS on purpose: they closed it, or its stored config can't run.
        "closed": edge.conditions.is_set(picket_api::session::condition_kind::START_FALLBACK, None),
        "memory": {
            "rss": sysinfo::rss(None),
            // Beside RSS: what the bundle budget accounts for, of it the replaced parts held past
            // their deadline, and the budget (#56).
            "accounted": accounted,
            "lingering": lingering,
            "budget": active
                .config
                .as_ref()
                .map(|c| u64::from(c.memory.bundle_budget_mib).saturating_mul(1 << 20)),
            // The unit's cgroup's memory events and memory pressure (PSI), where the kernel has
            // them.
            "events": sysinfo::memory_events(),
            "pressure": sysinfo::memory_pressure(),
            "mem_total": mem_total,
            "mem_available": mem_available,
            "cgroup": sysinfo::cgroup_memory(),
            "swap": {
                "disk": {
                    "size": swap.disk_size,
                    "used": swap.disk_used,
                },
                "zram": {
                    "size": swap.zram_size,
                    "used": swap.zram_used,
                    "mem_used": swap.zram_mem_used,
                },
            },
        },
        "spool": {
            "mode": ship.mode,
            "buffered": ship.buffered,
            "bytes": ship.spool_bytes,
            "segments": ship.spool_segments,
            "oldest_ts": ship.oldest_ts.map(|t| picket_api::time::format_micros(&t)),
            "dropped": edge.logs.dropped().snapshot(),
        },
        "firewall": if edge.fw.needed() {
            let st = edge.fw.state.load();
            json!({
                "connected": st.connected,
                "rules_ok": st.rules_ok,
                "apply_error": st.apply_error,
                "helper_version": st.helper_version,
                "entries": edge.fw.live_count(),
            })
        } else {
            json!(null)
        },
        "ssd": ssd,
        "disk": edge.storage.disk_snapshot(),
        "neighbours": {
            "available": edge.neighbours.available(),
            "addresses": edge.neighbours.snapshot().by_ip.len(),
            "devices": edge.neighbours.snapshot().by_mac.len(),
        },
        "watchdog": if edge.watchdog.in_pipeline_mode() { "pipeline" } else { "runtime_tick" },
        "conditions": edge.conditions.snapshot(),
        "applied": state.applied,
        "update": state.update,
        "starts": state.starts,
        "commands": edge.admin.names(),
    });
    // For a person at the gateway: core writes the names, the edge has only the IDs.
    picket_api::reason::write_reasons(&mut status, &ToString::to_string);
    status
}
