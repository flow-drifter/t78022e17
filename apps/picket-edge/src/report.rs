//! `hello` and `heartbeat` contents (api.md §3).

use picket_api::session::{
    CgroupMem, CpuMs, DnsEndpoint, Have, Heartbeat, Hello, InProgress, LogsInfo, SpoolInfo,
};
use picket_api::time::Timestamp;

use crate::convergence::have_configs;
use crate::dns::interfaces::ReportStamp;
use crate::edge::{ActiveState, Edge};
use crate::hooks::HelperSnapshot;
use crate::state::State;
use crate::sysinfo;

/// `have` built from one captured `active` and `state` snapshot so `have.config` and
/// `have.assignment` always come from the same active state across config activation.
pub fn have_in(edge: &Edge, active: &ActiveState, state: &State) -> Have {
    let conv = edge.convergence.load();
    let hp = edge.hooks.have();
    Have {
        config: have_configs(active, state),
        bundles: hp.bundles(),
        verdict_sets: hp.verdict_sets(),
        release: Some(picket_api::release_version().to_owned()),
        in_progress: InProgress {
            config: conv.in_progress.clone(),
            bundles: hp.in_progress_bundles(),
            verdict_sets: hp.in_progress_verdict_sets(),
            secrets: edge.secrets.in_progress(),
        },
        fetched: conv.fetched.clone(),
        release_receipt: conv.release_receipt,
        activation: conv.activation.clone().map(|mut a| {
            use picket_api::session::{ActivationState, ActivationSteps};
            if matches!(a.state, ActivationState::Activating | ActivationState::Retrying) {
                a.steps = hp.steps().map(|(done, total)| ActivationSteps { done, total });
            }
            // A revert under way or pending (#153 §3.7) is the state, whatever the loop last set:
            // the loop learns of a failure only once its revert has run or stopped.
            if let Some(since) = hp.reverting() {
                a.state = ActivationState::Reverting;
                a.since = since;
                a.steps = None;
            }
            // Its age counts, also after the clock was set.
            if let (Some(f), Some(from)) = (&mut a.failure, conv.failing_from) {
                f.since = crate::convergence::began(from, Some(f.since));
            }
            a.not_loaded = hp.not_loaded();
            a
        }),
        unfinished_attempt: active.undoable,
        secrets: edge.secrets.have(),
        secrets_key: edge.secrets.report(),
        assignment: crate::assignment::have_in(edge, active),
    }
}

/// `have`: the config, bundle heads and verdict-set heads on disk, active first then previous,
/// plus what is in progress and the newest fetched ETag.
pub fn have(edge: &Edge) -> Have {
    let state = edge.state.get();
    let active = edge.active();
    have_in(edge, &active, &state)
}

/// The first message of a session.
pub fn hello(edge: &Edge) -> Hello {
    hello_stamped(edge).0
}

pub(crate) fn hello_stamped(edge: &Edge) -> (Hello, ReportStamp) {
    let (mem_total, mem_available) = sysinfo::meminfo();
    let state = edge.state.get();
    let active = edge.active();
    let (interfaces, stamp) = edge.dns.interfaces.report_stamped();
    let now = Timestamp::now();
    let hello = Hello {
        ts: now,
        edge_version: picket_api::release_version().to_owned(),
        arch: sysinfo::arch().to_owned(),
        os: sysinfo::os(),
        kernel: sysinfo::kernel(),
        firmware: edge.firmware.clone(),
        mem_total,
        mem_available,
        lookup_modules: edge.dns.lookups.module_ids(),
        updates_enabled: edge.local.updates_enabled,
        have: have_in(edge, &active, &state),
        boot: edge.boot.clone(),
        starts: state.starts,
        conditions: edge.conditions.report_at(now),
        external_health: edge.external_health.snapshot(),
        applied: state.applied.clone(),
        update: state.update.clone(),
        blocked_release: state.rollback_from.clone(),
        cert_roots: edge.dns.certs.served_roots(),
        interfaces,
    };
    (hello, stamp)
}

/// The helper's CPU time as a counter across helper restarts: the growth seen per pid, added up.
#[derive(Default)]
pub struct HelperCpu {
    last: Option<(u32, u64)>,
    total: u64,
}

impl HelperCpu {
    pub fn observe(&mut self, s: &HelperSnapshot) -> Option<u64> {
        let (pid, raw) = (s.pid?, s.cpu_ms?);
        match self.last {
            Some((p, prev)) if p == pid => self.total = self.total.saturating_add(raw.saturating_sub(prev)),
            Some(_) => self.total = self.total.saturating_add(raw),
            None => {}
        }
        self.last = Some((pid, raw));
        Some(self.total)
    }
}

/// A heartbeat now. Counters are running totals since start.
pub async fn heartbeat(edge: &Edge, helper_cpu: &mut HelperCpu) -> Heartbeat {
    // The helper is another process: bound the wait so heartbeats keep flowing without it.
    let helper = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        edge.hooks.helper_probe().snapshot(),
    )
    .await
    .unwrap_or_default();
    let state = edge.state.get();
    let active = edge.active();
    let status = edge.log_control.status.load();
    let (_, mem_available) = sysinfo::meminfo();
    let now = Timestamp::now();
    Heartbeat {
        ts: now,
        boot: edge.boot.clone(),
        up_ms: edge.up_ms(),
        metrics: {
            let mut m = edge.metrics.snapshot();
            // Only the upstreams and routed members the config runs now (#298).
            let live = edge.dns.pool.metric_keys();
            m.upstream.retain(|k, _| live.contains(k));
            for (k, reason) in edge.dns.pool.route_skip_reasons() {
                m.upstream.entry(k).or_default().skipped_reason = Some(reason);
            }
            // Lookup clients keep their own running totals (picket-lookup).
            m.lookups = edge.dns.lookups.metrics();
            // An activation updates the clients before queries move to the new publication: core
            // takes a flush as confirmed once queries run its generation.
            for (id, l) in &mut m.lookups {
                l.cache_generation = active.services.lookup(id).map(|c| c.generation().to_string());
            }
            m
        },
        spool: SpoolInfo {
            bytes: status.spool_bytes,
            oldest_ts: status.oldest_ts,
        },
        logs: LogsInfo {
            dropped: edge.logs.dropped().snapshot(),
        },
        rss: sysinfo::rss(None),
        bundle_mem: u64::try_from(edge.bundles.accounted(edge).0).ok(),
        mem_available,
        cpu_ms: CpuMs {
            edge: sysinfo::cpu_ms(None),
            helper: helper_cpu.observe(&helper),
        },
        cgroup_mem: CgroupMem {
            unit: sysinfo::cgroup_memory(),
            helper_rss: helper.rss,
        },
        disk: edge.storage.disk_snapshot(),
        fw: helper.fw,
        versions: active.versions.as_deref().cloned(),
        ready_version: state.ready_version.clone(),
        have: have_in(edge, &active, &state),
        conditions: edge.conditions.report_at(now),
        external_health: edge.external_health.snapshot(),
        applied: state.applied.clone(),
        update: state.update.clone(),
        blocked_release: state.rollback_from.clone(),
        cert_roots: edge.dns.certs.served_roots(),
        // The session adds the interface report when it changed ([`crate::session`]).
        interfaces: None,
        host: Some(picket_api::host::this_host()),
        diag_log: Some(edge.storage.diag_log()),
        sensor: edge.dns.sensor.stats(edge),
        name_reader: edge.dns.sensor.local.status(edge),
        unifi_networks: crate::network_dns::report_heartbeat(edge, &active),
        guard: edge.guard.load_full().map(|g| (*g).clone()),
        dns_endpoints: edge
            .dns
            .listeners
            .status()
            .iter()
            .map(|l| DnsEndpoint {
                id: l.id.clone(),
                proto: l.proto,
                bind: l.bind.clone(),
                addresses: l
                    .local
                    .as_ref()
                    .map(|addrs| addrs.iter().map(ToString::to_string).collect())
                    .unwrap_or_default(),
                bound: l.state == crate::dns::listeners::ListenerState::Bound,
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_cpu_survives_restarts() {
        let mut c = HelperCpu::default();
        let s = |pid, cpu| HelperSnapshot {
            pid: Some(pid),
            cpu_ms: Some(cpu),
            ..Default::default()
        };
        assert_eq!(c.observe(&s(10, 500)), Some(0));
        assert_eq!(c.observe(&s(10, 700)), Some(200));
        assert_eq!(
            c.observe(&s(11, 50)),
            Some(250),
            "a new pid counts from its start"
        );
        assert_eq!(c.observe(&s(11, 80)), Some(280));
        assert_eq!(c.observe(&HelperSnapshot::default()), None);
    }
}
