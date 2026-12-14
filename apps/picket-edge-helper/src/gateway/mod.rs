//! The gateway's own destination access (#729), in a thread of its own beside the engine.
//!
//! The edge asks for a mode with frame `gateway` ([`GatewayRequest`]); every
//! [`PASS_EVERY`], and at once on a new request, [`Driver::pass`] reads both families' filter
//! tables and default routes, finds the verified blocks ([`layout`]), puts Picket's chain and
//! jumps in place or takes them out ([`plan`]), reads the result back and reports the preflight
//! ([`GatewayStatus`]). Grants come with frame `gateway_grant` into `picket-gw4`/`picket-gw6`.
//!
//! Enforce is placed only with management reachable before, and stays only while the
//! [`watchdog`] keeps reaching it: losing it takes Picket's rules out (a rollback), and they stay
//! out, across helper restarts (`gateway.json`), until Monitor verifies the path. `disable` takes
//! them out too. Mode off, the helper's emergency switch, an unreadable table, an unknown
//! uplink or anything [`layout`] can't verify leave nothing of Picket's in the gateway's path.

pub mod layout;
pub mod plan;
pub mod watchdog;

use std::net::SocketAddr;
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::Duration;

use picket_api::gateway::{
    GatewayFamily, GatewayMode, GatewayRequest, GatewayStatus, GatewayWatchdog, MAX_MANAGEMENT,
    MAX_PROTECTED, state,
};
use picket_api::helper::sets;
use serde::{Deserialize, Serialize};

use crate::backend::Backend;
use crate::ipset::{CreateSpec, SetFamily, SetType};
use crate::iptables::model::Table;
use crate::iptables::{ExecError, Family, TableName};
use layout::Layout;
use watchdog::{Prober, Watchdog};

/// How often a pass runs without a new request.
pub const PASS_EVERY: Duration = Duration::from_secs(2);
/// The file keeping a rollback across restarts.
pub const LATCH_FILE: &str = "gateway.json";
/// Largest grant timeout accepted (a day).
pub const MAX_GRANT_S: u32 = 86_400;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// The `ip -j route show default` output's interfaces, deduplicated in order.
pub fn parse_default_routes(json: &[u8]) -> Result<Vec<String>, ExecError> {
    #[derive(Deserialize)]
    struct Route {
        #[serde(default)]
        dev: Option<String>,
        #[serde(default, rename = "type")]
        kind: Option<String>,
    }
    let routes: Vec<Route> = serde_json::from_slice(json).map_err(|e| ExecError::Parse(e.to_string()))?;
    let mut out: Vec<String> = Vec::new();
    for r in routes {
        if r.kind.as_deref().is_some_and(|k| k != "unicast") {
            continue;
        }
        let d = r
            .dev
            .filter(|d| !d.is_empty())
            .ok_or_else(|| ExecError::Parse("default route without an identifiable interface".into()))?;
        if !out.contains(&d) {
            out.push(d);
        }
    }
    Ok(out)
}

/// Checks a request's bounds.
pub fn validate(r: &GatewayRequest) -> Result<(), String> {
    if r.protect.len() > MAX_PROTECTED {
        return Err("too many protected destinations".into());
    }
    if r.management.len() > MAX_MANAGEMENT {
        return Err("too many management endpoints".into());
    }
    Ok(())
}

/// What the socket tasks and the gateway thread share.
#[derive(Debug, Default)]
pub struct Handle {
    request: Mutex<Option<GatewayRequest>>,
    status: Mutex<GatewayStatus>,
    woken: Mutex<bool>,
    wake: Condvar,
    /// Passes asked for and passes done, by number: a reply waits for the pass that saw what it
    /// asks about, so it never reports an older request's or an older switch's result.
    passes: Mutex<(u64, u64)>,
    done: Condvar,
}

impl Handle {
    /// Takes a request: the next pass applies it, at once when it changed. Returns the pass to
    /// [`Handle::settle`] on before its status is this request's.
    pub fn set(&self, r: GatewayRequest) -> u64 {
        let changed = {
            let mut g = lock(&self.request);
            let changed = g.as_ref() != Some(&r);
            *g = Some(r);
            changed
        };
        if changed {
            self.kick()
        } else {
            lock(&self.passes).0
        }
    }

    /// Asks for a pass at once (for example after `disable`): returns its number.
    pub fn kick(&self) -> u64 {
        let n = {
            let mut p = lock(&self.passes);
            p.0 += 1;
            p.0
        };
        *lock(&self.woken) = true;
        self.wake.notify_one();
        n
    }

    /// Waits up to `d` for pass `n` (and those before it) to finish: false on timeout.
    pub fn settle(&self, n: u64, d: Duration) -> bool {
        let g = lock(&self.passes);
        let (g, _) = self
            .done
            .wait_timeout_while(g, d, |p| p.1 < n)
            .unwrap_or_else(|p| p.into_inner());
        g.1 >= n
    }

    /// A pass starts: its number, read before the request and the switch it applies.
    fn begin(&self) -> u64 {
        lock(&self.passes).0
    }

    /// Pass `n` is done and its status is in place.
    fn finish(&self, n: u64) {
        let mut p = lock(&self.passes);
        p.1 = p.1.max(n);
        self.done.notify_all();
    }

    pub fn request(&self) -> Option<GatewayRequest> {
        lock(&self.request).clone()
    }

    pub fn status(&self) -> GatewayStatus {
        lock(&self.status).clone()
    }

    fn put_status(&self, s: GatewayStatus) {
        *lock(&self.status) = s;
    }

    /// Waits up to `d` for a new request.
    fn wait(&self, d: Duration) {
        let g = lock(&self.woken);
        let (mut g, _) = self
            .wake
            .wait_timeout_while(g, d, |w| !*w)
            .unwrap_or_else(|p| p.into_inner());
        *g = false;
    }
}

/// A rollback that holds until Monitor verifies the path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Latch {
    pub at_ms: i64,
    pub reason: String,
}

/// The gateway's state across passes.
#[derive(Default)]
pub struct Driver {
    pub watchdog: Watchdog,
    latch: Option<Latch>,
    /// Picket's Enforce rules are in place and watched.
    armed: bool,
    loaded: bool,
    /// Why `gateway.json` doesn't hold [`Driver::latch`] (its write or removal failed): retried
    /// every pass, and reported meanwhile.
    unsaved: Option<String>,
}

fn set_name(f: Family) -> &'static str {
    match f {
        Family::V4 => sets::PICKET_GW4,
        Family::V6 => sets::PICKET_GW6,
    }
}

fn ensure_set(b: &dyn Backend, f: Family) -> Result<(), String> {
    let name = set_name(f);
    if b.ipset_header(name).map_err(|e| e.to_string())?.is_some() {
        return Ok(());
    }
    b.ipset_create(&CreateSpec {
        name: name.into(),
        set_type: SetType::HashIp,
        family: match f {
            Family::V4 => SetFamily::Inet,
            Family::V6 => SetFamily::Inet6,
        },
        revision: 0,
        timeout: Some(sets::DEFAULT_TIMEOUT_S),
        maxelem: sets::MAXELEM,
    })
    .map_err(|e| e.to_string())
}

fn read_table(b: &dyn Backend, f: Family) -> Result<Table, String> {
    let text = b
        .save(f, TableName::Filter)
        .map_err(|e| format!("reading the filter table: {e}"))?;
    Table::parse(&text).map_err(|e| format!("parsing the filter table: {e:?}"))
}

/// One family's outcome of a pass.
struct FamilyPass {
    status: GatewayFamily,
    may_be_placed: bool,
}

impl Driver {
    fn load(&mut self, b: &dyn Backend) {
        if self.loaded {
            return;
        }
        self.loaded = true;
        // A record that can't be read may be a rollback: only a verified Monitor pass clears it.
        let unreadable = |why: String| Latch {
            at_ms: b.wall_ms(),
            reason: format!("{LATCH_FILE} can't be read ({why}), so an earlier rollback may hold"),
        };
        self.latch = match b.read_file(LATCH_FILE, 1 << 20) {
            Ok(None) => None,
            Ok(Some(bytes)) => match serde_json::from_slice(&bytes) {
                Ok(l) => Some(l),
                Err(e) => Some(unreadable(e.to_string())),
            },
            Err(e) => Some(unreadable(e.to_string())),
        };
    }

    /// Writes [`Driver::latch`] to `gateway.json` (or removes it); a failure is kept in
    /// [`Driver::unsaved`] and retried by the next pass.
    fn store_latch(&mut self, b: &dyn Backend) {
        let r = match &self.latch {
            Some(l) => {
                let bytes = serde_json::to_vec(l).unwrap_or_default();
                b.write_file(LATCH_FILE, &mut |w| w.write_all(&bytes))
            }
            None => b.remove_file(LATCH_FILE),
        };
        self.unsaved = r.err().map(|e| {
            tracing::warn!("gateway: writing {LATCH_FILE}: {e}");
            e.to_string()
        });
    }

    /// Brings one family to `mode` (`allow`: placing is allowed at all).
    fn family(
        b: &dyn Backend,
        f: Family,
        mode: GatewayMode,
        req: &GatewayRequest,
        allow: bool,
    ) -> FamilyPass {
        let mut st = GatewayFamily {
            family: f.label().into(),
            state: "off".into(),
            ..Default::default()
        };
        let unavailable = |mut st: GatewayFamily, why: String| {
            st.state = "unavailable".into();
            st.reason = Some(why);
            FamilyPass {
                status: st,
                // Losing sight of the table does not remove an existing jump.
                may_be_placed: true,
            }
        };
        let t = match read_table(b, f) {
            Ok(t) => t,
            Err(e) => return unavailable(st, e),
        };
        let (rules, places) = if mode == GatewayMode::Off {
            (Vec::new(), Vec::new())
        } else {
            let uplinks = match b.uplinks(f) {
                Ok(u) => u,
                Err(e) => {
                    return Self::off_then(
                        b,
                        f,
                        &t,
                        unavailable(st, format!("reading the default routes: {e}")),
                    );
                }
            };
            if uplinks.is_empty() {
                // No egress in this family. Report it off only once the old jumps are gone.
                let mut pass = Self::off_then(b, f, &t, unavailable(st, "no default route".into()));
                if !pass.may_be_placed {
                    pass.status.state = "off".into();
                }
                return pass;
            }
            let rules = match plan::chain_rules(mode, f, &req.protect) {
                Ok(r) => r,
                Err(e) => return Self::off_then(b, f, &t, unavailable(st, e)),
            };
            match layout::find(&t, &uplinks) {
                Layout::Blocks(p) => {
                    st.chain = Some(p.iter().map(|x| x.chain.as_str()).collect::<Vec<_>>().join(","));
                    st.block = Some(p.iter().map(|x| x.block.as_str()).collect::<Vec<_>>().join(", "));
                    st.state = "verified".into();
                    (rules, if allow { p } else { Vec::new() })
                }
                Layout::NoBlock => {
                    st.state = "no_block".into();
                    st.reason = Some(format!(
                        "no UniFi-managed block of the gateway's traffic to External on uplink {}. UniFi decides",
                        uplinks.join(", ")
                    ));
                    (Vec::new(), Vec::new())
                }
                Layout::Unavailable(why) => return Self::off_then(b, f, &t, unavailable(st, why)),
            }
        };
        if !places.is_empty()
            && let Err(e) = ensure_set(b, f)
        {
            return Self::off_then(
                b,
                f,
                &t,
                unavailable(st, format!("creating {}: {e}", set_name(f))),
            );
        }
        let placed = !places.is_empty();
        if let Some(text) = plan::render(&t, &rules, &places) {
            if let Err(e) = b.restore(f, &text) {
                return unavailable(st, format!("writing the rules: {e}"));
            }
            // Read back: what is in the kernel now, not what was sent.
            match read_table(b, f) {
                Ok(after) if plan::render(&after, &rules, &places).is_none() => {
                    st.misses = plan::misses(&after);
                }
                Ok(_) => return unavailable(st, "the rules read back differ from what was written".into()),
                Err(e) => return unavailable(st, e),
            }
        } else {
            st.misses = plan::misses(&t);
        }
        if st.state == "verified" && !placed {
            st.state = "unavailable".into();
        }
        FamilyPass {
            status: st,
            may_be_placed: placed,
        }
    }

    /// Takes Picket's rules out of `t` (an unverifiable layout must not keep an old jump), then
    /// reports `pass`.
    fn off_then(b: &dyn Backend, f: Family, t: &Table, mut pass: FamilyPass) -> FamilyPass {
        if let Some(text) = plan::render(t, &[], &[]) {
            if let Err(e) = b.restore(f, &text) {
                tracing::warn!("gateway {}: removing Picket's rules: {e}", f.label());
                return pass;
            }
            if !read_table(b, f).is_ok_and(|after| plan::render(&after, &[], &[]).is_none()) {
                return pass;
            }
        }
        pass.may_be_placed = false;
        pass
    }

    fn check_management(
        &mut self,
        b: &dyn Backend,
        p: &dyn Prober,
        req: &GatewayRequest,
        watch: bool,
        status: &mut GatewayStatus,
        cleanup: &mut Vec<&'static str>,
    ) {
        // The watchdog, while Enforce is in place.
        if watch {
            if !self.armed {
                self.armed = true;
                self.watchdog.reset();
            }
            if self.watchdog.due(b.mono()) {
                let ok = watchdog::any_reachable(p, &req.management);
                if self.watchdog.record(ok, b.wall_ms()) {
                    let reason = format!(
                        "management unreachable {} times in a row ({})",
                        self.watchdog.failures,
                        join(&req.management)
                    );
                    tracing::warn!("gateway: {reason}: rolling back");
                    self.latch = Some(Latch {
                        at_ms: b.wall_ms(),
                        reason: reason.clone(),
                    });
                    self.store_latch(b);
                    self.armed = false;
                    status.families.clear();
                    cleanup.clear();
                    for f in Family::BOTH {
                        let fp = Self::family(b, f, GatewayMode::Off, req, false);
                        if fp.may_be_placed {
                            cleanup.push(f.label());
                        }
                        status.families.push(fp.status);
                    }
                    status.reasons.push(format!("rollback triggered: {reason}"));
                }
            }
        } else {
            self.armed = false;
        }
    }

    fn preflight(
        &self,
        req: &GatewayRequest,
        disabled: bool,
        p: &dyn Prober,
        status: &mut GatewayStatus,
    ) -> (GatewayMode, bool) {
        let mut mode = req.mode;
        if disabled && mode != GatewayMode::Off {
            status
                .reasons
                .push("the helper is disabled (picket-edge-helper disable)".into());
            mode = GatewayMode::Off;
        }
        if let Some(l) = &self.latch
            && req.mode == GatewayMode::Enforce
        {
            status.reasons.push(format!("rollback triggered: {}", l.reason));
            mode = GatewayMode::Off;
        }
        if mode == GatewayMode::Enforce && !self.armed {
            if req.management.is_empty() {
                status
                    .reasons
                    .push("no management endpoint to watch: Enforce isn't placed".into());
                return (mode, false);
            } else if !watchdog::any_reachable(p, &req.management) {
                status.reasons.push(format!(
                    "management unreachable before Enforce ({}): nothing is placed",
                    join(&req.management)
                ));
                return (mode, false);
            }
        }
        (mode, true)
    }

    /// One pass: `disabled` while the helper's emergency switch is on.
    pub fn pass(
        &mut self,
        b: &dyn Backend,
        p: &dyn Prober,
        req: Option<&GatewayRequest>,
        disabled: bool,
    ) -> GatewayStatus {
        self.load(b);
        if self.unsaved.is_some() {
            self.store_latch(b);
        }
        // A changed upstream, a temporary Off (for example an oversized request)
        // or a restart must not re-arm Enforce. Only a verified Monitor pass may do so.
        let explicit_off = req.is_some_and(|r| r.mode == GatewayMode::Off);
        let req = req.cloned().unwrap_or_default();
        let mut status = GatewayStatus {
            mode: req.mode,
            ..Default::default()
        };
        let (mode, allow) = self.preflight(&req, disabled, p, &mut status);
        let mut placed_any = false;
        // Families whose removal of Picket's rules isn't confirmed yet.
        let mut cleanup: Vec<&'static str> = Vec::new();
        for f in Family::BOTH {
            let fp = Self::family(b, f, mode, &req, allow);
            placed_any |= fp.may_be_placed;
            if mode == GatewayMode::Off && fp.may_be_placed {
                cleanup.push(f.label());
            }
            if let Some(r) = &fp.status.reason
                && fp.status.state != "verified"
            {
                status.reasons.push(format!("{}: {r}", f.label()));
            }
            status.families.push(fp.status);
        }
        if let Ok(u) = b.uplinks(Family::V4) {
            status.uplinks = u;
        }
        if let Ok(u6) = b.uplinks(Family::V6) {
            for u in u6 {
                if !status.uplinks.contains(&u) {
                    status.uplinks.push(u);
                }
            }
        }
        self.check_management(
            b,
            p,
            &req,
            mode == GatewayMode::Enforce && allow && placed_any,
            &mut status,
            &mut cleanup,
        );
        let verified = status.families.iter().any(|f| f.state == "verified")
            && status
                .families
                .iter()
                .all(|f| matches!(f.state.as_str(), "verified" | "off"));
        if self.latch.is_some() && mode == GatewayMode::Monitor && verified {
            self.latch = None;
            self.store_latch(b);
            self.watchdog.reset();
        }
        status.watchdog = GatewayWatchdog {
            endpoints: req.management.iter().map(ToString::to_string).collect(),
            failures: self.watchdog.failures,
            last_ok_ms: self.watchdog.last_ok_ms,
            rolled_back_ms: self.latch.as_ref().map(|l| l.at_ms),
        };
        if !cleanup.is_empty() {
            status.reasons.push(format!(
                "removing Picket's rules isn't confirmed in {}: retried every pass, so they may still be in place",
                cleanup.join(" and ")
            ));
        }
        if let Some(e) = &self.unsaved {
            status.reasons.push(match self.latch {
                Some(_) => format!("the rollback isn't saved ({LATCH_FILE}: {e}): a restart would forget it"),
                None => format!(
                    "the cleared rollback isn't saved ({LATCH_FILE}: {e}): a restart would roll back again"
                ),
            });
        }
        status.state = if !cleanup.is_empty() {
            state::UNAVAILABLE
        } else if self.latch.is_some() && !explicit_off && req.mode != GatewayMode::Monitor {
            state::ROLLED_BACK
        } else {
            match req.mode {
                // Off only once nothing of Picket's can be left in the gateway's path.
                GatewayMode::Off => state::OFF,
                _ if !verified || mode != req.mode || !allow => state::UNAVAILABLE,
                GatewayMode::Monitor => state::MONITORING,
                GatewayMode::Enforce => state::ENFORCING,
            }
        }
        .into();
        status
    }
}

fn join(a: &[SocketAddr]) -> String {
    a.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

/// Adds `entries` to the gateway sets, each for its `timeout_s` (at most [`MAX_GRANT_S`], at
/// least a second): the answer `gateway_grant` gives.
pub fn grant(
    b: &dyn Backend,
    entries: &[picket_api::gateway::GatewayGrant],
) -> picket_api::helper::EnsureResponse {
    use picket_api::helper::{EnsureResponse, EntryFailure};
    let ops: Vec<crate::backend::SetOp> = entries
        .iter()
        .map(|e| {
            let dst = e.dst.to_canonical();
            crate::backend::SetOp {
                ingress: None,
                set: if dst.is_ipv4() {
                    sets::PICKET_GW4
                } else {
                    sets::PICKET_GW6
                },
                elem: crate::ipset::Elem::ip(dst),
                timeout: Some(e.timeout_s.clamp(1, MAX_GRANT_S)),
            }
        })
        .collect();
    let failed: Vec<EntryFailure> = b
        .ipset_add(&ops)
        .into_iter()
        .enumerate()
        .filter_map(|(index, r)| {
            r.err().map(|e| EntryFailure {
                index,
                reason: e.to_string(),
            })
        })
        .collect();
    EnsureResponse {
        ok: failed.is_empty(),
        failed,
    }
}

/// The gateway thread: a pass every [`PASS_EVERY`] and on every new request, forever.
pub fn run(
    b: std::sync::Arc<dyn Backend>,
    shared: std::sync::Arc<crate::shared::Shared>,
    p: Box<dyn Prober>,
) {
    let mut d = Driver::default();
    loop {
        let n = shared.gateway.begin();
        let req = shared.gateway.request();
        let disabled = shared.snapshot().conditions.helper_disabled;
        let s = d.pass(&*b, &*p, req.as_ref(), disabled);
        shared.gateway.put_status(s);
        shared.gateway.finish(n);
        shared.gateway.wait(PASS_EVERY);
    }
}

#[cfg(test)]
mod tests;
