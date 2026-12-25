//! The rule that copies the first packets of new connections for the reader of names
//! (`docs/decisions/0330-names-seen-by-a-sensor.md`): a chain of its own in the `mangle` table, IPv4
//! and IPv6, jumped to from `POSTROUTING`. `NFLOG` never decides about a packet, and drops the copies
//! while nobody reads them.
//!
//! There a packet has passed the firewall, so one that it drops isn't copied. It still has the
//! client's own address, as source NAT comes later. What the gateway sends itself is left out.
//!
//! It is there while a connection to the helper asks for it, and only while the kernel counts each
//! connection's packets already: `connbytes` needs that, and loading a rule with it would switch it
//! on for the whole gateway.

use std::collections::BTreeMap;
use std::time::Duration;

use picket_helper_api::names::{ACCOUNTING_OFF, DISABLED, NFLOG_GROUP, RuleResponse};

use crate::backend::Backend;
use crate::engine::Engine;
use crate::iptables::model::{Rule, Table, norm_text};
use crate::iptables::{Family, TableName};

pub const NAMES: &str = "PICKET-NAMES";
const HOOK: &str = "POSTROUTING";
/// The jump to the chain, as `iptables-save` prints it.
const JUMP: &str = "-m addrtype ! --src-type LOCAL -j PICKET-NAMES";
/// A jump behind a rule that takes every packet goes back to the front at most this often: whoever
/// put that rule there may do so again each time.
const MOVE_EVERY: Duration = Duration::from_secs(600);
/// Deepest chain looked into for such a rule.
const MAX_DEPTH: usize = 16;

/// The first 10 packets of each connection to a web server, in both directions, as `iptables-save`
/// prints the rules.
fn rules() -> [String; 2] {
    [("tcp", "80,443"), ("udp", "443")].map(|(proto, ports)| {
        format!(
            "-p {proto} -m multiport --ports {ports} -m connbytes --connbytes 1:10 --connbytes-mode packets \
             --connbytes-dir both -j NFLOG --nflog-group {NFLOG_GROUP}"
        )
    })
}

/// How a `mangle` table has the rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Found {
    /// Nothing of it.
    Nothing,
    /// Not as it should be.
    Broken,
    /// As it should be, but a rule before the jump takes every packet.
    Behind,
    Right,
}

fn is(r: &Rule, text: &str) -> bool {
    r.norm().is_some_and(|n| n == norm_text(text))
}

/// The rules that lead to Picket's chain, with the chain each is in.
fn jumps(t: &Table) -> impl Iterator<Item = (&str, &Rule)> {
    let ours = |r: &&Rule| r.target_name() == Some(NAMES);
    t.chains
        .iter()
        .flat_map(move |c| c.rules.iter().filter(ours).map(|r| (c.name.as_str(), r)))
}

fn find(t: &Table) -> Found {
    let rules = rules();
    let Some(held) = t.chain(NAMES) else {
        return Found::Nothing;
    };
    let complete =
        held.rules.len() == rules.len() && held.rules.iter().zip(&rules).all(|(r, want)| is(r, want));
    let hook = t.chain(HOOK).map_or(&[][..], |c| &c.rules);
    match hook.iter().position(|r| is(r, JUMP)) {
        Some(at) if complete && jumps(t).count() == 1 => {
            if take_all(t, &hook[..at], 0) {
                Found::Behind
            } else {
                Found::Right
            }
        }
        _ => Found::Broken,
    }
}

/// Whether no packet gets past `rules`, by one without a condition. They are the hook's at depth 0, else
/// a chain's that leads back.
fn take_all(t: &Table, rules: &[Rule], depth: usize) -> bool {
    for r in rules {
        let Some(spec) = r.spec() else { continue };
        let goto = spec.target.as_ref().is_some_and(|x| x.goto);
        if !spec.matches_everything() {
            // Some packets may leave the chain here.
            if depth > 0 && (goto || spec.target_name() == Some("RETURN")) {
                return false;
            }
            continue;
        }
        match spec.target_name() {
            Some("ACCEPT" | "DROP" | "NFQUEUE") => return true,
            Some("RETURN") => return depth == 0,
            Some(chain) if depth < MAX_DEPTH => {
                let taken = t.chain(chain).is_some_and(|c| take_all(t, &c.rules, depth + 1));
                // A goto doesn't come back to this chain, only to the one before.
                if taken || goto {
                    return taken || depth == 0;
                }
            }
            _ => {}
        }
    }
    false
}

/// What brings `t` to having the rule, at the front (`want`), or nothing of it.
fn change(t: &Table, want: bool) -> String {
    let mut text = format!("*mangle\n:{NAMES} - [0:0]\n-F {NAMES}\n");
    for (chain, r) in jumps(t) {
        text.push_str(&format!("-D {chain} {}\n", r.args_text().unwrap_or_default()));
    }
    if want {
        for r in rules() {
            text.push_str(&format!("-A {NAMES} {r}\n"));
        }
        text.push_str(&format!("-I {HOOK} 1 {JUMP}\n"));
    } else {
        text.push_str(&format!("-X {NAMES}\n"));
    }
    text.push_str("COMMIT\n");
    text
}

/// The state of the rule, for [`Engine`].
pub(crate) struct Copies {
    /// Something of it may be in the kernel; also after an earlier run of the helper.
    pub left: bool,
    /// A read or a write failed: tried again at the next pass.
    pub failed: bool,
    /// When each table's jump last went back to the front.
    moved: BTreeMap<Family, Duration>,
    response: RuleResponse,
}

impl Default for Copies {
    fn default() -> Self {
        Self {
            left: true,
            failed: false,
            moved: BTreeMap::new(),
            response: RuleResponse::default(),
        }
    }
}

impl<B: Backend> Engine<B> {
    /// Sets the rule or takes it away, as the connections to the helper want it now. Returns
    /// whether it wrote to a table.
    pub(crate) fn sync_copies(&mut self) -> bool {
        self.set_copies(self.shared.copies_wanted())
    }

    pub(crate) fn set_copies(&mut self, wanted: bool) -> bool {
        if !wanted && !self.copies.left {
            return false;
        }
        let why = if !wanted {
            None
        } else if self.disabled() {
            Some(DISABLED.to_owned())
        } else {
            match self.b.conntrack_accounting() {
                Ok(true) => None,
                Ok(false) => Some(ACCOUNTING_OFF.to_owned()),
                Err(e) => Some(format!("the kernel's packet counting can't be read: {e}")),
            }
        };
        let want = wanted && why.is_none();
        let mut wrote = false;
        let mut failure = None;
        for f in Family::BOTH {
            if let Err(e) = self.copies_in(f, want, &mut wrote) {
                failure = Some(format!("the {} mangle table: {e}", f.label()));
            }
        }
        self.copies.left = want || failure.is_some();
        self.copies.failed = failure.is_some();
        let reason = failure.or(why);
        let response = RuleResponse {
            in_place: want && reason.is_none(),
            reason,
        };
        if response != self.copies.response {
            tracing::info!(in_place = response.in_place, reason = ?response.reason, "the rule for connection names");
            self.copies.response = response;
        }
        wrote
    }

    fn copies_in(&mut self, f: Family, want: bool, wrote: &mut bool) -> Result<(), String> {
        const BEHIND: &str = "a rule before Picket's takes every packet";
        let read = |b: &B| -> Result<Table, String> {
            let text = match b.save(f, TableName::Mangle) {
                // Nothing can be left in a table the kernel doesn't have.
                Err(e) if !want && e.no_such_table() => String::new(),
                r => r.map_err(|e| e.code().to_owned())?,
            };
            Table::parse(&text).map_err(|e| e.to_string())
        };
        let wanted = if want { Found::Right } else { Found::Nothing };
        let table = read(&self.b)?;
        let found = find(&table);
        if found == wanted {
            return Ok(());
        }
        let now = self.b.mono();
        let behind = want && found == Found::Behind;
        let moved = self.copies.moved.get(&f);
        if behind && moved.is_some_and(|at| now.saturating_sub(*at) < MOVE_EVERY) {
            return Err(BEHIND.into());
        }
        *wrote = true;
        self.b
            .restore(f, &change(&table, want))
            .map_err(|e| e.code().to_owned())?;
        if behind {
            self.copies.moved.insert(f, now);
        }
        match find(&read(&self.b)?) {
            found if found == wanted => Ok(()),
            Found::Behind if want => Err(BEHIND.into()),
            _ => Err("something else changed it".into()),
        }
    }

    /// Answers a connection that asked for the rule, or no longer does.
    pub(crate) fn copies(&mut self) -> RuleResponse {
        self.sync_copies();
        self.copies.response.clone()
    }
}
