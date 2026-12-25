//! The rule that copies the first packets of new connections for the reader of names
//! (`docs/decisions/0330-names-seen-by-a-sensor.md`): a chain of its own in the `mangle` table, IPv4
//! and IPv6, jumped to from `FORWARD`. `NFLOG` never decides about a packet, and drops the copies
//! while nobody reads them.
//!
//! It is there while a connection to the helper asks for it, and only while the kernel counts each
//! connection's packets already: `connbytes` needs that, and loading a rule with it would switch it
//! on for the whole gateway.

use picket_helper_api::names::{ACCOUNTING_OFF, DISABLED, NFLOG_GROUP, RuleResponse};

use crate::backend::Backend;
use crate::engine::Engine;
use crate::iptables::model::{Table, norm_text};
use crate::iptables::{Family, TableName};

pub const NAMES: &str = "PICKET-NAMES";
const HOOK: &str = "FORWARD";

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

/// What brings `t` to having the rule (`want`) or nothing of it; `None` if it is so already.
fn fix(t: &Table, want: bool) -> Option<String> {
    let jump = format!("-j {NAMES}");
    let is = |r: &crate::iptables::model::Rule, text: &str| r.norm().is_some_and(|n| n == norm_text(text));
    let jumps = t
        .chain(HOOK)
        .map_or(0, |c| c.rules.iter().filter(|r| is(r, &jump)).count());
    let held = t.chain(NAMES);
    let rules = rules();
    let complete = held.is_some_and(|c| {
        c.rules.len() == rules.len() && c.rules.iter().zip(&rules).all(|(r, want)| is(r, want))
    });
    if want && complete && jumps == 1 || !want && held.is_none() && jumps == 0 {
        return None;
    }
    let mut text = format!("*mangle\n:{NAMES} - [0:0]\n-F {NAMES}\n");
    for _ in 0..jumps {
        text.push_str(&format!("-D {HOOK} {jump}\n"));
    }
    if want {
        for r in rules {
            text.push_str(&format!("-A {NAMES} {r}\n"));
        }
        text.push_str(&format!("-I {HOOK} 1 {jump}\n"));
    } else {
        text.push_str(&format!("-X {NAMES}\n"));
    }
    text.push_str("COMMIT\n");
    Some(text)
}

/// The state of the rule, for [`Engine`].
pub(crate) struct Copies {
    /// Something of it may be in the kernel; also after an earlier run of the helper.
    pub left: bool,
    /// A read or a write failed: tried again at the next pass.
    pub failed: bool,
    response: RuleResponse,
}

impl Default for Copies {
    fn default() -> Self {
        Self {
            left: true,
            failed: false,
            response: RuleResponse::default(),
        }
    }
}

impl<B: Backend> Engine<B> {
    /// Sets the rule or takes it away, as the connections to the helper want it now. Returns
    /// whether it wrote to a table.
    pub(crate) fn sync_copies(&mut self) -> bool {
        let wanted = self.shared.copies_wanted();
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

    fn copies_in(&self, f: Family, want: bool, wrote: &mut bool) -> Result<(), String> {
        let read = || -> Result<Table, String> {
            let text = match self.b.save(f, TableName::Mangle) {
                // Nothing can be left in a table the kernel doesn't have.
                Err(e) if !want && e.no_such_table() => String::new(),
                r => r.map_err(|e| e.code().to_owned())?,
            };
            Table::parse(&text).map_err(|e| e.to_string())
        };
        let Some(text) = fix(&read()?, want) else {
            return Ok(());
        };
        *wrote = true;
        self.b.restore(f, &text).map_err(|e| e.code().to_owned())?;
        match fix(&read()?, want) {
            None => Ok(()),
            Some(_) => Err("something else changed it".into()),
        }
    }

    /// Answers a connection that asked for the rule, or no longer does.
    pub(crate) fn copies(&mut self) -> RuleResponse {
        self.sync_copies();
        self.copies.response.clone()
    }
}
