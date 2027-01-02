use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ipnet::{IpNet, Ipv4Net};
use picket_unifi::ledger::{ResourceKind, StateLedger};

use crate::boots;
use crate::command::{system_command, timed_out};
use crate::config::{GuardConfig, Mode, Proto, ResolvedUids, ensure_config_unchanged, iface_pattern_matches};
use crate::fail_fast;
use crate::state::{
    ControllerLock, acquire_controller_lock, forget_snat_targets, load_ledger, try_acquire_controller_lock,
};

pub const USERSPACE_UID_RANGE: &str = "0-4294967294";
pub const RAW_CHAINS: [&str; 4] = [
    "PICKET-EGRESS",
    "PICKET-EGRESS-BASE",
    "PICKET-EGRESS-SELF",
    "PICKET-EGRESS-UNIFI",
];
pub const NAT_CHAIN: &str = "PICKET-EGRESS-NAT";
const ATOMIC_RESTORE_ATTEMPTS: usize = 3;
const MAX_HOOK_DELETE_ITERATIONS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub fn iptables_bin(self) -> &'static str {
        match self {
            Self::V4 => "iptables",
            Self::V6 => "ip6tables",
        }
    }

    pub fn restore_bin(self) -> &'static str {
        match self {
            Self::V4 => "iptables-restore",
            Self::V6 => "ip6tables-restore",
        }
    }

    pub fn save_bin(self) -> &'static str {
        match self {
            Self::V4 => "iptables-save",
            Self::V6 => "ip6tables-save",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::V4 => "IPv4",
            Self::V6 => "IPv6",
        }
    }
}

fn format_proto_args(proto: Proto, dport: Option<u16>) -> String {
    match (proto, dport) {
        (Proto::All, _) => String::new(),
        (Proto::Tcp, Some(p)) => format!(" -p tcp -m tcp --dport {p}"),
        (Proto::Tcp, None) => " -p tcp -m tcp".to_string(),
        (Proto::Udp, Some(p)) => format!(" -p udp -m udp --dport {p}"),
        (Proto::Udp, None) => " -p udp -m udp".to_string(),
        (Proto::Icmp, _) => " -p icmp".to_string(),
        (Proto::IcmpV6, _) => " -p ipv6-icmp".to_string(),
        (Proto::Esp, _) => " -p esp".to_string(),
        (Proto::Gre, _) => " -p gre".to_string(),
    }
}

fn format_dst_arg(dst: IpNet) -> String {
    if dst.prefix_len() == 0 {
        String::new()
    } else {
        format!(" -d {dst}")
    }
}

fn push_raw_base(lines: &mut Vec<String>, cfg: &GuardConfig, family: Family) {
    lines.push("-A PICKET-EGRESS-BASE -o lo -j ACCEPT".to_string());
    for iface in &cfg.lan_interfaces {
        lines.push(format!("-A PICKET-EGRESS-BASE -o {iface} -j ACCEPT"));
    }

    match family {
        Family::V4 => {
            lines.push(format!(
                "-A PICKET-EGRESS-BASE -p tcp -m tcp ! --tcp-flags FIN,SYN,RST,ACK SYN -m owner ! --uid-owner {USERSPACE_UID_RANGE} -j ACCEPT"
            ));
            for icmp_type in [3_u8, 11, 12] {
                lines.push(format!(
                    "-A PICKET-EGRESS-BASE -p icmp -m icmp --icmp-type {icmp_type} -m owner ! --uid-owner {USERSPACE_UID_RANGE} -j ACCEPT"
                ));
            }
        }
        Family::V6 => {
            lines.push("-A PICKET-EGRESS-BASE -d fe80::/10 -j ACCEPT".to_string());
            lines.push("-A PICKET-EGRESS-BASE -d ff02::/16 -j ACCEPT".to_string());
            // Link-local / multicast NDP is already covered above; restrict non-link-local NDP
            // (e.g., unicast NUD / DAD) strictly to kernel-originated packets.
            for ndp_type in [133_u8, 134, 135, 136] {
                lines.push(format!(
                    "-A PICKET-EGRESS-BASE -p ipv6-icmp -m icmp6 --icmpv6-type {ndp_type} -m owner ! --uid-owner {USERSPACE_UID_RANGE} -j ACCEPT"
                ));
            }
            lines.push(format!(
                "-A PICKET-EGRESS-BASE -p tcp -m tcp ! --tcp-flags FIN,SYN,RST,ACK SYN -m owner ! --uid-owner {USERSPACE_UID_RANGE} -j ACCEPT"
            ));
            for icmpv6_type in [1_u8, 2, 3, 4] {
                lines.push(format!(
                    "-A PICKET-EGRESS-BASE -p ipv6-icmp -m icmp6 --icmpv6-type {icmpv6_type} -m owner ! --uid-owner {USERSPACE_UID_RANGE} -j ACCEPT"
                ));
            }
        }
    }
}

fn push_raw_self(lines: &mut Vec<String>, cfg: &GuardConfig, family: Family) {
    let allow_rules = match family {
        Family::V4 => &cfg.picket.allow_v4,
        Family::V6 => &cfg.picket.allow_v6,
    };
    for rule in allow_rules {
        let dst_arg = format_dst_arg(rule.dst);
        let proto_args = format_proto_args(rule.proto, rule.dport);
        lines.push(format!("-A PICKET-EGRESS-SELF{dst_arg}{proto_args} -j ACCEPT"));
    }
    match cfg.mode {
        Mode::Enforce => lines.push("-A PICKET-EGRESS-SELF -j DROP".to_string()),
        Mode::Monitor => {
            lines.push(
                "-A PICKET-EGRESS-SELF -m limit --limit 10/min --limit-burst 20 -j LOG --log-prefix \"PICKET-EGRESS-SELF-MON: \""
                    .to_string(),
            );
            lines.push("-A PICKET-EGRESS-SELF -j ACCEPT".to_string());
        }
    }
}

fn push_raw_unifi(lines: &mut Vec<String>, cfg: &GuardConfig, uids: &ResolvedUids, family: Family) {
    if cfg.unifi.allow_dhcp {
        match family {
            Family::V4 => lines.push(
                "-A PICKET-EGRESS-UNIFI -p udp -m udp --sport 68 --dport 67 -m owner --uid-owner 0 -j ACCEPT"
                    .to_string(),
            ),
            Family::V6 => lines.push(
                "-A PICKET-EGRESS-UNIFI -p udp -m udp --sport 546 --dport 547 -m owner --uid-owner 0 -j ACCEPT"
                    .to_string(),
            ),
        }
    }

    for ip in &cfg.unifi.wan_sla_icmp {
        match (family, ip) {
            (Family::V4, IpAddr::V4(v4)) => lines.push(format!(
                "-A PICKET-EGRESS-UNIFI -d {v4}/32 -p icmp -m icmp --icmp-type 8 -m owner --uid-owner 0 -j ACCEPT"
            )),
            (Family::V6, IpAddr::V6(v6)) => lines.push(format!(
                "-A PICKET-EGRESS-UNIFI -d {v6}/128 -p ipv6-icmp -m icmp6 --icmpv6-type 128 -m owner --uid-owner 0 -j ACCEPT"
            )),
            _ => {}
        }
    }

    if let Some(ntp_uid) = uids.ntp_uid {
        for ip in &cfg.unifi.ntp_servers {
            match (family, ip) {
                (Family::V4, IpAddr::V4(v4)) => lines.push(format!(
                    "-A PICKET-EGRESS-UNIFI -d {v4}/32 -p udp -m udp --dport 123 -m owner --uid-owner {ntp_uid} -j ACCEPT"
                )),
                (Family::V6, IpAddr::V6(v6)) => lines.push(format!(
                    "-A PICKET-EGRESS-UNIFI -d {v6}/128 -p udp -m udp --dport 123 -m owner --uid-owner {ntp_uid} -j ACCEPT"
                )),
                _ => {}
            }
        }
    }

    for (idx, extra) in cfg.unifi.extra_allow.iter().enumerate() {
        let matches_family = matches!(
            (family, extra.dst),
            (Family::V4, IpNet::V4(_)) | (Family::V6, IpNet::V6(_))
        );
        if !matches_family {
            continue;
        }
        let owner_args = if extra.kernel {
            format!(" -m owner ! --uid-owner {USERSPACE_UID_RANGE}")
        } else {
            let Some(&uid) = uids.extra_uids.get(&idx) else {
                continue;
            };
            format!(" -m owner --uid-owner {uid}")
        };
        let dst_arg = format_dst_arg(extra.dst);
        let proto_args = format_proto_args(extra.proto, extra.dport);
        let comment_args = if extra.comment.is_empty() {
            String::new()
        } else {
            format!(" -m comment --comment \"{}\"", extra.comment)
        };
        lines.push(format!(
            "-A PICKET-EGRESS-UNIFI{dst_arg}{proto_args}{owner_args}{comment_args} -j ACCEPT"
        ));
    }
}

/// Render an atomic `iptables-restore --noflush` / `ip6tables-restore --noflush` `*raw` ruleset.
pub fn render_raw_rules(cfg: &GuardConfig, uids: &ResolvedUids, family: Family) -> String {
    let mut lines: Vec<String> = Vec::with_capacity(48);
    lines.push("*raw".to_string());
    for chain in RAW_CHAINS {
        lines.push(format!(":{chain} - [0:0]"));
    }
    for chain in RAW_CHAINS {
        lines.push(format!("-F {chain}"));
    }

    // Top-level dispatch chain
    lines.push("-A PICKET-EGRESS -j PICKET-EGRESS-BASE".to_string());
    lines.push(format!(
        "-A PICKET-EGRESS -m owner --uid-owner {} -j PICKET-EGRESS-SELF",
        uids.picket_uid
    ));
    lines.push("-A PICKET-EGRESS -j PICKET-EGRESS-UNIFI".to_string());
    match cfg.mode {
        Mode::Enforce => lines.push("-A PICKET-EGRESS -j DROP".to_string()),
        Mode::Monitor => {
            lines.push(
                "-A PICKET-EGRESS -m limit --limit 10/min --limit-burst 20 -j LOG --log-prefix \"PICKET-EGRESS-MON: \""
                    .to_string(),
            );
            lines.push("-A PICKET-EGRESS -j ACCEPT".to_string());
        }
    }

    push_raw_base(&mut lines, cfg, family);
    push_raw_self(&mut lines, cfg, family);
    push_raw_unifi(&mut lines, cfg, uids, family);

    lines.push("COMMIT".to_string());
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// Render IPv4 `*nat` chain `PICKET-EGRESS-NAT` exempting Picket's UID and root DHCPv4
/// renewals from the UniFi SNAT backstop.
pub fn render_nat_exemption(cfg: &GuardConfig, uids: &ResolvedUids) -> String {
    let mut lines = vec![
        "*nat".to_string(),
        format!(":{NAT_CHAIN} - [0:0]"),
        format!("-F {NAT_CHAIN}"),
    ];
    if cfg.wan_interfaces.is_empty() {
        lines.push(format!("-A {NAT_CHAIN} -o lo -j RETURN"));
        for lan_if in &cfg.lan_interfaces {
            lines.push(format!("-A {NAT_CHAIN} -o {lan_if} -j RETURN"));
        }
        if cfg.unifi.allow_dhcp {
            lines.push(format!(
                "-A {NAT_CHAIN} -p udp -m udp --sport 68 --dport 67 -m owner --uid-owner 0 -j ACCEPT"
            ));
        }
        lines.push(format!(
            "-A {NAT_CHAIN} -m owner --uid-owner {} -j MASQUERADE",
            uids.picket_uid
        ));
    } else {
        for wan_if in &cfg.wan_interfaces {
            if cfg.unifi.allow_dhcp {
                lines.push(format!(
                    "-A {NAT_CHAIN} -o {wan_if} -p udp -m udp --sport 68 --dport 67 -m owner --uid-owner 0 -j ACCEPT"
                ));
            }
            lines.push(format!(
                "-A {NAT_CHAIN} -o {wan_if} -m owner --uid-owner {} -j MASQUERADE",
                uids.picket_uid
            ));
        }
    }
    lines.push("COMMIT".to_string());
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// Insert spec-based hook maintenance lines before `COMMIT` so chain population and hook
/// placement happen in one atomic `iptables-restore --noflush` transaction.
pub fn build_atomic_restore(
    base_rules: &str,
    parent_chain: &str,
    target: &str,
    existing_parent_rules: &[String],
) -> Result<String> {
    let expected = format!("-A {parent_chain} -j {target}");
    let count = existing_parent_rules.iter().filter(|r| *r == &expected).count();
    if count == 1 && existing_parent_rules.first().is_some_and(|r| r == &expected) {
        return Ok(base_rules.to_string());
    }

    let mut lines: Vec<String> = base_rules.lines().map(ToString::to_string).collect();
    let Some(commit_pos) = lines.iter().rposition(|l| l.trim() == "COMMIT") else {
        bail!("rendered ruleset missing COMMIT line");
    };
    let mut hook_lines = Vec::with_capacity(count + 1);
    for _ in 0..count {
        hook_lines.push(format!("-D {parent_chain} -j {target}"));
    }
    hook_lines.push(format!("-I {parent_chain} 1 -j {target}"));
    lines.splice(commit_pos..commit_pos, hook_lines);
    let mut out = lines.join("\n");
    out.push('\n');
    Ok(out)
}

/// More than the 10 s that `iptables -w 10` waits for its own lock.
const TOOL_LIMIT: Duration = Duration::from_secs(15);

fn run_cmd(bin: &str, args: &[&str], stdin_data: Option<&str>) -> Result<std::process::Output> {
    system_command(bin)
        .args(args)
        .limit(TOOL_LIMIT)
        .output_for(stdin_data.unwrap_or_default())
        .with_context(|| format!("failed to run {bin}"))
}

fn run_checked(bin: &str, args: &[&str], stdin_data: Option<&str>) -> Result<String> {
    let out = run_cmd(bin, args, stdin_data)?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "{bin} {} failed ({}): {}",
            args.join(" "),
            out.status,
            stderr.trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn modprobe_best_effort() {
    for module in ["iptable_raw", "ip6table_raw", "xt_owner"] {
        drop(
            system_command("modprobe")
                .arg(module)
                .limit(Duration::from_secs(5))
                .output(),
        );
    }
}

pub fn parse_chain_rules(stdout: &str, chain: &str) -> Vec<String> {
    let prefix = format!("-A {chain} ");
    stdout
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with(&prefix))
        .map(ToString::to_string)
        .collect()
}

/// Splits a rule line at whitespace outside double quotes, in which a backslash escapes the next
/// character. The quotes and backslashes stay in the tokens.
fn rule_tokens(line: &str) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                cur.push(ch);
            }
            '\\' if in_quotes => {
                cur.push(ch);
                cur.extend(chars.next());
            }
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

pub fn canonicalize_rule_line(line: &str) -> String {
    let mut tokens = rule_tokens(line);

    // iptables -S omits quotes around single-word --comment values (e.g. `--comment wg-peer`
    // instead of `--comment "wg-peer"`), while keeping quotes around values containing spaces.
    for i in 1..tokens.len() {
        if tokens[i - 1] == "--comment"
            && let Some(inner) = tokens[i].strip_prefix('"').and_then(|s| s.strip_suffix('"'))
            && !inner.chars().any(char::is_whitespace)
        {
            tokens[i] = inner.to_string();
        }
    }

    tokens
        .join(" ")
        .replace("! --syn", "! --tcp-flags FIN,SYN,RST,ACK SYN")
        .replace(" -d 0.0.0.0/0", "")
        .replace(" -d ::/0", "")
}

fn extract_expected_chains(rendered_restore: &str, chains: &[&str]) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> =
        chains.iter().map(|c| ((*c).to_string(), Vec::new())).collect();
    for line in rendered_restore.lines().map(str::trim) {
        for chain in chains {
            let prefix = format!("-A {chain} ");
            if line.starts_with(&prefix)
                && let Some(entry) = map.get_mut(*chain)
            {
                entry.push(canonicalize_rule_line(line));
            }
        }
    }
    map
}

/// Parsed, fail-closed snapshot of one table from `iptables-save -t <table>` /
/// `ip6tables-save -t <table>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableDump {
    pub table: String,
    pub declared_chains: BTreeSet<String>,
    pub rules_by_chain: BTreeMap<String, Vec<String>>,
}

impl TableDump {
    pub fn chain_rules(&self, chain: &str) -> &[String] {
        self.rules_by_chain.get(chain).map_or(&[], Vec::as_slice)
    }

    pub fn all_rules(&self) -> impl Iterator<Item = &str> {
        self.rules_by_chain
            .values()
            .flat_map(|rules| rules.iter().map(String::as_str))
    }
}

fn parse_target_table_line(
    line: &str,
    expected_table: &str,
    declared_chains: &mut BTreeSet<String>,
    rules_by_chain: &mut BTreeMap<String, Vec<String>>,
) -> Result<bool> {
    if line == "COMMIT" {
        return Ok(true);
    }
    if let Some(rest) = line.strip_prefix(':') {
        let mut parts = rest.split_whitespace();
        let (Some(chain), Some(_policy)) = (parts.next(), parts.next()) else {
            bail!("malformed chain declaration in *{expected_table} output: {line:?}");
        };
        declared_chains.insert(chain.to_string());
        return Ok(false);
    }
    if let Some(rest) = line.strip_prefix("-A ") {
        let Some(chain) = rest.split_whitespace().next() else {
            bail!("malformed rule line in *{expected_table} output: {line:?}");
        };
        rules_by_chain
            .entry(chain.to_string())
            .or_default()
            .push(line.to_string());
        return Ok(false);
    }
    bail!("unexpected line in *{expected_table} iptables-save output: {line:?}")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SaveSection {
    Outside,
    Target,
    Other,
}

fn enter_save_table_section(
    line: &str,
    expected_table: &str,
    expected_header: &str,
    current: SaveSection,
    completed: bool,
) -> Result<SaveSection> {
    if current == SaveSection::Target {
        bail!("unterminated *{expected_table} section before '{line}' in iptables-save output");
    }
    if line != expected_header {
        return Ok(SaveSection::Other);
    }
    if completed {
        bail!("duplicate *{expected_table} section in iptables-save output");
    }
    Ok(SaveSection::Target)
}

/// Parses `iptables-save -t <table>` / `ip6tables-save -t <table>` output (without `-c`).
/// Fails closed on empty, truncated, duplicate, or malformed output, or if `required_parent`
/// is missing from the table's `:CHAIN` declarations.
pub fn parse_table_save(
    stdout: &str,
    expected_table: &str,
    required_parent: Option<&str>,
) -> Result<TableDump> {
    let expected_header = format!("*{expected_table}");
    let mut section = SaveSection::Outside;
    let mut completed = false;
    let mut declared_chains = BTreeSet::new();
    let mut rules_by_chain: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for line in stdout.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('*') {
            section = enter_save_table_section(line, expected_table, &expected_header, section, completed)?;
            continue;
        }

        match section {
            SaveSection::Outside => {
                bail!("unexpected line outside table in iptables-save output: {line:?}");
            }
            SaveSection::Other if line == "COMMIT" => section = SaveSection::Outside,
            SaveSection::Other => {}
            SaveSection::Target
                if parse_target_table_line(
                    line,
                    expected_table,
                    &mut declared_chains,
                    &mut rules_by_chain,
                )? =>
            {
                completed = true;
                section = SaveSection::Outside;
            }
            SaveSection::Target => {}
        }
    }

    if section == SaveSection::Target || !completed {
        bail!(
            "incomplete *{expected_table} iptables-save output (missing *{expected_table} section or COMMIT)"
        );
    }
    if let Some(parent) = required_parent
        && !declared_chains.contains(parent)
    {
        bail!("*{expected_table} iptables-save output missing parent chain :{parent}");
    }

    Ok(TableDump {
        table: expected_table.to_string(),
        declared_chains,
        rules_by_chain,
    })
}

fn dump_live_table(family: Family, table: &str, required_parent: Option<&str>) -> Result<TableDump> {
    let stdout = run_checked(family.save_bin(), &["-t", table], None)?;
    parse_table_save(&stdout, table, required_parent)
}

/// Pure verifier for one parsed `iptables-save` table snapshot (parent chain + managed chains).
pub fn verify_table_snapshot(
    label: &str,
    parent_chain: &str,
    chains: &[&str],
    dump: &TableDump,
    rendered_restore: &str,
) -> Vec<String> {
    let mut failures = Vec::new();
    let Some(&top_chain) = chains.first() else {
        return failures;
    };

    let expected_jump = format!("-A {parent_chain} -j {top_chain}");
    let parent_rules = dump.chain_rules(parent_chain);
    let jump_count = parent_rules.iter().filter(|r| *r == &expected_jump).count();
    if !parent_rules.first().is_some_and(|r| r == &expected_jump) {
        failures.push(format!(
            "{label}: missing top-level jump '{expected_jump}' at position 1"
        ));
    } else if jump_count != 1 {
        failures.push(format!(
            "{label}: expected 1 '{expected_jump}' jump in {parent_chain}, found {jump_count}"
        ));
    }

    let expected_map = extract_expected_chains(rendered_restore, chains);
    for chain in chains {
        if !dump.declared_chains.contains(*chain) {
            failures.push(format!("{label}: chain {chain} is missing"));
            continue;
        }
        let actual_rules: Vec<String> = dump
            .chain_rules(chain)
            .iter()
            .map(|l| canonicalize_rule_line(l))
            .collect();
        let expected_rules = expected_map.get(*chain).cloned().unwrap_or_default();
        if actual_rules != expected_rules {
            failures.push(format!(
                "{label}: chain {chain} rules differ from config (active={}, expected={})",
                actual_rules.len(),
                expected_rules.len()
            ));
        }
    }

    failures
}

pub struct VerifiedRules {
    pub failures: Vec<String>,
    pub nat_dump: Option<TableDump>,
}

/// Verifies IPv4 `*raw`, IPv6 `*raw`, and IPv4 `*nat` via three lock-free `*-save` snapshots.
/// Returns the parsed IPv4 `*nat` snapshot when available so `check` can reuse it for Layer 2
/// SNAT coverage inspection within the same verification pass.
pub fn verify_applied_rules_with_nat(
    cfg: &GuardConfig,
    uids: &ResolvedUids,
    state_path: &Path,
) -> VerifiedRules {
    let mut failures = Vec::new();
    for family in [Family::V4, Family::V6] {
        let rendered = render_raw_rules(cfg, uids, family);
        let label = format!("{} *raw", family.label());
        match dump_live_table(family, "raw", Some("OUTPUT")) {
            Ok(dump) => {
                failures.extend(verify_table_snapshot(
                    &label,
                    "OUTPUT",
                    &RAW_CHAINS,
                    &dump,
                    &rendered,
                ));
            }
            Err(err) => failures.push(format!("{label}: failed reading table: {err:#}")),
        }
    }

    let nat_dump = match dump_live_table(Family::V4, "nat", Some("POSTROUTING")) {
        Ok(dump) => {
            // A disabled backstop still needs the exemption while kernel *nat SNATs to the
            // configured target or to an earlier recorded one.
            let need_nat = if cfg.backstop.enabled {
                true
            } else {
                match retained_active_snat_targets(cfg.backstop.blackhole_ipv4, state_path, &dump) {
                    Ok(active) => !active.is_empty(),
                    Err(err) => {
                        failures.push(format!("IPv4 *nat: {err:#}"));
                        true
                    }
                }
            };
            if need_nat {
                let rendered_nat = render_nat_exemption(cfg, uids);
                failures.extend(verify_table_snapshot(
                    "IPv4 *nat",
                    "POSTROUTING",
                    &[NAT_CHAIN],
                    &dump,
                    &rendered_nat,
                ));
            }
            Some(dump)
        }
        Err(err) => {
            failures.push(format!(
                "IPv4 *nat: could not inspect existing NAT/SNAT rules: {err:#}"
            ));
            None
        }
    };

    VerifiedRules { failures, nat_dump }
}

/// Returns true iff IPv4 `*nat POSTROUTING` has `PICKET-EGRESS-NAT` at position 1 and its
/// rules match the rendered NAT exemption chain. Returns false on any inspection failure.
pub fn nat_exemption_active(cfg: &GuardConfig, uids: &ResolvedUids) -> bool {
    let Ok(dump) = dump_live_table(Family::V4, "nat", Some("POSTROUTING")) else {
        return false;
    };
    let rendered_nat = render_nat_exemption(cfg, uids);
    verify_table_snapshot("IPv4 *nat", "POSTROUTING", &[NAT_CHAIN], &dump, &rendered_nat).is_empty()
}

/// Whether the backstop's SNAT rules are loaded without the exception for Picket, so that Picket on
/// this gateway reaches nothing over IPv4 through a WAN. False if it can't tell. Without `picket_uid` an
/// exception for any user counts.
pub fn picket_is_cut_off(blackhole_ipv4: Ipv4Addr, picket_uid: Option<u32>) -> bool {
    dump_live_table(Family::V4, "nat", Some("POSTROUTING"))
        .is_ok_and(|dump| snat_without_exemption(&dump, blackhole_ipv4, picket_uid))
}

fn snat_without_exemption(nat_dump: &TableDump, blackhole_ipv4: Ipv4Addr, picket_uid: Option<u32>) -> bool {
    let jump = format!("-A POSTROUTING -j {NAT_CHAIN}");
    let picket_uid = picket_uid.map(|uid| uid.to_string());
    let exempts = |rule: &String| {
        let tokens = rule_tokens(rule);
        let after = |option: &str| tokens.windows(2).find(|w| w[0] == option).map(|w| w[1].clone());
        after("--uid-owner").is_some_and(|uid| picket_uid.as_ref().is_none_or(|picket| *picket == uid))
            && after("-j").is_some_and(|target| target == "MASQUERADE")
    };
    let exempt = nat_dump.chain_rules("POSTROUTING").contains(&jump)
        && nat_dump.chain_rules(NAT_CHAIN).iter().any(exempts);
    !exempt && table_has_active_backstop_snat(nat_dump, blackhole_ipv4)
}

/// Returns true iff a parsed IPv4 `*nat` snapshot contains any SNAT rule targeting `blackhole_ipv4`.
pub fn table_has_active_backstop_snat(nat_dump: &TableDump, blackhole_ipv4: Ipv4Addr) -> bool {
    nat_dump
        .all_rules()
        .any(|line| line_targets_snat_blackhole(line, blackhole_ipv4))
}

/// Returns true iff an `iptables -t nat -S` / `iptables-save -t nat` rule line jumps to `SNAT`
/// with `--to-source` targeting `blackhole_ipv4` (matching exact IP boundary, never a prefix such
/// as `.10`).
pub fn line_targets_snat_blackhole(line: &str, blackhole_ipv4: Ipv4Addr) -> bool {
    let tokens = rule_tokens(line);
    let has_snat_jump = tokens.windows(2).any(|w| w[0] == "-j" && w[1] == "SNAT");
    if !has_snat_jump {
        return false;
    }
    tokens
        .windows(2)
        .any(|w| w[0] == "--to-source" && snat_source_is(&w[1], blackhole_ipv4))
}

/// Returns true iff an SNAT source (`<ip>`, `<ip>:<port>` or `<ip>-<ip>`) starts at exactly `ip`.
pub fn snat_source_is(source: &str, ip: Ipv4Addr) -> bool {
    source
        .strip_prefix(&ip.to_string())
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(':') || rest.starts_with('-'))
}

/// Returns the members of `targets` that a parsed IPv4 `*nat` snapshot still SNATs to.
pub fn active_snat_targets(nat_dump: &TableDump, targets: &BTreeSet<Ipv4Addr>) -> BTreeSet<Ipv4Addr> {
    targets
        .iter()
        .copied()
        .filter(|target| table_has_active_backstop_snat(nat_dump, *target))
        .collect()
}

/// Reads kernel IPv4 `*nat` and returns the members of `targets` it still SNATs to.
pub fn live_active_snat_targets(targets: &BTreeSet<Ipv4Addr>) -> Result<BTreeSet<Ipv4Addr>> {
    let dump = dump_live_table(Family::V4, "nat", Some("POSTROUTING"))?;
    Ok(active_snat_targets(&dump, targets))
}

/// Returns the members of `targets` that UniFi SNAT backstop rules may still use: those a parsed
/// IPv4 `*nat` snapshot SNATs to, or all of them while `ledger` tracks backstop NAT rules or
/// firewall groups on the controller. UniFi loads rules into the kernel a few seconds after the
/// controller accepts them, and at boot only once it has started, so the kernel alone misses
/// them. The groups cover a NAT rule whose create reply was lost: they are recorded first. Once
/// they are gone too, the targets of untracked controller rules still count, for the same reason.
fn snat_targets_in_use(
    ledger: &StateLedger,
    targets: &BTreeSet<Ipv4Addr>,
    nat_dump: &TableDump,
) -> BTreeSet<Ipv4Addr> {
    let tracked = ledger
        .resources
        .iter()
        .any(|r| matches!(r.kind, ResourceKind::NatRule | ResourceKind::FirewallGroup));
    if tracked {
        targets.clone()
    } else {
        let mut in_use = active_snat_targets(nat_dump, targets);
        in_use.extend(targets.intersection(&ledger.untracked_snat_targets));
        in_use
    }
}

/// Returns the retained SNAT backstop targets, the configured `blackhole_ipv4` and the earlier ones
/// recorded in the state ledger, and those among them UniFi SNAT backstop rules may still use (see
/// [`snat_targets_in_use`]). While any are in use, removing `PICKET-EGRESS-NAT` would blackhole
/// Picket. Fails when the ledger cannot be read, so callers keep the exemption.
fn retained_snat_targets_in_use(
    blackhole_ipv4: Ipv4Addr,
    state_path: &Path,
    nat_dump: &TableDump,
) -> Result<(BTreeSet<Ipv4Addr>, BTreeSet<Ipv4Addr>)> {
    let ledger = load_ledger(state_path)?;
    let mut targets = ledger.backstop_snat_targets.clone();
    targets.insert(blackhole_ipv4);
    let in_use = snat_targets_in_use(&ledger, &targets, nat_dump);
    Ok((targets, in_use))
}

/// The retained SNAT backstop targets UniFi SNAT backstop rules may still use (see
/// [`retained_snat_targets_in_use`]).
pub fn retained_active_snat_targets(
    blackhole_ipv4: Ipv4Addr,
    state_path: &Path,
    nat_dump: &TableDump,
) -> Result<BTreeSet<Ipv4Addr>> {
    retained_snat_targets_in_use(blackhole_ipv4, state_path, nat_dump).map(|(_, in_use)| in_use)
}

/// Forgets the recorded SNAT backstop targets among `candidates` that a parsed IPv4 `*nat`
/// snapshot no longer SNATs to (see [`forget_snat_targets`] for `in_use`), and returns the
/// candidates it still SNATs to.
pub fn forget_converged_snat_targets(
    lock: &ControllerLock,
    state_path: &Path,
    candidates: &BTreeSet<Ipv4Addr>,
    nat_dump: &TableDump,
    in_use: Option<Ipv4Addr>,
) -> Result<BTreeSet<Ipv4Addr>> {
    let active = active_snat_targets(nat_dump, candidates);
    let gone: BTreeSet<Ipv4Addr> = candidates.difference(&active).copied().collect();
    if !gone.is_empty() {
        forget_snat_targets(lock, state_path, &gone, in_use)?;
    }
    Ok(active)
}

/// [`forget_converged_snat_targets`] against kernel IPv4 `*nat`.
pub fn forget_live_converged_snat_targets(
    lock: &ControllerLock,
    state_path: &Path,
    candidates: &BTreeSet<Ipv4Addr>,
    in_use: Option<Ipv4Addr>,
) -> Result<BTreeSet<Ipv4Addr>> {
    if candidates.is_empty() {
        return Ok(BTreeSet::new());
    }
    let dump = dump_live_table(Family::V4, "nat", Some("POSTROUTING"))?;
    forget_converged_snat_targets(lock, state_path, candidates, &dump, in_use)
}

/// What `apply` does with `PICKET-EGRESS-NAT` while the backstop is disabled.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DisabledBackstopNat {
    /// UniFi SNAT rules may still use these retained targets: keep the exemption.
    Keep(BTreeSet<Ipv4Addr>),
    /// Which targets kernel `*nat` SNATs to is unknown (this error): keep the exemption, since at
    /// boot UniFi may load a rule to a recorded target at any moment.
    KeepUnverified(String),
    /// Another command holds the controller lock and may be adding or removing UniFi SNAT rules:
    /// keep the exemption.
    KeepWhileLocked,
    /// Kernel `*nat` SNATs to none of these retained targets and the ledger records no UniFi SNAT
    /// rules: remove the exemption, then forget them.
    Remove(BTreeSet<Ipv4Addr>),
}

pub(crate) fn plan_disabled_backstop_nat(
    blackhole_ipv4: Ipv4Addr,
    state_path: &Path,
    nat_dump: Result<TableDump>,
) -> DisabledBackstopNat {
    let checked = nat_dump.and_then(|dump| retained_snat_targets_in_use(blackhole_ipv4, state_path, &dump));
    match checked {
        Ok((_, active)) if !active.is_empty() => DisabledBackstopNat::Keep(active),
        Ok((targets, _)) => DisabledBackstopNat::Remove(targets),
        Err(err) => DisabledBackstopNat::KeepUnverified(format!("{err:#}")),
    }
}

pub fn format_ip_set(ips: &BTreeSet<Ipv4Addr>) -> String {
    ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

/// Parses `ip -4 -o addr show scope global` output into the sorted, deduplicated set of
/// non-loopback, non-link-local IPv4 addresses currently assigned to the gateway itself.
pub fn parse_ip_addr_ipv4(ip_addr_stdout: &str, blackhole_ipv4: Ipv4Addr) -> Vec<Ipv4Addr> {
    let mut ips = BTreeSet::new();
    for line in ip_addr_stdout.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 4 {
            continue;
        }
        let iface = tokens[1];
        if iface == "lo" {
            continue;
        }
        let Some(inet_pos) = tokens.iter().position(|t| *t == "inet") else {
            continue;
        };
        let Some(cidr) = tokens.get(inet_pos + 1) else {
            continue;
        };
        let ip_str = cidr.split('/').next().unwrap_or(cidr);
        if let Ok(ip) = ip_str.parse::<Ipv4Addr>()
            && ip != blackhole_ipv4
            && !ip.is_loopback()
            && !ip.is_link_local()
            && !ip.is_unspecified()
            && !ip.is_multicast()
        {
            ips.insert(ip);
        }
    }
    ips.into_iter().collect()
}

pub fn detect_local_gateway_ipv4s(blackhole_ipv4: Ipv4Addr) -> Result<Vec<Ipv4Addr>> {
    let stdout = run_checked("ip", &["-4", "-o", "addr", "show", "scope", "global"], None)?;
    Ok(parse_ip_addr_ipv4(&stdout, blackhole_ipv4))
}

/// The source matches of one kernel SNAT rule. A packet must satisfy all of them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SourceMatches<S> {
    nets: Vec<Ipv4Net>,
    sets: Vec<S>,
}

/// Reads the source matches of a kernel SNAT rule, naming its ipsets, or `None` if the rule may
/// leave out some traffic from those sources.
///
/// UniFi writes the guard's rules as `-o WAN -m set --match-set GROUP src`, with a comment. Also
/// understood are what other source filters of a UniFi rule give (`-s ADDRESS`, or no source match
/// for any source) and several of these together. Any other match, such as a negated source, a
/// destination, a protocol or a mark, is unsupported. So is a chain other than POSTROUTING and
/// UniFi's own postrouting chains, or a range of target addresses. Such a rule covers no source,
/// since taking it for a full match could hide a gap.
fn parse_source_matches(line: &str) -> Option<SourceMatches<String>> {
    let tokens = rule_tokens(line);
    let mut tokens = tokens.iter().map(String::as_str);
    let mut matches = SourceMatches::default();
    loop {
        match tokens.next()? {
            "-j" => {
                // With an address range the kernel may pick another address than the blackhole.
                tokens.find(|token| *token == "--to-source")?;
                let target = tokens.next()?.split(':').next()?;
                return target.parse::<Ipv4Addr>().is_ok().then_some(matches);
            }
            // SNAT also works in INPUT, for traffic to the gateway itself, and in chains it calls.
            "-A" => {
                let chain = tokens.next()?;
                if chain != "POSTROUTING" && !chain.starts_with("UBIOS_POSTROUTING_") {
                    return None;
                }
            }
            "-o" => {
                tokens.next()?;
            }
            "!" if tokens.next()? == "-o" => {
                tokens.next()?;
            }
            "-s" => {
                let source = tokens.next()?;
                let net = source
                    .parse::<Ipv4Net>()
                    .or_else(|_| source.parse::<Ipv4Addr>().map(Ipv4Net::from));
                matches.nets.push(net.ok()?);
            }
            "-m" => match (tokens.next()?, tokens.next()?, tokens.next()?) {
                ("comment", "--comment", _) => {}
                ("set", "--match-set", name) if tokens.next()? == "src" => {
                    matches.sets.push(name.to_string());
                }
                _ => return None,
            },
            _ => return None,
        }
    }
}

impl SourceMatches<BTreeSet<Ipv4Addr>> {
    fn cover(&self, source: Ipv4Addr) -> bool {
        self.nets.iter().all(|net| net.contains(&source)) && self.sets.iter().all(|set| set.contains(&source))
    }
}

/// Parses `ipset list <name>` output, returning direct IPv4 host members and (for `Type: list:set`
/// meta-sets such as UniFi's `UBIOS_fw_group_*`) the names of referenced child sets.
pub fn parse_ipset_listing(ipset_stdout: &str) -> (BTreeSet<Ipv4Addr>, Vec<String>) {
    let mut members = BTreeSet::new();
    let mut child_sets = Vec::new();
    let mut is_list_set = false;
    let mut in_members = false;

    for line in ipset_stdout.lines() {
        let trimmed = line.trim();
        if let Some(kind) = trimmed.strip_prefix("Type:") {
            is_list_set = kind.trim() == "list:set";
            continue;
        }
        if trimmed == "Members:" {
            in_members = true;
            continue;
        }
        if !in_members || trimmed.is_empty() {
            continue;
        }
        let token = trimmed.split_whitespace().next().unwrap_or("");
        if is_list_set {
            if !token.is_empty() {
                child_sets.push(token.to_string());
            }
        } else if let Ok(ip) = token.parse::<Ipv4Addr>() {
            members.insert(ip);
        } else if let Ok(net) = token.parse::<Ipv4Net>()
            && net.prefix_len() == 32
        {
            members.insert(net.addr());
        }
    }
    (members, child_sets)
}

fn read_ipset_ipv4_members_with(
    set_name: &str,
    list_set: &mut impl FnMut(&str) -> Result<String>,
) -> Result<BTreeSet<Ipv4Addr>> {
    let stdout = list_set(set_name).with_context(|| format!("failed listing ipset '{set_name}'"))?;
    let (mut members, child_sets) = parse_ipset_listing(&stdout);
    // Expand 1 level of `list:set` (UniFi's `UBIOS_fw_group_N` wraps `UBIOS4fw_group_N` + `UBIOS6fw_group_N`).
    for child in child_sets {
        let child_stdout = list_set(&child)
            .with_context(|| format!("failed listing child ipset '{child}' referenced by '{set_name}'"))?;
        let (child_ips, _) = parse_ipset_listing(&child_stdout);
        members.extend(child_ips);
    }
    Ok(members)
}

/// Egress interfaces one kernel rule applies to, from its `-o` match.
#[derive(Clone, Debug, PartialEq, Eq)]
enum OutIfaceMatch {
    /// No `-o` match: every interface.
    Any,
    /// `-o NAME`, where NAME may end in the iptables `+` wildcard.
    Only(String),
    /// `! -o NAME`: every interface NAME does not match.
    Except(String),
}

impl OutIfaceMatch {
    /// iptables-save prints the interface matches before any `-m` module or the `-j` target, so
    /// the scan stops there and a comment cannot be read as `-o`.
    fn from_rule(line: &str) -> Self {
        let tokens: Vec<&str> = line
            .split_whitespace()
            .take_while(|token| !matches!(*token, "-m" | "-j"))
            .collect();
        let Some(pos) = tokens.iter().position(|token| *token == "-o") else {
            return Self::Any;
        };
        let Some(name) = tokens.get(pos + 1) else {
            return Self::Any;
        };
        let negated = pos > 0 && tokens[pos - 1] == "!";
        match (negated, *name) {
            // A bare `+` matches every interface.
            (false, "+") => Self::Any,
            (false, name) => Self::Only(name.to_string()),
            (true, name) => Self::Except(name.to_string()),
        }
    }

    fn applies_to(&self, iface: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Only(pattern) => iface_pattern_matches(pattern, iface),
            Self::Except(pattern) => !iface_pattern_matches(pattern, iface),
        }
    }

    /// Whether any interface can match: `! -o +` rules out every one.
    fn applies_somewhere(&self) -> bool {
        !matches!(self, Self::Except(pattern) if pattern == "+")
    }
}

/// The active Layer 2 SNAT backstop rules that can match some interface, each with its `-o` match
/// and its source matches (`None` when unsupported, see [`parse_source_matches`]): UniFi provisions one rule per WAN, so coverage
/// must be checked per uplink rather than as one union across uplinks. Separate rules add up.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BackstopSnatCoverage {
    rules: Vec<(OutIfaceMatch, Option<SourceMatches<BTreeSet<Ipv4Addr>>>)>,
}

impl BackstopSnatCoverage {
    /// The `desired` sources that no rule whose `-o` match satisfies `applies` SNATs to the
    /// blackhole.
    fn missing(
        &self,
        desired: &BTreeSet<Ipv4Addr>,
        applies: impl Fn(&OutIfaceMatch) -> bool,
    ) -> BTreeSet<Ipv4Addr> {
        let covered = |source: Ipv4Addr| {
            self.rules
                .iter()
                .any(|(out, sources)| applies(out) && sources.as_ref().is_some_and(|s| s.cover(source)))
        };
        desired
            .iter()
            .copied()
            .filter(|source| !covered(*source))
            .collect()
    }

    /// The `desired` sources SNATed to the blackhole on at least one interface.
    pub fn covered_somewhere(&self, desired: &BTreeSet<Ipv4Addr>) -> BTreeSet<Ipv4Addr> {
        desired - &self.missing(desired, |_| true)
    }

    /// Whether a supported rule is loaded with its source sets filled. That shows Layer 2 was
    /// provisioned, even if the rule only names addresses the gateway no longer has.
    pub fn is_active(&self) -> bool {
        self.rules.iter().any(|(_, sources)| {
            sources
                .as_ref()
                .is_some_and(|s| s.sets.iter().all(|set| !set.is_empty()))
        })
    }

    /// Kernel interfaces named exactly (without a wildcard) by a positive `-o` match.
    fn named_out_ifaces(&self) -> BTreeSet<String> {
        self.rules
            .iter()
            .filter_map(|(out, _)| match out {
                OutIfaceMatch::Only(name) if !name.ends_with('+') => Some(name.clone()),
                _ => None,
            })
            .collect()
    }
}

fn backstop_snat_coverage_from_dump_with(
    nat_dump: &TableDump,
    blackhole_ipv4: Ipv4Addr,
    list_set: &mut impl FnMut(&str) -> Result<String>,
) -> Result<BackstopSnatCoverage> {
    let mut set_members: BTreeMap<String, BTreeSet<Ipv4Addr>> = BTreeMap::new();
    let mut coverage = BackstopSnatCoverage::default();
    for line in nat_dump.all_rules() {
        if !line_targets_snat_blackhole(line, blackhole_ipv4) {
            continue;
        }
        let out = OutIfaceMatch::from_rule(line);
        if !out.applies_somewhere() {
            continue;
        }
        let sources = match parse_source_matches(line) {
            Some(SourceMatches { nets, sets: names }) => {
                let mut sets = Vec::new();
                for name in names {
                    let members = match set_members.entry(name) {
                        Entry::Occupied(known) => known.into_mut(),
                        Entry::Vacant(slot) => {
                            let members = read_ipset_ipv4_members_with(slot.key(), list_set)?;
                            slot.insert(members)
                        }
                    };
                    sets.push(members.clone());
                }
                Some(SourceMatches { nets, sets })
            }
            None => None,
        };
        coverage.rules.push((out, sources));
    }
    Ok(coverage)
}

pub fn backstop_snat_coverage_from_dump(
    nat_dump: &TableDump,
    blackhole_ipv4: Ipv4Addr,
) -> Result<BackstopSnatCoverage> {
    backstop_snat_coverage_from_dump_with(nat_dump, blackhole_ipv4, &mut |name| {
        run_checked("ipset", &["list", name], None)
    })
}

pub fn backstop_snat_coverage(blackhole_ipv4: Ipv4Addr) -> Result<BackstopSnatCoverage> {
    let dump = dump_live_table(Family::V4, "nat", Some("POSTROUTING"))?;
    backstop_snat_coverage_from_dump(&dump, blackhole_ipv4)
}

fn format_ip_list(ips: &[Ipv4Addr]) -> String {
    ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

/// Desired Layer 2 SNAT sources not covered on some WAN uplink.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BackstopSnatGaps {
    /// Uncovered sources per kernel WAN interface. `None` holds the sources no rule covers on any
    /// interface, reported when the uplinks cannot all be identified.
    pub missing: BTreeMap<Option<String>, Vec<Ipv4Addr>>,
    /// Why coverage could not be confirmed on every provisioned WAN, when it could not.
    pub unknown: Option<String>,
}

impl BackstopSnatGaps {
    pub fn is_complete(&self) -> bool {
        self.missing.is_empty() && self.unknown.is_none()
    }

    /// Missing sources, labelled by interface, for messages.
    pub fn describe_missing(&self) -> String {
        self.missing
            .iter()
            .map(|(iface, ips)| match iface {
                Some(iface) => format!("{} on {iface}", format_ip_list(ips)),
                None => format_ip_list(ips),
            })
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// The WANs that the SNAT backstop is provisioned for, from the state ledger.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackstopWans {
    /// How many must have a blocking rule in the kernel.
    pub expected: usize,
    /// How many had no port at the last provisioning. UniFi loads no rule for those.
    pub portless: usize,
}

/// Checks that every `desired` source is SNATed to the blackhole on each WAN uplink, using only
/// local state.
///
/// Controller WAN ids are not kernel interface names. The uplinks are the exact (non-`+`) names
/// in `wan_interfaces` plus the kernel interfaces the active rules name exactly with `-o` (only
/// those matching a `wan_interfaces` entry, when any is set). Each uplink is checked against every
/// rule that applies to it. Only `wan_interfaces` identifies the WANs: coverage is confirmed when
/// it lists exact names for at least as many WANs as the state ledger expects rules for
/// (`wans.expected`, at least one), or with a single WAN whose rules name one interface. A
/// matching count of the interfaces the rules name is not enough, since a stale rule's interface
/// can stand in for a WAN without one. Otherwise coverage passes only when rules that apply to
/// every interface cover every source; if not, it is reported as unknown, along with the sources
/// no rule covers on any interface when no uplink is known.
///
/// While the ledger has a WAN without a port, `wan_interfaces` has to list the others, even a single one:
/// UniFi loads that WAN's rule once it has a port again, and the rule could stand in for another WAN's. For
/// the same reason a rule on an interface that isn't listed makes coverage unknown then.
pub fn backstop_snat_gaps(
    coverage: &BackstopSnatCoverage,
    desired: &BTreeSet<Ipv4Addr>,
    wan_interfaces: &[String],
    wans: BackstopWans,
) -> BackstopSnatGaps {
    let listed = |iface: &str| wan_interfaces.iter().any(|p| iface_pattern_matches(p, iface));
    let named_wans: BTreeSet<&str> = wan_interfaces
        .iter()
        .map(String::as_str)
        .filter(|iface| !iface.ends_with('+'))
        .collect();
    let mut uplinks = coverage.named_out_ifaces();
    let mut unlisted = BTreeSet::new();
    if !wan_interfaces.is_empty() {
        (uplinks, unlisted) = uplinks.into_iter().partition(|iface| listed(iface));
    }
    uplinks.extend(named_wans.iter().copied().map(str::to_string));
    let mut gaps = BackstopSnatGaps::default();
    for iface in &uplinks {
        let missing = coverage.missing(desired, |out| out.applies_to(iface));
        if !missing.is_empty() {
            gaps.missing
                .insert(Some(iface.clone()), missing.into_iter().collect());
        }
    }
    let expected = wans.expected.max(1);
    // With a WAN that had no port, the one interface the rules name may be that WAN's by now.
    let inferred = expected == 1 && wans.portless == 0 && uplinks.len() == 1;
    let as_provisioned = wans.portless == 0 || (unlisted.is_empty() && gaps.missing.is_empty());
    let identified = as_provisioned && (named_wans.len() >= expected || inferred);
    let on_every_iface = |out: &OutIfaceMatch| *out == OutIfaceMatch::Any;
    if identified || coverage.missing(desired, on_every_iface).is_empty() {
        return gaps;
    }
    // Sources no rule covers anywhere are definitely missing; with an uplink known they are
    // already listed under it.
    let missing = coverage.missing(desired, |_| true);
    if uplinks.is_empty() && !missing.is_empty() {
        gaps.missing.insert(None, missing.into_iter().collect());
    }
    let names = |ifaces: &BTreeSet<String>| ifaces.iter().map(String::as_str).collect::<Vec<_>>().join(", ");
    let mut unknown = format!(
        "cannot tell which kernel interfaces are the {expected} provisioned WAN uplink(s) (Layer 2 SNAT \
         coverage checked on [{}]); list each WAN's kernel interface in wan_interfaces, and run \
         'provision-unifi' if a WAN's SNAT rule is missing",
        names(&uplinks)
    );
    if wans.portless > 0 {
        if !unlisted.is_empty() {
            unknown += &format!(". SNAT rules are also loaded on [{}]", names(&unlisted));
        }
        unknown += &format!(
            ". {} more WAN(s) had no port in UniFi when 'provision-unifi' last ran: leave such a WAN out of \
             wan_interfaces, and run 'provision-unifi' again once it has a port",
            wans.portless
        );
    }
    gaps.unknown = Some(unknown);
    gaps
}

/// `config_unchanged` is asked directly before each load, since every step before may have hung.
fn apply_table_atomic(
    family: Family,
    table: &str,
    parent_chain: &str,
    target: &str,
    base_rules: &str,
    config_unchanged: &dyn Fn() -> Result<()>,
) -> Result<()> {
    let ipt = family.iptables_bin();
    let restore = family.restore_bin();
    let mut last_err = None;

    for _ in 0..ATOMIC_RESTORE_ATTEMPTS {
        let out = run_checked(ipt, &["-w", "10", "-t", table, "-S", parent_chain], None)?;
        let existing_rules = parse_chain_rules(&out, parent_chain);
        let payload = build_atomic_restore(base_rules, parent_chain, target, &existing_rules)?;
        config_unchanged()?;
        match run_checked(restore, &["--noflush", "-w", "10"], Some(&payload)) {
            Ok(_) => return Ok(()),
            // The other tables need the time more than another attempt.
            Err(err) if timed_out(&err) => return Err(err),
            Err(err) => last_err = Some(err),
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("failed applying {} *{table} {target}", family.label())))
}

fn is_missing_iptables_object(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("no chain/target/match by that name")
        || lower.contains("bad rule (does a matching rule exist")
        || lower.contains("does not exist")
        || lower.contains("couldn't load target")
}

fn chain_exists(ipt: &str, table: &str, chain: &str, errors: &mut Vec<String>) -> bool {
    // Check whether the chain exists first: legacy iptables -C prints
    // "Couldn't load target `<chain>':No such file or directory" when the chain is absent.
    match run_cmd(ipt, &["-w", "10", "-t", table, "-S", chain], None) {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if !is_missing_iptables_object(&stderr) {
                errors.push(format!(
                    "{ipt} -t {table} -S {chain} failed ({}): {}",
                    out.status,
                    stderr.trim()
                ));
            }
            false
        }
        Err(err) => {
            errors.push(err.to_string());
            false
        }
    }
}

fn delete_parent_jumps(ipt: &str, table: &str, parent_chain: &str, target: &str, errors: &mut Vec<String>) {
    for _ in 0..MAX_HOOK_DELETE_ITERATIONS {
        let out = match run_cmd(
            ipt,
            &["-w", "10", "-t", table, "-C", parent_chain, "-j", target],
            None,
        ) {
            Ok(out) => out,
            Err(err) => {
                errors.push(err.to_string());
                break;
            }
        };
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if !is_missing_iptables_object(&stderr) {
                errors.push(format!(
                    "{ipt} -t {table} -C {parent_chain} -j {target} failed ({}): {}",
                    out.status,
                    stderr.trim()
                ));
            }
            break;
        }
        if let Err(err) = run_checked(
            ipt,
            &["-w", "10", "-t", table, "-D", parent_chain, "-j", target],
            None,
        ) && !is_missing_iptables_object(&err.to_string())
        {
            errors.push(err.to_string());
            break;
        }
    }
}

fn run_chain_cleanup_op(ipt: &str, table: &str, flag: &str, chain: &str, errors: &mut Vec<String>) {
    match run_cmd(ipt, &["-w", "10", "-t", table, flag, chain], None) {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if !is_missing_iptables_object(&stderr) {
                errors.push(format!(
                    "{ipt} -t {table} {flag} {chain} failed ({}): {}",
                    out.status,
                    stderr.trim()
                ));
            }
        }
        Err(err) => errors.push(err.to_string()),
    }
}

fn remove_hooks_and_chains(family: Family, table: &str, parent_chain: &str, chains: &[&str]) -> Vec<String> {
    let mut errors = Vec::new();
    let ipt = family.iptables_bin();

    if let Some(&target) = chains.first()
        && chain_exists(ipt, table, target, &mut errors)
    {
        delete_parent_jumps(ipt, table, parent_chain, target, &mut errors);
    }

    for chain in chains {
        run_chain_cleanup_op(ipt, table, "-F", chain, &mut errors);
    }
    for chain in chains {
        run_chain_cleanup_op(ipt, table, "-X", chain, &mut errors);
    }

    errors
}

pub fn apply_rules(
    cfg: &GuardConfig,
    uids: &ResolvedUids,
    config_path: &Path,
    state_path: &Path,
    dry_run: bool,
) -> Result<()> {
    let raw_v4 = render_raw_rules(cfg, uids, Family::V4);
    let raw_v6 = render_raw_rules(cfg, uids, Family::V6);
    let nat_rules = render_nat_exemption(cfg, uids);

    if dry_run {
        print!("# === IPv4 *raw ===\n{raw_v4}");
        print!("# === IPv6 *raw ===\n{raw_v6}");
        if cfg.backstop.enabled {
            print!("# === IPv4 *nat ===\n{nat_rules}");
        }
        return Ok(());
    }

    let config_unchanged = || ensure_config_unchanged(config_path, cfg);

    // Attempt IPv4 *raw, IPv6 *raw, and IPv4 *nat independently so one failure does not leave
    // the other family completely unguarded.
    let mut errors = Vec::new();
    for (family, rules) in [(Family::V4, &raw_v4), (Family::V6, &raw_v6)] {
        let load = || apply_table_atomic(family, "raw", "OUTPUT", RAW_CHAINS[0], rules, &config_unchanged);
        // Nothing comes before the chains that could hang. The kernel loads the modules by itself; ask
        // for them only where it doesn't.
        let loaded = load().or_else(|err| {
            if timed_out(&err) {
                return Err(err);
            }
            modprobe_best_effort();
            load()
        });
        if let Err(err) = loaded {
            errors.push(format!("{} *raw: {err:#}", family.label()));
        }
    }

    let load_nat = |errors: &mut Vec<String>| {
        if let Err(err) = apply_table_atomic(
            Family::V4,
            "nat",
            "POSTROUTING",
            NAT_CHAIN,
            &nat_rules,
            &config_unchanged,
        ) {
            errors.push(format!("IPv4 *nat: {err:#}"));
        }
    };
    let mut nat_kept_for_snat = false;
    if cfg.backstop.enabled {
        load_nat(&mut errors);
    } else {
        // Decide and remove under the controller lock, so no provisioning run can add UniFi SNAT
        // rules between the two. Without the lock, keep the exemption: don't wait for a command
        // that is talking to the controller before restoring the local rules.
        let lock = try_acquire_controller_lock(state_path);
        let plan = match &lock {
            Ok(Some(_)) => {
                let nat_dump = dump_live_table(Family::V4, "nat", Some("POSTROUTING"));
                plan_disabled_backstop_nat(cfg.backstop.blackhole_ipv4, state_path, nat_dump)
            }
            Ok(None) => DisabledBackstopNat::KeepWhileLocked,
            Err(err) => DisabledBackstopNat::KeepUnverified(format!("{err:#}")),
        };
        match plan {
            DisabledBackstopNat::Keep(active) => {
                // Keep PICKET-EGRESS-NAT active until UniFi SNAT backstop rules are deleted so
                // Picket is never accidentally blackholed when flipping backstop.enabled to false,
                // including rules to an earlier target the configuration no longer names.
                nat_kept_for_snat = true;
                eprintln!(
                    "WARNING: backstop.enabled is false, but UniFi SNAT rules to {} are loaded in IPv4 \
                     *nat or recorded in the state ledger. Keeping {NAT_CHAIN} active so Picket is not \
                     blackholed; run 'provision-unifi' or 'unprovision-unifi' first, then re-run 'apply'.",
                    format_ip_set(&active)
                );
                load_nat(&mut errors);
            }
            DisabledBackstopNat::Remove(targets) => {
                let removal_errors = match config_unchanged() {
                    Ok(()) => remove_hooks_and_chains(Family::V4, "nat", "POSTROUTING", &[NAT_CHAIN]),
                    Err(err) => vec![format!("IPv4 *nat: {err:#}")],
                };
                // Kernel *nat no longer SNATs to these targets, so their recorded evidence can go
                // (kept while the ledger still tracks a UniFi SNAT rule).
                if removal_errors.is_empty()
                    && let Ok(Some(lock)) = &lock
                    && let Err(err) = forget_snat_targets(lock, state_path, &targets, None)
                {
                    eprintln!("WARNING: kept recorded Layer 2 SNAT backstop targets: {err:#}");
                }
                errors.extend(removal_errors);
            }
            DisabledBackstopNat::KeepWhileLocked => {
                nat_kept_for_snat = true;
                eprintln!(
                    "WARNING: backstop.enabled is false, but another command holds the UniFi controller \
                     lock. Keeping {NAT_CHAIN} active; re-run 'apply' once it has finished."
                );
                load_nat(&mut errors);
            }
            DisabledBackstopNat::KeepUnverified(err) => {
                // Fail closed: install or refresh PICKET-EGRESS-NAT if we cannot verify whether
                // UniFi SNAT backstop rules are present, or which targets they may use.
                errors.push(format!(
                    "IPv4 *nat: could not inspect existing SNAT rules, so keeping {NAT_CHAIN} active: {err}"
                ));
                load_nat(&mut errors);
            }
        }
    }

    if !errors.is_empty() {
        bail!("failed applying egress guard rules:\n- {}", errors.join("\n- "));
    }

    println!(
        "Applied egress guard (mode={}, picket_uid={}, ntp_uid={:?}, backstop_nat={}).",
        cfg.mode.as_str(),
        uids.picket_uid,
        uids.ntp_uid,
        cfg.backstop.enabled || nat_kept_for_snat
    );
    Ok(())
}

/// Decides whether removing `PICKET-EGRESS-NAT` must be refused because Layer 2 UniFi SNAT
/// backstop rules may still be active (or could not be inspected). `snat_check` holds the targets
/// they may still use (see [`snat_targets_in_use`]).
pub fn evaluate_nat_removal_guard(
    snat_check: Result<BTreeSet<Ipv4Addr>>,
    force: bool,
) -> (bool, Option<String>) {
    match snat_check {
        Ok(active) if !active.is_empty() && !force => (
            true,
            Some(format!(
                "UniFi SNAT rules to {} are loaded in IPv4 *nat or recorded in the state ledger; \
                 keeping {NAT_CHAIN} active so Picket is not blackholed. Run 'picket-unifi-guard \
                 unprovision-unifi' first (or re-run with --force to override).",
                format_ip_set(&active)
            )),
        ),
        Ok(active) if !active.is_empty() => {
            eprintln!(
                "WARNING: --force specified while UniFi SNAT rules to {} are loaded or recorded; \
                 removing {NAT_CHAIN} anyway. Run 'picket-unifi-guard unprovision-unifi' promptly.",
                format_ip_set(&active)
            );
            (false, None)
        }
        Err(err) if !force => (
            true,
            Some(format!(
                "could not inspect existing SNAT rules before removing {NAT_CHAIN}: {err:#} \
                 (keeping {NAT_CHAIN} active; re-run with --force to override)"
            )),
        ),
        Err(err) => {
            eprintln!(
                "WARNING: --force specified and SNAT inspection failed ({err:#}); removing {NAT_CHAIN} anyway."
            );
            (false, None)
        }
        Ok(_) => (false, None),
    }
}

/// Takes the controller lock and checks under it whether UniFi Layer 2 SNAT rules, to the configured
/// target or to an earlier one recorded in the state ledger, may still be active (see
/// [`snat_targets_in_use`]). They block removing the guard's NAT exemption unless `--force` is
/// passed; an unreadable ledger blocks it too. Hold the returned lock until `PICKET-EGRESS-NAT` is
/// removed, so no provisioning run can add rules between the check and the removal. Also returns
/// the targets seen unused.
pub fn ensure_safe_to_remove_nat(
    blackhole_ipv4: Ipv4Addr,
    state_path: &Path,
    force: bool,
) -> Result<(Option<ControllerLock>, BTreeSet<Ipv4Addr>)> {
    let lock = match acquire_controller_lock(state_path) {
        Ok(lock) => Some(lock),
        // --force stays an escape hatch when the lock itself is unavailable.
        Err(err) if force => {
            eprintln!("WARNING: --force specified; continuing without the UniFi controller lock: {err:#}");
            None
        }
        Err(err) => return Err(err),
    };
    let nat_dump = dump_live_table(Family::V4, "nat", Some("POSTROUTING"));
    let check = nat_dump.and_then(|dump| retained_snat_targets_in_use(blackhole_ipv4, state_path, &dump));
    let gone: BTreeSet<Ipv4Addr> = match &check {
        Ok((targets, in_use)) => targets.difference(in_use).copied().collect(),
        Err(_) => BTreeSet::new(),
    };
    let (keep_nat, err_msg) = evaluate_nat_removal_guard(check.map(|(_, in_use)| in_use), force);
    if keep_nat && let Some(msg) = err_msg {
        bail!("{msg}");
    }
    Ok((lock, gone))
}

pub fn remove_rules(blackhole_ipv4: Ipv4Addr, state_path: &Path, force: bool) -> Result<()> {
    // Preflight before touching either *raw or *nat so a refused remove leaves Layer 1 intact. The
    // controller lock stays held through the removal, so the preflight still holds then.
    let (lock, gone) = ensure_safe_to_remove_nat(blackhole_ipv4, state_path, force)?;
    remove_guard_chains(lock.as_ref(), state_path, &gone)
}

/// Removes the guard chains, then forgets the recorded SNAT backstop targets in `gone`. Callers
/// run [`ensure_safe_to_remove_nat`] first and pass its lock; a forced removal that could not take
/// it forgets nothing.
pub fn remove_guard_chains(
    lock: Option<&ControllerLock>,
    state_path: &Path,
    gone: &BTreeSet<Ipv4Addr>,
) -> Result<()> {
    let _firewall = fail_fast::lock(state_path);
    // Before the chains, which stay if this fails.
    let left = fail_fast::clear_all(true);
    if !left.is_empty() {
        bail!("{}", left.join("\n- "));
    }
    let mut errors = Vec::new();
    for family in [Family::V4, Family::V6] {
        errors.extend(remove_hooks_and_chains(family, "raw", "OUTPUT", &RAW_CHAINS));
    }
    errors.extend(remove_hooks_and_chains(
        Family::V4,
        "nat",
        "POSTROUTING",
        &[NAT_CHAIN],
    ));

    if !errors.is_empty() {
        bail!("failed removing egress guard chains:\n- {}", errors.join("\n- "));
    }

    println!("Removed PICKET-EGRESS* (*raw) and PICKET-EGRESS-NAT (*nat) chains.");
    // Kernel *nat no longer SNATs to these targets, so their recorded evidence can go.
    if let Some(lock) = lock
        && !gone.is_empty()
        && let Err(err) = forget_snat_targets(lock, state_path, gone, None)
    {
        eprintln!("WARNING: kept recorded Layer 2 SNAT backstop targets: {err:#}");
    }
    Ok(())
}

/// Lists the guard chains loaded in the kernel (`*raw` in both families, `*nat` in IPv4), as
/// `<family> *<table> <chain>`.
pub fn loaded_guard_chains() -> Result<Vec<String>> {
    let mut errors = Vec::new();
    let mut loaded = Vec::new();
    for (family, table, chains) in [
        (Family::V4, "raw", &RAW_CHAINS[..]),
        (Family::V6, "raw", &RAW_CHAINS[..]),
        (Family::V4, "nat", &[NAT_CHAIN][..]),
    ] {
        for chain in chains {
            if chain_exists(family.iptables_bin(), table, chain, &mut errors) {
                loaded.push(format!("{} *{table} {chain}", family.label()));
            }
        }
    }
    if !errors.is_empty() {
        bail!("cannot inspect egress guard chains:\n- {}", errors.join("\n- "));
    }
    Ok(loaded)
}

/// Guard chains found loaded, and what kept the search from being complete.
#[derive(Debug, Default)]
pub struct GuardChainScan {
    pub loaded: Vec<String>,
    pub errors: Vec<String>,
}

/// Looks for guard chains on a host that may never have run the gateway firewall. Unlike
/// [`loaded_guard_chains`] it names no table, since that would load `*raw` and `*nat` on an AP:
/// without `-t` the save covers only tables already loaded.
pub fn scan_guard_chains() -> GuardChainScan {
    let mut scan = GuardChainScan::default();
    for family in [Family::V4, Family::V6] {
        match run_checked(family.save_bin(), &[], None) {
            Ok(save) => scan.add_save(family, &save),
            Err(err) => scan.errors.push(format!("{err:#}")),
        }
    }
    scan
}

impl GuardChainScan {
    fn add_save(&mut self, family: Family, save: &str) {
        let mut table = "";
        for line in save.lines() {
            if let Some(name) = line.strip_prefix('*') {
                table = name.trim();
            } else if let Some(declared) = line.strip_prefix(':') {
                let chain = declared.split_whitespace().next().unwrap_or("");
                let guard = match table {
                    "raw" => RAW_CHAINS.contains(&chain),
                    "nat" => family == Family::V4 && chain == NAT_CHAIN,
                    _ => false,
                };
                if guard {
                    self.loaded.push(format!("{} *{table} {chain}", family.label()));
                }
            } else if line.starts_with('#') && line.contains("is incompatible") {
                // The nft variant leaves out a table holding rules it cannot show, and succeeds.
                self.errors.push(format!(
                    "{}: {}",
                    family.save_bin(),
                    line.trim_start_matches(['#', ' '])
                ));
            }
        }
    }
}

pub fn print_status(cfg: &GuardConfig, uids: &ResolvedUids, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "mode={} picket_uid={} ntp_uid={:?}",
        cfg.mode.as_str(),
        uids.picket_uid,
        uids.ntp_uid
    )?;
    if cfg.basic {
        writeln!(
            out,
            "{}\nNOTE: {}",
            boots::message(cfg).join(" "),
            boots::PROVISION_HINT
        )?;
    }
    for family in [Family::V4, Family::V6] {
        let ipt = family.iptables_bin();
        writeln!(out, "\n=== {} *raw OUTPUT ===", family.label())?;
        if let Ok(cmd_out) = run_cmd(ipt, &["-w", "10", "-t", "raw", "-S", "OUTPUT"], None) {
            writeln!(out, "{}", String::from_utf8_lossy(&cmd_out.stdout).trim())?;
        }
        for chain in RAW_CHAINS {
            if let Ok(cmd_out) = run_cmd(ipt, &["-w", "10", "-t", "raw", "-L", chain, "-nv"], None)
                && cmd_out.status.success()
            {
                writeln!(out, "{}", String::from_utf8_lossy(&cmd_out.stdout).trim())?;
            }
        }
    }
    if let Ok(cmd_out) = run_cmd(
        "iptables",
        &["-w", "10", "-t", "nat", "-L", NAT_CHAIN, "-nv"],
        None,
    ) && cmd_out.status.success()
    {
        writeln!(out, "\n=== IPv4 *nat {NAT_CHAIN} ===")?;
        writeln!(out, "{}", String::from_utf8_lossy(&cmd_out.stdout).trim())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::config::parse_config_str;

    /// A loaded rule that differs from the wanted one, in as little as its user, fails the check.
    #[test]
    fn a_changed_rule_fails_the_check() {
        let cfg = parse_config_str("{}").unwrap();
        let uids = ResolvedUids {
            picket_uid: 880,
            ntp_uid: Some(105),
            extra_uids: BTreeMap::new(),
        };
        let wanted = render_raw_rules(&cfg, &uids, Family::V4);
        let chains: String = RAW_CHAINS.iter().map(|c| format!(":{c} - [0:0]\n")).collect();
        let rules: String = wanted
            .lines()
            .filter(|l| l.starts_with("-A "))
            .map(|l| format!("{l}\n"))
            .collect();
        let failures = |rules: &str| {
            let save =
                format!("*raw\n:OUTPUT ACCEPT [0:0]\n{chains}-A OUTPUT -j PICKET-EGRESS\n{rules}COMMIT\n");
            let dump = parse_table_save(&save, "raw", Some("OUTPUT")).unwrap();
            verify_table_snapshot("IPv4 *raw", "OUTPUT", &RAW_CHAINS, &dump, &wanted)
        };
        assert_eq!(failures(&rules), Vec::<String>::new());
        let changed = rules.replacen("--uid-owner 880", "--uid-owner 881", 1);
        assert_ne!(changed, rules);
        assert_eq!(failures(&changed).len(), 1);
    }

    #[test]
    fn only_the_chains_own_rules_are_read() {
        let out = "-P OUTPUT ACCEPT\n-N OUTPUT2\n-A OUTPUT -j A\n -A OUTPUT -o br0 -j B\n-A OUTPUT2 -j C\n";
        assert_eq!(
            parse_chain_rules(out, "OUTPUT"),
            ["-A OUTPUT -j A", "-A OUTPUT -o br0 -j B"]
        );
        assert!(parse_chain_rules(out, "FORWARD").is_empty());
    }

    #[test]
    fn renders_v4_enforce_rules_with_kernel_wireguard_and_user_extra_allow() {
        let cfg = parse_config_str(
            r#"{
                "mode": "enforce",
                "lan_interfaces": ["br+", "lan0"],
                "picket": {
                    "allow_v4": ["tcp:198.51.100.10/32:8443", "udp:1.1.1.1/32:53"],
                    "allow_v6": ["::/0"]
                },
                "unifi": {
                    "allow_dhcp": true,
                    "wan_sla_icmp": ["1.1.1.1"],
                    "ntp_servers": ["162.159.200.1"],
                    "extra_allow": [
                        {"kernel": true, "proto": "udp", "dst": "198.51.100.20/32", "dport": 51820, "comment": "wg-peer"},
                        {"kernel": true, "proto": "esp", "dst": "198.51.100.21/32", "comment": "ipsec"},
                        {"user": "root", "proto": "udp", "dst": "198.51.100.21/32", "dport": 500, "comment": "ike"}
                    ]
                }
            }"#,
        )
        .unwrap();
        let uids = ResolvedUids {
            picket_uid: 880,
            ntp_uid: Some(105),
            extra_uids: BTreeMap::from([(2, 0)]),
        };
        let out = render_raw_rules(&cfg, &uids, Family::V4);

        assert!(out.contains("-A PICKET-EGRESS -m owner --uid-owner 880 -j PICKET-EGRESS-SELF"));
        assert!(out.contains("-A PICKET-EGRESS -j DROP"));
        assert!(out.contains("-A PICKET-EGRESS-BASE -o lo -j ACCEPT"));
        assert!(out.contains("-A PICKET-EGRESS-BASE -o br+ -j ACCEPT"));
        assert!(out.contains("-A PICKET-EGRESS-BASE -o lan0 -j ACCEPT"));
        assert!(out.contains(
            "-A PICKET-EGRESS-BASE -p tcp -m tcp ! --tcp-flags FIN,SYN,RST,ACK SYN -m owner ! --uid-owner 0-4294967294 -j ACCEPT"
        ));
        assert!(out.contains(
            "-A PICKET-EGRESS-BASE -p icmp -m icmp --icmp-type 3 -m owner ! --uid-owner 0-4294967294 -j ACCEPT"
        ));
        assert!(
            out.contains("-A PICKET-EGRESS-SELF -d 198.51.100.10/32 -p tcp -m tcp --dport 8443 -j ACCEPT")
        );
        assert!(out.contains("-A PICKET-EGRESS-SELF -d 1.1.1.1/32 -p udp -m udp --dport 53 -j ACCEPT"));
        assert!(out.contains("-A PICKET-EGRESS-SELF -j DROP"));
        assert!(out.contains(
            "-A PICKET-EGRESS-UNIFI -p udp -m udp --sport 68 --dport 67 -m owner --uid-owner 0 -j ACCEPT"
        ));
        assert!(out.contains(
            "-A PICKET-EGRESS-UNIFI -d 1.1.1.1/32 -p icmp -m icmp --icmp-type 8 -m owner --uid-owner 0 -j ACCEPT"
        ));
        assert!(out.contains(
            "-A PICKET-EGRESS-UNIFI -d 162.159.200.1/32 -p udp -m udp --dport 123 -m owner --uid-owner 105 -j ACCEPT"
        ));
        assert!(out.contains(
            "-A PICKET-EGRESS-UNIFI -d 198.51.100.20/32 -p udp -m udp --dport 51820 -m owner ! --uid-owner 0-4294967294 -m comment --comment \"wg-peer\" -j ACCEPT"
        ));
        assert!(out.contains(
            "-A PICKET-EGRESS-UNIFI -d 198.51.100.21/32 -p esp -m owner ! --uid-owner 0-4294967294 -m comment --comment \"ipsec\" -j ACCEPT"
        ));
        assert!(out.contains(
            "-A PICKET-EGRESS-UNIFI -d 198.51.100.21/32 -p udp -m udp --dport 500 -m owner --uid-owner 0 -m comment --comment \"ike\" -j ACCEPT"
        ));
    }

    #[test]
    fn renders_v6_monitor_rules_with_kernel_only_ndp_and_no_drop() {
        let cfg = parse_config_str(
            r#"{
                "mode": "monitor",
                "unifi": {
                    "allow_dhcp": true,
                    "wan_sla_icmp": ["2606:4700:4700::1111"],
                    "ntp_servers": ["2606:4700:f1::1"]
                }
            }"#,
        )
        .unwrap();
        let uids = ResolvedUids {
            picket_uid: 880,
            ntp_uid: Some(105),
            extra_uids: BTreeMap::new(),
        };
        let out = render_raw_rules(&cfg, &uids, Family::V6);

        assert!(out.contains("-A PICKET-EGRESS-BASE -d fe80::/10 -j ACCEPT"));
        assert!(out.contains("-A PICKET-EGRESS-BASE -d ff02::/16 -j ACCEPT"));
        assert!(out.contains(
            "-A PICKET-EGRESS-BASE -p ipv6-icmp -m icmp6 --icmpv6-type 135 -m owner ! --uid-owner 0-4294967294 -j ACCEPT"
        ));
        assert!(out.contains(
            "-A PICKET-EGRESS-BASE -p ipv6-icmp -m icmp6 --icmpv6-type 1 -m owner ! --uid-owner 0-4294967294 -j ACCEPT"
        ));
        assert!(out.contains("-A PICKET-EGRESS-SELF -j ACCEPT"));
        assert!(out.contains("PICKET-EGRESS-MON:"));
        assert!(out.contains("PICKET-EGRESS-SELF-MON:"));
        assert!(!out.contains("-j DROP"));
    }

    #[test]
    fn renders_nat_exemption_with_dhcp_for_auto_and_explicit_wan() {
        let uids = ResolvedUids {
            picket_uid: 880,
            ntp_uid: None,
            extra_uids: BTreeMap::new(),
        };
        let auto_cfg = parse_config_str(r#"{"lan_interfaces":["br+"]}"#).unwrap();
        let auto_nat = render_nat_exemption(&auto_cfg, &uids);
        assert!(auto_nat.contains("-A PICKET-EGRESS-NAT -o lo -j RETURN"));
        assert!(auto_nat.contains("-A PICKET-EGRESS-NAT -o br+ -j RETURN"));
        assert!(auto_nat.contains(
            "-A PICKET-EGRESS-NAT -p udp -m udp --sport 68 --dport 67 -m owner --uid-owner 0 -j ACCEPT"
        ));
        assert!(auto_nat.contains("-A PICKET-EGRESS-NAT -m owner --uid-owner 880 -j MASQUERADE"));

        let wan_cfg = parse_config_str(r#"{"wan_interfaces":["eth4","eth6"]}"#).unwrap();
        let wan_nat = render_nat_exemption(&wan_cfg, &uids);
        assert!(wan_nat.contains(
            "-A PICKET-EGRESS-NAT -o eth4 -p udp -m udp --sport 68 --dport 67 -m owner --uid-owner 0 -j ACCEPT"
        ));
        assert!(wan_nat.contains("-A PICKET-EGRESS-NAT -o eth4 -m owner --uid-owner 880 -j MASQUERADE"));
        assert!(wan_nat.contains("-A PICKET-EGRESS-NAT -o eth6 -m owner --uid-owner 880 -j MASQUERADE"));
        assert!(!wan_nat.contains("-o br+"));
    }

    #[test]
    fn atomic_restore_handles_missing_steady_and_displaced_hooks() {
        let base = "*raw\n:PICKET-EGRESS - [0:0]\n-F PICKET-EGRESS\n-A PICKET-EGRESS -j DROP\nCOMMIT\n";

        // Fresh boot (no existing jump)
        let fresh = build_atomic_restore(base, "OUTPUT", "PICKET-EGRESS", &[]).unwrap();
        assert!(fresh.contains("-I OUTPUT 1 -j PICKET-EGRESS\nCOMMIT\n"));
        assert!(!fresh.contains("-D OUTPUT"));

        // Steady state (single jump at position 1)
        let steady = build_atomic_restore(
            base,
            "OUTPUT",
            "PICKET-EGRESS",
            &[
                "-A OUTPUT -j PICKET-EGRESS".to_string(),
                "-A OUTPUT -j OTHER".to_string(),
            ],
        )
        .unwrap();
        assert_eq!(steady, base);

        // Displaced or duplicated jump: delete by exact spec, never positional index
        let displaced = build_atomic_restore(
            base,
            "OUTPUT",
            "PICKET-EGRESS",
            &[
                "-A OUTPUT -j OTHER".to_string(),
                "-A OUTPUT -j PICKET-EGRESS".to_string(),
                "-A OUTPUT -j PICKET-EGRESS".to_string(),
            ],
        )
        .unwrap();
        assert_eq!(displaced.matches("-D OUTPUT -j PICKET-EGRESS").count(), 2);
        assert!(displaced.contains("-I OUTPUT 1 -j PICKET-EGRESS\nCOMMIT\n"));
    }

    #[test]
    fn verify_table_snapshot_catches_missing_emptied_and_displaced_hooks() {
        let cfg = parse_config_str("{}").unwrap();
        let uids = ResolvedUids {
            picket_uid: 880,
            ntp_uid: Some(105),
            extra_uids: BTreeMap::new(),
        };
        let rendered = render_raw_rules(&cfg, &uids, Family::V4);
        let save_ok = format!(
            "# Generated by iptables-save v1.8.7\n\
             *raw\n\
             :PREROUTING ACCEPT [0:0]\n\
             :OUTPUT ACCEPT [0:0]\n\
             {}\n\
             -A OUTPUT -j PICKET-EGRESS\n\
             {}\n\
             COMMIT\n\
             # Completed\n",
            RAW_CHAINS
                .iter()
                .map(|c| format!(":{c} - [0:0]"))
                .collect::<Vec<_>>()
                .join("\n"),
            rendered
                .lines()
                .filter(|l| l.starts_with("-A "))
                .collect::<Vec<_>>()
                .join("\n"),
        );
        let dump_ok = parse_table_save(&save_ok, "raw", Some("OUTPUT")).unwrap();
        assert!(verify_table_snapshot("IPv4 *raw", "OUTPUT", &RAW_CHAINS, &dump_ok, &rendered).is_empty());

        // Emptying PICKET-EGRESS while keeping its :PICKET-EGRESS declaration must report rule drift, not missing chain.
        let mut emptied = dump_ok.clone();
        emptied.rules_by_chain.remove("PICKET-EGRESS");
        let fails = verify_table_snapshot("IPv4 *raw", "OUTPUT", &RAW_CHAINS, &emptied, &rendered);
        assert_eq!(fails.len(), 1);
        assert!(fails[0].contains("PICKET-EGRESS rules differ"));

        // Removing the :PICKET-EGRESS-UNIFI declaration must report the chain as missing.
        let mut missing_chain = dump_ok.clone();
        missing_chain.declared_chains.remove("PICKET-EGRESS-UNIFI");
        missing_chain.rules_by_chain.remove("PICKET-EGRESS-UNIFI");
        let fails_missing =
            verify_table_snapshot("IPv4 *raw", "OUTPUT", &RAW_CHAINS, &missing_chain, &rendered);
        assert_eq!(fails_missing.len(), 1);
        assert!(fails_missing[0].contains("chain PICKET-EGRESS-UNIFI is missing"));

        // Displaced top jump must fail verification.
        let mut displaced = dump_ok.clone();
        displaced.rules_by_chain.insert(
            "OUTPUT".to_string(),
            vec![
                "-A OUTPUT -j OTHER".to_string(),
                "-A OUTPUT -j PICKET-EGRESS".to_string(),
            ],
        );
        let fails_displaced =
            verify_table_snapshot("IPv4 *raw", "OUTPUT", &RAW_CHAINS, &displaced, &rendered);
        assert_eq!(fails_displaced.len(), 1);
        assert!(fails_displaced[0].contains("position 1"));

        // Duplicate top jump must fail verification.
        let mut duplicated = dump_ok;
        duplicated.rules_by_chain.insert(
            "OUTPUT".to_string(),
            vec![
                "-A OUTPUT -j PICKET-EGRESS".to_string(),
                "-A OUTPUT -j PICKET-EGRESS".to_string(),
            ],
        );
        let fails_dup = verify_table_snapshot("IPv4 *raw", "OUTPUT", &RAW_CHAINS, &duplicated, &rendered);
        assert_eq!(fails_dup.len(), 1);
        assert!(fails_dup[0].contains("found 2"));
    }

    #[test]
    fn parse_table_save_fails_closed_on_empty_truncated_and_malformed_dumps() {
        // Empty stdout (for example, exit 0 when iptable_raw/iptable_nat module is not loaded)
        assert!(parse_table_save("", "nat", Some("POSTROUTING")).is_err());
        assert!(parse_table_save("# comment only\n", "raw", Some("OUTPUT")).is_err());

        // Missing COMMIT (truncated dump)
        let truncated = "*nat\n:POSTROUTING ACCEPT [0:0]\n-A POSTROUTING -j PICKET-EGRESS-NAT\n";
        assert!(parse_table_save(truncated, "nat", Some("POSTROUTING")).is_err());

        // Wrong table only
        let wrong_table = "*filter\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n";
        assert!(parse_table_save(wrong_table, "raw", Some("OUTPUT")).is_err());

        // Missing required parent chain declaration
        let no_parent = "*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n";
        assert!(parse_table_save(no_parent, "nat", Some("POSTROUTING")).is_err());

        // Duplicate target table section
        let dup = "*nat\n:POSTROUTING ACCEPT [0:0]\nCOMMIT\n*nat\n:POSTROUTING ACCEPT [0:0]\nCOMMIT\n";
        assert!(parse_table_save(dup, "nat", Some("POSTROUTING")).is_err());

        // Unexpected stdout line outside or inside table (including `-A` with no chain name)
        let outside_garbage = "Warning: error\n*nat\n:POSTROUTING ACCEPT [0:0]\nCOMMIT\n";
        assert!(parse_table_save(outside_garbage, "nat", Some("POSTROUTING")).is_err());
        let inside_garbage = "*nat\n:POSTROUTING ACCEPT [0:0]\n[0:0] -A POSTROUTING -j ACCEPT\nCOMMIT\n";
        assert!(parse_table_save(inside_garbage, "nat", Some("POSTROUTING")).is_err());
        let bare_append = "*raw\n:OUTPUT ACCEPT [0:0]\n-A \nCOMMIT\n";
        assert!(parse_table_save(bare_append, "raw", Some("OUTPUT")).is_err());

        // Counter-only accounting rules (`-A PREROUTING` with no extra tokens) are valid iptables-save output.
        let counter_only = "*raw\n:PREROUTING ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n-A PREROUTING\nCOMMIT\n";
        let raw_counter = parse_table_save(counter_only, "raw", Some("OUTPUT")).unwrap();
        assert_eq!(
            raw_counter.chain_rules("PREROUTING"),
            &["-A PREROUTING".to_string()]
        );

        // Multi-table dump selects only the requested table and ignores other tables' rules.
        let multi = "\
*filter
:OUTPUT ACCEPT [0:0]
-A OUTPUT -j SNAT --to-source 192.0.2.1
COMMIT
*nat
:POSTROUTING ACCEPT [10:20]
:PICKET-EGRESS-NAT - [0:0]
-A POSTROUTING -j PICKET-EGRESS-NAT
-A POSTROUTING -j UBIOS_POSTROUTING_JUMP
COMMIT
";
        let nat = parse_table_save(multi, "nat", Some("POSTROUTING")).unwrap();
        assert!(!table_has_active_backstop_snat(&nat, Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(nat.chain_rules("POSTROUTING").len(), 2);
    }

    #[test]
    fn verify_table_snapshot_matches_real_legacy_iptables_save_formatting() {
        // Exercises realistic legacy iptables-save v1.8.7 output across comments (single-word
        // unquoted & multi-word quoted), owner ranges, TCP flags, LOG prefixes, address masks,
        // IPv6 NDP/ICMPv6, and NAT SNAT/ipset rules.
        let cfg = parse_config_str(
            r#"{
                "mode": "monitor",
                "lan_interfaces": ["br+"],
                "picket": {
                    "allow_v4": ["tcp:198.51.100.10/32:8443"],
                    "allow_v6": ["tcp:[2001:db8::10/128]:443"]
                },
                "unifi": {
                    "allow_dhcp": true,
                    "wan_sla_icmp": ["198.51.100.1", "2001:db8::1"],
                    "ntp_servers": ["198.51.100.2", "2001:db8::2"],
                    "extra_allow": [
                        {"kernel": true, "proto": "udp", "dst": "198.51.100.20/32", "dport": 51820, "comment": "wg-peer"},
                        {"user": "root", "proto": "tcp", "dst": "198.51.100.21/32", "dport": 443, "comment": "mgmt check"}
                    ]
                }
            }"#,
        )
        .unwrap();
        let uids = ResolvedUids {
            picket_uid: 880,
            ntp_uid: Some(105),
            extra_uids: BTreeMap::from([(1, 0)]),
        };

        let raw_v4_save = "\
# Generated by iptables-save v1.8.7 on Tue Dec 15 15:25:50 2026
*raw
:PREROUTING ACCEPT [54304:38084984]
:OUTPUT ACCEPT [0:0]
:PICKET-EGRESS - [0:0]
:PICKET-EGRESS-BASE - [0:0]
:PICKET-EGRESS-SELF - [0:0]
:PICKET-EGRESS-UNIFI - [0:0]
-A OUTPUT -j PICKET-EGRESS
-A PICKET-EGRESS -j PICKET-EGRESS-BASE
-A PICKET-EGRESS -m owner --uid-owner 880 -j PICKET-EGRESS-SELF
-A PICKET-EGRESS -j PICKET-EGRESS-UNIFI
-A PICKET-EGRESS -m limit --limit 10/min --limit-burst 20 -j LOG --log-prefix \"PICKET-EGRESS-MON: \"
-A PICKET-EGRESS -j ACCEPT
-A PICKET-EGRESS-BASE -o lo -j ACCEPT
-A PICKET-EGRESS-BASE -o br+ -j ACCEPT
-A PICKET-EGRESS-BASE -p tcp -m tcp ! --tcp-flags FIN,SYN,RST,ACK SYN -m owner ! --uid-owner 0-4294967294 -j ACCEPT
-A PICKET-EGRESS-BASE -p icmp -m icmp --icmp-type 3 -m owner ! --uid-owner 0-4294967294 -j ACCEPT
-A PICKET-EGRESS-BASE -p icmp -m icmp --icmp-type 11 -m owner ! --uid-owner 0-4294967294 -j ACCEPT
-A PICKET-EGRESS-BASE -p icmp -m icmp --icmp-type 12 -m owner ! --uid-owner 0-4294967294 -j ACCEPT
-A PICKET-EGRESS-SELF -d 198.51.100.10/32 -p tcp -m tcp --dport 8443 -j ACCEPT
-A PICKET-EGRESS-SELF -m limit --limit 10/min --limit-burst 20 -j LOG --log-prefix \"PICKET-EGRESS-SELF-MON: \"
-A PICKET-EGRESS-SELF -j ACCEPT
-A PICKET-EGRESS-UNIFI -p udp -m udp --sport 68 --dport 67 -m owner --uid-owner 0 -j ACCEPT
-A PICKET-EGRESS-UNIFI -d 198.51.100.1/32 -p icmp -m icmp --icmp-type 8 -m owner --uid-owner 0 -j ACCEPT
-A PICKET-EGRESS-UNIFI -d 198.51.100.2/32 -p udp -m udp --dport 123 -m owner --uid-owner 105 -j ACCEPT
-A PICKET-EGRESS-UNIFI -d 198.51.100.20/32 -p udp -m udp --dport 51820 -m owner ! --uid-owner 0-4294967294 -m comment --comment wg-peer -j ACCEPT
-A PICKET-EGRESS-UNIFI -d 198.51.100.21/32 -p tcp -m tcp --dport 443 -m owner --uid-owner 0 -m comment --comment \"mgmt check\" -j ACCEPT
COMMIT
# Completed on Tue Dec 15 15:25:50 2026
";
        let dump_v4 = parse_table_save(raw_v4_save, "raw", Some("OUTPUT")).unwrap();
        let rendered_v4 = render_raw_rules(&cfg, &uids, Family::V4);
        assert!(verify_table_snapshot("IPv4 *raw", "OUTPUT", &RAW_CHAINS, &dump_v4, &rendered_v4).is_empty());

        let raw_v6_save = "\
# Generated by ip6tables-save v1.8.7 on Tue Dec 15 15:25:50 2026
*raw
:PREROUTING ACCEPT [5290:1842123]
:OUTPUT ACCEPT [0:0]
:PICKET-EGRESS - [0:0]
:PICKET-EGRESS-BASE - [0:0]
:PICKET-EGRESS-SELF - [0:0]
:PICKET-EGRESS-UNIFI - [0:0]
-A OUTPUT -j PICKET-EGRESS
-A PICKET-EGRESS -j PICKET-EGRESS-BASE
-A PICKET-EGRESS -m owner --uid-owner 880 -j PICKET-EGRESS-SELF
-A PICKET-EGRESS -j PICKET-EGRESS-UNIFI
-A PICKET-EGRESS -m limit --limit 10/min --limit-burst 20 -j LOG --log-prefix \"PICKET-EGRESS-MON: \"
-A PICKET-EGRESS -j ACCEPT
-A PICKET-EGRESS-BASE -o lo -j ACCEPT
-A PICKET-EGRESS-BASE -o br+ -j ACCEPT
-A PICKET-EGRESS-BASE -d fe80::/10 -j ACCEPT
-A PICKET-EGRESS-BASE -d ff02::/16 -j ACCEPT
-A PICKET-EGRESS-BASE -p ipv6-icmp -m icmp6 --icmpv6-type 133 -m owner ! --uid-owner 0-4294967294 -j ACCEPT
-A PICKET-EGRESS-BASE -p ipv6-icmp -m icmp6 --icmpv6-type 134 -m owner ! --uid-owner 0-4294967294 -j ACCEPT
-A PICKET-EGRESS-BASE -p ipv6-icmp -m icmp6 --icmpv6-type 135 -m owner ! --uid-owner 0-4294967294 -j ACCEPT
-A PICKET-EGRESS-BASE -p ipv6-icmp -m icmp6 --icmpv6-type 136 -m owner ! --uid-owner 0-4294967294 -j ACCEPT
-A PICKET-EGRESS-BASE -p tcp -m tcp ! --tcp-flags FIN,SYN,RST,ACK SYN -m owner ! --uid-owner 0-4294967294 -j ACCEPT
-A PICKET-EGRESS-BASE -p ipv6-icmp -m icmp6 --icmpv6-type 1 -m owner ! --uid-owner 0-4294967294 -j ACCEPT
-A PICKET-EGRESS-BASE -p ipv6-icmp -m icmp6 --icmpv6-type 2 -m owner ! --uid-owner 0-4294967294 -j ACCEPT
-A PICKET-EGRESS-BASE -p ipv6-icmp -m icmp6 --icmpv6-type 3 -m owner ! --uid-owner 0-4294967294 -j ACCEPT
-A PICKET-EGRESS-BASE -p ipv6-icmp -m icmp6 --icmpv6-type 4 -m owner ! --uid-owner 0-4294967294 -j ACCEPT
-A PICKET-EGRESS-SELF -d 2001:db8::10/128 -p tcp -m tcp --dport 443 -j ACCEPT
-A PICKET-EGRESS-SELF -m limit --limit 10/min --limit-burst 20 -j LOG --log-prefix \"PICKET-EGRESS-SELF-MON: \"
-A PICKET-EGRESS-SELF -j ACCEPT
-A PICKET-EGRESS-UNIFI -p udp -m udp --sport 546 --dport 547 -m owner --uid-owner 0 -j ACCEPT
-A PICKET-EGRESS-UNIFI -d 2001:db8::1/128 -p ipv6-icmp -m icmp6 --icmpv6-type 128 -m owner --uid-owner 0 -j ACCEPT
-A PICKET-EGRESS-UNIFI -d 2001:db8::2/128 -p udp -m udp --dport 123 -m owner --uid-owner 105 -j ACCEPT
COMMIT
# Completed on Tue Dec 15 15:25:50 2026
";
        let dump_v6 = parse_table_save(raw_v6_save, "raw", Some("OUTPUT")).unwrap();
        let rendered_v6 = render_raw_rules(&cfg, &uids, Family::V6);
        assert!(verify_table_snapshot("IPv6 *raw", "OUTPUT", &RAW_CHAINS, &dump_v6, &rendered_v6).is_empty());

        let nat_save = "\
*nat
:POSTROUTING ACCEPT [1797:221602]
:PICKET-EGRESS-NAT - [0:0]
:UBIOS_POSTROUTING_JUMP - [0:0]
:UBIOS_POSTROUTING_USER_HOOK - [0:0]
-A POSTROUTING -j PICKET-EGRESS-NAT
-A POSTROUTING -j UBIOS_POSTROUTING_JUMP
-A PICKET-EGRESS-NAT -o lo -j RETURN
-A PICKET-EGRESS-NAT -o br+ -j RETURN
-A PICKET-EGRESS-NAT -p udp -m udp --sport 68 --dport 67 -m owner --uid-owner 0 -j ACCEPT
-A PICKET-EGRESS-NAT -m owner --uid-owner 880 -j MASQUERADE
-A UBIOS_POSTROUTING_USER_HOOK -o eth4 -m set --match-set UBIOS_fw_group_1 src -m comment --comment 00000001095216660486 -j SNAT --to-source 192.0.2.1 --persistent
COMMIT
";
        let dump_nat = parse_table_save(nat_save, "nat", Some("POSTROUTING")).unwrap();
        let rendered_nat = render_nat_exemption(&cfg, &uids);
        assert!(
            verify_table_snapshot("IPv4 *nat", "POSTROUTING", &[NAT_CHAIN], &dump_nat, &rendered_nat)
                .is_empty()
        );
        assert!(table_has_active_backstop_snat(
            &dump_nat,
            Ipv4Addr::new(192, 0, 2, 1)
        ));
    }

    #[test]
    fn backstop_snat_coverage_propagates_ipset_list_failures() {
        let nat_save = "\
*nat
:POSTROUTING ACCEPT [0:0]
:UBIOS_POSTROUTING_USER_HOOK - [0:0]
-A UBIOS_POSTROUTING_USER_HOOK -o eth4 -m set --match-set UBIOS_fw_group_1 src -j SNAT --to-source 192.0.2.1 --persistent
COMMIT
";
        let dump = parse_table_save(nat_save, "nat", Some("POSTROUTING")).unwrap();
        let bh = Ipv4Addr::new(192, 0, 2, 1);

        // Parent set failure must return Err instead of an empty set.
        let parent_err = backstop_snat_coverage_from_dump_with(&dump, bh, &mut |name| {
            anyhow::bail!("ipset list {name} failed")
        })
        .unwrap_err();
        assert!(format!("{parent_err:#}").contains("UBIOS_fw_group_1"));

        // Child set failure inside a list:set must return Err instead of partial membership.
        let child_err = backstop_snat_coverage_from_dump_with(&dump, bh, &mut |name| match name {
            "UBIOS_fw_group_1" => Ok(
                "Name: UBIOS_fw_group_1\nType: list:set\nMembers:\nUBIOS4fw_group_1\nUBIOS6fw_group_1\n"
                    .to_string(),
            ),
            "UBIOS4fw_group_1" => {
                Ok("Name: UBIOS4fw_group_1\nType: hash:net\nMembers:\n198.51.100.10\n".to_string())
            }
            other => anyhow::bail!("ipset list {other} failed"),
        })
        .unwrap_err();
        assert!(format!("{child_err:#}").contains("UBIOS6fw_group_1"));

        // Successful parent + child expansion collects IPv4 members and ignores IPv6 sets cleanly.
        let ok = backstop_snat_coverage_from_dump_with(&dump, bh, &mut |name| match name {
            "UBIOS_fw_group_1" => Ok(
                "Name: UBIOS_fw_group_1\nType: list:set\nMembers:\nUBIOS4fw_group_1\nUBIOS6fw_group_1\n"
                    .to_string(),
            ),
            "UBIOS4fw_group_1" => Ok(
                "Name: UBIOS4fw_group_1\nType: hash:net\nMembers:\n198.51.100.10\n203.0.113.1/32\n"
                    .to_string(),
            ),
            "UBIOS6fw_group_1" => {
                Ok("Name: UBIOS6fw_group_1\nType: hash:net\nMembers:\n2001:db8::1\n".to_string())
            }
            other => anyhow::bail!("unexpected set {other}"),
        })
        .unwrap();
        let members = BTreeSet::from([Ipv4Addr::new(198, 51, 100, 10), Ipv4Addr::new(203, 0, 113, 1)]);
        let mut others = members.clone();
        others.insert(Ipv4Addr::new(203, 0, 113, 2));
        assert_eq!(ok.covered_somewhere(&others), members);
    }

    #[test]
    fn canonicalizer_matches_real_iptables_s_unquoted_comments_and_legacy_errors() {
        // Real `iptables -S` omits quotes on single-word --comment values while keeping quotes on
        // multi-word comments.
        let rendered = r#"-A PICKET-EGRESS-UNIFI -d 198.51.100.20/32 -p udp -m udp --dport 51820 -m owner ! --uid-owner 0-4294967294 -m comment --comment "wg-peer" -j ACCEPT"#;
        let live = r#"-A PICKET-EGRESS-UNIFI -d 198.51.100.20/32 -p udp -m udp --dport 51820 -m owner ! --uid-owner 0-4294967294 -m comment --comment wg-peer -j ACCEPT"#;
        assert_eq!(canonicalize_rule_line(rendered), canonicalize_rule_line(live));

        let multi_rendered =
            r#"-A PICKET-EGRESS-UNIFI -d 198.51.100.20/32 -m comment --comment "wg peer" -j ACCEPT"#;
        let multi_live =
            r#"-A PICKET-EGRESS-UNIFI -d 198.51.100.20/32 -m comment --comment "wg peer" -j ACCEPT"#;
        assert_eq!(
            canonicalize_rule_line(multi_rendered),
            canonicalize_rule_line(multi_live)
        );

        assert!(is_missing_iptables_object(
            "iptables v1.8.7 (legacy): Couldn't load target `PICKET-EGRESS-NAT':No such file or directory"
        ));
        assert!(is_missing_iptables_object(
            "iptables: No chain/target/match by that name."
        ));
        assert!(!is_missing_iptables_object(
            "iptables: Permission denied (you must be root)."
        ));
    }

    #[test]
    fn parses_local_gateway_ipv4s_snat_targets_and_ipset_members() {
        let addr_out = "\
1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
4: eth4    inet 198.51.100.10/24 metric 100 brd 198.51.100.255 scope global dynamic eth4\\       valid_lft 300sec
12: br0    inet 203.0.113.1/24 brd 203.0.113.255 scope global br0\\       valid_lft forever
13: br99    inet 203.0.113.129/25 brd 203.0.113.255 scope global br99\\       valid_lft forever
14: dummy0    inet 192.0.2.1/32 scope global dummy0\\       valid_lft forever
";
        let ips = parse_ip_addr_ipv4(addr_out, Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(
            ips,
            vec![
                Ipv4Addr::new(198, 51, 100, 10),
                Ipv4Addr::new(203, 0, 113, 1),
                Ipv4Addr::new(203, 0, 113, 129),
            ]
        );

        assert!(!line_targets_snat_blackhole(
            "-A UBIOS_POSTROUTING_USER_HOOK -s 203.0.113.99/32 -o eth4 -j SNAT --to-source 192.0.2.10",
            Ipv4Addr::new(192, 0, 2, 1),
        ));
        assert!(line_targets_snat_blackhole(
            "-A UBIOS_POSTROUTING_USER_HOOK -s 203.0.113.1/32 -o eth4 -j SNAT --to-source 192.0.2.1:1024-65535",
            Ipv4Addr::new(192, 0, 2, 1),
        ));
        let list_set_out = "\
Name: UBIOS_fw_group_1
Type: list:set
Revision: 3
Members:
UBIOS4fw_group_1
UBIOS6fw_group_1
";
        let (list_ips, children) = parse_ipset_listing(list_set_out);
        assert!(list_ips.is_empty());
        assert_eq!(
            children,
            vec!["UBIOS4fw_group_1".to_string(), "UBIOS6fw_group_1".to_string()]
        );

        let ipset_out = "\
Name: UBIOS4fw_group_1
Type: hash:net
Header: family inet hashsize 64 maxelem 10000
Members:
198.51.100.10
203.0.113.1/32
203.0.113.0/24
";
        let (ips, no_children) = parse_ipset_listing(ipset_out);
        assert!(no_children.is_empty());
        assert_eq!(
            ips,
            BTreeSet::from([Ipv4Addr::new(198, 51, 100, 10), Ipv4Addr::new(203, 0, 113, 1)])
        );
    }

    #[test]
    fn guard_chain_scan_keeps_found_chains_beside_errors() {
        let v4 = "\
# Generated by iptables-save v1.8.7
*nat
:POSTROUTING ACCEPT [0:0]
:PICKET-EGRESS-NAT - [0:0]
:UBIOS_POSTROUTING_USER_HOOK - [0:0]
-A POSTROUTING -j PICKET-EGRESS-NAT
COMMIT
*raw
:OUTPUT ACCEPT [0:0]
:PICKET-EGRESS - [0:0]
:PICKET-EGRESS-CUSTOM - [0:0]
COMMIT
*filter
:PICKET-EGRESS - [0:0]
COMMIT
";
        let v6 = "*nat\n:PICKET-EGRESS-NAT - [0:0]\nCOMMIT\n# Table `raw' is incompatible, use 'nft' tool.\n";
        for families in [
            [(Family::V4, v4), (Family::V6, v6)],
            [(Family::V6, v6), (Family::V4, v4)],
        ] {
            let mut scan = GuardChainScan::default();
            for (family, save) in families {
                scan.add_save(family, save);
            }
            assert_eq!(
                scan.loaded,
                ["IPv4 *nat PICKET-EGRESS-NAT", "IPv4 *raw PICKET-EGRESS"]
            );
            let skipped = "ip6tables-save: Table `raw' is incompatible, use 'nft' tool.";
            assert_eq!(scan.errors, [skipped]);
        }

        // An AP that never loaded *raw or *nat.
        let mut clean = GuardChainScan::default();
        clean.add_save(Family::V4, "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n");
        clean.add_save(Family::V6, "");
        assert!(clean.loaded.is_empty() && clean.errors.is_empty(), "{clean:?}");
    }

    #[test]
    fn nat_removal_guard_protects_picket_unless_forced() {
        let active = BTreeSet::from([Ipv4Addr::new(192, 0, 2, 1)]);

        let (keep, err) = evaluate_nat_removal_guard(Ok(active.clone()), false);
        assert!(keep);
        assert!(err.unwrap().contains("unprovision-unifi"));

        let (keep, err) = evaluate_nat_removal_guard(Err(anyhow::anyhow!("iptables failed")), false);
        assert!(keep);
        assert!(err.unwrap().contains("could not inspect"));

        let (keep, err) = evaluate_nat_removal_guard(Ok(BTreeSet::new()), false);
        assert!(!keep);
        assert!(err.is_none());

        let (keep, err) = evaluate_nat_removal_guard(Ok(active), true);
        assert!(!keep);
        assert!(err.is_none());

        let (keep, err) = evaluate_nat_removal_guard(Err(anyhow::anyhow!("iptables failed")), true);
        assert!(!keep);
        assert!(err.is_none());
    }

    #[test]
    fn recorded_earlier_snat_target_keeps_nat_exemption_until_kernel_converges() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join(crate::state::STATE_FILENAME);
        let earlier = Ipv4Addr::new(192, 0, 2, 1);
        let cfg_json = r#"{"backstop":{"enabled":false,"blackhole_ipv4":"192.0.2.2"}}"#;
        let cfg = parse_config_str(cfg_json).unwrap();
        let changed = cfg.backstop.blackhole_ipv4;
        assert_eq!(changed, Ipv4Addr::new(192, 0, 2, 2));

        // UniFi still loads its SNAT rule to the earlier target. The operator's own SNAT rule to an
        // unrelated address never counts as a backstop rule.
        let loaded_save = "\
*nat
:POSTROUTING ACCEPT [0:0]
:PICKET-EGRESS-NAT - [0:0]
:UBIOS_POSTROUTING_USER_HOOK - [0:0]
-A POSTROUTING -j PICKET-EGRESS-NAT
-A UBIOS_POSTROUTING_USER_HOOK -o eth8 -m set --match-set UBIOS_fw_group_1 src -j SNAT --to-source 192.0.2.1 --persistent
-A UBIOS_POSTROUTING_USER_HOOK -o ppp0 -j SNAT --to-source 198.51.100.7
COMMIT
";
        let converged_save = "\
*nat
:POSTROUTING ACCEPT [0:0]
:UBIOS_POSTROUTING_USER_HOOK - [0:0]
-A UBIOS_POSTROUTING_USER_HOOK -o ppp0 -j SNAT --to-source 198.51.100.7
COMMIT
";
        let loaded = parse_table_save(loaded_save, "nat", Some("POSTROUTING")).unwrap();
        let converged = parse_table_save(converged_save, "nat", Some("POSTROUTING")).unwrap();

        // Checking only the configured target would let 'apply', 'check', 'remove' and
        // 'uninstall' drop PICKET-EGRESS-NAT while the earlier rule still SNATs Picket.
        assert!(
            retained_active_snat_targets(changed, &state_path, &loaded)
                .unwrap()
                .is_empty()
        );

        crate::state::update_ledger(&state_path, |ledger| {
            ledger.backstop_snat_targets.insert(earlier);
            Ok(())
        })
        .unwrap();
        let active = retained_active_snat_targets(changed, &state_path, &loaded).unwrap();
        assert_eq!(active, BTreeSet::from([earlier]));
        let (keep, err) = evaluate_nat_removal_guard(Ok(active.clone()), false);
        assert!(keep);
        assert!(err.unwrap().contains("SNAT rules to 192.0.2.1 are"));
        // An explicit --force still overrides.
        let (keep, err) = evaluate_nat_removal_guard(Ok(active), true);
        assert!(!keep);
        assert!(err.is_none());

        // Disabling without changing the target: the configured target alone keeps the exemption.
        let other_dir = tempfile::tempdir().unwrap();
        let unrecorded_state = other_dir.path().join(crate::state::STATE_FILENAME);
        assert_eq!(
            retained_active_snat_targets(earlier, &unrecorded_state, &loaded).unwrap(),
            BTreeSet::from([earlier])
        );

        // Once the kernel has converged, removal proceeds and unrelated rules stay out of it.
        assert!(
            retained_active_snat_targets(changed, &state_path, &converged)
                .unwrap()
                .is_empty()
        );

        // Unreadable state keeps the exemption unless forced.
        std::fs::write(&state_path, b"{not json").unwrap();
        let unreadable = retained_active_snat_targets(changed, &state_path, &converged);
        assert!(unreadable.is_err());
        let (keep, err) = evaluate_nat_removal_guard(unreadable, false);
        assert!(keep);
        assert!(err.unwrap().contains("could not inspect"));
    }

    fn nat_dump(save: &str) -> TableDump {
        parse_table_save(save, "nat", Some("POSTROUTING")).unwrap()
    }

    #[test]
    fn disabled_backstop_keeps_nat_while_targets_are_unknown_and_forgets_converged_ones() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join(crate::state::STATE_FILENAME);
        let earlier = Ipv4Addr::new(192, 0, 2, 1);
        let configured = Ipv4Addr::new(192, 0, 2, 2);
        let record_earlier = || {
            crate::state::update_ledger(&state_path, |ledger| {
                ledger.backstop_snat_targets.insert(earlier);
                Ok(())
            })
            .unwrap();
        };
        let loaded_save = "\
*nat
:POSTROUTING ACCEPT [0:0]
:UBIOS_POSTROUTING_USER_HOOK - [0:0]
-A UBIOS_POSTROUTING_USER_HOOK -o eth8 -m set --match-set UBIOS_fw_group_1 src -j SNAT --to-source 192.0.2.1 --persistent
COMMIT
";
        let loaded = nat_dump(loaded_save);
        // At boot *nat is empty until UniFi loads its rules, which may still SNAT to `earlier`.
        let boot = "\
*nat
:POSTROUTING ACCEPT [0:0]
COMMIT
";

        record_earlier();
        assert_eq!(
            plan_disabled_backstop_nat(configured, &state_path, Ok(loaded)),
            DisabledBackstopNat::Keep(BTreeSet::from([earlier]))
        );

        // An unreadable ledger, or an unreadable *nat, installs the exemption rather than
        // leaving Picket unprotected.
        std::fs::write(&state_path, b"{not json").unwrap();
        assert!(matches!(
            plan_disabled_backstop_nat(configured, &state_path, Ok(nat_dump(boot))),
            DisabledBackstopNat::KeepUnverified(_)
        ));
        std::fs::remove_file(&state_path).unwrap();
        record_earlier();
        let unreadable_nat = Err(anyhow::anyhow!("iptables-save failed"));
        assert!(matches!(
            plan_disabled_backstop_nat(configured, &state_path, unreadable_nat),
            DisabledBackstopNat::KeepUnverified(_)
        ));

        // Converged: the exemption goes, and so do the recorded targets 'apply' then forgets.
        let plan = plan_disabled_backstop_nat(configured, &state_path, Ok(nat_dump(boot)));
        let both = BTreeSet::from([earlier, configured]);
        assert_eq!(plan, DisabledBackstopNat::Remove(both.clone()));
        let lock = acquire_controller_lock(&state_path).unwrap();
        crate::state::forget_snat_targets(&lock, &state_path, &both, None).unwrap();
        assert!(!state_path.try_exists().unwrap());
    }

    #[test]
    fn snat_targets_stay_in_use_while_the_ledger_tracks_backstop_resources() {
        use picket_unifi::ledger::{ManagedOwner, TrackedResource};

        let earlier = Ipv4Addr::new(192, 0, 2, 1);
        let configured = Ipv4Addr::new(192, 0, 2, 2);
        let targets = BTreeSet::from([earlier, configured]);
        // At boot, or just after provisioning, UniFi has not loaded its SNAT rules yet.
        let boot = nat_dump("*nat\n:POSTROUTING ACCEPT [0:0]\nCOMMIT\n");
        let loaded_save = "\
*nat
:POSTROUTING ACCEPT [0:0]
-A POSTROUTING -o eth8 -j SNAT --to-source 192.0.2.1
COMMIT
";
        let loaded = nat_dump(loaded_save);
        let tracked = |kind| TrackedResource {
            logical_key: "backstop".to_string(),
            kind,
            unifi_id: "id-1".to_string(),
            name: None,
            site: None,
            marker: None,
            released: false,
            networks: BTreeMap::new(),
            extra: BTreeMap::new(),
        };

        // Nothing on the controller: only what the kernel SNATs to counts.
        let mut ledger = StateLedger::new(ManagedOwner::Guard);
        assert!(snat_targets_in_use(&ledger, &targets, &boot).is_empty());
        assert_eq!(
            snat_targets_in_use(&ledger, &targets, &loaded),
            BTreeSet::from([earlier])
        );

        // A tracked NAT rule, or a firewall group recorded before a NAT rule whose create reply
        // was lost, may use any retained target once UniFi loads it.
        for kind in [ResourceKind::NatRule, ResourceKind::FirewallGroup] {
            ledger.resources = vec![tracked(kind)];
            assert_eq!(snat_targets_in_use(&ledger, &targets, &boot), targets);
        }

        // Other tracked settings do not.
        ledger.resources = vec![tracked(ResourceKind::WanSla)];
        assert!(snat_targets_in_use(&ledger, &targets, &boot).is_empty());
    }

    #[test]
    fn replaced_snat_targets_are_forgotten_once_drained() {
        use crate::state::{load_ledger, replaced_snat_targets, update_ledger};

        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join(crate::state::STATE_FILENAME);
        let earlier = Ipv4Addr::new(192, 0, 2, 1);
        let in_use = Ipv4Addr::new(192, 0, 2, 2);
        let lock = acquire_controller_lock(&state_path).unwrap();
        let recorded = || load_ledger(&state_path).unwrap().backstop_snat_targets;
        update_ledger(&state_path, |ledger| {
            ledger.backstop_snat_targets.extend([earlier, in_use]);
            Ok(())
        })
        .unwrap();

        // Provisioning reconciled the rules to `in_use`.
        let replaced = replaced_snat_targets(&state_path, in_use).unwrap();
        assert_eq!(replaced, BTreeSet::from([earlier]));

        // The earlier rule is still draining: it stays recorded and is reported as still loaded.
        let draining_save = "\
*nat
:POSTROUTING ACCEPT [0:0]
:UBIOS_POSTROUTING_USER_HOOK - [0:0]
-A UBIOS_POSTROUTING_USER_HOOK -o eth8 -m set --match-set UBIOS_fw_group_1 src -j SNAT --to-source 192.0.2.1 --persistent
-A UBIOS_POSTROUTING_USER_HOOK -o eth8 -m set --match-set UBIOS_fw_group_2 src -j SNAT --to-source 192.0.2.2 --persistent
COMMIT
";
        let draining = nat_dump(draining_save);
        let still =
            forget_converged_snat_targets(&lock, &state_path, &replaced, &draining, Some(in_use)).unwrap();
        assert_eq!(still, BTreeSet::from([earlier]));
        assert_eq!(recorded(), BTreeSet::from([earlier, in_use]));

        // A later run (provision-unifi, or check --repair re-provisioning) sees it gone.
        let drained_save = "\
*nat
:POSTROUTING ACCEPT [0:0]
:UBIOS_POSTROUTING_USER_HOOK - [0:0]
-A UBIOS_POSTROUTING_USER_HOOK -o eth8 -m set --match-set UBIOS_fw_group_2 src -j SNAT --to-source 192.0.2.2 --persistent
COMMIT
";
        let drained = nat_dump(drained_save);
        let still =
            forget_converged_snat_targets(&lock, &state_path, &replaced, &drained, Some(in_use)).unwrap();
        assert!(still.is_empty());
        assert_eq!(recorded(), BTreeSet::from([in_use]));
    }

    const GW_A: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 10);
    const GW_B: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);

    /// Parses synthetic `*nat` rule lines; `sets` gives the members of each listed ipset.
    fn snat_coverage(rules: &str, sets: &[(&str, &str)]) -> BackstopSnatCoverage {
        let save =
            format!("*nat\n:POSTROUTING ACCEPT [0:0]\n:UBIOS_POSTROUTING_USER_HOOK - [0:0]\n{rules}COMMIT\n");
        let dump = parse_table_save(&save, "nat", Some("POSTROUTING")).unwrap();
        backstop_snat_coverage_from_dump_with(&dump, Ipv4Addr::new(192, 0, 2, 1), &mut |name| {
            let (_, members) = sets.iter().find(|(set, _)| *set == name).unwrap();
            Ok(format!("Name: {name}\nType: hash:net\nMembers:\n{members}\n"))
        })
        .unwrap()
    }

    fn missing(entries: &[(Option<&str>, &[Ipv4Addr])]) -> BTreeMap<Option<String>, Vec<Ipv4Addr>> {
        entries
            .iter()
            .map(|(iface, ips)| (iface.map(str::to_string), ips.to_vec()))
            .collect()
    }

    /// Gaps for both gateway IPs, given `wan_interfaces` and the WAN count in the ledger.
    fn gaps_for(coverage: &BackstopSnatCoverage, wan_interfaces: &[&str], wans: usize) -> BackstopSnatGaps {
        gaps_with_portless(coverage, wan_interfaces, wans, 0)
    }

    fn gaps_with_portless(
        coverage: &BackstopSnatCoverage,
        wan_interfaces: &[&str],
        expected: usize,
        portless: usize,
    ) -> BackstopSnatGaps {
        let wan_interfaces: Vec<String> = wan_interfaces.iter().map(ToString::to_string).collect();
        backstop_snat_gaps(
            coverage,
            &BTreeSet::from([GW_A, GW_B]),
            &wan_interfaces,
            BackstopWans { expected, portless },
        )
    }

    #[test]
    fn out_iface_match_reads_only_the_interface_match() {
        let only = |name: &str| OutIfaceMatch::Only(name.to_string());
        let except = |name: &str| OutIfaceMatch::Except(name.to_string());
        let cases = [
            ("-A H -o eth8 -j SNAT", only("eth8")),
            ("-A H -o eth+ -j SNAT", only("eth+")),
            ("-A H ! -o eth9 -j SNAT", except("eth9")),
            ("-A H ! -o + -j SNAT", except("+")),
            // A bare `+` matches every interface.
            ("-A H -o + -j SNAT", OutIfaceMatch::Any),
            ("-A H -s 198.51.100.10/32 -j SNAT", OutIfaceMatch::Any),
            // A comment is not an interface match.
            ("-A H -m comment --comment \"-o x\" -j SNAT", OutIfaceMatch::Any),
        ];
        for (line, expected) in cases {
            assert_eq!(OutIfaceMatch::from_rule(line), expected, "{line}");
        }
    }

    #[test]
    fn source_matches_read_only_rules_whose_every_match_is_supported() {
        let read = |matches: &str| {
            parse_source_matches(&format!(
                "-A UBIOS_POSTROUTING_USER_HOOK {matches} -j SNAT --to-source 192.0.2.1 --persistent"
            ))
        };
        let expect = |nets: &[&str], sets: &[&str]| {
            Some(SourceMatches {
                nets: nets.iter().map(|net| net.parse().unwrap()).collect(),
                sets: sets.iter().map(ToString::to_string).collect(),
            })
        };
        // The form UniFi writes for the guard's rules.
        let group =
            "-o eth4 -m set --match-set UBIOS_fw_group_1 src -m comment --comment 00000001095216660486";
        assert_eq!(read(group), expect(&[], &["UBIOS_fw_group_1"]));
        assert_eq!(read("-o eth4"), expect(&[], &[]));
        assert_eq!(read("! -o eth4"), expect(&[], &[]));
        assert_eq!(
            read("-s 198.51.100.10/32 -o eth4 -m set --match-set A src -m set --match-set B src"),
            expect(&["198.51.100.10/32"], &["A", "B"])
        );
        // A comment is not a match.
        assert_eq!(
            read("-m comment --comment \"! -s 198.51.100.10/32 -d x\""),
            expect(&[], &[])
        );

        for unsupported in [
            "! -s 198.51.100.10/32 -o eth4",
            "-o eth4 -m set ! --match-set A src",
            "-o eth4 -m set --match-set A dst",
            "-o eth4 -m set --match-set A src,dst",
            "-s 198.51.100.10/32 -d 203.0.113.0/24 -o eth4",
            "-s 198.51.100.10/32 -o eth4 -p udp -m udp --dport 123",
            "-s 198.51.100.10/32 -o eth4 -m mark --mark 0x1",
        ] {
            assert_eq!(read(unsupported), None, "{unsupported}");
        }
        for (rule, supported) in [
            ("-A POSTROUTING -j SNAT --to-source 192.0.2.1:1024-65535", true),
            ("-A POSTROUTING -j SNAT --to-source 192.0.2.1-192.0.2.10", false),
            (
                "-A POSTROUTING -j SNAT --to-source 192.0.2.1-192.0.2.10:1024-65535",
                false,
            ),
            ("-A INPUT -j SNAT --to-source 192.0.2.1", false),
            // This chain could be called from INPUT only.
            ("-A LOCAL_SNAT -j SNAT --to-source 192.0.2.1", false),
        ] {
            assert_eq!(parse_source_matches(rule).is_some(), supported, "{rule}");
            // Removing the NAT exemption still counts every one of them.
            assert!(
                line_targets_snat_blackhole(rule, Ipv4Addr::new(192, 0, 2, 1)),
                "{rule}"
            );
        }
    }

    #[test]
    fn a_comment_quoting_a_snat_rule_is_not_one() {
        let both = BTreeSet::from([GW_A, GW_B]);
        for comment in [
            "was -j SNAT --to-source 192.0.2.1 before",
            r#"was \"x\" -j SNAT --to-source 192.0.2.1 before"#,
        ] {
            for target in ["MASQUERADE", "SNAT --to-source 192.0.2.7"] {
                let rule = format!(
                    "-A UBIOS_POSTROUTING_USER_HOOK -o eth8 -m comment --comment \"{comment}\" -j {target}\n"
                );
                assert!(
                    !line_targets_snat_blackhole(&rule, Ipv4Addr::new(192, 0, 2, 1)),
                    "{rule}"
                );
                let coverage = snat_coverage(&rule, &[]);
                assert!(!coverage.is_active(), "{rule}");
                assert_eq!(
                    gaps_for(&coverage, &["eth8"], 1).missing,
                    missing(&[(Some("eth8"), &[GW_A, GW_B])])
                );
            }
            let rule = format!(
                "-A UBIOS_POSTROUTING_USER_HOOK -o eth8 -m comment --comment \"{comment}\" -j SNAT --to-source 192.0.2.1\n"
            );
            assert_eq!(snat_coverage(&rule, &[]).covered_somewhere(&both), both, "{rule}");
        }
    }

    #[test]
    fn backstop_snat_coverage_needs_every_match_of_a_rule_and_adds_rules_up() {
        let both = BTreeSet::from([GW_A, GW_B]);
        let covered = |rules: &str| {
            let sets = [("BOTH", "198.51.100.10\n203.0.113.1"), ("ONLY_B", "203.0.113.1")];
            let lines: String = rules
                .lines()
                .map(|matches| {
                    format!("-A UBIOS_POSTROUTING_USER_HOOK {matches} -j SNAT --to-source 192.0.2.1\n")
                })
                .collect();
            let coverage = snat_coverage(&lines, &sets);
            let somewhere = coverage.covered_somewhere(&both);
            // The per-interface check agrees with the check `watch` uses.
            let missing = gaps_for(&coverage, &["eth8"], 1).missing;
            let on_eth8: BTreeSet<Ipv4Addr> = both
                .iter()
                .copied()
                .filter(|ip| !missing.values().flatten().any(|m| m == ip))
                .collect();
            assert_eq!(somewhere, on_eth8, "{rules}");
            somewhere
        };
        let only_a = BTreeSet::from([GW_A]);

        // An address and a set in one rule: only sources in both.
        assert_eq!(
            covered("-s 198.51.100.10/32 -o eth8 -m set --match-set BOTH src"),
            only_a
        );
        assert!(covered("-s 198.51.100.10/32 -o eth8 -m set --match-set ONLY_B src").is_empty());
        // The same matches in two rules add up.
        assert_eq!(
            covered("-s 198.51.100.10/32 -o eth8\n-o eth8 -m set --match-set ONLY_B src"),
            both
        );
        // No source restriction covers every source, a subnet the ones in it.
        assert_eq!(covered("-o eth8"), both);
        assert_eq!(covered("-s 198.51.100.0/24 -o eth8"), only_a);
        // A rule that leaves some traffic out covers no source.
        assert!(covered("-o eth8 -m set --match-set BOTH dst").is_empty());
        assert!(covered("-s 198.51.100.10/32 -o eth8 -p udp").is_empty());
        // `! -o +` matches no interface, so neither check counts its sources or reads its sets.
        assert!(covered("! -o + -m set --match-set NOT_LISTED src").is_empty());
        assert!(covered("! -o + -m set --match-set BOTH src").is_empty());
        assert!(covered("! -o +").is_empty());
        assert_eq!(
            covered("! -o + -m set --match-set BOTH src\n-s 198.51.100.10/32 -o eth8"),
            only_a
        );
        // With no uplink known, its sources are reported missing on every interface.
        let nowhere = snat_coverage(
            "-A UBIOS_POSTROUTING_USER_HOOK ! -o + -j SNAT --to-source 192.0.2.1\n",
            &[],
        );
        assert_eq!(
            gaps_for(&nowhere, &[], 1).missing,
            missing(&[(None, &[GW_A, GW_B])])
        );
    }

    #[test]
    fn backstop_snat_gaps_checks_each_wan_for_direct_rules_and_address_sets() {
        let sets = [
            ("UBIOS4fw_group_1", "198.51.100.10\n203.0.113.1"),
            ("UBIOS4fw_group_2", "198.51.100.10"),
        ];

        // Complete on both uplinks: eth8 by direct rules, eth9 by an address set, with GW_A
        // repeated in a direct rule and in the set.
        let rules = "\
-A UBIOS_POSTROUTING_USER_HOOK -s 198.51.100.10/32 -o eth8 -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -s 203.0.113.1/32 -o eth8 -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -s 198.51.100.10/32 -o eth9 -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -o eth9 -m set --match-set UBIOS4fw_group_1 src -j SNAT --to-source 192.0.2.1
";
        let complete = snat_coverage(rules, &sets);
        assert!(gaps_for(&complete, &["eth8", "eth9"], 2).is_complete());

        // eth9 covers only GW_A (twice): the union across uplinks is complete, but eth9 is not.
        let rules = "\
-A UBIOS_POSTROUTING_USER_HOOK -o eth8 -m set --match-set UBIOS4fw_group_1 src -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -s 198.51.100.10/32 -o eth9 -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -o eth9 -m set --match-set UBIOS4fw_group_2 src -j SNAT --to-source 192.0.2.1
";
        let incomplete = snat_coverage(rules, &sets);
        let both = BTreeSet::from([GW_A, GW_B]);
        assert_eq!(incomplete.covered_somewhere(&both), both);
        let gaps = gaps_for(&incomplete, &["eth8", "eth9"], 2);
        assert_eq!(gaps.missing, missing(&[(Some("eth9"), &[GW_B])]));
        assert_eq!(gaps.unknown, None);
        assert_eq!(gaps.describe_missing(), "203.0.113.1 on eth9");

        // Without wan_interfaces the gap the rules show is still reported, but which interfaces
        // are the WANs is unknown, so even complete rules are not confirmed.
        let gaps = gaps_for(&incomplete, &[], 2);
        assert_eq!(gaps.missing, missing(&[(Some("eth9"), &[GW_B])]));
        assert!(gaps.unknown.is_some());
        assert!(gaps_for(&complete, &[], 2).unknown.is_some());
    }

    #[test]
    fn backstop_snat_gaps_distinguishes_unrestricted_wildcard_and_inverted_out_interfaces() {
        const BOTH_WANS: [&str; 2] = ["eth8", "eth9"];
        // A rule without -o covers GW_B on every uplink.
        let rules = "\
-A UBIOS_POSTROUTING_USER_HOOK -s 198.51.100.10/32 -o eth8 -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -s 198.51.100.10/32 -o eth9 -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -s 203.0.113.1/32 -j SNAT --to-source 192.0.2.1
";
        assert!(gaps_for(&snat_coverage(rules, &[]), &BOTH_WANS, 2).is_complete());

        // So do rules with a bare `-o +`, even when no rule names an uplink.
        let rules = "\
-A UBIOS_POSTROUTING_USER_HOOK -s 198.51.100.10/32 -o + -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -s 203.0.113.1/32 -o + -j SNAT --to-source 192.0.2.1
";
        assert!(gaps_for(&snat_coverage(rules, &[]), &[], 2).is_complete());

        // A wildcard -o covers GW_B on every uplink it matches.
        let rules = "\
-A UBIOS_POSTROUTING_USER_HOOK -s 198.51.100.10/32 -o eth8 -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -s 198.51.100.10/32 -o eth9 -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -s 203.0.113.1/32 -o eth+ -j SNAT --to-source 192.0.2.1
";
        assert!(gaps_for(&snat_coverage(rules, &[]), &BOTH_WANS, 2).is_complete());

        // An inverted -o covers GW_B on eth8 only, whether or not wan_interfaces lists them.
        let rules = "\
-A UBIOS_POSTROUTING_USER_HOOK -s 198.51.100.10/32 -o eth8 -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -s 198.51.100.10/32 -o eth9 -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -s 203.0.113.1/32 ! -o eth9 -j SNAT --to-source 192.0.2.1
";
        let inverted = snat_coverage(rules, &[]);
        for wan_interfaces in [&[][..], &["eth8", "eth9"]] {
            let gaps = gaps_for(&inverted, wan_interfaces, 2);
            assert_eq!(gaps.missing, missing(&[(Some("eth9"), &[GW_B])]));
            assert_eq!(gaps.unknown.is_some(), wan_interfaces.is_empty());
        }

        // Only a wildcard rule: the uplinks' kernel names are unknown by default and with a
        // wildcard wan_interfaces, and known once wan_interfaces lists them.
        let rules = "\
-A UBIOS_POSTROUTING_USER_HOOK -o eth+ -m set --match-set UBIOS4fw_group_1 src -j SNAT --to-source 192.0.2.1
";
        let sets = [("UBIOS4fw_group_1", "198.51.100.10\n203.0.113.1")];
        let wildcard_only = snat_coverage(rules, &sets);
        for wan_interfaces in [&[][..], &["eth+"]] {
            let gaps = gaps_for(&wildcard_only, wan_interfaces, 2);
            assert!(gaps.missing.is_empty());
            assert!(gaps.unknown.unwrap().contains("2 provisioned WAN uplink(s)"));
        }
        assert!(gaps_for(&wildcard_only, &["eth8", "eth9"], 2).is_complete());
        let gaps = gaps_for(&wildcard_only, &["eth8", "ppp0"], 2);
        assert_eq!(gaps.missing, missing(&[(Some("ppp0"), &[GW_A, GW_B])]));
        assert_eq!(gaps.unknown, None);

        // A wildcard wan_interfaces with rules that may miss the uplinks it matches is unknown.
        let rules = "\
-A UBIOS_POSTROUTING_USER_HOOK -s 198.51.100.10/32 ! -o eth+ -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -s 203.0.113.1/32 -o ppp+ -j SNAT --to-source 192.0.2.1
";
        let other_uplinks = snat_coverage(rules, &[]);
        for wans in [1, 2] {
            let gaps = gaps_for(&other_uplinks, &["eth+"], wans);
            assert!(gaps.missing.is_empty());
            assert!(gaps.unknown.is_some());
        }

        // A wildcard wan_interfaces selects the uplinks among the interfaces the rules name.
        let rules = "\
-A UBIOS_POSTROUTING_USER_HOOK -s 198.51.100.10/32 -o eth8 -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -s 203.0.113.1/32 -o eth8 -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -s 198.51.100.10/32 -o ppp0 -j SNAT --to-source 192.0.2.1
";
        let eth8_and_ppp0 = snat_coverage(rules, &[]);
        assert!(gaps_for(&eth8_and_ppp0, &["eth+"], 1).is_complete());
        let gaps = gaps_for(&eth8_and_ppp0, &[], 1);
        assert_eq!(gaps.missing, missing(&[(Some("ppp0"), &[GW_B])]));
        assert!(gaps.unknown.is_some());
    }

    #[test]
    fn backstop_snat_gaps_keeps_single_uplink_checks_and_reports_unknown_wan_mapping() {
        // Single uplink, whether or not the ledger records its WAN: checked on its interface.
        let rules = "\
-A UBIOS_POSTROUTING_USER_HOOK -s 198.51.100.10/32 -o eth4 -j SNAT --to-source 192.0.2.1
";
        let eth4 = snat_coverage(rules, &[]);
        for wans in [0, 1] {
            let gaps = gaps_for(&eth4, &[], wans);
            assert_eq!(gaps.missing, missing(&[(Some("eth4"), &[GW_B])]));
            assert_eq!(gaps.unknown, None);
        }

        // A WAN listed in wan_interfaces without any rule is a definite gap, whatever the ledger
        // records and whatever other interfaces the rules name.
        let no_rules = snat_coverage("-A UBIOS_POSTROUTING_USER_HOOK -o eth4 -j MASQUERADE\n", &[]);
        let rules = "\
-A UBIOS_POSTROUTING_USER_HOOK -s 198.51.100.10/32 -o eth8 -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -s 203.0.113.1/32 -o eth8 -j SNAT --to-source 192.0.2.1
";
        let eth8_only = snat_coverage(rules, &[]);
        // With more WANs recorded than uplinks found, the mapping is unknown as well.
        for wans in [0, 1, 2] {
            let gaps = gaps_for(&no_rules, &["eth8"], wans);
            assert_eq!(gaps.missing, missing(&[(Some("eth8"), &[GW_A, GW_B])]));
            assert_eq!(gaps.unknown.is_some(), wans == 2);
            let gaps = gaps_for(&eth8_only, &["eth4"], wans);
            assert_eq!(gaps.missing, missing(&[(Some("eth4"), &[GW_A, GW_B])]));
            assert_eq!(gaps.unknown.is_some(), wans == 2);
        }

        // No backstop rule and no listed WAN: everything is missing and the uplinks are unknown.
        for wans in [1, 2] {
            let gaps = gaps_for(&no_rules, &[], wans);
            assert_eq!(gaps.missing, missing(&[(None, &[GW_A, GW_B])]));
            assert_eq!(gaps.describe_missing(), "198.51.100.10, 203.0.113.1");
            assert!(gaps.unknown.is_some());
        }

        // Single uplink whose rules name no interface exactly: only rules that apply to every
        // interface count, so inverted or disjoint wildcard rules leave it unknown.
        let rules = "\
-A UBIOS_POSTROUTING_USER_HOOK -s 198.51.100.10/32 ! -o br0 -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -s 203.0.113.1/32 ! -o br0 -j SNAT --to-source 192.0.2.1
";
        let inverted = snat_coverage(rules, &[]);
        let gaps = gaps_for(&inverted, &[], 1);
        assert!(gaps.missing.is_empty());
        assert!(gaps.unknown.unwrap().contains("[]"));
        assert!(gaps_for(&inverted, &["eth4"], 1).is_complete());
        let rules = "\
-A UBIOS_POSTROUTING_USER_HOOK -s 198.51.100.10/32 -o eth+ -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -s 203.0.113.1/32 -o ppp+ -j SNAT --to-source 192.0.2.1
";
        let disjoint = snat_coverage(rules, &[]);
        let gaps = gaps_for(&disjoint, &[], 1);
        assert!(gaps.missing.is_empty());
        assert!(gaps.unknown.is_some());
        let gaps = gaps_for(&disjoint, &["eth4"], 1);
        assert_eq!(gaps.missing, missing(&[(Some("eth4"), &[GW_B])]));

        // Two WANs provisioned but only eth8 carries rules: which uplink lacks them is unknown
        // without config, never a pass.
        let gaps = gaps_for(&eth8_only, &[], 2);
        assert!(gaps.missing.is_empty());
        assert!(gaps.unknown.unwrap().contains("[eth8]"));

        // wan_interfaces naming the uplinks makes each gap definite.
        let gaps = gaps_for(&eth8_only, &["eth8", "eth9"], 2);
        assert_eq!(gaps.missing, missing(&[(Some("eth9"), &[GW_A, GW_B])]));
        assert_eq!(gaps.unknown, None);
        let gaps = gaps_for(&eth8_only, &["eth8", "eth9", "ppp0"], 2);
        let expected = missing(&[(Some("eth9"), &[GW_A, GW_B]), (Some("ppp0"), &[GW_A, GW_B])]);
        assert_eq!(gaps.missing, expected);

        // Two WANs whose rules partly cover one named uplink: the definite gap is reported with
        // the unknown mapping.
        let rules = "\
-A UBIOS_POSTROUTING_USER_HOOK -s 198.51.100.10/32 -o eth8 -j SNAT --to-source 192.0.2.1
";
        let gaps = gaps_for(&snat_coverage(rules, &[]), &[], 2);
        assert_eq!(gaps.missing, missing(&[(Some("eth8"), &[GW_B])]));
        assert!(gaps.unknown.is_some());

        // Exact and wildcard wan_interfaces together: the uplinks the wildcard matches are
        // checked too.
        let rules = "\
-A UBIOS_POSTROUTING_USER_HOOK -s 198.51.100.10/32 -o eth8 -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -s 203.0.113.1/32 -o eth8 -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -s 198.51.100.10/32 -o ppp0 -j SNAT --to-source 192.0.2.1
";
        let eth8_and_ppp0 = snat_coverage(rules, &[]);
        let gaps = gaps_for(&eth8_and_ppp0, &["eth8", "ppp+"], 2);
        assert_eq!(gaps.missing, missing(&[(Some("ppp0"), &[GW_B])]));
        // ppp0 is only inferred from the wildcard, so the second WAN is not identified.
        assert!(gaps.unknown.is_some());

        // wan_interfaces listing fewer WANs than the ledger records is not trusted to be complete.
        let gaps = gaps_for(&eth8_and_ppp0, &["eth8"], 2);
        assert!(gaps.missing.is_empty());
        assert!(gaps.unknown.unwrap().contains("[eth8]"));

        // A stale rule's interface standing in for a WAN that has none: the count of named
        // interfaces matches the two provisioned WANs, but neither default nor wildcard config
        // confirms them; only listing the WANs exposes eth9.
        let rules = "\
-A UBIOS_POSTROUTING_USER_HOOK -s 198.51.100.10/32 -o eth8 -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -s 203.0.113.1/32 -o eth8 -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -s 198.51.100.10/32 -o ppp0 -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -s 203.0.113.1/32 -o ppp0 -j SNAT --to-source 192.0.2.1
";
        let stale_ppp0 = snat_coverage(rules, &[]);
        for wan_interfaces in [&[][..], &["eth+", "ppp+"], &["+"]] {
            let gaps = gaps_for(&stale_ppp0, wan_interfaces, 2);
            assert!(gaps.missing.is_empty(), "{wan_interfaces:?}");
            assert!(gaps.unknown.is_some(), "{wan_interfaces:?}");
        }
        let gaps = gaps_for(&stale_ppp0, &["eth8", "eth9"], 2);
        assert_eq!(gaps.missing, missing(&[(Some("eth9"), &[GW_A, GW_B])]));
        assert_eq!(gaps.unknown, None);
    }

    /// UniFi loads the rule of a WAN without a port once it has one again. Until provisioning runs then, the
    /// ledger still doesn't expect that rule, and the check must not pass because of it.
    #[test]
    fn a_wan_whose_port_is_back_is_reported_until_it_is_provisioned() {
        let rules_on = |ifaces: &[&str]| {
            let rules: String = ifaces
                .iter()
                .map(|i| format!("-A UBIOS_POSTROUTING_USER_HOOK -o {i} -j SNAT --to-source 192.0.2.1\n"))
                .collect();
            snat_coverage(&rules, &[])
        };
        let eth4 = rules_on(&["eth4"]);
        let both = rules_on(&["eth4", "eth6"]);

        // Without its port: the WAN in use is enough, if it is listed. The rule could be the other's otherwise.
        assert!(gaps_with_portless(&eth4, &["eth4"], 1, 1).is_complete());
        for wan_interfaces in [&[][..], &["eth+"]] {
            assert!(
                gaps_with_portless(&rules_on(&["eth6"]), wan_interfaces, 1, 1)
                    .unknown
                    .is_some()
            );
        }
        // And it must be covered.
        let gaps = gaps_with_portless(&rules_on(&[]), &["eth4"], 1, 1);
        assert_eq!(gaps.missing, missing(&[(Some("eth4"), &[GW_A, GW_B])]));
        assert!(!gaps_with_portless(&rules_on(&[]), &[], 1, 1).is_complete());

        // With the port back, until both are listed.
        for wan_interfaces in [&[][..], &["eth4"]] {
            let gaps = gaps_with_portless(&both, wan_interfaces, 1, 1);
            assert!(gaps.missing.is_empty(), "{wan_interfaces:?}");
            let unknown = gaps.unknown.unwrap();
            assert!(unknown.contains("eth6"), "{unknown}");
            assert!(unknown.contains("1 more WAN(s) had no port"), "{unknown}");
        }
        assert!(gaps_with_portless(&both, &["eth4", "eth6"], 1, 1).is_complete());
        // The WAN without a port is listed by mistake: the message says what to do.
        let gaps = gaps_with_portless(&eth4, &["eth4", "eth6"], 1, 1);
        assert_eq!(gaps.missing, missing(&[(Some("eth6"), &[GW_A, GW_B])]));
        assert!(
            gaps.unknown
                .unwrap()
                .contains("leave such a WAN out of wan_interfaces")
        );

        // Every WAN has a port: a leftover rule on another interface changes nothing.
        assert!(gaps_for(&both, &["eth4"], 1).is_complete());
    }

    #[test]
    fn picket_is_cut_off_only_by_the_backstop_without_the_exemption() {
        let snat = "-A UBIOS_POSTROUTING_USER_HOOK -o eth4 -j SNAT --to-source 192.0.2.1\n";
        let jump = "-A POSTROUTING -j PICKET-EGRESS-NAT\n";
        let empty = ":PICKET-EGRESS-NAT - [0:0]\n";
        let rule = "-A PICKET-EGRESS-NAT -o eth4 -m owner --uid-owner 990 -j MASQUERADE\n";
        let blackhole = Ipv4Addr::new(192, 0, 2, 1);
        for (exempt_chain, exempt_jump, backstop, expected) in [
            ("", String::new(), snat, true),
            (empty, rule.to_string(), snat, true),
            (empty, jump.to_string(), snat, true),
            (empty, format!("{jump}{rule}"), snat, false),
            ("", String::new(), "", false),
        ] {
            let save = format!(
                "*nat\n:POSTROUTING ACCEPT [0:0]\n:UBIOS_POSTROUTING_USER_HOOK - [0:0]\n{exempt_chain}\
                 {exempt_jump}-A POSTROUTING -j UBIOS_POSTROUTING_USER_HOOK\n{backstop}COMMIT\n"
            );
            let dump = parse_table_save(&save, "nat", Some("POSTROUTING")).unwrap();
            for uid in [None, Some(990)] {
                assert_eq!(snat_without_exemption(&dump, blackhole, uid), expected, "{save}");
            }
            // The rule is there, but for another user.
            assert_eq!(
                snat_without_exemption(&dump, blackhole, Some(99)),
                !backstop.is_empty()
            );
            assert!(!snat_without_exemption(
                &dump,
                Ipv4Addr::new(192, 0, 2, 2),
                Some(99)
            ));
        }
    }
}
