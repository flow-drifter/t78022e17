use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use ipnet::{IpNet, Ipv4Net};

use crate::config::{GuardConfig, Mode, Proto, ResolvedUids};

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

fn run_cmd(bin: &str, args: &[&str], stdin_data: Option<&str>) -> Result<std::process::Output> {
    let mut cmd = Command::new(bin);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().with_context(|| format!("failed to spawn {bin}"))?;
    if let Some(data) = stdin_data
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin
            .write_all(data.as_bytes())
            .with_context(|| format!("failed writing stdin to {bin}"))?;
    }
    child
        .wait_with_output()
        .with_context(|| format!("failed waiting on {bin}"))
}

fn run_best_effort(bin: &str, args: &[&str]) {
    drop(run_cmd(bin, args, None));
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
        run_best_effort("modprobe", &[module]);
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

pub fn canonicalize_rule_line(line: &str) -> String {
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in line.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                cur.push(ch);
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

/// Pure verifier for one table snapshot (parent chain + managed child chains).
pub fn verify_table_snapshot(
    label: &str,
    parent_chain: &str,
    chains: &[&str],
    parent_stdout: &str,
    chain_stdouts: &BTreeMap<String, String>,
    rendered_restore: &str,
) -> Vec<String> {
    let mut failures = Vec::new();
    let Some(&top_chain) = chains.first() else {
        return failures;
    };

    let expected_jump = format!("-A {parent_chain} -j {top_chain}");
    let parent_rules = parse_chain_rules(parent_stdout, parent_chain);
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
        let Some(actual_stdout) = chain_stdouts.get(*chain) else {
            failures.push(format!("{label}: chain {chain} is missing"));
            continue;
        };
        let actual_rules: Vec<String> = parse_chain_rules(actual_stdout, chain)
            .into_iter()
            .map(|l| canonicalize_rule_line(&l))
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

fn verify_live_table(
    family: Family,
    table: &str,
    parent_chain: &str,
    chains: &[&str],
    rendered_restore: &str,
) -> Vec<String> {
    let label = format!("{} *{table}", family.label());
    let ipt = family.iptables_bin();
    let parent_out = match run_checked(ipt, &["-w", "10", "-t", table, "-S", parent_chain], None) {
        Ok(s) => s,
        Err(err) => return vec![format!("{label}: failed reading {parent_chain}: {err}")],
    };

    let mut chain_stdouts = BTreeMap::new();
    for chain in chains {
        if let Ok(out) = run_cmd(ipt, &["-w", "10", "-t", table, "-S", chain], None)
            && out.status.success()
        {
            chain_stdouts.insert(
                (*chain).to_string(),
                String::from_utf8_lossy(&out.stdout).into_owned(),
            );
        }
    }

    verify_table_snapshot(
        &label,
        parent_chain,
        chains,
        &parent_out,
        &chain_stdouts,
        rendered_restore,
    )
}

pub fn verify_applied_rules(cfg: &GuardConfig, uids: &ResolvedUids) -> Vec<String> {
    let mut failures = Vec::new();
    for family in [Family::V4, Family::V6] {
        let rendered = render_raw_rules(cfg, uids, family);
        failures.extend(verify_live_table(family, "raw", "OUTPUT", &RAW_CHAINS, &rendered));
    }
    let need_nat = cfg.backstop.enabled
        || match has_active_backstop_snat(cfg.backstop.blackhole_ipv4) {
            Ok(active) => active,
            Err(err) => {
                failures.push(format!(
                    "IPv4 *nat: could not inspect existing SNAT rules: {err:#}"
                ));
                true
            }
        };
    if need_nat {
        let rendered_nat = render_nat_exemption(cfg, uids);
        failures.extend(verify_live_table(
            Family::V4,
            "nat",
            "POSTROUTING",
            &[NAT_CHAIN],
            &rendered_nat,
        ));
    }
    failures
}

/// Returns true iff IPv4 `*nat POSTROUTING` has `PICKET-EGRESS-NAT` at position 1 and its
/// rules match the rendered NAT exemption chain.
pub fn nat_exemption_active(cfg: &GuardConfig, uids: &ResolvedUids) -> bool {
    let rendered_nat = render_nat_exemption(cfg, uids);
    verify_live_table(Family::V4, "nat", "POSTROUTING", &[NAT_CHAIN], &rendered_nat).is_empty()
}

/// Returns true iff an `iptables -t nat -S` rule line jumps to `SNAT` with `--to-source`
/// targeting `blackhole_ipv4` (matching exact IP boundary, never a prefix such as `.10`).
pub fn line_targets_snat_blackhole(line: &str, blackhole_ipv4: Ipv4Addr) -> bool {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let has_snat_jump = tokens.windows(2).any(|w| w[0] == "-j" && w[1] == "SNAT");
    if !has_snat_jump {
        return false;
    }
    let bh = blackhole_ipv4.to_string();
    tokens.windows(2).any(|w| {
        if w[0] != "--to-source" {
            return false;
        }
        let target = w[1];
        target == bh
            || target
                .strip_prefix(&bh)
                .is_some_and(|rest| rest.starts_with(':') || rest.starts_with('-'))
    })
}

pub fn has_active_backstop_snat(blackhole_ipv4: Ipv4Addr) -> Result<bool> {
    let stdout = run_checked("iptables", &["-w", "10", "-t", "nat", "-S"], None)?;
    Ok(stdout
        .lines()
        .any(|line| line_targets_snat_blackhole(line, blackhole_ipv4)))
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

/// Extracts every positive `/32` source IPv4 address matched by active kernel SNAT backstop
/// rules targeting `blackhole_ipv4` (ignoring inverted `! -s` rules).
pub fn parse_backstop_snat_sources(nat_s_stdout: &str, blackhole_ipv4: Ipv4Addr) -> BTreeSet<Ipv4Addr> {
    let mut covered = BTreeSet::new();
    for line in nat_s_stdout.lines() {
        if !line_targets_snat_blackhole(line, blackhole_ipv4) {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        for i in 0..tokens.len().saturating_sub(1) {
            if tokens[i] == "-s" {
                if i > 0 && tokens[i - 1] == "!" {
                    continue;
                }
                let raw = tokens[i + 1];
                if let Ok(net) = raw.parse::<Ipv4Net>() {
                    if net.prefix_len() == 32 {
                        covered.insert(net.addr());
                    }
                } else if let Ok(ip) = raw.parse::<Ipv4Addr>() {
                    covered.insert(ip);
                }
            }
        }
    }
    covered
}

/// Extracts non-inverted source ipset names (`-m set --match-set <name> src`) from active
/// kernel SNAT backstop rules targeting `blackhole_ipv4`.
pub fn extract_backstop_snat_match_sets(nat_s_stdout: &str, blackhole_ipv4: Ipv4Addr) -> BTreeSet<String> {
    let mut sets = BTreeSet::new();
    for line in nat_s_stdout.lines() {
        if !line_targets_snat_blackhole(line, blackhole_ipv4) {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        for i in 0..tokens.len().saturating_sub(2) {
            if tokens[i] == "--match-set" {
                if i > 0 && tokens[i - 1] == "!" {
                    continue;
                }
                let set_name = tokens[i + 1];
                let dir = tokens[i + 2];
                if dir.split(',').next() == Some("src") {
                    sets.insert(set_name.to_string());
                }
            }
        }
    }
    sets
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

fn read_ipset_ipv4_members(set_name: &str) -> BTreeSet<Ipv4Addr> {
    let Ok(out) = run_cmd("ipset", &["list", set_name], None) else {
        return BTreeSet::new();
    };
    if !out.status.success() {
        return BTreeSet::new();
    }
    let (mut members, child_sets) = parse_ipset_listing(&String::from_utf8_lossy(&out.stdout));
    // Expand 1 level of `list:set` (UniFi's `UBIOS_fw_group_N` wraps `UBIOS4fw_group_N` + `UBIOS6fw_group_N`).
    for child in child_sets {
        if let Ok(child_out) = run_cmd("ipset", &["list", &child], None)
            && child_out.status.success()
        {
            let (child_ips, _) = parse_ipset_listing(&String::from_utf8_lossy(&child_out.stdout));
            members.extend(child_ips);
        }
    }
    members
}

pub fn active_backstop_snat_sources(blackhole_ipv4: Ipv4Addr) -> Result<BTreeSet<Ipv4Addr>> {
    let stdout = run_checked("iptables", &["-w", "10", "-t", "nat", "-S"], None)?;
    let mut covered = parse_backstop_snat_sources(&stdout, blackhole_ipv4);
    for set_name in extract_backstop_snat_match_sets(&stdout, blackhole_ipv4) {
        covered.extend(read_ipset_ipv4_members(&set_name));
    }
    Ok(covered)
}

fn apply_table_atomic(
    family: Family,
    table: &str,
    parent_chain: &str,
    target: &str,
    base_rules: &str,
) -> Result<()> {
    let ipt = family.iptables_bin();
    let restore = family.restore_bin();
    let mut last_err = None;

    for _ in 0..ATOMIC_RESTORE_ATTEMPTS {
        let out = run_checked(ipt, &["-w", "10", "-t", table, "-S", parent_chain], None)?;
        let existing_rules = parse_chain_rules(&out, parent_chain);
        let payload = build_atomic_restore(base_rules, parent_chain, target, &existing_rules)?;
        match run_checked(restore, &["--noflush", "-w", "10"], Some(&payload)) {
            Ok(_) => return Ok(()),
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

pub fn apply_rules(cfg: &GuardConfig, uids: &ResolvedUids, dry_run: bool) -> Result<()> {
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

    modprobe_best_effort();

    // Attempt IPv4 *raw, IPv6 *raw, and IPv4 *nat independently so one failure does not leave
    // the other family completely unguarded.
    let mut errors = Vec::new();
    for (family, rules) in [(Family::V4, &raw_v4), (Family::V6, &raw_v6)] {
        if let Err(err) = apply_table_atomic(family, "raw", "OUTPUT", RAW_CHAINS[0], rules) {
            errors.push(format!("{} *raw: {err:#}", family.label()));
        }
    }

    let mut nat_kept_for_snat = false;
    if cfg.backstop.enabled {
        if let Err(err) = apply_table_atomic(Family::V4, "nat", "POSTROUTING", NAT_CHAIN, &nat_rules) {
            errors.push(format!("IPv4 *nat: {err:#}"));
        }
    } else {
        match has_active_backstop_snat(cfg.backstop.blackhole_ipv4) {
            Ok(true) => {
                // Keep PICKET-EGRESS-NAT active until UniFi SNAT backstop rules are deleted so
                // Picket is never accidentally blackholed when flipping backstop.enabled to false.
                nat_kept_for_snat = true;
                eprintln!(
                    "WARNING: backstop.enabled is false, but IPv4 *nat still contains SNAT rules to {}. \
                     Keeping {NAT_CHAIN} active so Picket is not blackholed; run 'provision-unifi' or \
                     'unprovision-unifi' first, then re-run 'apply'.",
                    cfg.backstop.blackhole_ipv4
                );
                if let Err(err) = apply_table_atomic(Family::V4, "nat", "POSTROUTING", NAT_CHAIN, &nat_rules)
                {
                    errors.push(format!("IPv4 *nat: {err:#}"));
                }
            }
            Ok(false) => {
                errors.extend(remove_hooks_and_chains(
                    Family::V4,
                    "nat",
                    "POSTROUTING",
                    &[NAT_CHAIN],
                ));
            }
            Err(err) => {
                // Fail safe: do not remove PICKET-EGRESS-NAT if we cannot verify whether UniFi
                // SNAT backstop rules are still present.
                errors.push(format!(
                    "IPv4 *nat: could not inspect existing SNAT rules before removing {NAT_CHAIN}: {err:#}"
                ));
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
/// backstop rules are still loaded (or could not be inspected).
pub fn evaluate_nat_removal_guard(
    blackhole_ipv4: Ipv4Addr,
    snat_check: Result<bool>,
    force: bool,
) -> (bool, Option<String>) {
    match snat_check {
        Ok(true) if !force => (
            true,
            Some(format!(
                "IPv4 *nat still contains SNAT rules to {blackhole_ipv4}; keeping {NAT_CHAIN} active \
                 so Picket is not blackholed. Run 'picket-unifi-guard unprovision-unifi' first \
                 (or re-run with --force to override)."
            )),
        ),
        Ok(true) => {
            eprintln!(
                "WARNING: --force specified while IPv4 *nat still contains SNAT rules to {blackhole_ipv4}; \
                 removing {NAT_CHAIN} anyway. Run 'picket-unifi-guard unprovision-unifi' promptly."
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
        Ok(false) => (false, None),
    }
}

/// Checks whether active UniFi Layer 2 SNAT rules block uninstalling the guard unless `--force`
/// is passed.
pub fn ensure_safe_to_remove_nat(blackhole_ipv4: Ipv4Addr, force: bool) -> Result<()> {
    let (keep_nat, err_msg) =
        evaluate_nat_removal_guard(blackhole_ipv4, has_active_backstop_snat(blackhole_ipv4), force);
    if keep_nat && let Some(msg) = err_msg {
        bail!("{msg}");
    }
    Ok(())
}

pub fn remove_rules(blackhole_ipv4: Ipv4Addr, force: bool) -> Result<()> {
    // Preflight before touching either *raw or *nat so a refused remove leaves Layer 1 intact.
    ensure_safe_to_remove_nat(blackhole_ipv4, force)?;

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
    Ok(())
}

pub fn print_status(cfg: &GuardConfig, uids: &ResolvedUids) {
    println!(
        "mode={} picket_uid={} ntp_uid={:?}",
        cfg.mode.as_str(),
        uids.picket_uid,
        uids.ntp_uid
    );
    for family in [Family::V4, Family::V6] {
        let ipt = family.iptables_bin();
        println!("\n=== {} *raw OUTPUT ===", family.label());
        if let Ok(out) = run_cmd(ipt, &["-w", "10", "-t", "raw", "-S", "OUTPUT"], None) {
            println!("{}", String::from_utf8_lossy(&out.stdout).trim());
        }
        for chain in RAW_CHAINS {
            if let Ok(out) = run_cmd(ipt, &["-w", "10", "-t", "raw", "-L", chain, "-nv"], None)
                && out.status.success()
            {
                println!("{}", String::from_utf8_lossy(&out.stdout).trim());
            }
        }
    }
    if let Ok(out) = run_cmd(
        "iptables",
        &["-w", "10", "-t", "nat", "-L", NAT_CHAIN, "-nv"],
        None,
    ) && out.status.success()
    {
        println!("\n=== IPv4 *nat {NAT_CHAIN} ===");
        println!("{}", String::from_utf8_lossy(&out.stdout).trim());
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::config::parse_config_str;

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
    fn verify_table_snapshot_catches_emptied_chain_or_missing_drop() {
        let cfg = parse_config_str("{}").unwrap();
        let uids = ResolvedUids {
            picket_uid: 880,
            ntp_uid: Some(105),
            extra_uids: BTreeMap::new(),
        };
        let rendered = render_raw_rules(&cfg, &uids, Family::V4);
        let parent_ok = "-P OUTPUT ACCEPT\n-A OUTPUT -j PICKET-EGRESS\n";

        let mut chains_ok = BTreeMap::new();
        for chain in RAW_CHAINS {
            let mut buf = format!("-N {chain}\n");
            for line in rendered.lines() {
                if line.starts_with(&format!("-A {chain} ")) {
                    buf.push_str(line);
                    buf.push('\n');
                }
            }
            chains_ok.insert(chain.to_string(), buf);
        }
        assert!(
            verify_table_snapshot(
                "IPv4 *raw",
                "OUTPUT",
                &RAW_CHAINS,
                parent_ok,
                &chains_ok,
                &rendered
            )
            .is_empty()
        );

        // Emptying PICKET-EGRESS while keeping top jump must fail verification
        let mut emptied = chains_ok.clone();
        emptied.insert("PICKET-EGRESS".to_string(), "-N PICKET-EGRESS\n".to_string());
        let fails = verify_table_snapshot("IPv4 *raw", "OUTPUT", &RAW_CHAINS, parent_ok, &emptied, &rendered);
        assert_eq!(fails.len(), 1);
        assert!(fails[0].contains("PICKET-EGRESS"));

        // Displaced top jump must fail verification
        let parent_displaced = "-P OUTPUT ACCEPT\n-A OUTPUT -j OTHER\n-A OUTPUT -j PICKET-EGRESS\n";
        let fails2 = verify_table_snapshot(
            "IPv4 *raw",
            "OUTPUT",
            &RAW_CHAINS,
            parent_displaced,
            &chains_ok,
            &rendered,
        );
        assert_eq!(fails2.len(), 1);
        assert!(fails2[0].contains("position 1"));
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
    fn parses_local_gateway_ipv4s_and_active_snat_sources() {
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

        let nat_out = "\
-A UBIOS_POSTROUTING_USER_HOOK -s 198.51.100.10/32 -o eth4 -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -s 203.0.113.1/32 -o eth4 -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -s 203.0.113.99/32 -o eth4 -j SNAT --to-source 192.0.2.10
-A UBIOS_POSTROUTING_USER_HOOK ! -s 203.0.113.0/24 -o eth4 -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -s 203.0.113.55/32 -o eth4 -j SNAT --to-source 198.51.100.99
";
        assert!(!line_targets_snat_blackhole(
            "-A UBIOS_POSTROUTING_USER_HOOK -s 203.0.113.99/32 -o eth4 -j SNAT --to-source 192.0.2.10",
            Ipv4Addr::new(192, 0, 2, 1),
        ));
        assert!(line_targets_snat_blackhole(
            "-A UBIOS_POSTROUTING_USER_HOOK -s 203.0.113.1/32 -o eth4 -j SNAT --to-source 192.0.2.1:1024-65535",
            Ipv4Addr::new(192, 0, 2, 1),
        ));
        let covered = parse_backstop_snat_sources(nat_out, Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(
            covered,
            BTreeSet::from([Ipv4Addr::new(198, 51, 100, 10), Ipv4Addr::new(203, 0, 113, 1),])
        );

        let set_nat_out = "\
-A UBIOS_POSTROUTING_USER_HOOK -o eth4 -m set --match-set UBIOS_fw_group_1 src -j SNAT --to-source 192.0.2.1 --persistent
-A UBIOS_POSTROUTING_USER_HOOK -o eth4 -m set ! --match-set UBIOS_ignored src -j SNAT --to-source 192.0.2.1
-A UBIOS_POSTROUTING_USER_HOOK -o eth4 -m set --match-set UBIOS_dst_only dst -j SNAT --to-source 192.0.2.1
";
        assert_eq!(
            extract_backstop_snat_match_sets(set_nat_out, Ipv4Addr::new(192, 0, 2, 1)),
            BTreeSet::from(["UBIOS_fw_group_1".to_string()])
        );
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
    fn nat_removal_guard_protects_picket_unless_forced() {
        let bh = Ipv4Addr::new(192, 0, 2, 1);

        let (keep, err) = evaluate_nat_removal_guard(bh, Ok(true), false);
        assert!(keep);
        assert!(err.unwrap().contains("unprovision-unifi"));

        let (keep, err) = evaluate_nat_removal_guard(bh, Err(anyhow::anyhow!("iptables failed")), false);
        assert!(keep);
        assert!(err.unwrap().contains("could not inspect"));

        let (keep, err) = evaluate_nat_removal_guard(bh, Ok(false), false);
        assert!(!keep);
        assert!(err.is_none());

        let (keep, err) = evaluate_nat_removal_guard(bh, Ok(true), true);
        assert!(!keep);
        assert!(err.is_none());
    }
}
