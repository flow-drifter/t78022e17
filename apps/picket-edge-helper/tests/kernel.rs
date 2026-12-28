//! Opt-in real-kernel test: `PICKET_HELPER_KERNEL_TESTS=1 cargo test -p picket-edge-helper
//! --test kernel`. It re-runs itself in a new user and network namespace (`unshare -rn`), where
//! it has `CAP_NET_ADMIN` over a private netfilter, and drives the real netlink ipset client and
//! the real `iptables-save`/`iptables-restore` through the engine.
//!
//! Without the opt-in it passes without running (a note on stderr). With it, a missing
//! prerequisite fails the test instead of skipping: `unshare` and `nsenter` (`util-linux`),
//! `ip` (`iproute2`), user namespaces, iptables and ip6tables (legacy or nft), and the netfilter
//! and `veth` kernel modules loaded beforehand (a module can't load from inside the namespace).
//! `scripts/helper-kernel-tests.sh` prepares a host and runs it for each backend; CI runs that (#199).
//!
//! - `PICKET_HELPER_KERNEL_BACKEND=legacy|nft`: the backend the run must find behind
//!   `iptables-restore` and `ip6tables-restore`, as the helper runs them; another fails the test.
//! - `PICKET_HELPER_KERNEL_EVIDENCE=<file>`: written only once the run completed, as one JSON
//!   object: the backend found, the two commands' versions and the kernel release.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::disallowed_methods,
    reason = "integration test code: a failed unwrap or expect is the test's report, and it may cast freely"
)]

mod common;

use std::io::Write;
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use picket_edge_helper::backend::{Backend, RealBackend, SetOp, kernel_set};
use picket_edge_helper::dump::{self, DumpStore};
use picket_edge_helper::engine::{Engine, Mode, SETS, kernel_sets};
use picket_edge_helper::fake::FakeTable;
use picket_edge_helper::fast::to_op;
use picket_edge_helper::ipset::{CreateSpec, Elem, SetFamily, SetType};
use picket_edge_helper::iptables::layout::{DNS6, FWD, MON};
use picket_edge_helper::iptables::model::Table;
use picket_edge_helper::iptables::nat::{Coverage, IfAddr, redirect_coverage};
use picket_edge_helper::iptables::plan::{chain_rules, dns6_rules};
use picket_edge_helper::iptables::portal::{BRIDGE_TABLES, BridgeTable, Marks};
use picket_edge_helper::iptables::{Family, TableName};
use picket_edge_helper::shared::Shared;
use picket_edge_helper::snapshot;
use picket_helper_api::FwMode;
use picket_helper_api::helper::{
    ApplyRequest, Conditions, DumpRequest, FwNetwork, IfName, InterfaceMode, LocalDst, RedirectCheck,
    SetEntry, sets, sets::pair_set,
};

const INNER: &str = "PICKET_HELPER_KERNEL_INNER";
/// The helper's `PATH` for iptables (`iptables::exec`): the backend found there is the one tested.
const SAFE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// One iptables command's backend, as its `--version` names it.
#[derive(Debug)]
struct Found {
    /// `legacy` or `nft`.
    backend: &'static str,
    version: String,
}

/// The backend behind `cmd` as the helper would run it, or why it can't be found.
fn backend_of(cmd: &str) -> Result<Found, String> {
    let out = Command::new(cmd)
        .arg("--version")
        .env_clear()
        .env("PATH", SAFE_PATH)
        .output()
        .map_err(|e| format!("{cmd} isn't runnable from {SAFE_PATH}: {e}; install iptables"))?;
    let version = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let backend = if version.contains("(legacy)") {
        "legacy"
    } else if version.contains("(nf_tables)") {
        "nft"
    } else {
        return Err(format!("{cmd} --version names no known backend: {version:?}"));
    };
    Ok(Found { backend, version })
}

#[test]
fn kernel() {
    if std::env::var("PICKET_HELPER_KERNEL_TESTS").as_deref() != Ok("1") {
        eprintln!("skipped: set PICKET_HELPER_KERNEL_TESTS=1 to run against the kernel");
        return;
    }
    // Opted in: every prerequisite is required from here on.
    for (cmd, arg, pkg) in [("ip", "-V", "iproute2"), ("nsenter", "--version", "util-linux")] {
        let out = Command::new(cmd)
            .arg(arg)
            .output()
            .unwrap_or_else(|e| panic!("{cmd} isn't runnable: {e}; install {pkg}"));
        assert!(
            out.status.success(),
            "{cmd} {arg} failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let v4 = backend_of("iptables-restore").unwrap_or_else(|e| panic!("{e}"));
    let v6 = backend_of("ip6tables-restore").unwrap_or_else(|e| panic!("{e}"));
    eprintln!(
        "iptables-restore: {} ({}); ip6tables-restore: {} ({})",
        v4.backend, v4.version, v6.backend, v6.version
    );
    match std::env::var("PICKET_HELPER_KERNEL_BACKEND") {
        Ok(want) => assert!(
            v4.backend == want && v6.backend == want,
            "PICKET_HELPER_KERNEL_BACKEND={want}, but iptables is {} and ip6tables is {}",
            v4.backend,
            v6.backend
        ),
        Err(_) => assert_eq!(
            v4.backend, v6.backend,
            "iptables and ip6tables use different backends"
        ),
    }
    let exe = std::env::current_exe().unwrap();
    let st = Command::new("unshare")
        .args(["-rn"])
        .arg(&exe)
        .args(["--exact", "kernel_inner", "--nocapture", "--test-threads=1"])
        .env(INNER, "1")
        .status()
        .unwrap_or_else(|e| panic!("unshare isn't runnable: {e}; install util-linux"));
    assert!(
        st.success(),
        "inner kernel test failed ({st}). `unshare: write failed /proc/self/uid_map` means user \
         namespaces are restricted (Ubuntu: sysctl kernel.apparmor_restrict_unprivileged_userns=0); \
         a set or rule the kernel refused usually means a module wasn't loaded beforehand \
         (scripts/helper-kernel-tests.sh loads them)"
    );
    if let Ok(path) = std::env::var("PICKET_HELPER_KERNEL_EVIDENCE") {
        let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
        let evidence = serde_json::json!({
            "completed": true,
            "backend": v4.backend,
            "iptables": v4.version,
            "ip6tables": v6.version,
            "kernel": kernel.trim(),
        });
        std::fs::write(&path, format!("{evidence}\n")).unwrap_or_else(|e| panic!("{path}: {e}"));
    }
}

/// What the fast worker's limit for a family's per-device sets goes by, with as many IPv6 entries as the
/// edge ever holds, over several networks: their memory is well below the limit, and one look at them
/// takes milliseconds (printed). Expired entries keep their memory until the kernel collects them.
fn fill_of_full_sets(b: &RealBackend) {
    const NETWORKS: u32 = 8;
    let on = |n: u32| ifname(&format!("fill{n}"));
    let make = |n: u32| {
        let spec = CreateSpec {
            name: pair_set(false, &on(n)),
            revision: 0,
            ..SETS.iter().find(|d| d.name == sets::PICKET6).unwrap().spec()
        };
        b.ipset_create(&spec).unwrap();
    };
    let add = |n: u32, count: u32, timeout: u32| {
        let ops: Vec<SetOp> = (0..count)
            .map(|i| SetOp {
                set: sets::PICKET6,
                ingress: Some(on(n)),
                elem: Elem::host_pair(
                    std::net::Ipv6Addr::from(0xfd00_u128 << 112 | u128::from(i % 97)).into(),
                    std::net::Ipv6Addr::from(0x2001_0db8_u128 << 96 | u128::from(i)).into(),
                ),
                timeout: Some(timeout),
            })
            .collect();
        for ops in ops.chunks(4096) {
            assert!(b.ipset_add(ops).iter().all(Result::is_ok));
        }
    };
    let look = |networks: std::ops::Range<u32>| {
        networks.fold((0u64, 0u64), |(entries, bytes), n| {
            let h = b.ipset_fill(&pair_set(false, &on(n))).unwrap().unwrap();
            let bytes = bytes + u64::from(h.memsize.expect("the kernel says how much memory"));
            (entries + u64::from(h.elements.unwrap()), bytes)
        })
    };
    for n in 0..NETWORKS {
        make(n);
        add(n, sets::MAXELEM / NETWORKS, 3600);
    }
    let took = (0..5).map(|_| {
        let start = std::time::Instant::now();
        look(0..NETWORKS);
        start.elapsed()
    });
    let took = took.max().unwrap();
    let (entries, bytes) = look(0..NETWORKS);
    eprintln!("one look at {entries} IPv6 entries on {NETWORKS} networks: at most {took:?}, {bytes} bytes");
    assert_eq!(entries, u64::from(sets::MAXELEM));
    assert!(bytes > entries * 40 && bytes < 64 << 20, "{bytes}");

    make(NETWORKS);
    // Enough for a table that the kernel collects from piece by piece, over 100 s.
    add(NETWORKS, 32_768, 2);
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let expired = loop {
        let now = look(NETWORKS..NETWORKS + 1);
        if now.0 == 0 {
            break now;
        }
        assert!(std::time::Instant::now() < deadline, "{now:?}");
        std::thread::yield_now();
    };
    assert!(expired.1 > 32_768 * 40 / 4, "{expired:?}");
    for n in 0..=NETWORKS {
        b.ipset_destroy(&pair_set(false, &on(n))).unwrap();
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn ifname(s: &str) -> IfName {
    IfName::new(s).unwrap()
}

fn rules(b: &RealBackend, f: Family, chain: &str) -> Vec<String> {
    let t = Table::parse(&b.save(f, TableName::Filter).unwrap()).unwrap();
    t.chain(chain)
        .map(|c| c.rules.iter().map(|r| r.args_text().unwrap()).collect())
        .unwrap_or_default()
}

#[test]
fn kernel_inner() {
    if std::env::var(INNER).is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let b = Arc::new(RealBackend::new(dir.path().to_path_buf()));
    portal_mark_tables(&b);
    for f in Family::BOTH {
        let t = minimal_gateway(&b, f, &["lo", "eth9"], "");
        b.restore(f, &t).unwrap();
    }
    let shared = Shared::new();
    let mut e = Engine::new(b.clone(), shared.clone());
    let rep = e.startup().unwrap();
    assert!(
        rep.pending.is_empty(),
        "the engine couldn't set up its sets and chains: {:?} (a set's kernel_error: ip_set or one of its hash types isn't available; exec_failed: iptables refused the rules, often a missing match or target module)",
        rep.pending
    );
    // Without rules only the global sets exist: per-device sets are per protected interface.
    for (d, i) in kernel_sets(&[]) {
        assert!(i.is_none());
        let h = b.ipset_header(d.name).unwrap().expect("set created");
        assert_eq!(h.type_name, d.set_type.name());
        assert_eq!(h.maxelem, Some(d.maxelem));
        assert_eq!(h.timeout.is_some(), d.timed());
    }
    // The chains as the real iptables-save prints them match what the planner expects.
    for f in Family::BOTH {
        assert_eq!(rules(&b, f, FWD), chain_rules(f, FWD, &[]), "{f:?}");
        assert_eq!(rules(&b, f, MON), chain_rules(f, MON, &[]), "{f:?}");
    }

    let req_lo_eth9 = ApplyRequest {
        interfaces: vec![
            InterfaceMode {
                name: "lo".into(),
                mode: FwMode::Enforce,
            },
            InterfaceMode {
                name: "eth9".into(),
                mode: FwMode::Monitor,
            },
        ],
        redirect: vec![],
        unifi_dot_managed: false,
    };
    let r = e.apply(&req_lo_eth9).unwrap();
    assert!(r.rules_ok, "{r:?}");
    let pairs = [ifname("eth9"), ifname("lo")];
    for (d, i) in kernel_sets(&pairs) {
        let h = b
            .ipset_header(&kernel_set(d.name, i.as_ref()))
            .unwrap()
            .expect("set created");
        assert_eq!(h.type_name, d.set_type.name());
        assert_eq!(h.maxelem, Some(d.maxelem));
    }
    // Each protected interface matches its own per-device set, as the real iptables prints it.
    for f in Family::BOTH {
        assert_eq!(rules(&b, f, FWD), chain_rules(f, FWD, &pairs), "{f:?}");
        assert_eq!(rules(&b, f, MON), chain_rules(f, MON, &pairs), "{f:?}");
    }
    for f in Family::BOTH {
        let fwd = rules(&b, f, WAN);
        let n = fwd.len();
        assert!(fwd[n - 1].contains("Block All"), "{fwd:#?}");
        let mut jumps = fwd[n - 3..n - 1].to_vec();
        jumps.sort();
        assert_eq!(
            jumps,
            vec![
                "-i eth9 -j PICKET-MON".to_string(),
                "-i lo -j PICKET-FWD".to_string()
            ]
        );
    }
    // Idempotent against the real tables: a second pass changes nothing and stays OK.
    let before = b.save(Family::V4, TableName::Filter).unwrap();
    let rep = e.pass(Mode::Reassert);
    assert!(rep.rules_ok && rep.repaired.is_empty(), "{rep:?}");
    let strip = |s: &str| {
        s.lines()
            .filter(|l| !l.starts_with('#'))
            .map(|l| l.split_once("] ").map_or(l, |x| x.1).to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        strip(&b.save(Family::V4, TableName::Filter).unwrap()),
        strip(&before)
    );

    // ensure / list / delete over netlink, adds acting as -exist.
    let pair = Elem::host_pair(ip("192.168.1.10"), ip("93.184.216.34"));
    let ops = [
        SetOp {
            ingress: Some(ifname("lo")),
            set: sets::PICKET4,
            elem: pair,
            timeout: Some(100),
        },
        SetOp {
            ingress: Some(ifname("lo")),
            set: sets::PICKET4,
            elem: pair,
            timeout: Some(300),
        },
        SetOp {
            ingress: None,
            set: sets::PICKET_G6,
            elem: Elem::ip(ip("2001:db8::1")),
            timeout: Some(50),
        },
        SetOp {
            ingress: None,
            set: sets::PICKET_G4,
            elem: Elem::ip(ip("2001:db8::1")),
            timeout: Some(50),
        },
    ];
    let res = b.ipset_add(&ops);
    assert!(res[0].is_ok() && res[1].is_ok() && res[2].is_ok(), "{res:?}");
    assert!(res[3].is_err(), "family mismatch refused by the kernel");
    let mut got = Vec::new();
    b.ipset_list(&pair_set(true, &ifname("lo")), &mut |m| got.push(m))
        .unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].elem, pair);
    let t = got[0].timeout.unwrap();
    assert!(
        (298..=300).contains(&t),
        "timeout overwritten by the second add: {t}"
    );
    b.ipset_probe().unwrap();

    // Snapshot of the real sets.
    assert!(snapshot::write(&*b, &pairs).unwrap() >= 2);
    let snap = std::fs::read_to_string(dir.path().join(snapshot::SNAP_FILE)).unwrap();
    assert!(snap.contains("[\"192.168.1.10\",\"93.184.216.34\","), "{snap}");
    assert!(
        snap.contains("{\"set\":\"picket4\",\"ingress\":\"lo\",\"entries\":[[\"192.168.1.10\""),
        "{snap}"
    );

    assert!(
        b.ipset_del(&[SetOp {
            ingress: Some(ifname("lo")),
            set: sets::PICKET4,
            elem: pair,
            timeout: None
        }])[0]
            .is_ok()
    );
    assert!(
        b.ipset_del(&[SetOp {
            ingress: Some(ifname("lo")),
            set: sets::PICKET4,
            elem: pair,
            timeout: None
        }])[0]
            .is_ok(),
        "absent is fine"
    );

    // A member Picket never adds (a /24 pair) is left out of a dump and deleted.
    let wide = Elem {
        ip: ip("10.9.0.0"),
        cidr: Some(24),
        ip2: Some(ip("1.1.1.1")),
        cidr2: Some(32),
    };
    let host = Elem::host_pair(ip("192.168.1.11"), ip("1.1.1.1"));
    let res = b.ipset_add(&[
        SetOp {
            ingress: Some(ifname("lo")),
            set: sets::PICKET4,
            elem: wide,
            timeout: Some(100),
        },
        SetOp {
            ingress: Some(ifname("lo")),
            set: sets::PICKET4,
            elem: host,
            timeout: Some(100),
        },
    ]);
    assert!(res.iter().all(|r| r.is_ok()), "{res:?}");
    let store = std::sync::Mutex::new(DumpStore::default());
    let req = DumpRequest {
        set: sets::PICKET4.into(),
        cursor: None,
        limit: 100,
    };
    let page = dump::page(&store, &*b, &req, &pairs).unwrap();
    assert_eq!(page.entries.len(), 1, "{page:?}");
    assert_eq!(page.entries[0].src, Some(ip("192.168.1.11")));
    assert_eq!(page.entries[0].ingress, Some(ifname("lo")));
    let mut left = Vec::new();
    b.ipset_list(&pair_set(true, &ifname("lo")), &mut |m| left.push(m.elem))
        .unwrap();
    assert_eq!(left, vec![host]);

    // The IPv6 DNS reject as the real ip6tables prints it: first in
    // UniFi's hooks, and stable across passes.
    let mut with_dns6 = req_lo_eth9.clone();
    with_dns6.redirect = vec![RedirectCheck {
        interfaces: vec!["eth9".into()],
        port: 5335,
        ..Default::default()
    }];
    let r = e.apply(&with_dns6).unwrap();
    assert!(r.rules_ok, "{r:?}");
    assert_eq!(rules(&b, Family::V6, DNS6), chain_rules(Family::V6, DNS6, &[]));
    let input = rules(&b, Family::V6, INPUT_HOOK);
    assert_eq!(&input[..2], &dns6_rules("eth9", false)[..], "{input:#?}");
    let fwd6 = rules(&b, Family::V6, FORWARD_HOOK);
    assert_eq!(&fwd6[..3], &dns6_rules("eth9", true)[..], "{fwd6:#?}");
    assert!(
        !rules(&b, Family::V4, INPUT_HOOK)
            .iter()
            .any(|r| r.contains("PICKET"))
    );
    let before = b.save(Family::V6, TableName::Filter).unwrap();
    let rep = e.pass(Mode::Reassert);
    assert!(rep.rules_ok && rep.repaired.is_empty(), "{rep:?}");
    assert_eq!(
        strip(&b.save(Family::V6, TableName::Filter).unwrap()),
        strip(&before)
    );

    // Disable removes the jumps, the IPv6 DNS reject's included; enable puts them back.
    let r = e.disable();
    assert!(r.conditions.helper_disabled);
    assert!(!rules(&b, Family::V4, WAN).iter().any(|r| r.contains("PICKET")));
    assert!(
        !rules(&b, Family::V6, INPUT_HOOK)
            .iter()
            .any(|r| r.contains("PICKET"))
    );
    assert_eq!(rules(&b, Family::V4, FWD), chain_rules(Family::V4, FWD, &pairs));
    let r = e.enable();
    assert!(r.rules_ok, "{r:?}");

    // The jumps removed behind the helper's back are repaired and reported.
    b.restore(
        Family::V4,
        "*filter\n-D UBIOS_LAN_WAN_USER -i lo -j PICKET-FWD\nCOMMIT\n",
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(20));
    let rep = e.pass(Mode::Reassert);
    assert_eq!(rep.repaired, vec!["jump4:lo".to_string()]);

    unifi_layouts();
    copies(&b, &shared, &mut e);
    fill_of_full_sets(&b);

    // Per-device grants against real forwarding, in a network namespace of their own.
    let exe = std::env::current_exe().unwrap();
    let st = Command::new("unshare")
        .arg("-n")
        .arg(&exe)
        .args(["--exact", "kernel_grants", "--nocapture", "--test-threads=1"])
        .env(GRANTS, "1")
        .status()
        .unwrap();
    assert!(st.success(), "the per-device grant scenario failed ({st})");
}

/// The rule for connection names, as the real `iptables-save` prints it: set once, put back, taken
/// away, and never at the price of switching the kernel's counting of packets on.
fn copies(b: &RealBackend, shared: &Arc<Shared>, e: &mut Engine<RealBackend>) {
    use picket_edge_helper::copies::NAMES;
    const ACCOUNTING: &str = "/proc/sys/net/netfilter/nf_conntrack_acct";
    let there = || {
        Family::BOTH.map(|f| {
            let t = Table::parse(&b.save(f, TableName::Mangle).unwrap()).unwrap();
            let jumps = t.chain("POSTROUTING").map_or(0, |c| c.rules.len());
            (jumps, t.chain(NAMES).map(|c| c.rules.len()))
        })
    };
    let (gone, set) = ([(0, None); 2], [(1, Some(2)); 2]);
    let wanted = shared.want_copies();
    std::fs::write(ACCOUNTING, "0").unwrap();
    e.pass(Mode::Reassert);
    assert_eq!(there(), gone);
    assert_eq!(std::fs::read_to_string(ACCOUNTING).unwrap().trim(), "0");
    std::fs::write(ACCOUNTING, "1").unwrap();
    e.pass(Mode::Reassert);
    assert_eq!(there(), set);
    e.pass(Mode::Reassert);
    assert!(!e.last_pass_restored(), "read back, it is as wanted");
    b.restore(
        Family::V6,
        "*mangle\n-D POSTROUTING -m addrtype ! --src-type LOCAL -j PICKET-NAMES\nCOMMIT\n",
    )
    .unwrap();
    e.pass(Mode::Reassert);
    assert_eq!(there(), set);
    // A rule that takes every packet first.
    b.restore(Family::V4, "*mangle\n-I POSTROUTING 1 -j ACCEPT\nCOMMIT\n")
        .unwrap();
    e.pass(Mode::Reassert);
    let t = Table::parse(&b.save(Family::V4, TableName::Mangle).unwrap()).unwrap();
    let first = &t.chain("POSTROUTING").unwrap().rules[0];
    assert_eq!(first.target_name(), Some(NAMES));
    b.restore(Family::V4, "*mangle\n-D POSTROUTING -j ACCEPT\nCOMMIT\n")
        .unwrap();
    drop(wanted);
    e.pass(Mode::Reassert);
    assert_eq!(there(), gone);
}

const GRANTS: &str = "PICKET_HELPER_KERNEL_GRANTS";
/// The role a re-run of this binary plays in [`kernel_grants`]: `recv` or `send`.
const ROLE: &str = "PICKET_HELPER_KERNEL_ROLE";
/// The UDP port every test datagram goes to.
const PORT: u16 = 9000;
/// Each client's source port, which tells the receiver who sent a datagram from the shared
/// address.
const A_PORT: u16 = 1111;
const B_PORT: u16 = 2222;

/// The addresses of one family: each client's own subnet address and the gateway's, the source
/// address both clients hold, and the receiver's administrator exception and blocked
/// destination.
struct Net {
    f: Family,
    a: (&'static str, &'static str),
    b: (&'static str, &'static str),
    prefix: u8,
    shared: &'static str,
    gw_out: &'static str,
    exception: &'static str,
    blocked: &'static str,
    out_prefix: u8,
}

const NET4: Net = Net {
    f: Family::V4,
    a: ("10.1.0.1", "10.1.0.2"),
    b: ("10.2.0.1", "10.2.0.2"),
    prefix: 24,
    shared: "192.0.2.50",
    gw_out: "203.0.113.1",
    exception: "203.0.113.2",
    blocked: "203.0.113.5",
    out_prefix: 24,
};

const NET6: Net = Net {
    f: Family::V6,
    a: ("fd0a::1", "fd0a::2"),
    b: ("fd0b::1", "fd0b::2"),
    prefix: 64,
    shared: "fd99::50",
    gw_out: "2001:db8:5::1",
    exception: "2001:db8:5::2",
    blocked: "2001:db8:5::5",
    out_prefix: 64,
};

/// `ebtables` and the raw and mangle tables as the real tools print them: a mark set for one
/// guest bridge is told apart from the other bridges' traffic.
fn portal_mark_tables(b: &RealBackend) {
    for args in [
        "-t nat -N GUEST",
        "-t nat -A PREROUTING --logical-in br20 -j GUEST",
        "-t nat -A GUEST -s 02:00:00:00:00:01 -j RETURN",
        "-t nat -A GUEST -j mark --mark-or 0x80000000 --mark-target ACCEPT",
    ] {
        run("ebtables", &args.split(' ').collect::<Vec<_>>());
    }
    let nat = Table::parse(
        "-A PREROUTING -m mark --mark 0x80000000/0x80000000 -p udp -j REDIRECT --to-ports 53\n\
-A PREROUTING -m mark --mark 0x80000000/0x80000000 -p tcp -j REDIRECT --to-ports 53\n\
-A PREROUTING -p udp -m udp --dport 53 -j DNAT --to-destination 192.0.2.1:5335\n\
-A PREROUTING -p tcp -m tcp --dport 53 -j DNAT --to-destination 192.0.2.1:5335\n",
    )
    .unwrap();
    let addrs = [("br0", "192.0.2.1"), ("br20", "198.51.100.1")].map(|(i, a)| IfAddr {
        ifname: i.into(),
        addr: ip(a),
        prefix: 24,
        stacked: false,
    });
    let bridge =
        BRIDGE_TABLES.map(|(t, entry)| BridgeTable::parse(&b.bridge_table(t).unwrap(), entry).unwrap());
    let table = |t| match b.save(Family::V4, t) {
        Ok(text) => {
            let t = Table::parse(&text).unwrap();
            assert!(t.has_chain("PREROUTING"), "{text}");
            Some(t)
        }
        Err(e) => {
            assert!(e.no_such_table(), "{t:?}: {e}");
            None
        }
    };
    let marks = Ok(Marks {
        bridge: Arc::new(bridge.to_vec()),
        raw: table(TableName::Raw),
        mangle: table(TableName::Mangle),
    });
    let ifs = ["br0".to_string(), "br20".to_string()];
    assert_eq!(
        redirect_coverage(&nat, Family::V4, &ifs, 5335, &addrs, &marks),
        vec![
            ("br0".to_string(), Coverage::Redirect),
            ("br20".to_string(), Coverage::AfterSignIn)
        ]
    );
    let e = b.bridge_table("nosuch").unwrap_err();
    assert!(e.no_such_table(), "{e}");
}

fn run(cmd: &str, args: &[&str]) {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{cmd}: {e}"));
    assert!(
        out.status.success(),
        "{cmd} {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `ip` in the network namespace of `pid` (`None`: this one).
fn ip_in(pid: Option<u32>, args: &[&str]) {
    match pid {
        None => run("ip", args),
        Some(p) => {
            let mut v = vec!["-t".to_string(), p.to_string(), "-n".into(), "ip".into()];
            v.extend(args.iter().map(ToString::to_string));
            let v: Vec<&str> = v.iter().map(String::as_str).collect();
            run("nsenter", &v);
        }
    }
}

fn sysctl(path: &str, v: &str) {
    std::fs::write(format!("/proc/sys/{path}"), v).unwrap_or_else(|e| panic!("{path}: {e}"));
}

/// A process holding a network namespace of its own, killed on drop.
struct Ns(std::process::Child);

impl Ns {
    fn new() -> Ns {
        // Dropped (killed and reaped) whatever happens below.
        let ns = Ns(Command::new("unshare")
            .args(["-n", "sleep", "60"])
            .spawn()
            .unwrap());
        // Until `unshare` has switched namespaces and exec'd `sleep`.
        let pid = ns.pid();
        let me = std::fs::read_link("/proc/self/ns/net").unwrap();
        for _ in 0..200 {
            let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
            let other = std::fs::read_link(format!("/proc/{pid}/ns/net")).ok();
            if comm.trim() == "sleep" && other.is_some_and(|n| n != me) {
                return ns;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("the namespace process didn't start");
    }
    fn pid(&self) -> u32 {
        self.0.id()
    }
}

impl Drop for Ns {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort cleanup of a process that may have exited"
    )]
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// What the receiver got: (destination, sender's source address, sender's source port).
type Got = std::collections::BTreeSet<(IpAddr, IpAddr, u16)>;

/// Runs a receiver in `recv`'s namespace, both clients' datagrams to every destination while it
/// listens, and returns what it got.
fn exchange(recv: &Ns, a: &Ns, b: &Ns) -> Got {
    use std::io::{BufRead, BufReader};
    let exe = std::env::current_exe().unwrap();
    let mut r = Command::new("nsenter")
        .args(["-t", &recv.pid().to_string(), "-n"])
        .arg(&exe)
        .args(["--exact", "kernel_role", "--nocapture", "--test-threads=1"])
        .env(ROLE, "recv")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(r.stdout.take().unwrap()).lines();
    loop {
        // libtest's `test kernel_role ... ` comes first, on the same line.
        let l = lines.next().expect("receiver output").unwrap();
        if l.ends_with("ready") {
            break;
        }
    }
    for (ns, port) in [(a, A_PORT), (b, B_PORT)] {
        let st = Command::new("nsenter")
            .args(["-t", &ns.pid().to_string(), "-n"])
            .arg(&exe)
            .args(["--exact", "kernel_role", "--nocapture", "--test-threads=1"])
            .env(ROLE, format!("send:{port}"))
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(st.success(), "sender failed");
    }
    // The last datagrams are forwarded within this; then the receiver stops.
    std::thread::sleep(Duration::from_millis(200));
    drop(r.stdin.take());
    let mut got = Got::new();
    for l in lines {
        let l = l.unwrap();
        if let Some(rest) = l.strip_prefix("got ") {
            let v: Vec<&str> = rest.split(' ').collect();
            if let [dst, src, port] = v[..] {
                got.insert((ip(dst), ip(src), port.parse().unwrap()));
            }
        }
    }
    assert!(r.wait().unwrap().success(), "receiver failed");
    got
}

/// What each client reaches, per family: `(exception, blocked)`.
fn reach(got: &Got, n: &Net, port: u16) -> (bool, bool) {
    let has = |dst: &str| got.contains(&(ip(dst), ip(n.shared), port));
    (has(n.exception), has(n.blocked))
}

/// A re-run of this binary in another namespace: the receiver or a client.
#[test]
fn kernel_role() {
    let Ok(role) = std::env::var(ROLE) else { return };
    let dsts: Vec<IpAddr> = [NET4, NET6]
        .iter()
        .flat_map(|n| [ip(n.exception), ip(n.blocked)])
        .collect();
    if role == "recv" {
        // Until stdin closes (the clients are done), at most 10 s.
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let d = done.clone();
        std::thread::spawn(move || {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "stdin closing (or failing) both mean the clients are done"
            )]
            let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
            d.store(true, std::sync::atomic::Ordering::SeqCst);
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let socks: Vec<std::net::UdpSocket> = dsts
            .iter()
            .map(|d| {
                let s = std::net::UdpSocket::bind((*d, PORT)).unwrap();
                s.set_nonblocking(true).unwrap();
                s
            })
            .collect();
        println!("ready");
        let mut buf = [0u8; 64];
        loop {
            let last = done.load(std::sync::atomic::Ordering::SeqCst) || std::time::Instant::now() > deadline;
            for (s, d) in socks.iter().zip(&dsts) {
                while let Ok((_, from)) = s.recv_from(&mut buf) {
                    println!("got {d} {} {}", from.ip(), from.port());
                }
            }
            if last {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let port: u16 = role.strip_prefix("send:").unwrap().parse().unwrap();
    for n in [NET4, NET6] {
        // A client without the address (it moved) sends nothing from it.
        let Ok(s) = std::net::UdpSocket::bind((ip(n.shared), port)) else {
            continue;
        };
        for d in [n.exception, n.blocked] {
            for _ in 0..3 {
                // A refused datagram may come back as an error on a later send: ignored.
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the receiver decides what got through"
                )]
                let _ = s.send_to(b"picket", (ip(d), PORT));
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

fn grant_namespaces() -> (Ns, Ns, Ns) {
    sysctl("net/ipv4/ip_forward", "1");
    sysctl("net/ipv6/conf/all/forwarding", "1");
    for c in ["all", "default"] {
        sysctl(&format!("net/ipv4/conf/{c}/rp_filter"), "0");
    }
    ip_in(None, &["link", "set", "lo", "up"]);
    let (a, b, recv) = (Ns::new(), Ns::new(), Ns::new());
    // Fixed MACs and permanent neighbour entries: no datagram waits on address resolution.
    let mac = |dev: &str| format!("02:00:00:00:{:02x}:{:02x}", dev.as_bytes()[0], dev.as_bytes()[1]);
    for (ns, here, there) in [(&a, "a0", "a1"), (&b, "b0", "b1"), (&recv, "r0", "r1")] {
        let pid = ns.pid().to_string();
        let veth = Command::new("ip")
            .args([
                "link", "add", here, "type", "veth", "peer", "name", there, "netns", &pid,
            ])
            .output()
            .unwrap_or_else(|e| panic!("ip isn't runnable: {e}; install iproute2"));
        assert!(
            veth.status.success(),
            "creating veth pair {here}/{there} failed ({}): {} (ensure the `veth` kernel module is loaded or built in)",
            veth.status,
            String::from_utf8_lossy(&veth.stderr)
        );
        ip_in(None, &["link", "set", here, "address", &mac(here), "up"]);
        ip_in(
            Some(ns.pid()),
            &["link", "set", there, "address", &mac(there), "up"],
        );
        ip_in(Some(ns.pid()), &["link", "set", "lo", "up"]);
    }
    let neigh = |pid: Option<u32>, addr: &str, dev: &str, peer: &str| {
        ip_in(
            pid,
            &[
                "neigh",
                "replace",
                addr,
                "lladdr",
                &mac(peer),
                "dev",
                dev,
                "nud",
                "permanent",
            ],
        );
    };
    for n in [NET4, NET6] {
        let six = n.f == Family::V6;
        let addr = |a: &str, p: u8| format!("{a}/{p}");
        let host = if six { 128 } else { 32 };
        let add = |pid: Option<u32>, dev: &str, a: String| {
            let mut v = vec!["addr", "add", a.as_str(), "dev", dev];
            if six {
                v.push("nodad");
            }
            ip_in(pid, &v);
        };
        for (ns, (gw, me), here, there) in [(&a, n.a, "a0", "a1"), (&b, n.b, "b0", "b1")] {
            add(None, here, addr(gw, n.prefix));
            add(Some(ns.pid()), there, addr(me, n.prefix));
            add(Some(ns.pid()), there, addr(n.shared, host));
            ip_in(Some(ns.pid()), &["route", "add", "default", "via", gw]);
            neigh(Some(ns.pid()), gw, there, here);
        }
        add(None, "r0", addr(n.gw_out, n.out_prefix));
        add(Some(recv.pid()), "r1", addr(n.exception, n.out_prefix));
        add(Some(recv.pid()), "r1", addr(n.blocked, n.out_prefix));
        // A route back, so a reverse-path filter there takes the datagrams (never used: UDP).
        ip_in(Some(recv.pid()), &["route", "add", "default", "via", n.gw_out]);
        neigh(None, n.exception, "r0", "r1");
        neigh(None, n.blocked, "r0", "r1");
    }
    for i in ["a0", "b0", "r0"] {
        sysctl(&format!("net/ipv4/conf/{i}/rp_filter"), "0");
    }

    (a, b, recv)
}

/// Two clients on separate protected interfaces hold the same additional source address (an
/// overlapping network). The gateway forwards with an administrator exception and a final
/// reject; Picket enforces on both interfaces. A per-device grant for one client's interface
/// lets only that client through, in both families; a grant without an interface is refused.
#[test]
fn kernel_grants() {
    if std::env::var(GRANTS).is_err() {
        return;
    }
    let (a, b, recv) = grant_namespaces();
    // The gateway: established traffic, the administrator's exception, then the block.
    let dir = tempfile::tempdir().unwrap();
    let back = Arc::new(RealBackend::new(dir.path().to_path_buf()));
    for n in [NET4, NET6] {
        let exception = format!("-A {WAN} -d {} -j ACCEPT\n", n.exception);
        let t = minimal_gateway(&back, n.f, &["a0", "b0"], &exception);
        assert!(restore_raw(n.f, t.as_bytes(), true), "{t}");
    }
    let mut e = Engine::new(back.clone(), Shared::new());
    e.startup().unwrap();
    let both = ApplyRequest {
        interfaces: vec![
            InterfaceMode {
                name: "a0".into(),
                mode: FwMode::Enforce,
            },
            InterfaceMode {
                name: "b0".into(),
                mode: FwMode::Enforce,
            },
        ],
        redirect: vec![],
        unifi_dot_managed: false,
    };
    let r = e.apply(&both).unwrap();
    assert!(r.rules_ok, "{r:?}");

    // No grant: both reach the exception, neither the blocked destination.
    let got = exchange(&recv, &a, &b);
    for n in [NET4, NET6] {
        assert_eq!(reach(&got, &n, A_PORT), (true, false), "{:?} {got:?}", n.f);
        assert_eq!(reach(&got, &n, B_PORT), (true, false), "{:?} {got:?}", n.f);
    }

    // The helper's checks on an `ensure`: an entry without the interface it is for is refused.
    let entry = |n: &Net, ingress: Option<&str>| SetEntry {
        set: if n.f == Family::V4 {
            sets::PICKET4
        } else {
            sets::PICKET6
        }
        .into(),
        src: Some(ip(n.shared)),
        dst: ip(n.blocked),
        timeout_s: 90,
        ingress: ingress.map(ifname),
    };
    for n in [NET4, NET6] {
        assert_eq!(to_op(&entry(&n, None), true), Err("missing_ingress"));
    }
    // A grant to the shared source on a0 (client A's interface): A gets through, B doesn't.
    let ops: Vec<SetOp> = [NET4, NET6]
        .iter()
        .map(|n| to_op(&entry(n, Some("a0")), true).unwrap())
        .collect();
    assert!(back.ipset_add(&ops).iter().all(Result::is_ok));
    let got = exchange(&recv, &a, &b);
    for n in [NET4, NET6] {
        assert_eq!(reach(&got, &n, A_PORT), (true, true), "{:?} {got:?}", n.f);
        assert_eq!(reach(&got, &n, B_PORT), (true, false), "{:?} {got:?}", n.f);
    }

    // The address moves: client A gives it up, and b0 still has no entry for it.
    for n in [NET4, NET6] {
        let host = if n.f == Family::V6 { 128 } else { 32 };
        ip_in(
            Some(a.pid()),
            &["addr", "del", &format!("{}/{host}", n.shared), "dev", "a1"],
        );
    }
    let got = exchange(&recv, &a, &b);
    for n in [NET4, NET6] {
        assert_eq!(reach(&got, &n, A_PORT), (false, false), "{:?} {got:?}", n.f);
        assert_eq!(reach(&got, &n, B_PORT), (true, false), "{:?} {got:?}", n.f);
    }
    // a0 stops being protected: its sets go with their entries, so client A, back with the
    // address once a0 is protected again, finds nothing left over.
    let mut only_b = both.clone();
    only_b.interfaces[0].mode = FwMode::Off;
    assert!(e.apply(&only_b).unwrap().rules_ok);
    for v4 in [true, false] {
        assert!(back.ipset_header(&pair_set(v4, &ifname("a0"))).unwrap().is_none());
    }
    assert!(e.apply(&both).unwrap().rules_ok);
    for n in [NET4, NET6] {
        let host = if n.f == Family::V6 { 128 } else { 32 };
        let mut v = vec!["addr", "add"];
        let a_addr = format!("{}/{host}", n.shared);
        v.extend([a_addr.as_str(), "dev", "a1"]);
        if n.f == Family::V6 {
            v.push("nodad");
        }
        ip_in(Some(a.pid()), &v);
    }
    let got = exchange(&recv, &a, &b);
    for n in [NET4, NET6] {
        assert_eq!(reach(&got, &n, A_PORT), (true, false), "{:?} {got:?}", n.f);
        assert_eq!(reach(&got, &n, B_PORT), (true, false), "{:?} {got:?}", n.f);
    }
}

const WAN: &str = "UBIOS_LAN_WAN_USER";
const INPUT_HOOK: &str = "UBIOS_INPUT_USER_HOOK";
const FORWARD_HOOK: &str = "UBIOS_FORWARD_USER_HOOK";

/// A UniFi gateway's chains for one zone of `interfaces`, as `iptables-restore --noflush` input:
/// established traffic, `policies`, then the Block All. Creates the local-networks set it names.
fn minimal_gateway(b: &RealBackend, f: Family, interfaces: &[&str], policies: &str) -> String {
    let (set, family) = match f {
        Family::V4 => ("MIN_local_zoned_subnets", SetFamily::Inet),
        Family::V6 => ("MIN6_local_zoned_subnets", SetFamily::Inet6),
    };
    b.ipset_create(&CreateSpec {
        name: set.into(),
        set_type: SetType::HashNet,
        family,
        revision: 0,
        timeout: None,
        maxelem: 1024,
    })
    .unwrap();
    let zone: String = interfaces
        .iter()
        .map(|i| format!("-A UBIOS_FORWARD_IN_USER -i {i} -j UBIOS_LAN_IN_USER\n"))
        .collect();
    let chains: String = [
        INPUT_HOOK,
        FORWARD_HOOK,
        "UBIOS_FORWARD_IN_USER",
        "UBIOS_LAN_IN_USER",
        WAN,
    ]
    .iter()
    .map(|c| format!(":{c} - [0:0]\n"))
    .collect();
    format!(
        "*filter\n{chains}-A INPUT -j {INPUT_HOOK}\n-A FORWARD -j {FORWARD_HOOK}\n\
-A FORWARD -j UBIOS_FORWARD_IN_USER\n{zone}\
-A UBIOS_LAN_IN_USER -m set ! --match-set {set} dst -j {WAN}\n\
-A {WAN} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n{policies}\
-A {WAN} -m comment --comment \"FIREWALL_POLICY 30000 Block All\" -j REJECT\nCOMMIT\n"
    )
}
const BLOCK_ALL_LOG: &str = "[FIREWALL_POLICY-R-30000]";

/// Feeds `text` to `iptables-restore` (or ip6tables), as bytes; `--noflush` or a full replace.
fn restore_raw(f: Family, text: &[u8], noflush: bool) -> bool {
    let cmd = if f == Family::V4 {
        "iptables-restore"
    } else {
        "ip6tables-restore"
    };
    let mut c = Command::new(cmd);
    if noflush {
        c.arg("--noflush");
    }
    let mut child = c.stdin(Stdio::piped()).spawn().expect(cmd);
    child.stdin.take().unwrap().write_all(text).unwrap();
    child.wait().unwrap().success()
}

/// A UniFi fixture as `iptables-restore` input for this family (the IPv6 rendering gets IPv6
/// sets and reject types, as ip6tables requires).
fn unifi_table(f: Family, fixture: &str) -> String {
    let mut s = common::fx(fixture);
    if f == Family::V6 {
        s = s
            .replace("UBIOS_ADDRv4_", "UBIOS_ADDRv6_")
            .replace("UBIOS_local_zoned_subnets", "UBIOS6_local_zoned_subnets")
            .replace("UBIOS_GRP_", "UBIOS6_GRP_")
            .replace("icmp-port-unreachable", "icmp6-port-unreachable")
            .replace("picket4-", "picket6-")
            .replace("picket-g4", "picket-g6");
    }
    FakeTable::from_text(&s).render("filter", false)
}

/// Picket's two jumps sit together directly above the Block All's NFLOG rule.
fn assert_jumps_above_block_all(rules: &[String]) {
    let at = |needle: &str| {
        rules
            .iter()
            .position(|r| r.contains(needle))
            .unwrap_or_else(|| panic!("{needle} not in {rules:#?}"))
    };
    let mut js = [at("-i br0 -j PICKET-FWD"), at("-i br10 -j PICKET-MON")];
    js.sort();
    let a = at(BLOCK_ALL_LOG);
    assert_eq!(js, [a - 2, a - 1], "{rules:#?}");
    assert_eq!(
        rules.iter().filter(|r| r.contains("PICKET")).count(),
        2,
        "{rules:#?}"
    );
}

/// UniFi's layouts against the real iptables (edge-unifi.md §4): placement above the Block All,
/// a policy landing between a jump and its catch-all, a surviving misplaced jump, and a stray
/// jump whose comment isn't UTF-8 — all repaired with real `-D`/`-I`.
fn unifi_layouts() {
    let dir = tempfile::tempdir().unwrap();
    let b = Arc::new(RealBackend::new(dir.path().to_path_buf()));
    for (family, names) in [
        (
            SetFamily::Inet,
            [
                "UBIOS_ADDRv4_Internal",
                "UBIOS_local_zoned_subnets",
                "UBIOS_GRP_iot",
                "UBIOS_GRP_telemetry",
                "UBIOS_GRP_gaming",
            ],
        ),
        (
            SetFamily::Inet6,
            [
                "UBIOS_ADDRv6_Internal",
                "UBIOS6_local_zoned_subnets",
                "UBIOS6_GRP_iot",
                "UBIOS6_GRP_telemetry",
                "UBIOS6_GRP_gaming",
            ],
        ),
    ] {
        for name in names {
            b.ipset_create(&CreateSpec {
                name: name.into(),
                set_type: SetType::HashNet,
                family,
                revision: 0,
                timeout: None,
                maxelem: 1024,
            })
            .unwrap();
        }
    }
    for f in Family::BOTH {
        let t = unifi_table(f, "filter-block-all-reject.rules");
        assert!(restore_raw(f, t.as_bytes(), false), "{t}");
    }
    let mut e = Engine::new(b.clone(), Shared::new());
    e.startup().unwrap();
    let lan = ApplyRequest {
        interfaces: vec![
            InterfaceMode {
                name: "br0".into(),
                mode: FwMode::Enforce,
            },
            InterfaceMode {
                name: "br10".into(),
                mode: FwMode::Monitor,
            },
        ],
        redirect: vec![],
        unifi_dot_managed: false,
    };
    let r = e.apply(&lan).unwrap();
    assert!(r.rules_ok, "{r:?}");
    // br0 enforces, so its UniFi local-network sets are read (empty here) and reported for the
    // edge to exempt (#47); br10 only monitors and has none. Each network reports its jump in
    // place directly above the zone's Block All, per family. Nothing else is a condition.
    let local = |family: &str, set: &str| LocalDst {
        interface: "br0".into(),
        family: family.into(),
        set: set.into(),
        nets: vec![],
        unavailable: None,
    };
    let net = |interface: &str, family: &str, mode: FwMode| FwNetwork {
        interface: interface.into(),
        family: family.into(),
        mode,
        state: "active".into(),
        chain: Some(WAN.into()),
        block: Some("FIREWALL_POLICY 30000 Block All".into()),
        guards: 0,
        reason: None,
    };
    assert_eq!(
        r.conditions,
        Conditions {
            local_dst: vec![
                local("ipv4", "UBIOS_local_zoned_subnets"),
                local("ipv6", "UBIOS6_local_zoned_subnets"),
            ],
            fw_networks: vec![
                net("br0", "ipv4", FwMode::Enforce),
                net("br10", "ipv4", FwMode::Monitor),
                net("br0", "ipv6", FwMode::Enforce),
                net("br10", "ipv6", FwMode::Monitor),
            ],
            ..Default::default()
        }
    );
    for f in Family::BOTH {
        assert_jumps_above_block_all(&rules(&b, f, WAN));
    }
    let rep = e.pass(Mode::Reassert);
    assert!(rep.rules_ok && rep.repaired.is_empty(), "{rep:?}");

    // UniFi inserts a policy between the jumps and the Block All: the jumps move below it.
    let wan = rules(&b, Family::V4, WAN);
    let at = wan.iter().position(|r| r.contains(BLOCK_ALL_LOG)).unwrap() + 1;
    let ins = format!(
        "*filter\n-I {WAN} {at} -p tcp -m tcp --dport 443 -m comment --comment \"FIREWALL_POLICY 10003 Allow HTTPS\" -j ACCEPT\nCOMMIT\n"
    );
    assert!(restore_raw(Family::V4, ins.as_bytes(), true));
    std::thread::sleep(Duration::from_millis(20));
    let rep = e.pass(Mode::Reassert);
    assert!(rep.rules_ok, "{rep:?}");
    assert!(rep.repaired.contains(&"moved4:br0".to_string()), "{rep:?}");
    let wan = rules(&b, Family::V4, WAN);
    assert_jumps_above_block_all(&wan);
    let https = wan.iter().position(|r| r.contains("Allow HTTPS")).unwrap();
    assert!(wan[https + 1].contains("PICKET"), "{wan:#?}");

    // A re-provisioned table where a surviving jump sits above a policy added below it.
    for f in Family::BOTH {
        let t = unifi_table(f, "filter-policy-between-jump.rules");
        assert!(restore_raw(f, t.as_bytes(), false), "{t}");
    }
    let rep = e.pass(Mode::Reassert);
    assert!(rep.rules_ok, "{rep:?}");
    for f in Family::BOTH {
        let wan = rules(&b, f, WAN);
        assert_jumps_above_block_all(&wan);
        let gaming = wan
            .iter()
            .rposition(|r| r.contains("Block guest gaming"))
            .unwrap();
        let fwd = wan.iter().position(|r| r.contains("PICKET-FWD")).unwrap();
        assert!(gaming < fwd, "{f:?}: {wan:#?}");
    }

    // A stray jump to PICKET-FWD with a comment cut mid-character (not UTF-8), first in the
    // chain: deleted by its exact bytes, so nothing accepts ahead of UniFi's policies.
    let mut stray = format!("*filter\n-I {WAN} 1 -i br0 -m comment --comment \"Bl").into_bytes();
    stray.extend_from_slice(&[0xf0, 0x9f]);
    stray.extend_from_slice(b"\" -j PICKET-FWD\nCOMMIT\n");
    assert!(restore_raw(Family::V4, &stray, true));
    let rep = e.pass(Mode::Reassert);
    assert!(rep.rules_ok && rep.pending.is_empty(), "{rep:?}");
    assert_jumps_above_block_all(&rules(&b, Family::V4, WAN));

    // disable removes every jump with real -D; enable puts them back in place.
    let r = e.disable();
    assert!(r.conditions.helper_disabled);
    for f in Family::BOTH {
        assert!(!rules(&b, f, WAN).iter().any(|r| r.contains("PICKET")));
    }
    assert!(e.enable().rules_ok);
    for f in Family::BOTH {
        assert_jumps_above_block_all(&rules(&b, f, WAN));
    }

    // remove, as uninstall runs it: no chain, jump or set of Picket's is left, twice.
    e.dns_bypass(true);
    for _ in 0..2 {
        assert_eq!(
            Engine::new(b.clone(), Shared::new()).remove(),
            Vec::<String>::new()
        );
        for f in Family::BOTH {
            for t in [TableName::Filter, TableName::Nat] {
                assert!(!b.save(f, t).unwrap().contains("PICKET"), "{f:?} {t:?}");
            }
        }
        for set in ["picket-g4", "picket-g6", "picket4-br0", "picket6-br10"] {
            assert!(b.ipset_header(set).unwrap().is_none(), "{set}");
        }
        assert!(b.ipset_header("UBIOS_GRP_iot").unwrap().is_some());
    }
}
