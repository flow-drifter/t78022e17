import hashlib
import json
import os
import runpy
import shutil
import statistics
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

MOD = runpy.run_path(str(Path(__file__).with_name("summarize-core-memory-158.py")))
SCRIPT = Path(__file__).with_name("summarize-core-memory-158.py")
BASELINE_SH = Path(__file__).with_name("baseline.sh")
MEASURE_SH = Path(__file__).with_name("measure-core-memory-158.sh")


def _make_smaps(rss_mib: float, anon_mib: float, file_mib: float, shared_data_kib: int = 0) -> dict:
    r_k = int(round(rss_mib * 1024))
    a_k = int(round(anon_mib * 1024))
    f_k = int(round(file_mib * 1024))

    def cat(m, rss, anon):
        return {
            "mappings": m,
            "size_kib": rss + 64,
            "rss_kib": rss,
            "pss_kib": rss,
            "private_clean_kib": 0,
            "private_dirty_kib": anon,
            "shared_clean_kib": max(0, rss - anon),
            "shared_dirty_kib": 0,
            "anonymous_kib": anon,
            "swap_kib": 0,
        }

    c_heap = cat(2, a_k // 2, a_k // 2)
    c_anon = cat(3, a_k - (a_k // 2), a_k - (a_k // 2))
    c_data = cat(2, f_k // 2, 0)
    c_lib = cat(3, r_k - a_k - (f_k // 2) - shared_data_kib, 0)
    cats = {"heap": c_heap, "anon_rw": c_anon, "data_files": c_data, "shared_lib_text": c_lib}
    if shared_data_kib > 0:
        cats["shared_lib_data"] = cat(1, shared_data_kib, 0)
    total = {
        k: sum(c[k] for c in cats.values())
        for k in ("mappings", "size_kib", "rss_kib", "pss_kib", "private_clean_kib", "private_dirty_kib", "shared_clean_kib", "shared_dirty_kib", "anonymous_kib", "swap_kib")
    }
    top_heap_rss = c_heap["rss_kib"] // 2
    return {
        "total": total,
        "categories": cats,
        "top_mappings": [
            {
                "category": "heap",
                "name": "[heap]",
                "perms": "rw-p",
                "size_kib": top_heap_rss + 32,
                "rss_kib": top_heap_rss,
                "pss_kib": top_heap_rss,
                "private_dirty_kib": top_heap_rss,
                "anonymous_kib": top_heap_rss,
            },
        ],
    }


def _metric_summary(vals: list[float], unit: str, better: str = "lower") -> dict:
    med = statistics.median(vals)
    lo, hi = min(vals), max(vals)
    sp = ((hi - lo) / med * 100.0) if med > 0 else 0.0
    return {"better": better, "unit": unit, "median": med, "min": lo, "max": hi, "spread_pct": sp, "values": vals}


def _build_fixture(
    out_dir: Path,
    *,
    std_base_rss: list[float] | None = None,
    std_tgt_rss: list[float] | None = None,
    fan_repeats: int = 2,
    ht_enabled: bool = True,
) -> tuple[str, str, str]:
    base_sha = "a" * 40
    target_sha = "b" * 40
    harness_sha = "1234567890abcdef1234567890abcdef12345678"
    base_short, target_short = base_sha[:7], target_sha[:7]
    std_base_rss = std_base_rss or [120.0, 125.0, 130.0]
    std_tgt_rss = std_tgt_rss or [140.0, 145.0, 150.0]
    std_n = len(std_base_rss)

    prof_std = {
        "name": "standard", "hot_rules": 20000, "cold_rules": 40000, "allow_rules": 500,
        "popular_names": 1000, "churn_changes": 2, "churn_rules": 100, "clients": 4,
        "rate_qps": 200.0, "warmup_s": 5.0, "steady_s": 20.0, "restart": True,
        "saturate_s": 5.0, "saturate_concurrency": 4, "upstream_ttl": 60,
        "drain_quiet_s": 2.0, "drain_max_s": 30.0, "edges": 1, "control_s": 2.0,
        "tls_s": 0.0, "tls_clients": 0, "tls_rate_qps": 0.0, "tls_reconnect_every": 0,
    }
    prof_fan = dict(prof_std, name="fanout", restart=False, edges=4)
    inputs = [{"feed": "domains", "format": "abp", "rules": 1000, "bytes": 4096, "sha256": "5" * 64}]
    mix = {"hot_block": 0.15, "popular": 0.58, "qtypes": [[1, 0.75], [28, 0.25]]}
    machine = {
        "arch": "x86_64", "kernel": "6.8.0-45-generic", "cpu_model": "AMD Ryzen 7 9700X 8-Core Processor",
        "cpus": 8, "mem_total_mib": 16384, "cgroup_cpu_max": "max 100000", "cgroup_memory_max": "max",
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "machine.txt").write_text("\n".join([
        "utc=2026-12-06T17:00:00Z", "base_ref=main", f"base_sha={base_sha}",
        "target_ref=HEAD", f"target_sha={target_sha}", f"harness_sha={harness_sha}",
        "arch=x86_64", "kernel=6.8.0-45-generic", "cpus=8",
        "cpu_model=AMD Ryzen 7 9700X 8-Core Processor", "mem_total_kib=16777216",
        "cgroup_cpu_max=max 100000", "cgroup_memory_max=max",
        "loadavg_start=0.20 0.25 0.18 1/256 1234", "loadavg_end=0.19 0.22 0.17 1/256 1299",
        "rustc=rustc 1.100.0 (0ef1bc386 2026-11-09)", "settle_s=1.0",
        f"standard_repeats={std_n}", f"fanout_repeats={fan_repeats}",
        f"run_heaptrack={1 if ht_enabled else 0}",
    ]) + "\n")
    (out_dir / "elf-sizes.txt").write_text(
        "   text    data     bss     dec     hex filename\n"
        f" 1000000   20000   10000 1030000   fb770 {base_short}/picket-core\n"
        f" 1010000   20500   10500 1041000   fe268 {target_short}/picket-core\n"
    )
    (out_dir / "artifact-hashes.txt").write_text(
        f"{'4'*64}  picket-workload\n"
        f"{'1'*64}  {base_short}/picket-core\n"
        f"{'2'*64}  {base_short}/picket-edge\n"
        f"{'6'*64}  {target_short}/picket-core\n"
        f"{'3'*64}  {target_short}/picket-edge\n"
    )
    series = {
        ("standard", base_short): std_base_rss,
        ("standard", target_short): std_tgt_rss,
        ("fanout", base_short): [95.0, 96.0][:fan_repeats],
        ("fanout", target_short): [120.0, 121.0][:fan_repeats],
    }
    for pname, pobj, nrep in (("standard", prof_std, std_n), ("fanout", prof_fan, fan_repeats)):
        if nrep <= 0:
            continue
        for full_sha, short, csha, esha in (
            (base_sha, base_short, "1" * 64, "2" * 64),
            (target_sha, target_short, "6" * 64, "3" * 64),
        ):
            cdir = out_dir / pname / short
            cdir.mkdir(parents=True)
            rss_vals = series[(pname, short)]
            hwm_vals = [v + 20.0 for v in rss_vals]
            anon_vals = [v * 0.75 for v in rss_vals]
            file_vals = [v * 0.25 for v in rss_vals]
            meta = {
                "harness": "picket-workload", "harness_rev": harness_sha, "generator": "workload-v1",
                "label": short, "commit": full_sha, "build": "cargo build --release --locked",
                "core": {"path": "picket-core", "sha256": csha, "version": "0.1.0", "bytes": 5000000},
                "edge": {"path": "picket-edge", "sha256": esha, "version": "0.1.0", "bytes": 3000000},
                "profile": pobj, "seed": 4242, "mix": mix, "inputs": inputs, "machine": machine,
            }
            for rep in range(1, nrep + 1):
                i = rep - 1
                init_pid = 3000 + rep
                cur_pid = (4000 + rep) if pobj["restart"] else init_pid
                run_doc = {
                    "repeat": rep, "meta": meta, "errors": [],
                    "phases": [{"name": "run", "from_ms": 0, "to_ms": 5000, "contended": False,
                                "resources": {"procs": {"core": {"hwm_mib": hwm_vals[i]}}}}],
                    "settled_core": {
                        "condition": "drained (quiet confirmed and post-load edge heartbeat received)",
                        "drain_quiet_met": True, "drain_heartbeat_seen": True, "drain_deadline_hit": False,
                        "drain_quiet_samples": 3, "drain_scrape_failures": 0, "drain_log_resets": 0,
                        "restarted": pobj["restart"], "shutdown_graceful": True, "shutdown_forced": False,
                        "shutdown_exit_code": 0, "core_exe_name": "picket-core",
                        "initial_core_pid": init_pid, "expected_pid": cur_pid, "pid": cur_pid, "pids_seen": 1,
                        "pid_matches_expected": True, "core_start_clock_verified": True,
                        "sample_interval_ms": 200, "target_duration_s": 1.0, "duration_s": 1.0,
                        "window_start_since_core_start_s": 0.1, "window_end_since_core_start_s": 1.1,
                        "samples": 5,
                        "hwm_start_mib": hwm_vals[i] - 1.0, "hwm_end_mib": hwm_vals[i],
                        "rss_median_mib": rss_vals[i], "rss_min_mib": rss_vals[i] - 1.0, "rss_max_mib": rss_vals[i] + 1.0,
                        "rss_start_mib": rss_vals[i] - 0.5, "rss_end_mib": rss_vals[i] + 0.5,
                        "rss_anon_median_mib": anon_vals[i], "rss_anon_min_mib": anon_vals[i] - 0.5,
                        "rss_anon_max_mib": anon_vals[i] + 0.5, "rss_anon_end_mib": anon_vals[i],
                        "rss_file_median_mib": file_vals[i], "rss_file_min_mib": file_vals[i] - 0.2,
                        "rss_file_max_mib": file_vals[i] + 0.2, "rss_file_end_mib": file_vals[i],
                        "rss_shmem_median_mib": 1.0,
                        "smaps": _make_smaps(rss_vals[i] + 0.5, anon_vals[i], file_vals[i]),
                    },
                }
                (cdir / f"run-{rep}.json").write_text(json.dumps(run_doc, indent=2) + "\n")
            sum_doc = {
                "meta": meta, "runs": nrep, "contended": [],
                "metrics": {
                    "run.core.hwm": _metric_summary(hwm_vals, "MiB"),
                    "settle.core.hwm": _metric_summary(hwm_vals, "MiB"),
                    "settle.core.rss_median": _metric_summary(rss_vals, "MiB"),
                    "settle.core.rss_anon_median": _metric_summary(anon_vals, "MiB"),
                    "settle.core.rss_file_median": _metric_summary(file_vals, "MiB"),
                },
            }
            (cdir / "summary.json").write_text(json.dumps(sum_doc, indent=2) + "\n")
            (cdir / "summary.md").write_text(f"# Workload baseline: {short}\n")
        (out_dir / pname / f"compare-{base_short}-{target_short}.md").write_text(
            f"# {base_short} -> {target_short}\n"
        )

    if ht_enabled:
        ht_dir = out_dir / "heaptrack"
        ht_dir.mkdir(parents=True)
        sum_path = ht_dir / "restarted-core-summary.txt"
        sum_path.write_text(
            "Debuggee command was: <core-bin>\n"
            "total runtime: 1.20s.\n"
            "calls to allocation functions: 3\n"
            "peak heap memory consumption: 466.94K\n"
            "OPAQUE ALLOCATION SITES\n"
            "- peak_memory site-0123456789ab bytes=196608 calls=1 depth=2\n"
        )
        mas_path = ht_dir / "restarted-core-massif.txt"
        mas_path.write_text(
            "desc: heaptrack\ncmd: <core-bin>\ntime_unit: s\n"
            "#-----------\nsnapshot=0\ntime=0.05\nmem_heap_B=196608\nmem_heap_extra_B=0\nmem_stacks_B=0\nheap_tree=empty\n"
            "#-----------\nsnapshot=1\ntime=0.5\nmem_heap_B=393216\nmem_heap_extra_B=0\nmem_stacks_B=0\n"
            "heap_tree=detailed\nn1: 393216 (heap allocation functions)\n n0: 393216 site-0123456789ab\n"
            "#-----------\nsnapshot=2\ntime=1.2\nmem_heap_B=393216\nmem_heap_extra_B=0\nmem_stacks_B=0\nheap_tree=empty\n"
        )
        ht_status = {
            "requested": True, "collected": True, "verified_restarted_run": True, "pipeline_verified": True,
            "raw_core_exit_code": 0, "raw_compressor_exit_code": 0, "raw_compressor_stderr_clean": True,
            "raw_archive_verified": True, "raw_decompress_exit_code": 0,
            "raw_stream_bytes": 1024, "raw_stream_sha256": "9" * 64,
            "raw_exe_basename": "picket-core", "raw_exe_sha256": "6" * 64,
            "interpret_exit_code": 0, "interpret_stderr_clean": True,
            "trace_executable": "picket-core", "trace_positive_alloc_infos": 2,
            "trace_alloc_events": 2, "trace_clock_events": 10,
            "compress_exit_code": 0, "archive_verified": True,
            "print_exit_code": 0, "print_stderr_clean": True,
            "target_sha": target_sha, "core_sha256": "6" * 64, "edge_sha256": "3" * 64,
            "harness": "picket-workload", "harness_rev": harness_sha, "generator": "workload-v1",
            "seed": 4242, "inputs": inputs, "mix": mix, "profile": "standard",
            "profile_params": prof_std, "machine": machine,
            "settle_s": 1.0, "target_duration_s": 1.0, "duration_s": 1.0, "samples": 5, "sample_interval_ms": 200,
            "core_exe_name": "picket-core", "initial_core_pid": 4000, "expected_pid": 5002,
            "core_pid": 5002, "launcher_pid": 5001, "core_start_clock_verified": True,
            "window_start_since_core_start_s": 0.1, "window_end_since_core_start_s": 1.1,
            "drain_quiet_samples": 3, "drain_scrape_failures": 0, "drain_log_resets": 0,
            "shutdown_graceful": True, "shutdown_forced": False, "shutdown_exit_code": 0,
            "summary_sha256": hashlib.sha256(sum_path.read_bytes()).hexdigest(),
            "massif_sha256": hashlib.sha256(mas_path.read_bytes()).hexdigest(),
            "reason": "ok",
        }
        (ht_dir / "status.json").write_text(json.dumps(ht_status, indent=2) + "\n")
    return base_sha, target_sha, harness_sha


class CommitSummaryTests(unittest.TestCase):
    def test_each_arm_requires_a_summary_object(self):
        validate = MOD["validate_commit_summary_files"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for profile in ("standard", "fanout"):
                for short in ("abcdef0", "1234567"):
                    with self.subTest(profile=profile, short=short):
                        arm = root / profile / short
                        arm.mkdir(parents=True)
                        (arm / "summary.json").write_text("null")
                        (arm / "summary.md").write_text(f"# Workload baseline: {short}\n")
                        errors = []
                        validate(root, profile, short, short, "a" * 40, 2,
                                 profile == "standard", {}, {}, errors, [])
                        self.assertEqual(errors, [f"{profile}/{short}/summary.json: root must be a JSON object"])

    def test_unchecked_status_strings_rejected_and_never_copied(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for field, bad_val in (
                ("reason", "PRIVATE_REASON_MARKER_999"),
                ("core_pid", "PRIVATE_PID_MARKER_999"),
                ("verified_restarted_run", "PRIVATE_BOOL_MARKER_999"),
                ("collected", "PRIVATE_COLLECTED_MARKER_999"),
            ):
                with self.subTest(field=field):
                    out_d = root / f"out_{field}"
                    pub_d = root / f"pub_{field}"
                    base_sha, target_sha, harness_sha = _build_fixture(out_d)
                    sp = out_d / "heaptrack" / "status.json"
                    st = json.loads(sp.read_text())
                    st[field] = bad_val
                    sp.write_text(json.dumps(st))
                    res = subprocess.run([
                        sys.executable, "-B", str(SCRIPT), "summarize",
                        "--out-dir", str(out_d), "--publish-dir", str(pub_d),
                        "--base-sha", base_sha, "--target-sha", target_sha, "--harness-sha", harness_sha,
                        "--standard-repeats", "3", "--fanout-repeats", "2",
                        "--settle-s", "1.0", "--heaptrack-requested", "1",
                    ], capture_output=True, text=True)
                    self.assertNotEqual(res.returncode, 0)
                    self.assertFalse(pub_d.exists())
                    diag_txt = (out_d / ".private-diag" / "failure-summary.json").read_text()
                    self.assertNotIn(bad_val, diag_txt)

    def test_profiled_pid_identity_and_window_bounds_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cases = [
                ("pid_eq_initial", lambda st: st.__setitem__("initial_core_pid", st["core_pid"])),
                ("pid_ne_expected", lambda st: st.__setitem__("expected_pid", st["core_pid"] + 1)),
                ("target_dur_mismatch", lambda st: st.__setitem__("target_duration_s", 30.0)),
                ("dur_too_long", lambda st: st.update({"duration_s": 10.0, "window_end_since_core_start_s": 10.1})),
                ("samples_implausibly_high", lambda st: st.__setitem__("samples", 50000)),
                ("interval_too_large", lambda st: st.__setitem__("sample_interval_ms", 5000)),
            ]
            for name, mut in cases:
                with self.subTest(case=name):
                    out_d = root / f"out_{name}"
                    pub_d = root / f"pub_{name}"
                    base_sha, target_sha, harness_sha = _build_fixture(out_d)
                    sp = out_d / "heaptrack" / "status.json"
                    st = json.loads(sp.read_text())
                    mut(st)
                    sp.write_text(json.dumps(st))
                    res = subprocess.run([
                        sys.executable, "-B", str(SCRIPT), "summarize",
                        "--out-dir", str(out_d), "--publish-dir", str(pub_d),
                        "--base-sha", base_sha, "--target-sha", target_sha, "--harness-sha", harness_sha,
                        "--standard-repeats", "3", "--fanout-repeats", "2",
                        "--settle-s", "1.0", "--heaptrack-requested", "1",
                    ], capture_output=True, text=True)
                    self.assertNotEqual(res.returncode, 0, f"{name} unexpectedly accepted")
                    self.assertFalse(pub_d.exists())

    def test_smaps_kib_invariants_and_end_of_window_crosscheck(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. Raw KiB invariant violation: anonymous_kib > rss_kib
            out_1 = root / "out_kib"
            pub_1 = root / "pub_kib"
            b, t, h = _build_fixture(out_1, ht_enabled=False)
            rp = out_1 / "standard" / b[:7] / "run-1.json"
            doc = json.loads(rp.read_text())
            doc["settled_core"]["smaps"]["categories"]["heap"]["anonymous_kib"] += 999999
            doc["settled_core"]["smaps"]["total"]["anonymous_kib"] += 999999
            rp.write_text(json.dumps(doc))
            r1 = subprocess.run([
                sys.executable, "-B", str(SCRIPT), "summarize",
                "--out-dir", str(out_1), "--publish-dir", str(pub_1),
                "--base-sha", b, "--target-sha", t, "--harness-sha", h,
                "--standard-repeats", "3", "--fanout-repeats", "2",
                "--settle-s", "1.0", "--heaptrack-requested", "0",
            ], capture_output=True, text=True)
            self.assertNotEqual(r1.returncode, 0)

            # 2. Compatible end-of-window smaps vs rss_end_mib mismatch (10 MiB smaps vs 120 MiB rss_end)
            out_2 = root / "out_xchk"
            pub_2 = root / "pub_xchk"
            b, t, h = _build_fixture(out_2, ht_enabled=False)
            rp2 = out_2 / "standard" / b[:7] / "run-1.json"
            doc2 = json.loads(rp2.read_text())
            doc2["settled_core"]["smaps"] = _make_smaps(10.0, 7.5, 2.5)
            rp2.write_text(json.dumps(doc2))
            r2 = subprocess.run([
                sys.executable, "-B", str(SCRIPT), "summarize",
                "--out-dir", str(out_2), "--publish-dir", str(pub_2),
                "--base-sha", b, "--target-sha", t, "--harness-sha", h,
                "--standard-repeats", "3", "--fanout-repeats", "2",
                "--settle-s", "1.0", "--heaptrack-requested", "0",
            ], capture_output=True, text=True)
            self.assertNotEqual(r2.returncode, 0)
            diag2 = (out_2 / ".private-diag" / "failure-summary.json").read_text()
            self.assertIn("disagrees with end-of-window", diag2)

    def test_compare_spread_band_outlier_and_min_repeats_verdicts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Case 1: Separated 3-repeat regression in standard; 2-repeat too-few-runs in fanout
            out_reg = root / "out_reg"
            pub_reg = root / "pub_reg"
            b, t, h = _build_fixture(out_reg, std_base_rss=[120.0, 122.0, 124.0], std_tgt_rss=[140.0, 142.0, 144.0], fan_repeats=2, ht_enabled=True)
            r = subprocess.run([
                sys.executable, "-B", str(SCRIPT), "summarize",
                "--out-dir", str(out_reg), "--publish-dir", str(pub_reg),
                "--base-sha", b, "--target-sha", t, "--harness-sha", h,
                "--standard-repeats", "3", "--fanout-repeats", "2",
                "--settle-s", "1.0", "--heaptrack-requested", "1",
            ], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            std_cmp = (pub_reg / "standard" / f"compare-{b[:7]}-{t[:7]}.md").read_text()
            fan_cmp = (pub_reg / "fanout" / f"compare-{b[:7]}-{t[:7]}.md").read_text()
            self.assertIn(f"# {b[:7]} → {t[:7]}", std_cmp)
            self.assertIn("**regression**", std_cmp)
            self.assertIn("too few runs", fan_cmp)
            # Opaque site attribution preserved in published summary & settled-summary.json
            settled = json.loads((pub_reg / "settled-summary.json").read_text())
            self.assertEqual(settled["heaptrack"]["massif_alignment"]["in_window_top_sites"][0]["site_id"], "site-0123456789ab")
            self.assertEqual(settled["heaptrack"]["summary_metrics"]["attribution_sites"][0]["site_id"], "site-0123456789ab")
            # Missing optional summary fields stay None (distinct from measured zero)
            self.assertIsNone(settled["heaptrack"]["summary_metrics"]["leaked_bytes"])

            # Case 2: Outlier repeat overlaps ranges & widens band -> must be 'within noise'
            out_out = root / "out_outlier"
            pub_out = root / "pub_outlier"
            b, t, h = _build_fixture(out_out, std_base_rss=[120.0, 122.0, 160.0], std_tgt_rss=[140.0, 142.0, 144.0], fan_repeats=0, ht_enabled=False)
            r2 = subprocess.run([
                sys.executable, "-B", str(SCRIPT), "summarize",
                "--out-dir", str(out_out), "--publish-dir", str(pub_out),
                "--base-sha", b, "--target-sha", t, "--harness-sha", h,
                "--standard-repeats", "3", "--fanout-repeats", "0",
                "--settle-s", "1.0", "--heaptrack-requested", "0",
            ], capture_output=True, text=True)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            std_cmp2 = (pub_out / "standard" / f"compare-{b[:7]}-{t[:7]}.md").read_text()
            self.assertIn("within noise", std_cmp2)
            self.assertNotIn("**regression**", std_cmp2)

    def test_baseline_sh_target_base_base_target_order_and_base_to_target_compare(self):
        repo_root = Path(__file__).resolve().parents[2]
        revs = subprocess.check_output(
            ["git", "-C", str(repo_root), "rev-list", "-n", "2", "HEAD"], text=True
        ).splitlines()
        target_sha, base_sha = revs[0], revs[1]
        target_short, base_short = target_sha[:7], base_sha[:7]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bins = root / "bins"
            for sh in (target_short, base_short):
                d = bins / sh
                d.mkdir(parents=True)
                for bname in ("picket-core", "picket-edge"):
                    p = d / bname
                    p.write_text("#!/usr/bin/env bash\nexit 0\n")
                    p.chmod(0o755)
            log_file = root / "calls.log"
            fake_h = root / "fake-harness.sh"
            fake_h.write_text(
                f"#!/usr/bin/env bash\n"
                f"printf '%s\\n' \"$*\" >> \"{log_file}\"\n"
                f"exit 0\n"
            )
            fake_h.chmod(0o755)
            env = dict(os.environ)
            env["PATH"] = f"{Path.home() / '.cargo' / 'bin'}:{env.get('PATH', '')}"
            res = subprocess.run([
                str(BASELINE_SH),
                "--profile", "standard",
                "--repeat", "2",
                "--harness", str(fake_h),
                "--harness-rev", target_sha,
                "--compare-base", base_sha,
                "--bins", str(bins),
                "--out", str(root / "out"),
                target_sha, base_sha,
            ], env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            calls = log_file.read_text().splitlines()
            run_labels = []
            cmp_calls = []
            for ln in calls:
                toks = ln.split()
                if toks[0] == "run":
                    run_labels.append(toks[toks.index("--label") + 1])
                elif toks[0] == "compare":
                    cmp_calls.append(toks)
            # Round 1: target, base; Round 2: base, target -> target/base/base/target!
            self.assertEqual(run_labels, [target_short, base_short, base_short, target_short])
            self.assertEqual(len(cmp_calls), 1)
            self.assertTrue(cmp_calls[0][1].endswith(f"/{base_short}"))
            self.assertTrue(cmp_calls[0][2].endswith(f"/{target_short}"))
            self.assertTrue(cmp_calls[0][-1].endswith(f"/compare-{base_short}-{target_short}.md"))
            # Confirm measure-core-memory-158.sh wires --compare-base "$base_sha" and "${run_commits[@]}"
            mtxt = MEASURE_SH.read_text()
            self.assertIn('run_commits=("$target_sha")', mtxt)
            self.assertIn('--compare-base "$base_sha"', mtxt)
            self.assertIn('"${run_commits[@]}"', mtxt)

    def test_heaptrack_output_hash_binding_and_info_rss_bounds(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out_ok = root / "out_ok"
            pub_ok = root / "pub_ok"
            base_sha, target_sha, harness_sha = _build_fixture(out_ok)
            res = subprocess.run([
                sys.executable, "-B", str(SCRIPT), "summarize",
                "--out-dir", str(out_ok), "--publish-dir", str(pub_ok),
                "--base-sha", base_sha, "--target-sha", target_sha, "--harness-sha", harness_sha,
                "--standard-repeats", "3", "--fanout-repeats", "2",
                "--settle-s", "1.0", "--heaptrack-requested", "1",
            ], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            pub_sum = json.loads((pub_ok / "standard" / base_sha[:7] / "summary.json").read_text())
            self.assertEqual(pub_sum["metrics"]["settle.core.rss_min"]["better"], "info")
            self.assertEqual(pub_sum["metrics"]["settle.core.rss_max"]["better"], "info")
            self.assertEqual(pub_sum["metrics"]["settle.core.rss_median"]["better"], "lower")

            for fname in ("restarted-core-summary.txt", "restarted-core-massif.txt"):
                with self.subTest(tampered=fname):
                    out_bad = root / f"out_{fname}"
                    pub_bad = root / f"pub_{fname}"
                    _build_fixture(out_bad)
                    p = out_bad / "heaptrack" / fname
                    p.write_text(p.read_text() + "\n")
                    r_bad = subprocess.run([
                        sys.executable, "-B", str(SCRIPT), "summarize",
                        "--out-dir", str(out_bad), "--publish-dir", str(pub_bad),
                        "--base-sha", base_sha, "--target-sha", target_sha, "--harness-sha", harness_sha,
                        "--standard-repeats", "3", "--fanout-repeats", "2",
                        "--settle-s", "1.0", "--heaptrack-requested", "1",
                    ], capture_output=True, text=True)
                    self.assertNotEqual(r_bad.returncode, 0)
                    self.assertFalse(pub_bad.exists())

    def test_massif_equals_site_smaps_top_bounds_verdict_and_campaign_root(self):
        # 1. Massif site description containing '=' must not be dropped by KV dispatch.
        massif_eq = (
            "desc: heaptrack\n"
            "cmd: <core-bin>\n"
            "time_unit: s\n"
            "snapshot=0\n"
            "time=1.0\n"
            "mem_heap_B=4096\n"
            "mem_heap_extra_B=0\n"
            "mem_stacks_B=0\n"
            "heap_tree=detailed\n"
            "n1: 4096 (heap allocation functions) malloc\n"
            " n0: 4096 0x100: Foo::operator=(Bar const&) (foo.rs:10)\n"
        )
        _, _, snaps = MOD["parse_massif_snapshots_typed"](massif_eq)
        self.assertEqual(len(snaps), 1)
        self.assertEqual(len(snaps[0]["sites"]), 1)
        self.assertEqual(snaps[0]["sites"][0]["bytes"], 4096)

        # 2. Top mapping exceeding its category KiB total must be rejected.
        sm_bad = _make_smaps(100.0, 60.0, 40.0)
        sm_bad["top_mappings"][0]["rss_kib"] = sm_bad["categories"]["heap"]["rss_kib"] + 1024
        sm_bad["top_mappings"][0]["size_kib"] = sm_bad["top_mappings"][0]["rss_kib"] + 64
        sm_bad["top_mappings"][0]["pss_kib"] = sm_bad["top_mappings"][0]["rss_kib"]
        errs: list[str] = []
        self.assertIsNone(MOD["validate_and_select_smaps"](sm_bad, "ctx", errs))
        self.assertTrue(any("exceed category totals" in e for e in errs), errs)

        # 3. _compare_verdict reads published median/min/max/spread_pct (matching Rust report::verdict).
        bm = {
            "better": "lower",
            "median": 100.001,
            "min": 100.0,
            "max": 100.001,
            "spread_pct": 0.001,
            "values": [100.0, 100.0, 100.001, 100.001],
        }
        tm = {
            "better": "lower",
            "median": 105.001,
            "min": 105.001,
            "max": 105.001,
            "spread_pct": 0.0,
            "values": [105.001, 105.001, 105.001, 105.001],
        }
        verdict, _, _, _ = MOD["_compare_verdict"](bm, tm)
        self.assertEqual(verdict, "within noise")

        # 4. supervise-heaptrack CLI accepts sibling campaign-root when TMPDIR points elsewhere.
        with tempfile.TemporaryDirectory() as parent:
            parent_p = Path(parent)
            camp = parent_p / "core-mem-158.camp"
            rt_tmp = parent_p / "p158.rt"
            prof_dir = camp / "heaptrack"
            data_dir = prof_dir / "run-work"
            camp.mkdir()
            rt_tmp.mkdir()
            prof_dir.mkdir()
            data_dir.mkdir()
            fake_core = camp / "picket-core"
            fake_core.write_text("#!/bin/sh\nexit 0\n")
            fake_core.chmod(0o755)
            env = dict(os.environ, TMPDIR=str(rt_tmp), REAL_CORE_BIN=str(fake_core))
            res = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPT), "supervise-heaptrack",
                    "--campaign-root", str(camp),
                    "--prof-dir", str(prof_dir),
                    "--preload-lib", "",
                    "--compressor", "gzip",
                    "--data-dir", str(data_dir),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual((prof_dir / "raw-eof.ok").read_text().strip(), "1")


if __name__ == "__main__":
    unittest.main()
