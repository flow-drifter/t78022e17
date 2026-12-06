#!/usr/bin/env python3
"""Unit and runner-integration tests for Plan 153 semantic campaign validation.

Tests:
- Strict `--schema current` publication gate vs explicit `--schema legacy-archive` compatibility
  (proving historical `2026-12-05-*` runs pass only under `legacy-archive` and are rejected by
  the default `current` publication gate).
- Valid `--schema current` fixtures for `hosted-x86`, `hosted-arm64`, and `unifi-arm64`, verified
  through both `verify_campaign.py` and `summarise.py` (including `-` for non-definitive sampled
  RSS verdicts and exact live-heap verdicts).
- Focused negative test matrix across both runners (`run_campaign.sh` and `run_unifi_arm.sh`):
  malformed/truncated/duplicate-key JSON, zero-match/wrong-test/ignored `libtest`, missing
  `window_p99_us`, `LIVE_ROW` vs `LIVE_SUMMARY` and `OVERRIDES_REVERT_CASE` vs
  `OVERRIDES_REVERT_SUMMARY` field drift, short per-repeat arrays, non-`null` RSS verdicts
  (`true` or `false`), per-variant budget/companion/paired-control violations, runner architecture
  mismatches, stray/missing `arm_cold_probe.json`, UniFi physical `block_dev` and
  `block_dev_host_write_bytes` counter checks, `flock` lock contention, and bad `PLAN153_REPEATS`.
"""

import contextlib
import fcntl
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

import summarise
import verify_campaign as vc

PLAN153_DIR = Path(__file__).resolve().parent
RESULTS_DIR = PLAN153_DIR / "results"
ARCHIVED_X86 = RESULTS_DIR / "2026-12-05-x86"
ARCHIVED_ARM64 = RESULTS_DIR / "2026-12-05-arm64"
ARCHIVED_UNIFI = RESULTS_DIR / "2026-12-06-unifi"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _copy_run(src: Path, dst: Path) -> Path:
    shutil.copytree(src, dst)
    return dst


def _write_executable(path: Path, body: str) -> None:
    path.write_text(body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _rewrite_summary_log(path: Path, tag: str, mutate) -> None:
    text = path.read_text()
    pre, rest = text.split(f"{tag} ", 1)
    json_line, tail = rest.split("\n", 1)
    obj = json.loads(json_line)
    mutate(obj)
    path.write_text(f"{pre}{tag} {json.dumps(obj)}\n{tail}")


def _rewrite_stream_and_summary_log(path: Path, stream_tag: str, summary_tag: str, list_key: str, mutate) -> None:
    lines = path.read_text().splitlines()
    s_idx = next(i for i, l in enumerate(lines) if f"{summary_tag} " in l)
    s_pre, s_json = lines[s_idx].split(f"{summary_tag} ", 1)
    summary = json.loads(s_json)
    mutate(summary)
    new_items = summary[list_key]

    stream_indices = [i for i, l in enumerate(lines) if f"{stream_tag} " in l]
    out_lines = []
    stream_pos = 0
    for idx, line in enumerate(lines):
        if idx == s_idx:
            out_lines.append(f"{s_pre}{summary_tag} {json.dumps(summary)}")
        elif idx in stream_indices:
            if stream_pos < len(new_items):
                pre = line.split(f"{stream_tag} ", 1)[0]
                out_lines.append(f"{pre}{stream_tag} {json.dumps(new_items[stream_pos])}")
                stream_pos += 1
        else:
            out_lines.append(line)
    path.write_text("\n".join(out_lines) + "\n")


def _upgrade_heap_case_to_current(case: dict) -> None:
    budget_mib = case["budget_mib"]
    reserve = vc._expected_reserve_bytes(budget_mib)
    case["plan_source"] = "runtime_plan_object"
    case["heap_measurement"] = "linearizable_allocator_exact_rust_live_bytes"
    case["rss_vm_hwm_window_backed"] = True
    case["rss_vm_hwm_reset_error"] = None
    case["activation_rss_measurement_kind"] = "proc_status_vm_hwm_and_500us_observed"
    case["activation_rss_verdict_note"] = vc.RSS_VERDICT_NOTE
    case["batch_reserve_bytes"] = reserve
    case["plan_reserve_bytes"] = reserve

    start_h = case["start_live_heap_bytes"]
    peak_h = case["peak_live_heap_bytes"]
    delta_h = max(0, peak_h - start_h)
    plan_pas = case["plan_peak_above_activation_start_bytes"]
    exc_h = delta_h - plan_pas
    case["delta_live_heap_bytes"] = delta_h
    case["excess_live_heap_vs_activation_plan_peak_bytes"] = exc_h
    case["reserve_covers_activation_live_heap_excess"] = exc_h <= reserve

    start_r = case["start_rss_kib"]
    peak_r = max(start_r, case["peak_rss_kib"])
    delta_r = (peak_r - start_r) * 1024
    exc_r = delta_r - plan_pas
    case["peak_rss_kib"] = peak_r
    case["delta_rss_bytes"] = delta_r
    case["excess_rss_vs_activation_plan_peak_bytes"] = exc_r
    case["activation_rss_observed_relation_to_reserve"] = vc._expected_rss_relation(exc_r, reserve)
    case["reserve_covers_activation_rss_excess"] = None

    has_join = case["has_multi_step_joining_batch"]
    max_all_r_b = -10**18
    max_all_r_m = -10**18
    max_join_h = None
    max_join_r_b = None
    max_join_r_m = None
    for b in case["per_batch_observations"]:
        p_delta = max(0, b["planned_peak"] - b["planned_start"])
        b["planned_batch_delta"] = p_delta
        h_d_m = b["batch_heap_delta_from_min_bytes"]
        h_exc_m = h_d_m - p_delta
        b["batch_heap_excess_vs_planned_delta_from_min_bytes"] = h_exc_m
        b["reserve_covers_batch_heap_excess_from_min"] = h_exc_m <= reserve

        b_start_r = b["boundary_start_rss_kib"]
        b_min_r = b.get("batch_min_rss_sampled_kib", b.get("batch_min_rss_kib", b_start_r))
        b_peak_r = max(b_min_r, b["batch_peak_rss_kib"])
        b["batch_min_rss_sampled_kib"] = b_min_r
        b["batch_peak_rss_kib"] = b_peak_r
        b["batch_rss_vm_hwm_backed"] = True
        b["batch_rss_from_boundary_measurement_kind"] = "proc_status_vm_hwm_and_500us_observed"
        b["batch_rss_from_min_measurement_kind"] = "proc_status_500us_sampled_observed"
        r_d_b = max(0, b_peak_r - b_start_r) * 1024
        r_d_m = max(0, b_peak_r - b_min_r) * 1024
        r_exc_b = r_d_b - p_delta
        r_exc_m = r_d_m - p_delta
        b["batch_rss_delta_from_boundary_bytes"] = r_d_b
        b["batch_rss_delta_from_min_observed_bytes"] = r_d_m
        b["batch_rss_excess_vs_planned_delta_from_boundary_bytes"] = r_exc_b
        b["batch_rss_excess_vs_planned_delta_from_min_observed_bytes"] = r_exc_m
        b["batch_rss_from_boundary_observed_relation_to_reserve"] = vc._expected_rss_relation(r_exc_b, reserve)
        b["batch_rss_from_min_observed_relation_to_reserve"] = vc._expected_rss_relation(r_exc_m, reserve)
        b["reserve_covers_batch_rss_excess_from_boundary"] = None
        b["reserve_covers_batch_rss_excess_from_min"] = None
        b.pop("reserve_covers_batch_rss_excess", None)
        b.pop("batch_rss_delta_from_min_bytes", None)
        b.pop("batch_rss_excess_vs_planned_delta_from_min_bytes", None)

        max_all_r_b = max(max_all_r_b, r_exc_b)
        max_all_r_m = max(max_all_r_m, r_exc_m)
        if b["is_joining_batch"]:
            max_join_h = h_exc_m if max_join_h is None else max(max_join_h, h_exc_m)
            max_join_r_b = r_exc_b if max_join_r_b is None else max(max_join_r_b, r_exc_b)
            max_join_r_m = r_exc_m if max_join_r_m is None else max(max_join_r_m, r_exc_m)

    case["max_all_batch_rss_excess_from_boundary_bytes"] = max_all_r_b
    case["max_all_batch_rss_excess_from_min_observed_bytes"] = max_all_r_m
    case["joining_batches_all_rss_hwm_backed"] = has_join
    case["max_joining_batch_heap_excess_from_min_bytes"] = max_join_h
    case["reserve_covers_joining_batch_heap_excess"] = (
        None if max_join_h is None else (max_join_h <= reserve)
    )
    case["max_joining_batch_rss_excess_from_boundary_bytes"] = max_join_r_b
    case["max_joining_batch_rss_excess_from_min_observed_bytes"] = max_join_r_m
    case["joining_batch_rss_from_boundary_observed_relation_to_reserve"] = (
        None if max_join_r_b is None else vc._expected_rss_relation(max_join_r_b, reserve)
    )
    case["joining_batch_rss_from_min_observed_relation_to_reserve"] = (
        None if max_join_r_m is None else vc._expected_rss_relation(max_join_r_m, reserve)
    )
    case["reserve_covers_joining_batch_rss_excess_from_boundary"] = None
    case["reserve_covers_joining_batch_rss_excess_from_min"] = None
    case.pop("reserve_covers_joining_batch_rss_excess", None)
    case.pop("max_all_batch_rss_excess_from_min_bytes", None)
    case.pop("max_joining_batch_rss_excess_from_min_bytes", None)


def _build_current_fixture(dst: Path, *, runner: str, block_dev: str = "nvme0n1") -> Path:
    """Build a realistic `--schema current` staged campaign directory for `runner`."""
    src = ARCHIVED_X86 if runner == "hosted-x86" else ARCHIVED_ARM64
    _copy_run(src, dst)

    if runner == "hosted-x86":
        cold = dst / "arm_cold_probe.json"
        if cold.exists():
            cold.unlink()
    else:
        # Use the real #108+ UniFi cold probe output (CLOCK_THREAD_CPUTIME_ID + end_to_end + aarch64).
        shutil.copy2(ARCHIVED_UNIFI / "arm_cold_probe.json", dst / "arm_cold_probe.json")

    if runner == "unifi-arm64":
        with (dst / "machine.txt").open("a") as f:
            f.write(f"storage_block_dev=/dev/{block_dev}\n")
            f.write(f"storage_mount_source=/dev/{block_dev}p1\n")
            f.write("storage_mount_fstype=ext4\n")
        cs_path = dst / "compaction_ssd_x86.json"
        cs = json.loads(cs_path.read_text())
        sw = cs["ssd_writes"]
        sw["block_dev"] = block_dev
        sw["idle_before"]["block_dev_host_write_bytes"] = 0
        sw["idle_after"]["block_dev_host_write_bytes"] = 4096
        for r in sw["compacted_churn_runs"]:
            ww = r["write_window"]
            ww["block_dev_host_write_bytes"] = max(4096, ww["proc_io_raw_write_bytes"] + 4096)
        for r in sw["identical_replacement_scale1"]["runs"]:
            r["block_dev_host_write_bytes"] = max(4096, r["proc_io_raw_write_bytes"] + 4096)
        cs_path.write_text(json.dumps(cs, indent=2) + "\n")

    def _upgrade_rich_act(obj):
        for r in obj["results"]:
            r["cpu_clock"] = "clock_getcpuclockid"
            if not r.get("activation_sched_cpu_ms_samples"):
                r["activation_sched_cpu_ms_samples"] = [10.0] * obj["repeats"]
            if not r.get("standalone_parse_sched_cpu_ms_median"):
                r["standalone_parse_sched_cpu_ms_median"] = r["standalone_parse_wall_ms_median"]
            if not r.get("activation_sched_cpu_ms_median"):
                r["activation_sched_cpu_ms_median"] = r["activation_wall_ms_median"]
            if r.get("parse_pct_of_activation_sched_cpu") is None:
                r["parse_pct_of_activation_sched_cpu"] = (
                    r["standalone_parse_sched_cpu_ms_median"]
                    / r["activation_sched_cpu_ms_median"]
                    * 100.0
                )

    _rewrite_summary_log(dst / "rich_activation_cpu.log", "RICH_ACTIVATION_SUMMARY", _upgrade_rich_act)

    def _upgrade_heap(obj):
        for c in obj["cases"]:
            _upgrade_heap_case_to_current(c)

    _rewrite_summary_log(dst / "heap_verify.log", "HEAP_VERIFY_SUMMARY", _upgrade_heap)

    def _upgrade_revert(obj):
        for c in obj["cases"]:
            c["plan_source"] = "runtime_plan_object"
            c["tuned_fail_batch_index"] = c["fail_batch_index"]
            c["old_companion_heads_checked"] = 3
            # Current edge_heap_measure filters background refreshes and asserts exact equality
            # between publications_observed and len(executed_ran).
            c["publications_observed"] = len(c["executed_ran"])

    _rewrite_summary_log(dst / "revert_verify.log", "REVERT_VERIFY_SUMMARY", _upgrade_revert)

    def _upgrade_live(obj):
        for r in obj["rows"]:
            r["window_cpu_clock"] = "clock_getcpuclockid"
            if not r.get("window_sched_cpu_ms") or r["window_sched_cpu_ms"] <= 0:
                r["window_sched_cpu_ms"] = 12.5
            r["rss_measurement_kind"] = "proc_status_1ms_sampled_observed"
            r["rss_verdict_note"] = vc.RSS_VERDICT_NOTE
            r["reserve_covers_activation_rss_excess"] = None
            if r["variant"] in vc.LIVE_UPDATE_VARIANTS:
                r["rss_observed_relation_to_reserve"] = vc._expected_rss_relation(
                    r["excess_rss_vs_activation_plan_peak_bytes"], r["batch_reserve_bytes"]
                )
            else:
                r["rss_observed_relation_to_reserve"] = None

    _rewrite_stream_and_summary_log(dst / "live_window.log", "LIVE_ROW", "LIVE_SUMMARY", "rows", _upgrade_live)

    def _upgrade_overrides(obj):
        for c in obj["cases"]:
            c["old_companion_heads_checked"] = 3

    _rewrite_stream_and_summary_log(
        dst / "overrides_revert.log",
        "OVERRIDES_REVERT_CASE",
        "OVERRIDES_REVERT_SUMMARY",
        "cases",
        _upgrade_overrides,
    )
    return dst


def _make_mock_sys_block(root: Path, block_dev: str) -> Path:
    sys_block = root / "sys_block"
    dev_dir = sys_block / block_dev
    (dev_dir / "device").mkdir(parents=True)
    (dev_dir / "queue").mkdir(parents=True)
    (dev_dir / "stat").write_text("0 0 0 0 0 0 1024 0 0 0 0\n")
    (dev_dir / "device/model").write_text("TEST-NVME-1TB\n")
    (dev_dir / "size").write_text("1953525168\n")
    (dev_dir / "queue/logical_block_size").write_text("512\n")
    return sys_block


class VerifyCampaignSchemaAndArchiveTests(unittest.TestCase):
    def test_archived_2026_12_05_runs_pass_only_under_explicit_legacy_archive_schema(self):
        # Legacy runs MUST pass under explicit `--schema legacy-archive`.
        vc.validate_stage(ARCHIVED_X86, runner="hosted-x86", expected_repeats=5, schema="legacy-archive")
        vc.validate_stage(ARCHIVED_ARM64, runner="hosted-arm64", expected_repeats=5, schema="legacy-archive")

        # Default publication gate (`--schema current`) MUST reject legacy 2026-12-05 runs.
        with self.assertRaises(vc.ValidationError):
            vc.validate_stage(ARCHIVED_X86, runner="hosted-x86", expected_repeats=5, schema="current")
        with self.assertRaises(vc.ValidationError):
            vc.validate_stage(ARCHIVED_ARM64, runner="hosted-arm64", expected_repeats=5, schema="current")

        # Real #108+ UniFi cold probe output passes `--schema current` directly!
        vc.validate_arm_cold_probe(
            ARCHIVED_UNIFI / "arm_cold_probe.json",
            expected_inpage_rounds=15,
            expected_cold_rounds=8,
            schema="current",
            expected_arch="aarch64",
        )

    def test_valid_current_fixtures_pass_strict_gate_and_summarise_cleanly(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for runner in ("hosted-x86", "hosted-arm64", "unifi-arm64"):
                stage = _build_current_fixture(root / runner, runner=runner, block_dev="nvme0n1")
                vc.validate_stage(
                    stage,
                    runner=runner,
                    expected_repeats=5,
                    schema="current",
                    expected_block_dev="nvme0n1" if runner == "unifi-arm64" else None,
                )

                # Every valid `--schema current` campaign MUST render cleanly through summarise.py,
                # keeping all 5 live update variants (with `-` in `reps short of it`) and all 6
                # heap_verify cases (with `-` in `covers RSS` and exact bool in `covers live heap`).
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    for fn in (
                        summarise.item1,
                        summarise.item2,
                        summarise.item3,
                        summarise.item4,
                        summarise.item5,
                        summarise.item6,
                        summarise.item7,
                    ):
                        fn(stage)
                rendered = buf.getvalue()
                for variant in vc.LIVE_UPDATE_VARIANTS:
                    self.assertIn(f"| `{variant}` | - |", rendered)
                for case in vc.HEAP_VERIFY_CASES:
                    self.assertIn(f"| `{case}` |", rendered)
                if runner in ("hosted-arm64", "unifi-arm64"):
                    self.assertIn("CLOCK_THREAD_CPUTIME_ID", rendered)
                else:
                    self.assertNotIn("#### Item 3 - cold probe", rendered)

    def test_current_summary_ignores_stale_sampled_rss_verdicts(self):
        with tempfile.TemporaryDirectory() as td:
            stage = _build_current_fixture(Path(td) / "run", runner="hosted-x86")
            _rewrite_stream_and_summary_log(
                stage / "live_window.log", "LIVE_ROW", "LIVE_SUMMARY", "rows",
                lambda data: next(row for row in data["rows"] if row["variant"] == "delta_layered_tight")
                .update(reserve_covers_activation_rss_excess=False),
            )
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                summarise.item1(stage)
            self.assertIn("| `delta_layered_tight` | - |", output.getvalue())

    def test_summarise_on_archived_results_is_byte_identical_to_summary_md(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            summarise.render(set())
        self.assertEqual(buf.getvalue(), (RESULTS_DIR / "summary.md").read_text())


class VerifyCampaignNegativeMatrixTests(unittest.TestCase):
    def test_truncated_malformed_and_duplicate_key_json_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            stage = _build_current_fixture(Path(td) / "stage", runner="hosted-arm64")
            for kind, fname in (
                ("ip_deltas", "ip_deltas.json"),
                ("rich_and_overrides", "rich_and_overrides.json"),
                ("compaction_ssd", "compaction_ssd_x86.json"),
                ("arm_cold_probe", "arm_cold_probe.json"),
            ):
                p = stage / fname
                raw = p.read_text()
                trunc = Path(td) / f"trunc_{fname}"
                trunc.write_text(raw[: len(raw) // 2])
                with self.assertRaisesRegex(vc.ValidationError, "malformed or truncated JSON"):
                    vc.validate_artifact(kind, trunc, schema="current", expected_arch="aarch64")

                garbage = Path(td) / f"garbage_{fname}"
                garbage.write_text(raw + "\nTRAILING_GARBAGE")
                with self.assertRaisesRegex(vc.ValidationError, "malformed or truncated JSON"):
                    vc.validate_artifact(kind, garbage, schema="current", expected_arch="aarch64")

            dup_key = Path(td) / "dup_key.json"
            dup_key.write_text('{"measurement": "ip_range_deltas", "measurement": "ip_range_deltas"}')
            with self.assertRaisesRegex(vc.ValidationError, "duplicate JSON object key"):
                vc.validate_ip_deltas(dup_key, schema="current")

    def test_live_window_negative_matrix(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base = _build_current_fixture(root / "base", runner="hosted-x86")
            src_live = base / "live_window.log"

            # 1. Missing / null window_p99_us rejected.
            p = root / "null_p99.log"
            shutil.copy2(src_live, p)
            _rewrite_stream_and_summary_log(
                p, "LIVE_ROW", "LIVE_SUMMARY", "rows",
                lambda s: s["rows"][0].__setitem__("window_p99_us", None),
            )
            with self.assertRaisesRegex(vc.ValidationError, "window_p99_us"):
                vc.validate_live_window(p, expected_repeats=5, schema="current", expected_arch="x86_64")

            # 2. LIVE_ROW vs LIVE_SUMMARY field drift (same (variant, rep), different window_p99_us!).
            p_drift = root / "drift.log"
            lines = src_live.read_text().splitlines()
            first_row = next(i for i, l in enumerate(lines) if "LIVE_ROW " in l)
            pre, js = lines[first_row].split("LIVE_ROW ", 1)
            row = json.loads(js)
            row["window_p99_us"] = row["window_p99_us"] + 999.0
            lines[first_row] = f"{pre}LIVE_ROW {json.dumps(row)}"
            p_drift.write_text("\n".join(lines) + "\n")
            with self.assertRaisesRegex(vc.ValidationError, "disagrees with LIVE_SUMMARY.rows"):
                vc.validate_live_window(p_drift, expected_repeats=5, schema="current", expected_arch="x86_64")

            # 3. Non-null RSS verdict (both `true` AND `false`) rejected in current schema!
            for bad_verdict in (True, False):
                p_rss = root / f"rss_{bad_verdict}.log"
                shutil.copy2(src_live, p_rss)

                def _set_verdict(s, v=bad_verdict):
                    for r in s["rows"]:
                        if r["variant"] == "delta_fast_384":
                            r["reserve_covers_activation_rss_excess"] = v
                            break

                _rewrite_stream_and_summary_log(p_rss, "LIVE_ROW", "LIVE_SUMMARY", "rows", _set_verdict)
                with self.assertRaisesRegex(vc.ValidationError, "must be null"):
                    vc.validate_live_window(p_rss, expected_repeats=5, schema="current", expected_arch="x86_64")

            # 4. Per-variant companion & budget contracts enforced.
            p_bad_comp = root / "bad_comp.log"
            shutil.copy2(src_live, p_bad_comp)

            def _bad_comp(s):
                for r in s["rows"]:
                    if r["variant"] == "no_update_384":
                        r["companion_count"] = 1

            _rewrite_stream_and_summary_log(p_bad_comp, "LIVE_ROW", "LIVE_SUMMARY", "rows", _bad_comp)
            with self.assertRaisesRegex(vc.ValidationError, "no_update_384 requires"):
                vc.validate_live_window(p_bad_comp, expected_repeats=5, schema="current", expected_arch="x86_64")

            # 5. Paired control/update companion mismatch rejected.
            p_pair = root / "bad_pair.log"
            shutil.copy2(src_live, p_pair)

            def _unpair(s):
                for r in s["rows"]:
                    if r["variant"] == "delta_layered_128_companions":
                        r["companion_count"] = r["companion_count"] + 1

            _rewrite_stream_and_summary_log(p_pair, "LIVE_ROW", "LIVE_SUMMARY", "rows", _unpair)
            with self.assertRaisesRegex(vc.ValidationError, "paired variants"):
                vc.validate_live_window(p_pair, expected_repeats=5, schema="current", expected_arch="x86_64")

            # 6. Wrong budget on fixed-budget variant rejected.
            p_bud = root / "bad_budget.log"
            shutil.copy2(src_live, p_bud)

            def _bad_bud(s):
                for r in s["rows"]:
                    if r["variant"] == "delta_layered_128_companions":
                        r["bundle_budget_mib"] = 384
                        r["batch_reserve_bytes"] = vc._expected_reserve_bytes(384)

            _rewrite_stream_and_summary_log(p_bud, "LIVE_ROW", "LIVE_SUMMARY", "rows", _bad_bud)
            with self.assertRaisesRegex(vc.ValidationError, "budget=128"):
                vc.validate_live_window(p_bud, expected_repeats=5, schema="current", expected_arch="x86_64")

            # 7. Missing window_cpu_clock rejected in current schema.
            p_clk = root / "bad_clk.log"
            shutil.copy2(src_live, p_clk)
            _rewrite_stream_and_summary_log(
                p_clk, "LIVE_ROW", "LIVE_SUMMARY", "rows",
                lambda s: s["rows"][0].pop("window_cpu_clock"),
            )
            with self.assertRaisesRegex(vc.ValidationError, "window_cpu_clock"):
                vc.validate_live_window(p_clk, expected_repeats=5, schema="current", expected_arch="x86_64")

    def test_heap_verify_negative_matrix(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base = _build_current_fixture(root / "base", runner="hosted-x86")
            src_hv = base / "heap_verify.log"

            # 1. Non-null RSS verdict (BOTH True AND False) rejected at activation, joining, and batch levels!
            for field, target in (
                ("reserve_covers_activation_rss_excess", "case"),
                ("reserve_covers_joining_batch_rss_excess_from_boundary", "case"),
                ("reserve_covers_joining_batch_rss_excess_from_min", "case"),
                ("reserve_covers_batch_rss_excess_from_boundary", "batch"),
                ("reserve_covers_batch_rss_excess_from_min", "batch"),
            ):
                for bad_v in (True, False):
                    p = root / f"hv_{field}_{bad_v}.log"
                    shutil.copy2(src_hv, p)

                    def _mut(obj, f=field, t=target, v=bad_v):
                        if t == "case":
                            obj["cases"][0][f] = v
                        else:
                            obj["cases"][0]["per_batch_observations"][0][f] = v

                    _rewrite_summary_log(p, "HEAP_VERIFY_SUMMARY", _mut)
                    with self.assertRaisesRegex(vc.ValidationError, f"{field}.*must be null"):
                        vc.validate_heap_verify(p, schema="current", expected_arch="x86_64")

            # 2. Missing plan_source or wrong heap_measurement rejected.
            p_ps = root / "hv_no_ps.log"
            shutil.copy2(src_hv, p_ps)
            _rewrite_summary_log(p_ps, "HEAP_VERIFY_SUMMARY", lambda o: o["cases"][0].pop("plan_source"))
            with self.assertRaisesRegex(vc.ValidationError, "plan_source"):
                vc.validate_heap_verify(p_ps, schema="current", expected_arch="x86_64")

            # 3. Wrong fixed budget (e.g. 128 MiB case reporting 64 MiB) rejected.
            p_b = root / "hv_bad_b.log"
            shutil.copy2(src_hv, p_b)
            _rewrite_summary_log(
                p_b, "HEAP_VERIFY_SUMMARY",
                lambda o: o["cases"][1].__setitem__("budget_mib", 64),
            )
            with self.assertRaisesRegex(vc.ValidationError, "budget_mib=128"):
                vc.validate_heap_verify(p_b, schema="current", expected_arch="x86_64")

            # 4. Inconsistent exact live-heap verdict rejected.
            p_hl = root / "hv_bad_live.log"
            shutil.copy2(src_hv, p_hl)
            _rewrite_summary_log(
                p_hl, "HEAP_VERIFY_SUMMARY",
                lambda o: o["cases"][0].__setitem__(
                    "reserve_covers_activation_live_heap_excess",
                    not o["cases"][0]["reserve_covers_activation_live_heap_excess"],
                ),
            )
            with self.assertRaisesRegex(vc.ValidationError, "reserve_covers_activation_live_heap_excess"):
                vc.validate_heap_verify(p_hl, schema="current", expected_arch="x86_64")

    def test_overrides_revert_and_revert_verify_and_rich_cpu_negative_matrix(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base = _build_current_fixture(root / "base", runner="hosted-x86")

            # 1. OVERRIDES_REVERT_CASE drift vs OVERRIDES_REVERT_SUMMARY rejected.
            p_ov_drift = root / "ov_drift.log"
            lines = (base / "overrides_revert.log").read_text().splitlines()
            c_idx = next(i for i, l in enumerate(lines) if "OVERRIDES_REVERT_CASE " in l)
            pre, js = lines[c_idx].split("OVERRIDES_REVERT_CASE ", 1)
            c = json.loads(js)
            c["status_reverting_ms"][0] += 10
            lines[c_idx] = f"{pre}OVERRIDES_REVERT_CASE {json.dumps(c)}"
            p_ov_drift.write_text("\n".join(lines) + "\n")
            with self.assertRaisesRegex(vc.ValidationError, "disagrees with OVERRIDES_REVERT_SUMMARY.cases"):
                vc.validate_overrides_revert(p_ov_drift, expected_repeats=5, schema="current", expected_arch="x86_64")

            # 2. Short per-repeat arrays in overrides_revert rejected.
            for arr_key in (
                "failed_blob_404_gets",
                "target_new_blobs_200_distinct",
                "target_new_blobs_200_total_gets",
                "prior_batch_new_blobs_200_fetched",
                "status_reverting_ms",
                "attempt_plus_revert_wall_ms",
            ):
                p = root / f"ov_short_{arr_key}.log"
                shutil.copy2(base / "overrides_revert.log", p)
                _rewrite_stream_and_summary_log(
                    p, "OVERRIDES_REVERT_CASE", "OVERRIDES_REVERT_SUMMARY", "cases",
                    lambda o, k=arr_key: o["cases"][0][k].pop(),
                )
                with self.assertRaisesRegex(vc.ValidationError, f"{arr_key}.*expected 5 samples"):
                    vc.validate_overrides_revert(p, expected_repeats=5, schema="current", expected_arch="x86_64")

            # 3. Non-zero old-object fetch or missing old_companion_heads_checked rejected.
            p_ov_old = root / "ov_old.log"
            shutil.copy2(base / "overrides_revert.log", p_ov_old)
            _rewrite_stream_and_summary_log(
                p_ov_old, "OVERRIDES_REVERT_CASE", "OVERRIDES_REVERT_SUMMARY", "cases",
                lambda o: o["cases"][0].__setitem__("unconditional_old_object_fetches_during_revert", 1),
            )
            with self.assertRaisesRegex(vc.ValidationError, "expected 0"):
                vc.validate_overrides_revert(p_ov_old, expected_repeats=5, schema="current", expected_arch="x86_64")

            p_ov_comp = root / "ov_no_comp.log"
            shutil.copy2(base / "overrides_revert.log", p_ov_comp)
            _rewrite_stream_and_summary_log(
                p_ov_comp, "OVERRIDES_REVERT_CASE", "OVERRIDES_REVERT_SUMMARY", "cases",
                lambda o: o["cases"][0].pop("old_companion_heads_checked"),
            )
            with self.assertRaisesRegex(vc.ValidationError, "old_companion_heads_checked"):
                vc.validate_overrides_revert(p_ov_comp, expected_repeats=5, schema="current", expected_arch="x86_64")

            # 4. revert_verify: missing old_companion_heads_checked or extra background publication rejected.
            p_rv = root / "rv_no_comp.log"
            shutil.copy2(base / "revert_verify.log", p_rv)
            _rewrite_summary_log(
                p_rv, "REVERT_VERIFY_SUMMARY",
                lambda o: o["cases"][0].pop("old_companion_heads_checked"),
            )
            with self.assertRaisesRegex(vc.ValidationError, "old_companion_heads_checked"):
                vc.validate_revert_verify(p_rv, schema="current", expected_arch="x86_64")

            p_rv_pub = root / "rv_extra_pub.log"
            shutil.copy2(base / "revert_verify.log", p_rv_pub)
            _rewrite_summary_log(
                p_rv_pub, "REVERT_VERIFY_SUMMARY",
                lambda o: o["cases"][0].__setitem__(
                    "publications_observed", o["cases"][0]["publications_observed"] + 1
                ),
            )
            with self.assertRaisesRegex(vc.ValidationError, "publications_observed"):
                vc.validate_revert_verify(p_rv_pub, schema="current", expected_arch="x86_64")

            # 5. rich_activation_cpu: missing cpu_clock or short standalone_parse_wall_ms_samples rejected.
            p_ra = root / "ra_no_clk.log"
            shutil.copy2(base / "rich_activation_cpu.log", p_ra)
            _rewrite_summary_log(
                p_ra, "RICH_ACTIVATION_SUMMARY",
                lambda o: o["results"][0].pop("cpu_clock"),
            )
            with self.assertRaisesRegex(vc.ValidationError, "cpu_clock"):
                vc.validate_rich_activation_cpu(p_ra, expected_repeats=5, schema="current", expected_arch="x86_64")

            p_ra_short = root / "ra_short_parse.log"
            shutil.copy2(base / "rich_activation_cpu.log", p_ra_short)
            _rewrite_summary_log(
                p_ra_short, "RICH_ACTIVATION_SUMMARY",
                lambda o: o["results"][0]["standalone_parse_wall_ms_samples"].pop(),
            )
            with self.assertRaisesRegex(vc.ValidationError, "expected 15 samples"):
                vc.validate_rich_activation_cpu(p_ra_short, expected_repeats=5, schema="current", expected_arch="x86_64")

    def test_architecture_and_unifi_physical_block_device_checks(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # 1. hosted-x86 with stray arm_cold_probe.json rejected.
            x86 = _build_current_fixture(root / "x86_stray", runner="hosted-x86")
            shutil.copy2(ARCHIVED_UNIFI / "arm_cold_probe.json", x86 / "arm_cold_probe.json")
            with self.assertRaisesRegex(vc.ValidationError, "must not include arm_cold_probe.json"):
                vc.validate_stage(x86, runner="hosted-x86", expected_repeats=5, schema="current")

            # 2. hosted-x86 with an aarch64 artifact rejected.
            x86_arch = _build_current_fixture(root / "x86_arch", runner="hosted-x86")
            ip_p = x86_arch / "ip_deltas.json"
            ip = json.loads(ip_p.read_text())
            ip["machine"]["uname"] = "Linux 6.8.0 aarch64 GNU/Linux"
            ip_p.write_text(json.dumps(ip))
            with self.assertRaisesRegex(vc.ValidationError, "does not match expected architecture 'x86_64'"):
                vc.validate_stage(x86_arch, runner="hosted-x86", expected_repeats=5, schema="current")

            # 3. hosted-arm64 with missing arm_cold_probe.json or x86_64 machine_after.uname rejected.
            arm = _build_current_fixture(root / "arm_bad", runner="hosted-arm64")
            cp_p = arm / "arm_cold_probe.json"
            cp_bad = json.loads(cp_p.read_text())
            cp_bad["machine_after"]["uname"] = "Linux 6.8.0 x86_64 GNU/Linux"
            cp_p.write_text(json.dumps(cp_bad))
            with self.assertRaisesRegex(vc.ValidationError, "does not match expected architecture 'aarch64'"):
                vc.validate_stage(arm, runner="hosted-arm64", expected_repeats=5, schema="current")
            cp_p.unlink()
            with self.assertRaisesRegex(vc.ValidationError, "arm_cold_probe.json"):
                vc.validate_stage(arm, runner="hosted-arm64", expected_repeats=5, schema="current")

            # 3b. unifi-arm64 stage cross-checks machine.txt storage_block_dev against compaction_ssd
            #     even when --block-dev is omitted on the CLI.
            u_mis = _build_current_fixture(root / "unifi_dev_mis", runner="unifi-arm64", block_dev="nvme0n1")
            m_txt = (u_mis / "machine.txt").read_text().replace("/dev/nvme0n1", "/dev/mmcblk0")
            (u_mis / "machine.txt").write_text(m_txt)
            with self.assertRaisesRegex(vc.ValidationError, "expected physical block_dev='mmcblk0'"):
                vc.validate_stage(u_mis, runner="unifi-arm64", expected_repeats=5, schema="current")

            # 3c. Verify CLI exit codes for --schema current (rejects legacy) vs --schema legacy-archive.
            self.assertEqual(
                vc.main(["stage", str(ARCHIVED_X86), "--runner", "hosted-x86", "--schema", "legacy-archive"]),
                0,
            )
            self.assertEqual(
                vc.main(["stage", str(ARCHIVED_X86), "--runner", "hosted-x86", "--schema", "current"]),
                1,
            )

            # 4. unifi-arm64 physical block_dev and block_dev_host_write_bytes checks.
            for label, mut in (
                ("null_block_dev", lambda sw: sw.__setitem__("block_dev", None)),
                ("wrong_block_dev", lambda sw: sw.__setitem__("block_dev", "sda")),
                (
                    "null_idle_counter",
                    lambda sw: sw["idle_before"].__setitem__("block_dev_host_write_bytes", None),
                ),
                (
                    "zero_churn_counter",
                    lambda sw: sw["compacted_churn_runs"][0]["write_window"].__setitem__(
                        "block_dev_host_write_bytes", 0
                    ),
                ),
                (
                    "null_identical_counter",
                    lambda sw: sw["identical_replacement_scale1"]["runs"][0].__setitem__(
                        "block_dev_host_write_bytes", None
                    ),
                ),
            ):
                u = _build_current_fixture(root / f"unifi_{label}", runner="unifi-arm64", block_dev="nvme0n1")
                cs_p = u / "compaction_ssd_x86.json"
                cs = json.loads(cs_p.read_text())
                mut(cs["ssd_writes"])
                cs_p.write_text(json.dumps(cs))
                with self.assertRaises(vc.ValidationError, msg=f"expected failure for {label}"):
                    vc.validate_stage(
                        u,
                        runner="unifi-arm64",
                        expected_repeats=5,
                        schema="current",
                        expected_block_dev="nvme0n1",
                    )

    def test_libtest_zero_match_wrong_test_and_ignored_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            zero = Path(td) / "zero.log"
            zero.write_text(
                "\nrunning 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; "
                "0 measured; 5 filtered out; finished in 0.00s\n"
            )
            with self.assertRaisesRegex(vc.ValidationError, "running 1 test"):
                vc.validate_heap_verify(zero, schema="current")

            base = _build_current_fixture(Path(td) / "base", runner="hosted-x86")
            wrong = Path(td) / "wrong.log"
            wrong.write_text(
                (base / "heap_verify.log")
                .read_text()
                .replace("verify_layers_batches_and_reserve", "other_test")
            )
            with self.assertRaisesRegex(vc.ValidationError, "test verify_layers_batches_and_reserve"):
                vc.validate_heap_verify(wrong, schema="current")

            ignored = Path(td) / "ignored.log"
            ignored.write_text(
                "\nrunning 1 test\ntest verify_layers_batches_and_reserve ... ignored\n\n"
                "test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
            )
            with self.assertRaisesRegex(vc.ValidationError, "1 passed; 0 failed; 0 ignored"):
                vc.validate_heap_verify(ignored, schema="current")


class RunnerEndToEndTests(unittest.TestCase):
    def _stage_unifi_stubs(
        self,
        root: Path,
        *,
        block_dev: str = "nvme0n1",
        uname_arch: str = "aarch64",
        create_sys_block: bool = True,
        truncate_ip: bool = False,
        drop_companions_if_skipped: bool = True,
        duplicate_live_pair: bool = False,
        drift_live_row: bool = False,
        legacy_live_rss_bool: bool = False,
        zero_physical_write: bool = False,
        zero_match_heap: bool = False,
        force_drop_companions: bool = False,
    ) -> tuple[Path, dict[str, str]]:
        tools_bin = root / "tools_bin"
        work = root / "work"
        (work / "bin").mkdir(parents=True)
        (work / "feeds").mkdir(parents=True)
        tools_bin.mkdir(parents=True)
        (work / "public_suffix_list.dat").write_text("")
        (work / "hagezi_nov_history.json").write_text("{}")

        _write_executable(tools_bin / "fincore", "#!/usr/bin/env bash\nexit 0\n")
        _write_executable(
            tools_bin / "nm",
            "#!/usr/bin/env bash\necho '0000000000001000 T picket_edge::main'\n",
        )
        _write_executable(
            tools_bin / "uname",
            f"""#!/usr/bin/env bash
if [[ "$*" == "-m" ]]; then
  echo '{uname_arch}'
else
  echo 'Linux 5.4.0 {uname_arch} GNU/Linux'
fi
""",
        )

        fixtures = _build_current_fixture(root / "fixtures", runner="unifi-arm64", block_dev=block_dev)
        if truncate_ip:
            p = fixtures / "ip_deltas.json"
            raw = p.read_text()
            p.write_text(raw[: len(raw) // 2])
        if zero_physical_write:
            p = fixtures / "compaction_ssd_x86.json"
            cs = json.loads(p.read_text())
            cs["ssd_writes"]["compacted_churn_runs"][0]["write_window"]["block_dev_host_write_bytes"] = 0
            p.write_text(json.dumps(cs))
        if duplicate_live_pair:
            p = fixtures / "live_window.log"
            lines = p.read_text().splitlines()
            s_idx = next(i for i, l in enumerate(lines) if "LIVE_SUMMARY " in l)
            first = next(i for i, l in enumerate(lines) if "LIVE_ROW " in l)
            second = next(i for i, l in enumerate(lines) if i > first and "LIVE_ROW " in l)
            lines[second] = "LIVE_ROW " + lines[first].split("LIVE_ROW ", 1)[1]
            s_obj = json.loads(lines[s_idx].split("LIVE_SUMMARY ", 1)[1])
            s_obj["rows"][1] = s_obj["rows"][0]
            lines[s_idx] = "LIVE_SUMMARY " + json.dumps(s_obj)
            p.write_text("\n".join(lines) + "\n")
        if drift_live_row:
            p = fixtures / "live_window.log"
            lines = p.read_text().splitlines()
            first = next(i for i, l in enumerate(lines) if "LIVE_ROW " in l)
            pre, js = lines[first].split("LIVE_ROW ", 1)
            row = json.loads(js)
            row["window_p99_us"] = row["window_p99_us"] + 123.0
            lines[first] = f"{pre}LIVE_ROW {json.dumps(row)}"
            p.write_text("\n".join(lines) + "\n")
        if legacy_live_rss_bool:
            p = fixtures / "live_window.log"

            def _make_bool(s):
                for r in s["rows"]:
                    if r["variant"] == "delta_fast_384":
                        r["reserve_covers_activation_rss_excess"] = True
                        break

            _rewrite_stream_and_summary_log(p, "LIVE_ROW", "LIVE_SUMMARY", "rows", _make_bool)

        _write_executable(work / "bin/picket-edge-prod", "#!/usr/bin/env bash\nexit 0\n")
        _write_executable(
            work / "bin/plan153_bundle_measure",
            f"""#!/usr/bin/env bash
case "$1" in
  arm-cold-probe) cat "{fixtures}/arm_cold_probe.json" ;;
  compaction-ssd) cat "{fixtures}/compaction_ssd_x86.json" ;;
  ip-deltas) cat "{fixtures}/ip_deltas.json" ;;
  rich-rules) cat "{fixtures}/rich_and_overrides.json" ;;
  *) exit 2 ;;
esac
""",
        )

        _write_executable(
            work / "bin/plan153_edge_live",
            f"""#!/usr/bin/env bash
t="$1"
case "$t" in
  rich_activation_cpu) cat "{fixtures}/rich_activation_cpu.log" ;;
  live_window)
    if [[ ( "{1 if drop_companions_if_skipped else 0}" == "1" && "${{PLAN153_SKIP_COMPANIONS:-0}}" == "1" ) || "{1 if force_drop_companions else 0}" == "1" ]]; then
      python3 -c '
import json, pathlib
lines = pathlib.Path("{fixtures}/live_window.log").read_text().splitlines()
out = []
for l in lines:
    if "LIVE_ROW " in l:
        r = json.loads(l.split("LIVE_ROW ", 1)[1])
        if "companions" in r["variant"]:
            continue
    if "LIVE_SUMMARY " in l:
        s = json.loads(l.split("LIVE_SUMMARY ", 1)[1])
        s["rows"] = [r for r in s["rows"] if "companions" not in r["variant"]]
        out.append("LIVE_SUMMARY " + json.dumps(s))
        continue
    out.append(l)
print("\\n".join(out))
'
    else
      cat "{fixtures}/live_window.log"
    fi
    ;;
  overrides_batches_and_revert) cat "{fixtures}/overrides_revert.log" ;;
  activations_counts_campaign) cat "{fixtures}/activations_counts.log" ;;
  *) exit 2 ;;
esac
""",
        )

        heap_body = (
            """#!/usr/bin/env bash
printf '\\nrunning 0 tests\\n\\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 5 filtered out; finished in 0.00s\\n'
exit 0
"""
            if zero_match_heap
            else f"""#!/usr/bin/env bash
case "$1" in
  verify_layers_batches_and_reserve) cat "{fixtures}/heap_verify.log" ;;
  verify_revert_publications) cat "{fixtures}/revert_verify.log" ;;
  *) exit 2 ;;
esac
"""
        )
        _write_executable(work / "bin/plan153_edge_heap", heap_body)

        sys_block = _make_mock_sys_block(root, block_dev) if create_sys_block else (root / "missing_sys")
        env = os.environ.copy()
        env.update(
            {
                "PATH": f"{tools_bin}:{env.get('PATH', '')}",
                "PLAN153_SYS_BLOCK_DIR": str(sys_block),
                "PLAN153_EDGE_SHA256_VERIFIED": _sha256(work / "bin/picket-edge-prod"),
                "PLAN153_BUNDLE_MEASURE_SHA256": _sha256(work / "bin/plan153_bundle_measure"),
                "PLAN153_EDGE_LIVE_SHA256": _sha256(work / "bin/plan153_edge_live"),
                "PLAN153_EDGE_HEAP_SHA256": _sha256(work / "bin/plan153_edge_heap"),
                "PLAN153_REPEATS": "5",
            }
        )
        return work, env

    def test_unifi_runner_publishes_valid_current_stage_and_overrides_skip_companions(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work, env = self._stage_unifi_stubs(root)
            env["PLAN153_SKIP_COMPANIONS"] = "1"
            out = root / "out_ok"
            res = subprocess.run(
                ["bash", str(PLAN153_DIR / "run_unifi_arm.sh"), str(work), str(out)],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, f"stdout={res.stdout}\nstderr={res.stderr}")
            self.assertTrue((out / "machine.txt").is_file())
            vc.validate_stage(
                out,
                runner="unifi-arm64",
                expected_repeats=5,
                schema="current",
                expected_block_dev="nvme0n1",
            )

    def test_unifi_runner_negative_matrix_never_publishes_machine_txt(self):
        cases = [
            ("truncated_ip", {"truncate_ip": True}, "malformed or truncated JSON"),
            ("missing_companions", {"force_drop_companions": True}, "missing="),
            ("duplicate_live_pair", {"duplicate_live_pair": True}, "duplicate entries"),
            ("drift_live_row", {"drift_live_row": True}, "disagrees with LIVE_SUMMARY.rows"),
            ("legacy_live_rss_bool", {"legacy_live_rss_bool": True}, "must be null"),
            ("zero_physical_write", {"zero_physical_write": True}, "block_dev_host_write_bytes"),
            ("zero_match_heap", {"zero_match_heap": True}, "running 1 test"),
            ("wrong_arch", {"uname_arch": "x86_64"}, "requires aarch64"),
            ("missing_sys_block", {"create_sys_block": False}, "physical block device counter unreadable"),
        ]
        for label, kwargs, expected_err in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                work, env = self._stage_unifi_stubs(root, **kwargs)
                out = root / f"out_{label}"
                res = subprocess.run(
                    ["bash", str(PLAN153_DIR / "run_unifi_arm.sh"), str(work), str(out)],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(res.returncode, 0, f"{label}: unexpectedly succeeded")
                self.assertIn(expected_err, res.stderr)
                self.assertFalse((out / "machine.txt").exists())

    def test_unifi_runner_lock_contention_and_bad_repeats_fail_before_claiming_out_dir(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work, env = self._stage_unifi_stubs(root)

            # 1. Hold `.plan153.lock` so a second run fails immediately without creating out_dir.
            lock_path = work / ".plan153.lock"
            with lock_path.open("w") as lf:
                fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                out_locked = root / "out_locked"
                res = subprocess.run(
                    ["bash", str(PLAN153_DIR / "run_unifi_arm.sh"), str(work), str(out_locked)],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("another run holds", res.stderr)
                self.assertFalse(out_locked.exists())

            # 2. Invalid PLAN153_REPEATS rejected before claiming out_dir.
            for bad_rep in ("0", "abc", "-2"):
                bad_env = dict(env, PLAN153_REPEATS=bad_rep)
                out_bad = root / f"out_rep_{bad_rep}"
                res = subprocess.run(
                    ["bash", str(PLAN153_DIR / "run_unifi_arm.sh"), str(work), str(out_bad)],
                    env=bad_env,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("PLAN153_REPEATS must be a positive integer", res.stderr)
                self.assertFalse(out_bad.exists())

            # 3. Slash in block_dev rejected before claiming out_dir.
            out_dev = root / "out_bad_dev"
            res = subprocess.run(
                ["bash", str(PLAN153_DIR / "run_unifi_arm.sh"), str(work), str(out_dev), "/dev/nvme0n1"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("invalid block device name", res.stderr)
            self.assertFalse(out_dev.exists())

    def test_hosted_runner_strict_current_gate_arch_lock_and_negative_matrix(self):
        script = (PLAN153_DIR / "run_campaign.sh").read_text()
        self.assertIn("export PLAN153_SKIP_COMPANIONS=0", script)
        self.assertIn("--schema current", script)
        self.assertIn('verify_campaign.py" stage "$stage"', script)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1. Unsupported architecture fails fast before creating out_dir.
            bad_tools = root / "bad_tools"
            bad_tools.mkdir()
            _write_executable(bad_tools / "uname", "#!/usr/bin/env bash\necho riscv64\n")
            env_bad_arch = os.environ.copy()
            env_bad_arch["PATH"] = f"{bad_tools}:{env_bad_arch.get('PATH', '')}"
            out_arch = root / "out_riscv"
            r_arch = subprocess.run(
                ["bash", str(PLAN153_DIR / "run_campaign.sh"), str(out_arch), str(root / "work_arch")],
                env=env_bad_arch,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r_arch.returncode, 0)
            self.assertIn("unsupported runner architecture", r_arch.stderr)
            self.assertFalse(out_arch.exists())

            # 2. Held `.plan153.lock` fails fast before creating out_dir.
            work_lock = root / "work_lock"
            work_lock.mkdir()
            with (work_lock / ".plan153.lock").open("w") as lf:
                fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                out_lock = root / "out_lock"
                r_lock = subprocess.run(
                    ["bash", str(PLAN153_DIR / "run_campaign.sh"), str(out_lock), str(work_lock)],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(r_lock.returncode, 0)
                self.assertIn("another run holds", r_lock.stderr)
                self.assertFalse(out_lock.exists())

            # 3. Invalid PLAN153_REPEATS fails fast before creating out_dir.
            out_rep = root / "out_bad_rep"
            r_rep = subprocess.run(
                ["bash", str(PLAN153_DIR / "run_campaign.sh"), str(out_rep), str(root / "work_rep")],
                env=dict(os.environ, PLAN153_REPEATS="0"),
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r_rep.returncode, 0)
            self.assertIn("PLAN153_REPEATS must be a positive integer", r_rep.stderr)
            self.assertFalse(out_rep.exists())

            # 4. Extract run_campaign.sh's own run_exact_test and verify_json_output helpers and
            #    verify they enforce `--schema current --arch "$arch"` strictly.
            funcs = root / "funcs.sh"
            extracted = []
            in_fn = False
            for line in script.splitlines():
                if line.startswith(("run_exact_test()", "verify_json_output()")):
                    in_fn = True
                if in_fn:
                    extracted.append(line)
                    if line == "}":
                        in_fn = False
            funcs.write_text("\n".join(extracted) + "\n")

            x86_cur = _build_current_fixture(root / "x86_cur", runner="hosted-x86")
            arm_cur = _build_current_fixture(root / "arm_cur", runner="hosted-arm64")

            # Valid current x86_64 live_window passes.
            stub_ok = root / "stub_live_ok"
            _write_executable(stub_ok, f'#!/usr/bin/env bash\ncat "{x86_cur}/live_window.log"\n')
            r_ok = subprocess.run(
                [
                    "bash", "-euo", "pipefail", "-c",
                    f'scripts="{PLAN153_DIR}"; arch=x86_64; PLAN153_REPEATS=5; source "{funcs}"; '
                    f'run_exact_test "{stub_ok}" live_window "{root}/lw_ok.log" live_window',
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)

            # Legacy 2026-12-05 live_window MUST BE REJECTED by run_campaign.sh's `--schema current`!
            stub_legacy = root / "stub_live_legacy"
            _write_executable(stub_legacy, f'#!/usr/bin/env bash\ncat "{ARCHIVED_X86}/live_window.log"\n')
            r_leg = subprocess.run(
                [
                    "bash", "-euo", "pipefail", "-c",
                    f'scripts="{PLAN153_DIR}"; arch=x86_64; PLAN153_REPEATS=5; source "{funcs}"; '
                    f'run_exact_test "{stub_legacy}" live_window "{root}/lw_leg.log" live_window',
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r_leg.returncode, 0)
            self.assertIn("window_cpu_clock", r_leg.stderr)

            # Wrong architecture (aarch64 artifact validated under arch=x86_64) MUST BE REJECTED!
            r_wrong_arch = subprocess.run(
                [
                    "bash", "-euo", "pipefail", "-c",
                    f'scripts="{PLAN153_DIR}"; arch=x86_64; source "{funcs}"; '
                    f'verify_json_output ip_deltas "{arm_cur}/ip_deltas.json" --rounds 15',
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r_wrong_arch.returncode, 0)
            self.assertIn("does not match expected architecture 'x86_64'", r_wrong_arch.stderr)

            # Valid current aarch64 arm_cold_probe passes under arch=aarch64.
            r_arm_cp = subprocess.run(
                [
                    "bash", "-euo", "pipefail", "-c",
                    f'scripts="{PLAN153_DIR}"; arch=aarch64; source "{funcs}"; '
                    f'verify_json_output arm_cold_probe "{arm_cur}/arm_cold_probe.json" --inpage-rounds 15 --cold-rounds 8',
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_arm_cp.returncode, 0, r_arm_cp.stderr)


if __name__ == "__main__":
    unittest.main()
