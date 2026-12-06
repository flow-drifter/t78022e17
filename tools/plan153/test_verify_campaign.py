#!/usr/bin/env python3
"""Unit and runner-integration tests for Plan 153 semantic campaign validation.

Tests:
- Strict `--schema current` publication gate vs explicit `--schema legacy-archive` compatibility
  (proving historical `2026-12-05-*` runs pass only under `legacy-archive` and are rejected by
  the default `current` publication gate).
- Valid `--schema current` fixtures for `hosted-x86`, `hosted-arm64`, and `unifi-arm64`, verified
  through both `verify_campaign.py` and `summarise.py` (including `-` for non-definitive sampled
  RSS verdicts, stale RSS verdict suppression in direct current rendering, and exact live-heap
  verdicts).
- End-to-end tests of BOTH publication entry points (`run_campaign.sh` for `hosted-x86` and
  `hosted-arm64`, and `run_unifi_arm.sh` for `unifi-arm64`) covering acceptance and refusal:
  - Omitted/`null` `planned_batches` on tight-delta repeats, empty `{}` revert-plan entries,
    reserve verdicts inconsistent with the largest joining batch vs reserve, and strict JSON
    type checks (`false` vs numeric `0`, `true` vs `1`) across streamed and summary rows.
  - Production binary `edge_prod_sha256` parity between `machine.txt` and all four live-edge logs.
  - UniFi workload filesystem -> selected physical block device lineage (whole disk, partition,
    stacked dm/LVM device acceptance vs `tmpfs`, unrelated `/dev/sda1`, prefix-trap
    `/dev/nvme0n10`, and unrelated/mixed dm slaves refusal) plus 512-byte and logical-block-size
    sector granularity checks.
  - Malformed/truncated/duplicate-key JSON, zero-match/wrong-test/ignored `libtest`, `flock` lock
    contention, and invalid `PLAN153_REPEATS`.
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


def _rewrite_stream_and_summary_log(
    path: Path, stream_tag: str, summary_tag: str, list_key: str, mutate
) -> None:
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

    plan_start = case["plan_start_bytes"]
    has_join = case["has_multi_step_joining_batch"]
    p_deltas = []
    p_peaks = []
    layers = []
    trans = []
    target_mems = []
    max_all_h = -10**18
    max_all_r_b = -10**18
    max_all_r_m = -10**18
    max_join_h = None
    max_join_r_b = None
    max_join_r_m = None
    for b in case["per_batch_observations"]:
        p_start = b["planned_start"]
        p_peak = max(p_start, b["planned_peak"])
        p_delta = p_peak - p_start
        b["planned_peak"] = p_peak
        b["planned_batch_delta"] = p_delta
        b["planned_peak_above_activation_start"] = max(0, p_peak - plan_start)
        b["obs_total_accounted_minus_planned_end"] = b["obs_total_accounted_bytes"] - b["planned_end"]
        b_start_h = b["boundary_start_heap_bytes"]
        b_min_h = b["batch_min_heap_bytes"]
        b_peak_h = max(b_min_h, b["batch_peak_heap_bytes"])
        b["batch_peak_heap_bytes"] = b_peak_h
        h_d_b = max(0, b_peak_h - b_start_h)
        h_d_m = min(b["batch_heap_delta_from_min_bytes"], b_peak_h - b_min_h)
        b["batch_heap_delta_from_boundary_bytes"] = h_d_b
        b["batch_heap_delta_from_min_bytes"] = h_d_m
        b["batch_heap_excess_vs_planned_delta_from_boundary_bytes"] = h_d_b - p_delta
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
        b["batch_rss_from_boundary_observed_relation_to_reserve"] = vc._expected_rss_relation(
            r_exc_b, reserve
        )
        b["batch_rss_from_min_observed_relation_to_reserve"] = vc._expected_rss_relation(
            r_exc_m, reserve
        )
        b["reserve_covers_batch_rss_excess_from_boundary"] = None
        b["reserve_covers_batch_rss_excess_from_min"] = None
        b.pop("reserve_covers_batch_rss_excess", None)
        b.pop("batch_rss_delta_from_min_bytes", None)
        b.pop("batch_rss_excess_vs_planned_delta_from_min_bytes", None)

        p_deltas.append(p_delta)
        p_peaks.append(p_peak)
        layers.append(b["obs_layer_bytes"])
        trans.append(b["obs_transition_heads"])
        target_mems.append(b["obs_target_bundle_bytes"])
        max_all_h = max(max_all_h, h_exc_m)
        max_all_r_b = max(max_all_r_b, r_exc_b)
        max_all_r_m = max(max_all_r_m, r_exc_m)
        if b["is_joining_batch"]:
            max_join_h = h_exc_m if max_join_h is None else max(max_join_h, h_exc_m)
            max_join_r_b = r_exc_b if max_join_r_b is None else max(max_join_r_b, r_exc_b)
            max_join_r_m = r_exc_m if max_join_r_m is None else max(max_join_r_m, r_exc_m)

    max_p_peak = max(p_peaks)
    plan_pas = max(0, max_p_peak - plan_start)
    case["max_planned_batch_delta_bytes"] = max(p_deltas)
    case["max_planned_batch_peak_bytes"] = max_p_peak
    case["plan_peak_above_activation_start_bytes"] = plan_pas
    case["max_layer_bytes_observed"] = max(layers)
    case["max_transition_heads_observed"] = max(trans)
    case["max_published_target_accounted_bytes"] = max(target_mems)

    start_h = case["start_live_heap_bytes"]
    peak_h = case["peak_live_heap_bytes"]
    delta_h = max(0, peak_h - start_h)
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

    case["max_all_batch_heap_excess_from_min_bytes"] = max_all_h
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


def _align_up(val: int, gran: int) -> int:
    return ((val + gran - 1) // gran) * gran


def _build_current_fixture(
    dst: Path,
    *,
    runner: str,
    block_dev: str = "nvme0n1",
    logical_block_size: int = 512,
    mount_source: str | None = None,
    mount_resolved: str | None = None,
    mount_fstype: str = "ext4",
    block_lineage: str | None = None,
    edge_sha256: str | None = None,
) -> Path:
    """Build a realistic `--schema current` staged campaign directory for `runner`."""
    src = ARCHIVED_X86 if runner == "hosted-x86" else ARCHIVED_ARM64
    _copy_run(src, dst)

    m_path = dst / "machine.txt"
    m_lines = m_path.read_text().splitlines()
    if edge_sha256 is not None:
        m_lines = [
            f"edge_prod_sha256={edge_sha256}" if l.startswith("edge_prod_sha256=") else l
            for l in m_lines
        ]
    else:
        edge_sha256 = next(
            l.split("=", 1)[1].strip() for l in m_lines if l.startswith("edge_prod_sha256=")
        )

    if runner == "hosted-x86":
        cold = dst / "arm_cold_probe.json"
        if cold.exists():
            cold.unlink()
    else:
        shutil.copy2(ARCHIVED_UNIFI / "arm_cold_probe.json", dst / "arm_cold_probe.json")

    if runner == "unifi-arm64":
        ms = mount_source or f"/dev/{block_dev}p1"
        mr = mount_resolved or ms
        lin = block_lineage or (
            f"whole_disk:{block_dev}->{block_dev}"
            if mr == f"/dev/{block_dev}"
            else f"partition:{mr[len('/dev/'):]}->{block_dev}"
        )
        m_lines.extend(
            [
                f"storage_block_dev=/dev/{block_dev}",
                f"storage_mount_source={ms}",
                f"storage_mount_resolved={mr}",
                f"storage_mount_fstype={mount_fstype}",
                f"storage_logical_block_size={logical_block_size}",
                f"storage_block_lineage={lin}",
            ]
        )
        cs_path = dst / "compaction_ssd_x86.json"
        cs = json.loads(cs_path.read_text())
        sw = cs["ssd_writes"]
        sw["block_dev"] = block_dev
        sw["idle_before"]["block_dev_host_write_bytes"] = 0
        sw["idle_after"]["block_dev_host_write_bytes"] = _align_up(4096, logical_block_size)
        for r in sw["compacted_churn_runs"]:
            ww = r["write_window"]
            ww["block_dev_host_write_bytes"] = _align_up(
                max(4096, ww["proc_io_raw_write_bytes"] + 4096), logical_block_size
            )
        for r in sw["identical_replacement_scale1"]["runs"]:
            r["block_dev_host_write_bytes"] = _align_up(
                max(4096, r["proc_io_raw_write_bytes"] + 4096), logical_block_size
            )
        cs_path.write_text(json.dumps(cs, indent=2) + "\n")

    m_path.write_text("\n".join(m_lines) + "\n")

    def _upgrade_rich_act(obj):
        obj["machine"]["edge_prod_sha256"] = edge_sha256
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
            c["publications_observed"] = len(c["executed_ran"])

    _rewrite_summary_log(dst / "revert_verify.log", "REVERT_VERIFY_SUMMARY", _upgrade_revert)

    def _upgrade_live(obj):
        obj["machine"]["edge_prod_sha256"] = edge_sha256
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

    _rewrite_stream_and_summary_log(
        dst / "live_window.log", "LIVE_ROW", "LIVE_SUMMARY", "rows", _upgrade_live
    )

    def _upgrade_overrides(obj):
        obj["machine"]["edge_prod_sha256"] = edge_sha256
        for c in obj["cases"]:
            c["old_companion_heads_checked"] = 3

    _rewrite_stream_and_summary_log(
        dst / "overrides_revert.log",
        "OVERRIDES_REVERT_CASE",
        "OVERRIDES_REVERT_SUMMARY",
        "cases",
        _upgrade_overrides,
    )

    def _upgrade_counts(obj):
        obj["machine"]["edge_prod_sha256"] = edge_sha256

    _rewrite_summary_log(
        dst / "activations_counts.log", "ACTIVATIONS_COUNTS_SUMMARY", _upgrade_counts
    )
    return dst


def _make_mock_sys_block(
    root: Path,
    block_dev: str,
    *,
    logical_block_size: int = 512,
    partitions: tuple[str, ...] = (),
    stacked_devices: dict[str, tuple[str, ...]] | None = None,
    other_disks: dict[str, tuple[str, ...]] | None = None,
) -> Path:
    sys_block = root / "sys_block"
    dev_dir = sys_block / block_dev
    (dev_dir / "device").mkdir(parents=True)
    (dev_dir / "queue").mkdir(parents=True)
    (dev_dir / "stat").write_text("0 0 0 0 0 0 1024 0 0 0 0\n")
    (dev_dir / "device/model").write_text("TEST-NVME-1TB\n")
    (dev_dir / "size").write_text("1953525168\n")
    (dev_dir / "queue/logical_block_size").write_text(f"{logical_block_size}\n")
    for part in partitions:
        (dev_dir / part).mkdir(parents=True, exist_ok=True)
        (dev_dir / part / "partition").write_text("1\n")
    for dm, slaves in (stacked_devices or {}).items():
        slaves_dir = sys_block / dm / "slaves"
        slaves_dir.mkdir(parents=True, exist_ok=True)
        for s in slaves:
            (slaves_dir / s).mkdir(exist_ok=True)
    for disk, dparts in (other_disks or {}).items():
        od = sys_block / disk
        (od / "queue").mkdir(parents=True, exist_ok=True)
        (od / "stat").write_text("0 0 0 0 0 0 1024 0 0 0 0\n")
        (od / "queue/logical_block_size").write_text("512\n")
        for p in dparts:
            (od / p).mkdir(parents=True, exist_ok=True)
            (od / p / "partition").write_text("1\n")
    return sys_block


class VerifyCampaignSchemaAndArchiveTests(unittest.TestCase):
    def test_archived_2026_12_05_runs_pass_only_under_explicit_legacy_archive_schema(self):
        vc.validate_stage(ARCHIVED_X86, runner="hosted-x86", expected_repeats=5, schema="legacy-archive")
        vc.validate_stage(ARCHIVED_ARM64, runner="hosted-arm64", expected_repeats=5, schema="legacy-archive")

        with self.assertRaises(vc.ValidationError):
            vc.validate_stage(ARCHIVED_X86, runner="hosted-x86", expected_repeats=5, schema="current")
        with self.assertRaises(vc.ValidationError):
            vc.validate_stage(ARCHIVED_ARM64, runner="hosted-arm64", expected_repeats=5, schema="current")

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
                stage / "live_window.log",
                "LIVE_ROW",
                "LIVE_SUMMARY",
                "rows",
                lambda data: next(
                    row for row in data["rows"] if row["variant"] == "delta_layered_tight"
                ).update(reserve_covers_activation_rss_excess=False),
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

    def test_live_window_negative_matrix_including_planned_batches_and_strict_json_types(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base = _build_current_fixture(root / "base", runner="hosted-x86")
            src_live = base / "live_window.log"

            # 1. Omitted `planned_batches` on all tight-delta repeats MUST be rejected!
            p_omit_pb = root / "omit_pb.log"
            shutil.copy2(src_live, p_omit_pb)

            def _omit_tight_pb(s):
                for r in s["rows"]:
                    if r["variant"] == "delta_layered_tight":
                        r.pop("planned_batches", None)

            _rewrite_stream_and_summary_log(p_omit_pb, "LIVE_ROW", "LIVE_SUMMARY", "rows", _omit_tight_pb)
            with self.assertRaisesRegex(vc.ValidationError, "planned_batches"):
                vc.validate_live_window(p_omit_pb, expected_repeats=5, schema="current", expected_arch="x86_64")

            # 1b. Empty dict entry in `planned_batches` rejected.
            p_empty_pb = root / "empty_pb.log"
            shutil.copy2(src_live, p_empty_pb)

            def _empty_pb(s):
                row = next(r for r in s["rows"] if r["variant"] == "delta_layered_tight")
                row["planned_batches"][0] = {}

            _rewrite_stream_and_summary_log(p_empty_pb, "LIVE_ROW", "LIVE_SUMMARY", "rows", _empty_pb)
            with self.assertRaisesRegex(vc.ValidationError, "non-empty object"):
                vc.validate_live_window(p_empty_pb, expected_repeats=5, schema="current", expected_arch="x86_64")

            # 2. Missing / null window_p99_us rejected.
            p = root / "null_p99.log"
            shutil.copy2(src_live, p)
            _rewrite_stream_and_summary_log(
                p, "LIVE_ROW", "LIVE_SUMMARY", "rows",
                lambda s: s["rows"][0].__setitem__("window_p99_us", None),
            )
            with self.assertRaisesRegex(vc.ValidationError, "window_p99_us"):
                vc.validate_live_window(p, expected_repeats=5, schema="current", expected_arch="x86_64")

            # 3. Streamed `false` vs numeric `0` (and `true` vs `1`) rejected by strict JSON equality!
            self.assertFalse(vc._strict_json_equal(False, 0))
            self.assertFalse(vc._strict_json_equal(True, 1))
            self.assertFalse(vc._strict_json_equal(0, 0.0))
            p_bool_int = root / "bool_vs_int.log"
            lines = src_live.read_text().splitlines()
            first_row = next(i for i, l in enumerate(lines) if "LIVE_ROW " in l)
            pre, js = lines[first_row].split("LIVE_ROW ", 1)
            row = json.loads(js)
            # Mutate nested field inside status_after (same Python `==` value: False vs 0!)
            row["status_after"]["flag_zero_vs_false"] = False
            lines[first_row] = f"{pre}LIVE_ROW {json.dumps(row)}"
            s_idx = next(i for i, l in enumerate(lines) if "LIVE_SUMMARY " in l)
            s_pre, s_js = lines[s_idx].split("LIVE_SUMMARY ", 1)
            s_obj = json.loads(s_js)
            s_obj["rows"][0]["status_after"]["flag_zero_vs_false"] = 0
            lines[s_idx] = f"{s_pre}LIVE_SUMMARY {json.dumps(s_obj)}"
            p_bool_int.write_text("\n".join(lines) + "\n")
            with self.assertRaisesRegex(vc.ValidationError, "disagrees with LIVE_SUMMARY.rows"):
                vc.validate_live_window(p_bool_int, expected_repeats=5, schema="current", expected_arch="x86_64")

            # 4. LIVE_ROW vs LIVE_SUMMARY numeric field drift rejected.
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

            # 5. Non-null RSS verdict (both `true` AND `false`) rejected in current schema!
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

            # 6. Companion & paired-control & budget contracts enforced.
            p_pair = root / "bad_pair.log"
            shutil.copy2(src_live, p_pair)

            def _unpair(s):
                for r in s["rows"]:
                    if r["variant"] == "delta_layered_128_companions":
                        r["companion_count"] = r["companion_count"] + 1

            _rewrite_stream_and_summary_log(p_pair, "LIVE_ROW", "LIVE_SUMMARY", "rows", _unpair)
            with self.assertRaisesRegex(vc.ValidationError, "paired variants"):
                vc.validate_live_window(p_pair, expected_repeats=5, schema="current", expected_arch="x86_64")

    def test_heap_verify_recomputed_joining_reserve_verdict_and_negative_matrix(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base = _build_current_fixture(root / "base", runner="hosted-x86")
            src_hv = base / "heap_verify.log"

            # 1. Case-level reserve-failure verdict inconsistent with largest joining batch vs reserve
            #    (both case-level lie AND mutated max_joining_batch_heap_excess_from_min_bytes!).
            p_join_lie = root / "hv_join_lie.log"
            shutil.copy2(src_hv, p_join_lie)

            def _lie_joining_failure(o):
                c = next(x for x in o["cases"] if x["has_multi_step_joining_batch"])
                # Even if attacker changes both case-level max_joining AND verdict to False while
                # per_batch_observations joining batches are all within reserve, recomputation catches it!
                c["max_joining_batch_heap_excess_from_min_bytes"] = c["plan_reserve_bytes"] + 4096
                c["reserve_covers_joining_batch_heap_excess"] = False

            _rewrite_summary_log(p_join_lie, "HEAP_VERIFY_SUMMARY", _lie_joining_failure)
            with self.assertRaisesRegex(
                vc.ValidationError, "max_joining_batch_heap_excess_from_min_bytes"
            ):
                vc.validate_heap_verify(p_join_lie, schema="current", expected_arch="x86_64")

            # 1b. Per-batch joining verdict disagrees with batch excess vs reserve.
            p_batch_lie = root / "hv_batch_lie.log"
            shutil.copy2(src_hv, p_batch_lie)

            def _lie_batch_verdict(o):
                c = next(x for x in o["cases"] if x["has_multi_step_joining_batch"])
                jb = next(b for b in c["per_batch_observations"] if b["is_joining_batch"])
                jb["reserve_covers_batch_heap_excess_from_min"] = not jb[
                    "reserve_covers_batch_heap_excess_from_min"
                ]

            _rewrite_summary_log(p_batch_lie, "HEAP_VERIFY_SUMMARY", _lie_batch_verdict)
            with self.assertRaisesRegex(
                vc.ValidationError, "reserve_covers_batch_heap_excess_from_min"
            ):
                vc.validate_heap_verify(p_batch_lie, schema="current", expected_arch="x86_64")

            # 2. Non-null RSS verdict (BOTH True AND False) rejected at activation, joining, and batch levels!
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

    def test_overrides_revert_and_revert_verify_empty_plan_entries_and_strict_types(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base = _build_current_fixture(root / "base", runner="hosted-x86")

            # 1. Empty `{}` revert-plan entries rejected in BOTH overrides_revert.log AND revert_verify.log!
            p_ov_empty = root / "ov_empty_pb.log"
            shutil.copy2(base / "overrides_revert.log", p_ov_empty)
            _rewrite_stream_and_summary_log(
                p_ov_empty, "OVERRIDES_REVERT_CASE", "OVERRIDES_REVERT_SUMMARY", "cases",
                lambda o: o["cases"][0]["planned_batches"].__setitem__(0, {}),
            )
            with self.assertRaisesRegex(vc.ValidationError, "non-empty object"):
                vc.validate_overrides_revert(p_ov_empty, expected_repeats=5, schema="current", expected_arch="x86_64")

            p_rv_empty = root / "rv_empty_pb.log"
            shutil.copy2(base / "revert_verify.log", p_rv_empty)
            _rewrite_summary_log(
                p_rv_empty, "REVERT_VERIFY_SUMMARY",
                lambda o: o["cases"][0]["planned_batches"].__setitem__(0, {}),
            )
            with self.assertRaisesRegex(vc.ValidationError, "non-empty object"):
                vc.validate_revert_verify(p_rv_empty, schema="current", expected_arch="x86_64")

            # 2. Streamed `false` vs numeric `0` in OVERRIDES_REVERT_CASE vs OVERRIDES_REVERT_SUMMARY rejected!
            p_ov_type = root / "ov_bool_int.log"
            lines = (base / "overrides_revert.log").read_text().splitlines()
            c_idx = next(i for i, l in enumerate(lines) if "OVERRIDES_REVERT_CASE " in l)
            pre, js = lines[c_idx].split("OVERRIDES_REVERT_CASE ", 1)
            c = json.loads(js)
            c["extra_probe"] = False
            lines[c_idx] = f"{pre}OVERRIDES_REVERT_CASE {json.dumps(c)}"
            s_idx = next(i for i, l in enumerate(lines) if "OVERRIDES_REVERT_SUMMARY " in l)
            s_pre, s_js = lines[s_idx].split("OVERRIDES_REVERT_SUMMARY ", 1)
            s_obj = json.loads(s_js)
            s_obj["cases"][0]["extra_probe"] = 0
            lines[s_idx] = f"{s_pre}OVERRIDES_REVERT_SUMMARY {json.dumps(s_obj)}"
            p_ov_type.write_text("\n".join(lines) + "\n")
            with self.assertRaisesRegex(vc.ValidationError, "disagrees with OVERRIDES_REVERT_SUMMARY.cases"):
                vc.validate_overrides_revert(p_ov_type, expected_repeats=5, schema="current", expected_arch="x86_64")

            # 3. Short per-repeat arrays rejected in overrides_revert.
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

    def test_production_binary_sha256_checked_across_all_live_artifacts(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wrong_sha = "f" * 64
            for fname, tag in (
                ("rich_activation_cpu.log", "RICH_ACTIVATION_SUMMARY"),
                ("live_window.log", "LIVE_SUMMARY"),
                ("overrides_revert.log", "OVERRIDES_REVERT_SUMMARY"),
                ("activations_counts.log", "ACTIVATIONS_COUNTS_SUMMARY"),
            ):
                with self.subTest(artifact=fname):
                    stage = _build_current_fixture(root / f"bad_sha_{fname}", runner="hosted-x86")
                    _rewrite_summary_log(
                        stage / fname,
                        tag,
                        lambda o: o["machine"].__setitem__("edge_prod_sha256", wrong_sha),
                    )
                    with self.assertRaisesRegex(vc.ValidationError, "does not match machine.txt"):
                        vc.validate_stage(stage, runner="hosted-x86", expected_repeats=5, schema="current")

    def test_unifi_storage_lineage_and_sector_granularity_acceptance_and_refusal(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sys_block = _make_mock_sys_block(
                root,
                "nvme0n1",
                logical_block_size=512,
                partitions=("nvme0n1p1", "nvme0n1p2"),
                stacked_devices={
                    "dm-0": ("nvme0n1p2",),
                    "dm-bad": ("sda1",),
                    "dm-mixed": ("nvme0n1p1", "sda1"),
                },
                other_disks={
                    "sda": ("sda1",),
                    "nvme0n10": ("nvme0n10p1",),
                    "nvme1n1": ("nvme1n1p1",),
                },
            )

            # --- Acceptance via resolve_storage_lineage (whole disk, partition, stacked dm-0) ---
            info_part = vc.resolve_storage_lineage(
                "/dev/nvme0n1p1", "ext4", "nvme0n1", sys_block_dir=str(sys_block)
            )
            self.assertEqual(info_part["lineage"], "partition:nvme0n1p1->nvme0n1")

            info_whole = vc.resolve_storage_lineage(
                "/dev/nvme0n1", "ext4", "nvme0n1", sys_block_dir=str(sys_block)
            )
            self.assertEqual(info_whole["lineage"], "whole_disk:nvme0n1->nvme0n1")

            info_dm = vc.resolve_storage_lineage(
                "/dev/dm-0", "ext4", "nvme0n1", sys_block_dir=str(sys_block)
            )
            self.assertEqual(info_dm["lineage"], "stacked_device:dm-0->nvme0n1p2->nvme0n1")

            # --- Refusal via resolve_storage_lineage (tmpfs, unrelated disk, prefix trap, bad dm) ---
            for bad_src, bad_fs in (
                ("tmpfs", "tmpfs"),
                ("/dev/nvme0n1p1", "tmpfs"),
                ("overlay", "overlay"),
                ("/dev/sda1", "ext4"),
                ("/dev/nvme1n1p1", "ext4"),
                ("/dev/nvme0n10", "ext4"),
                ("/dev/dm-bad", "ext4"),
                ("/dev/dm-mixed", "ext4"),
            ):
                with self.subTest(src=bad_src, fs=bad_fs):
                    with self.assertRaises(vc.ValidationError):
                        vc.resolve_storage_lineage(
                            bad_src, bad_fs, "nvme0n1", sys_block_dir=str(sys_block)
                        )

            # --- Offline stage acceptance: whole_disk (4Kn), partition (512B), stacked_device ---
            u_whole_4k = _build_current_fixture(
                root / "u_whole_4k",
                runner="unifi-arm64",
                block_dev="nvme0n1",
                logical_block_size=4096,
                mount_source="/dev/nvme0n1",
                mount_resolved="/dev/nvme0n1",
                block_lineage="whole_disk:nvme0n1->nvme0n1",
            )
            vc.validate_stage(
                u_whole_4k,
                runner="unifi-arm64",
                expected_repeats=5,
                schema="current",
                expected_block_dev="nvme0n1",
            )

            u_dm = _build_current_fixture(
                root / "u_dm",
                runner="unifi-arm64",
                block_dev="nvme0n1",
                logical_block_size=512,
                mount_source="/dev/mapper/vg0-data",
                mount_resolved="/dev/dm-0",
                block_lineage="stacked_device:dm-0->nvme0n1p2->nvme0n1",
            )
            vc.validate_stage(
                u_dm,
                runner="unifi-arm64",
                expected_repeats=5,
                schema="current",
                expected_block_dev="nvme0n1",
            )

            # --- Offline stage refusal: tmpfs, unrelated device, prefix trap, bad sector granularity ---
            u_tmpfs = _build_current_fixture(
                root / "u_tmpfs",
                runner="unifi-arm64",
                block_dev="nvme0n1",
                mount_source="tmpfs",
                mount_resolved="tmpfs",
                mount_fstype="tmpfs",
                block_lineage="whole_disk:nvme0n1->nvme0n1",
            )
            with self.assertRaisesRegex(vc.ValidationError, "non-block / virtual filesystem"):
                vc.validate_stage(u_tmpfs, runner="unifi-arm64", expected_repeats=5, schema="current")

            u_unrel = _build_current_fixture(
                root / "u_unrel",
                runner="unifi-arm64",
                block_dev="nvme0n1",
                mount_source="/dev/sda1",
                mount_resolved="/dev/sda1",
                block_lineage="partition:sda1->nvme0n1",
            )
            with self.assertRaisesRegex(vc.ValidationError, "partition lineage"):
                vc.validate_stage(u_unrel, runner="unifi-arm64", expected_repeats=5, schema="current")

            u_prefix = _build_current_fixture(
                root / "u_prefix",
                runner="unifi-arm64",
                block_dev="nvme0n1",
                mount_source="/dev/nvme0n10",
                mount_resolved="/dev/nvme0n10",
                block_lineage="partition:nvme0n10->nvme0n1",
            )
            with self.assertRaisesRegex(vc.ValidationError, "partition lineage"):
                vc.validate_stage(u_prefix, runner="unifi-arm64", expected_repeats=5, schema="current")

            # Whole-disk stacked device (`dm-0->nvme0n1`) and multi-layer stacked (`dm-1->dm-0->nvme0n1`) accepted!
            u_dm_whole = _build_current_fixture(
                root / "u_dm_whole",
                runner="unifi-arm64",
                block_dev="nvme0n1",
                mount_source="/dev/mapper/luks-nvme",
                mount_resolved="/dev/dm-0",
                block_lineage="stacked_device:dm-0->nvme0n1",
            )
            vc.validate_stage(u_dm_whole, runner="unifi-arm64", expected_repeats=5, schema="current")

            u_dm_multi = _build_current_fixture(
                root / "u_dm_multi",
                runner="unifi-arm64",
                block_dev="nvme0n1",
                mount_source="/dev/mapper/vg0-data",
                mount_resolved="/dev/dm-1",
                block_lineage="stacked_device:dm-1->dm-0->nvme0n1",
            )
            vc.validate_stage(u_dm_multi, runner="unifi-arm64", expected_repeats=5, schema="current")

            # Forged stacked chains routing through an unrelated disk/prefix-trap or cycle rejected!
            for bad_label, bad_chain, err_re in (
                ("forged_sda1", "stacked_device:dm-0->sda1->nvme0n1", "neither a stacked device nor a partition"),
                ("forged_prefix", "stacked_device:dm-0->nvme0n10->nvme0n1", "neither a stacked device nor a partition"),
                ("forged_cycle", "stacked_device:dm-0->dm-0->nvme0n1", "contains a cycle"),
            ):
                u_bad_stack = _build_current_fixture(
                    root / f"u_{bad_label}",
                    runner="unifi-arm64",
                    block_dev="nvme0n1",
                    mount_source="/dev/mapper/vg0-bad",
                    mount_resolved="/dev/dm-0",
                    block_lineage=bad_chain,
                )
                with self.assertRaisesRegex(vc.ValidationError, err_re):
                    vc.validate_stage(u_bad_stack, runner="unifi-arm64", expected_repeats=5, schema="current")

            # Non-512-byte sector granularity rejected!
            u_bad_sec = _build_current_fixture(root / "u_bad_sec", runner="unifi-arm64", block_dev="nvme0n1")
            cs_p = u_bad_sec / "compaction_ssd_x86.json"
            cs = json.loads(cs_p.read_text())
            cs["ssd_writes"]["compacted_churn_runs"][0]["write_window"]["block_dev_host_write_bytes"] = 4097
            cs_p.write_text(json.dumps(cs))
            with self.assertRaisesRegex(vc.ValidationError, "multiple of 512-byte sectors"):
                vc.validate_stage(u_bad_sec, runner="unifi-arm64", expected_repeats=5, schema="current")

            # 512-byte count on a 4096-byte logical block device rejected!
            u_bad_4k = _build_current_fixture(
                root / "u_bad_4k",
                runner="unifi-arm64",
                block_dev="nvme0n1",
                logical_block_size=4096,
                mount_source="/dev/nvme0n1",
                mount_resolved="/dev/nvme0n1",
                block_lineage="whole_disk:nvme0n1->nvme0n1",
            )
            cs4_p = u_bad_4k / "compaction_ssd_x86.json"
            cs4 = json.loads(cs4_p.read_text())
            cs4["ssd_writes"]["idle_after"]["block_dev_host_write_bytes"] = 512
            cs4_p.write_text(json.dumps(cs4))
            with self.assertRaisesRegex(vc.ValidationError, "logical_block_size=4096"):
                vc.validate_stage(u_bad_4k, runner="unifi-arm64", expected_repeats=5, schema="current")

    def test_architecture_and_libtest_checks(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            x86 = _build_current_fixture(root / "x86_stray", runner="hosted-x86")
            shutil.copy2(ARCHIVED_UNIFI / "arm_cold_probe.json", x86 / "arm_cold_probe.json")
            with self.assertRaisesRegex(vc.ValidationError, "must not include arm_cold_probe.json"):
                vc.validate_stage(x86, runner="hosted-x86", expected_repeats=5, schema="current")

            arm = _build_current_fixture(root / "arm_bad", runner="hosted-arm64")
            cp_p = arm / "arm_cold_probe.json"
            cp_bad = json.loads(cp_p.read_text())
            cp_bad["machine_after"]["uname"] = "Linux 6.8.0 x86_64 GNU/Linux"
            cp_p.write_text(json.dumps(cp_bad))
            with self.assertRaisesRegex(vc.ValidationError, "does not match expected architecture 'aarch64'"):
                vc.validate_stage(arm, runner="hosted-arm64", expected_repeats=5, schema="current")

            zero = root / "zero.log"
            zero.write_text(
                "\nrunning 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; "
                "0 measured; 5 filtered out; finished in 0.00s\n"
            )
            with self.assertRaisesRegex(vc.ValidationError, "running 1 test"):
                vc.validate_heap_verify(zero, schema="current")

            self.assertEqual(
                vc.main(["stage", str(ARCHIVED_X86), "--runner", "hosted-x86", "--schema", "legacy-archive"]),
                0,
            )
            self.assertEqual(
                vc.main(["stage", str(ARCHIVED_X86), "--runner", "hosted-x86", "--schema", "current"]),
                1,
            )


class RunnerEndToEndTests(unittest.TestCase):
    def _stage_unifi_stubs(
        self,
        root: Path,
        *,
        block_dev: str = "nvme0n1",
        mount_source: str | None = None,
        mount_fstype: str = "ext4",
        logical_block_size: int = 512,
        stacked_devices: dict[str, tuple[str, ...]] | None = None,
        other_disks: dict[str, tuple[str, ...]] | None = None,
        uname_arch: str = "aarch64",
        create_sys_block: bool = True,
        mutate_fixtures=None,
        drop_companions_if_skipped: bool = True,
        force_drop_companions: bool = False,
        zero_match_heap: bool = False,
    ) -> tuple[Path, dict[str, str]]:
        tools_bin = root / "tools_bin"
        work = root / "work"
        (work / "bin").mkdir(parents=True)
        (work / "feeds").mkdir(parents=True)
        tools_bin.mkdir(parents=True)
        (work / "public_suffix_list.dat").write_text("")
        (work / "hagezi_nov_history.json").write_text("{}")

        ms = mount_source if mount_source is not None else f"/dev/{block_dev}p1"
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
        _write_executable(
            tools_bin / "findmnt",
            f"""#!/usr/bin/env bash
if [[ "$*" == *"SOURCE"* ]]; then
  echo '{ms}'
elif [[ "$*" == *"FSTYPE"* ]]; then
  echo '{mount_fstype}'
else
  exit 1
fi
""",
        )

        _write_executable(work / "bin/picket-edge-prod", "#!/usr/bin/env bash\nexit 0\n")
        edge_sha = _sha256(work / "bin/picket-edge-prod")

        fixtures = _build_current_fixture(
            root / "fixtures",
            runner="unifi-arm64",
            block_dev=block_dev,
            logical_block_size=logical_block_size,
            mount_source=ms if ms.startswith("/dev/") else f"/dev/{block_dev}p1",
            mount_fstype="ext4",
            edge_sha256=edge_sha,
        )
        if mutate_fixtures is not None:
            mutate_fixtures(fixtures)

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

        sys_block = (
            _make_mock_sys_block(
                root,
                block_dev,
                logical_block_size=logical_block_size,
                partitions=(f"{block_dev}p1", f"{block_dev}p2"),
                stacked_devices=stacked_devices,
                other_disks=other_disks,
            )
            if create_sys_block
            else (root / "missing_sys")
        )
        env = os.environ.copy()
        env.update(
            {
                "PATH": f"{tools_bin}:{env.get('PATH', '')}",
                "PLAN153_SYS_BLOCK_DIR": str(sys_block),
                "PLAN153_EDGE_SHA256_VERIFIED": edge_sha,
                "PLAN153_BUNDLE_MEASURE_SHA256": _sha256(work / "bin/plan153_bundle_measure"),
                "PLAN153_EDGE_LIVE_SHA256": _sha256(work / "bin/plan153_edge_live"),
                "PLAN153_EDGE_HEAP_SHA256": _sha256(work / "bin/plan153_edge_heap"),
                "PLAN153_REPEATS": "5",
            }
        )
        return work, env

    def _stage_hosted_runner_repo(
        self,
        root: Path,
        *,
        runner: str = "hosted-x86",
        uname_arch: str | None = None,
        mutate_fixtures=None,
    ) -> tuple[Path, Path, dict[str, str]]:
        """Create a tiny disposable git repo + PATH stubs to run `run_campaign.sh` end-to-end."""
        arch = uname_arch or ("x86_64" if runner == "hosted-x86" else "aarch64")
        repo = root / "repo"
        (repo / "tools/plan153").mkdir(parents=True)
        (repo / "crates/picket-bundle/examples").mkdir(parents=True)
        (repo / "crates/picket-bundle/examples/.gitkeep").write_text("")
        (repo / "apps/picket-edge/tests").mkdir(parents=True)
        (repo / "apps/picket-edge/tests/.gitkeep").write_text("")
        (repo / "apps/picket-core/data").mkdir(parents=True)
        for name in (
            "run_campaign.sh",
            "verify_campaign.py",
            "hagezi_nov_history.json",
            "bundle_measure.rs",
            "edge_live_measure.rs",
            "edge_heap_measure.rs",
        ):
            shutil.copy2(PLAN153_DIR / name, repo / "tools/plan153" / name)
        _write_executable(
            repo / "tools/plan153/fetch_feeds.sh",
            '#!/usr/bin/env bash\nmkdir -p "$1/ip"\n',
        )
        (repo / "apps/picket-core/data/public_suffix_list.dat").write_text("")

        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.name", "AI"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.email", "AI@github.com"], cwd=repo, check=True)
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

        tools_bin = root / "tools_bin"
        tools_bin.mkdir(parents=True)
        edge_stub = root / "picket-edge-stub"
        _write_executable(edge_stub, "#!/usr/bin/env bash\nexit 0\n")
        edge_sha = _sha256(edge_stub)

        fixtures = _build_current_fixture(
            root / "fixtures",
            runner=runner if runner in ("hosted-x86", "hosted-arm64") else "hosted-x86",
            edge_sha256=edge_sha,
        )
        if mutate_fixtures is not None:
            mutate_fixtures(fixtures)

        _write_executable(
            tools_bin / "nm",
            "#!/usr/bin/env bash\necho '0000000000001000 T picket_edge::main'\n",
        )
        _write_executable(
            tools_bin / "rustc",
            "#!/usr/bin/env bash\necho 'rustc 1.100.0 (stub)'\n",
        )
        _write_executable(
            tools_bin / "uname",
            f"""#!/usr/bin/env bash
if [[ "$*" == "-m" ]]; then
  echo '{arch}'
else
  echo 'Linux 6.8.0 {arch} GNU/Linux'
fi
""",
        )
        _write_executable(
            tools_bin / "cargo",
            f"""#!/usr/bin/env bash
set -euo pipefail
mkdir -p "$CARGO_TARGET_DIR/release/examples" "$CARGO_TARGET_DIR/release/deps"
if [[ "$*" == *"--bin picket-edge"* ]]; then
  mkdir -p "$CARGO_TARGET_DIR/native-target/release"
  echo stale > "$CARGO_TARGET_DIR/release/picket-edge"
  cp "{edge_stub}" "$CARGO_TARGET_DIR/native-target/release/picket-edge"
  chmod 755 "$CARGO_TARGET_DIR/native-target/release/picket-edge"
  printf '{{"reason":"compiler-artifact","package_id":"picket-edge 0.1.0","features":[],"target":{{"name":"picket-edge","kind":["bin"]}},"executable":"%s/native-target/release/picket-edge"}}\\n' "$CARGO_TARGET_DIR"
elif [[ "$*" == *"plan153_bundle_measure"* ]]; then
  mkdir -p "$CARGO_TARGET_DIR/native-target/release/examples"
  cat > "$CARGO_TARGET_DIR/native-target/release/examples/plan153_bundle_measure" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  arm-cold-probe) cat "{fixtures}/arm_cold_probe.json" ;;
  compaction-ssd) cat "{fixtures}/compaction_ssd_x86.json" ;;
  ip-deltas) cat "{fixtures}/ip_deltas.json" ;;
  rich-rules) cat "{fixtures}/rich_and_overrides.json" ;;
  *) exit 2 ;;
esac
EOF
  chmod 755 "$CARGO_TARGET_DIR/native-target/release/examples/plan153_bundle_measure"
  printf '{{"reason":"compiler-artifact","target":{{"name":"plan153_bundle_measure","kind":["example"]}},"executable":"%s/native-target/release/examples/plan153_bundle_measure"}}\\n' "$CARGO_TARGET_DIR"
elif [[ "$*" == *"plan153_edge_live"* ]]; then
  cat > "$CARGO_TARGET_DIR/release/deps/plan153_edge_live" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  rich_activation_cpu) cat "{fixtures}/rich_activation_cpu.log" ;;
  live_window) cat "{fixtures}/live_window.log" ;;
  overrides_batches_and_revert) cat "{fixtures}/overrides_revert.log" ;;
  activations_counts_campaign) cat "{fixtures}/activations_counts.log" ;;
  *) exit 2 ;;
esac
EOF
  cat > "$CARGO_TARGET_DIR/release/deps/plan153_edge_heap" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  verify_layers_batches_and_reserve) cat "{fixtures}/heap_verify.log" ;;
  verify_revert_publications) cat "{fixtures}/revert_verify.log" ;;
  *) exit 2 ;;
esac
EOF
  chmod 755 "$CARGO_TARGET_DIR/release/deps/plan153_edge_live" "$CARGO_TARGET_DIR/release/deps/plan153_edge_heap"
  printf '{{"reason":"compiler-artifact","target":{{"name":"plan153_edge_live","kind":["test"]}},"executable":"%s/release/deps/plan153_edge_live"}}\\n' "$CARGO_TARGET_DIR"
  printf '{{"reason":"compiler-artifact","target":{{"name":"plan153_edge_heap","kind":["test"]}},"executable":"%s/release/deps/plan153_edge_heap"}}\\n' "$CARGO_TARGET_DIR"
else
  echo "unexpected cargo args: $*" >&2
  exit 2
fi
""",
        )

        env = os.environ.copy()
        env["PATH"] = f"{tools_bin}:{env.get('PATH', '')}"
        env["PLAN153_REPEATS"] = "5"
        work = root / "work"
        return repo, work, env

    def test_unifi_runner_accepts_partition_whole_disk_and_stacked_device_end_to_end(self):
        configs = [
            (
                "partition_512",
                {
                    "mount_source": "/dev/nvme0n1p1",
                    "logical_block_size": 512,
                },
                "partition:nvme0n1p1->nvme0n1",
            ),
            (
                "whole_disk_4k",
                {
                    "mount_source": "/dev/nvme0n1",
                    "logical_block_size": 4096,
                },
                "whole_disk:nvme0n1->nvme0n1",
            ),
            (
                "stacked_dm",
                {
                    "mount_source": "/dev/dm-0",
                    "logical_block_size": 512,
                    "stacked_devices": {"dm-0": ("nvme0n1p2",)},
                },
                "stacked_device:dm-0->nvme0n1p2->nvme0n1",
            ),
            (
                "stacked_dm_whole_disk",
                {
                    "mount_source": "/dev/dm-1",
                    "logical_block_size": 4096,
                    "stacked_devices": {"dm-1": ("dm-0",), "dm-0": ("nvme0n1",)},
                },
                "stacked_device:dm-1->dm-0->nvme0n1",
            ),
        ]
        for label, kwargs, expected_lineage in configs:
            with self.subTest(topology=label), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                work, env = self._stage_unifi_stubs(root, **kwargs)
                env["PLAN153_SKIP_COMPANIONS"] = "1"
                out = root / f"out_{label}"
                res = subprocess.run(
                    ["bash", str(PLAN153_DIR / "run_unifi_arm.sh"), str(work), str(out)],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, f"{label}: stdout={res.stdout}\nstderr={res.stderr}")
                m_txt = (out / "machine.txt").read_text()
                self.assertIn(f"storage_block_lineage={expected_lineage}", m_txt)
                vc.validate_stage(
                    out,
                    runner="unifi-arm64",
                    expected_repeats=5,
                    schema="current",
                    expected_block_dev="nvme0n1",
                )

    def test_unifi_runner_refusal_matrix_never_publishes_machine_txt(self):
        def _omit_tight_pb(fx: Path):
            _rewrite_stream_and_summary_log(
                fx / "live_window.log", "LIVE_ROW", "LIVE_SUMMARY", "rows",
                lambda s: [
                    r.pop("planned_batches", None)
                    for r in s["rows"]
                    if r["variant"] == "delta_layered_tight"
                ],
            )

        def _empty_rev_plan(fx: Path):
            _rewrite_stream_and_summary_log(
                fx / "overrides_revert.log", "OVERRIDES_REVERT_CASE", "OVERRIDES_REVERT_SUMMARY", "cases",
                lambda o: o["cases"][0]["planned_batches"].__setitem__(0, {}),
            )

        def _bad_join_verdict(fx: Path):
            def _mut(o):
                c = next(x for x in o["cases"] if x["has_multi_step_joining_batch"])
                c["max_joining_batch_heap_excess_from_min_bytes"] = c["plan_reserve_bytes"] + 1024
                c["reserve_covers_joining_batch_heap_excess"] = False

            _rewrite_summary_log(fx / "heap_verify.log", "HEAP_VERIFY_SUMMARY", _mut)

        def _stream_bool_vs_int(fx: Path):
            p = fx / "live_window.log"
            lines = p.read_text().splitlines()
            first = next(i for i, l in enumerate(lines) if "LIVE_ROW " in l)
            pre, js = lines[first].split("LIVE_ROW ", 1)
            row = json.loads(js)
            row["status_after"]["bool_vs_int"] = False
            lines[first] = f"{pre}LIVE_ROW {json.dumps(row)}"
            s_idx = next(i for i, l in enumerate(lines) if "LIVE_SUMMARY " in l)
            s_pre, s_js = lines[s_idx].split("LIVE_SUMMARY ", 1)
            s_obj = json.loads(s_js)
            s_obj["rows"][0]["status_after"]["bool_vs_int"] = 0
            lines[s_idx] = f"{s_pre}LIVE_SUMMARY {json.dumps(s_obj)}"
            p.write_text("\n".join(lines) + "\n")

        def _bad_edge_sha(fx: Path):
            _rewrite_summary_log(
                fx / "live_window.log",
                "LIVE_SUMMARY",
                lambda o: o["machine"].__setitem__("edge_prod_sha256", "a" * 64),
            )

        def _bad_sector_granularity(fx: Path):
            p = fx / "compaction_ssd_x86.json"
            cs = json.loads(p.read_text())
            cs["ssd_writes"]["compacted_churn_runs"][0]["write_window"]["block_dev_host_write_bytes"] = 4097
            p.write_text(json.dumps(cs))

        def _trunc_ip(fx: Path):
            p = fx / "ip_deltas.json"
            p.write_text(p.read_text()[: len(p.read_text()) // 2])

        cases = [
            ("tmpfs_plus_unrelated_nvme", {"mount_source": "tmpfs", "mount_fstype": "tmpfs"}, "non-block / virtual filesystem"),
            ("unrelated_sda1_disk", {"mount_source": "/dev/sda1", "other_disks": {"sda": ("sda1",)}}, "not /dev/nvme0n1"),
            ("unrelated_dm_slave", {"mount_source": "/dev/dm-bad", "stacked_devices": {"dm-bad": ("sda1",)}, "other_disks": {"sda": ("sda1",)}}, "unrelated block device"),
            ("bad_sector_granularity", {"mutate_fixtures": _bad_sector_granularity}, "multiple of 512-byte sectors"),
            ("omit_tight_planned_batches", {"mutate_fixtures": _omit_tight_pb}, "planned_batches"),
            ("empty_revert_plan_entry", {"mutate_fixtures": _empty_rev_plan}, "non-empty object"),
            ("inconsistent_joining_verdict", {"mutate_fixtures": _bad_join_verdict}, "max_joining_batch_heap_excess_from_min_bytes"),
            ("streamed_false_vs_0", {"mutate_fixtures": _stream_bool_vs_int}, "disagrees with LIVE_SUMMARY.rows"),
            ("wrong_edge_prod_sha256", {"mutate_fixtures": _bad_edge_sha}, "edge_prod_sha256"),
            ("truncated_ip", {"mutate_fixtures": _trunc_ip}, "malformed or truncated JSON"),
            ("missing_companions", {"force_drop_companions": True}, "missing="),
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

    def test_hosted_runner_end_to_end_acceptance_and_refusal_both_arches(self):
        # 1. Acceptance end-to-end for BOTH hosted-x86 AND hosted-arm64 through real `run_campaign.sh`.
        for runner in ("hosted-x86", "hosted-arm64"):
            with self.subTest(runner=runner), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                repo, work, env = self._stage_hosted_runner_repo(root, runner=runner)
                env["PLAN153_SKIP_COMPANIONS"] = "1"
                out = root / f"out_{runner}"
                res = subprocess.run(
                    ["bash", str(repo / "tools/plan153/run_campaign.sh"), str(out), str(work)],
                    cwd=repo,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, f"{runner}: stdout={res.stdout}\nstderr={res.stderr}")
                self.assertTrue((out / "machine.txt").is_file())
                vc.validate_stage(out, runner=runner, expected_repeats=5, schema="current")

        # 2. Refusal matrix end-to-end through real `run_campaign.sh` (never publishes machine.txt!).
        def _omit_tight_pb(fx: Path):
            _rewrite_stream_and_summary_log(
                fx / "live_window.log", "LIVE_ROW", "LIVE_SUMMARY", "rows",
                lambda s: [
                    r.pop("planned_batches", None)
                    for r in s["rows"]
                    if r["variant"] == "delta_layered_tight"
                ],
            )

        def _empty_rev_plan(fx: Path):
            _rewrite_summary_log(
                fx / "revert_verify.log", "REVERT_VERIFY_SUMMARY",
                lambda o: o["cases"][0]["planned_batches"].__setitem__(0, {}),
            )

        def _bad_join_verdict(fx: Path):
            def _mut(o):
                c = next(x for x in o["cases"] if x["has_multi_step_joining_batch"])
                c["max_joining_batch_heap_excess_from_min_bytes"] = c["plan_reserve_bytes"] + 1024
                c["reserve_covers_joining_batch_heap_excess"] = False

            _rewrite_summary_log(fx / "heap_verify.log", "HEAP_VERIFY_SUMMARY", _mut)

        def _stream_bool_vs_int(fx: Path):
            p = fx / "live_window.log"
            lines = p.read_text().splitlines()
            first = next(i for i, l in enumerate(lines) if "LIVE_ROW " in l)
            pre, js = lines[first].split("LIVE_ROW ", 1)
            row = json.loads(js)
            row["status_after"]["bool_vs_int"] = False
            lines[first] = f"{pre}LIVE_ROW {json.dumps(row)}"
            s_idx = next(i for i, l in enumerate(lines) if "LIVE_SUMMARY " in l)
            s_pre, s_js = lines[s_idx].split("LIVE_SUMMARY ", 1)
            s_obj = json.loads(s_js)
            s_obj["rows"][0]["status_after"]["bool_vs_int"] = 0
            lines[s_idx] = f"{s_pre}LIVE_SUMMARY {json.dumps(s_obj)}"
            p.write_text("\n".join(lines) + "\n")

        def _wrong_edge_sha(fx: Path):
            _rewrite_summary_log(
                fx / "activations_counts.log",
                "ACTIVATIONS_COUNTS_SUMMARY",
                lambda o: o["machine"].__setitem__("edge_prod_sha256", "b" * 64),
            )

        for label, mut, expected_err in (
            ("omit_tight_pb", _omit_tight_pb, "planned_batches"),
            ("empty_rev_plan", _empty_rev_plan, "non-empty object"),
            ("bad_join_verdict", _bad_join_verdict, "max_joining_batch_heap_excess_from_min_bytes"),
            ("stream_false_vs_0", _stream_bool_vs_int, "disagrees with LIVE_SUMMARY.rows"),
            ("wrong_edge_sha", _wrong_edge_sha, "edge_prod_sha256"),
        ):
            with self.subTest(hosted_refusal=label), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                repo, work, env = self._stage_hosted_runner_repo(
                    root, runner="hosted-x86", mutate_fixtures=mut
                )
                out = root / f"out_{label}"
                res = subprocess.run(
                    ["bash", str(repo / "tools/plan153/run_campaign.sh"), str(out), str(work)],
                    cwd=repo,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(res.returncode, 0, f"{label}: unexpectedly succeeded")
                self.assertIn(expected_err, res.stderr)
                self.assertFalse((out / "machine.txt").exists())

    def test_lock_contention_bad_repeats_and_unsupported_arch_fail_fast_on_both_runners(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # UniFi lock contention & bad repeats & slash in block_dev
            work_u, env_u = self._stage_unifi_stubs(root / "u")
            with (work_u / ".plan153.lock").open("w") as lf:
                fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                out_locked = root / "u_locked"
                res = subprocess.run(
                    ["bash", str(PLAN153_DIR / "run_unifi_arm.sh"), str(work_u), str(out_locked)],
                    env=env_u,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("another run holds", res.stderr)
                self.assertFalse(out_locked.exists())

            out_bad_dev = root / "u_bad_dev"
            res = subprocess.run(
                ["bash", str(PLAN153_DIR / "run_unifi_arm.sh"), str(work_u), str(out_bad_dev), "/dev/nvme0n1"],
                env=env_u,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("invalid block device name", res.stderr)
            self.assertFalse(out_bad_dev.exists())

            # Hosted lock contention, bad repeats, unsupported arch
            work_h = root / "h_work"
            work_h.mkdir()
            with (work_h / ".plan153.lock").open("w") as lf:
                fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                out_h_locked = root / "h_locked"
                r_lock = subprocess.run(
                    ["bash", str(PLAN153_DIR / "run_campaign.sh"), str(out_h_locked), str(work_h)],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(r_lock.returncode, 0)
                self.assertIn("another run holds", r_lock.stderr)
                self.assertFalse(out_h_locked.exists())

            bad_tools = root / "bad_tools"
            bad_tools.mkdir()
            _write_executable(bad_tools / "uname", "#!/usr/bin/env bash\necho riscv64\n")
            env_bad_arch = dict(os.environ, PATH=f"{bad_tools}:{os.environ.get('PATH', '')}")
            out_arch = root / "h_riscv"
            r_arch = subprocess.run(
                ["bash", str(PLAN153_DIR / "run_campaign.sh"), str(out_arch), str(root / "h_work2")],
                env=env_bad_arch,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r_arch.returncode, 0)
            self.assertIn("unsupported runner architecture", r_arch.stderr)
            self.assertFalse(out_arch.exists())

            for bad_rep in ("0", "abc"):
                out_rep = root / f"h_rep_{bad_rep}"
                r_rep = subprocess.run(
                    ["bash", str(PLAN153_DIR / "run_campaign.sh"), str(out_rep), str(root / f"hw_{bad_rep}")],
                    env=dict(os.environ, PLAN153_REPEATS=bad_rep),
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(r_rep.returncode, 0)
                self.assertIn("PLAN153_REPEATS must be a positive integer", r_rep.stderr)
                self.assertFalse(out_rep.exists())


if __name__ == "__main__":
    unittest.main()
