#!/usr/bin/env python3
"""Unit and runner-integration tests for Plan 153 semantic campaign validation.

Tests:
- Strict `--schema current` publication gate vs explicit `--schema legacy-archive` compatibility
  (proving historical `2026-12-05-*` runs pass only under `legacy-archive` and are rejected by
  the default `current` publication gate).
- Realistic, self-contained, immutable synthetic `--schema current` fixtures for `hosted-x86`,
  `hosted-arm64`, and `unifi-arm64`, verified through both `verify_campaign.py` and `summarise.py`
  (including `-` for non-definitive sampled RSS verdicts, stale RSS verdict suppression, exact
  live-heap verdicts, and zero fixture mutation during runner execution).
- End-to-end tests of BOTH publication entry points (`run_campaign.sh` for `hosted-x86` and
  `hosted-arm64`, including Cargo JSON target/kind executable selection against a stale default
  path, and `run_unifi_arm.sh` for `unifi-arm64`) covering acceptance and refusal:
  - Omitted/`null` `planned_batches` on tight-delta repeats, empty `{}` revert-plan entries,
    reserve verdicts inconsistent with the largest joining batch vs reserve, strict JSON type
    checks (`false` vs numeric `0`, `true` vs `1`), boolean `batch_index`, batch peak 128 MiB
    above baseline with zero activation peak growth, unreconciled activation peaks, leading and
    inter-batch continuity breaks, and HWM monotonicity.
  - Production binary `edge_prod_sha256` parity between `machine.txt` and all four live-edge logs.
  - UniFi workload filesystem -> single physical measured backing disk lineage (whole disk, direct
    partition, udev/LVM/md/mapper symlinks, stacked dm/LVM/LUKS devices, and valid partitions on
    stacked devices acceptance vs multi-disk `dm` as `block_dev`, multi-disk `dm`/`md` slaves,
    offline `/dev/sda1` claimed as NVMe partition, `tmpfs`, `/dev/queue`, `/dev/nvme0n10`, and
    dangling aliases refusal) plus 512-byte and logical-block-size sector granularity checks.
  - Malformed/truncated/duplicate-key JSON, zero-match/wrong-test/ignored `libtest`, `flock` lock
    contention, and invalid `PLAN153_REPEATS`.
"""

import contextlib
import errno
import fcntl
import functools
import hashlib
import io
import json
import os
import shutil
import stat
import statistics
import struct
import subprocess
import sys
import tempfile
import unittest
from functools import partial
from pathlib import Path
from unittest import mock

import summarise
import verify_campaign as vc

PLAN153_DIR = Path(__file__).resolve().parent
RESULTS_DIR = PLAN153_DIR / "results"
ARCHIVED_X86 = RESULTS_DIR / "2026-12-05-x86"
ARCHIVED_ARM64 = RESULTS_DIR / "2026-12-05-arm64"
ARCHIVED_UNIFI = RESULTS_DIR / "2026-12-06-unifi"

DEFAULT_SYNTH_SHA = "1" * 64


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@functools.lru_cache(maxsize=1)
def _chmod_000_enforces_eacces() -> bool:
    """Return True iff chmod(0o000) raises PermissionError for this process (False as root with CAP_DAC_OVERRIDE)."""
    with tempfile.TemporaryDirectory(prefix="plan153_perm_probe_") as td:
        probe_dir = Path(td) / "d"
        probe_dir.mkdir()
        probe_file = Path(td) / "f"
        probe_file.write_bytes(b"x")
        os.chmod(probe_dir, 0o000)
        os.chmod(probe_file, 0o000)
        try:
            dir_denied = False
            try:
                os.listdir(probe_dir)
            except PermissionError:
                dir_denied = True
            file_denied = False
            try:
                probe_file.read_bytes()
            except PermissionError:
                file_denied = True
            return dir_denied and file_denied
        finally:
            os.chmod(probe_dir, 0o755)
            os.chmod(probe_file, 0o644)


@contextlib.contextmanager
def _deny_access_path(path: Path):
    """Force EACCES when reading/listing `path` in-process, even when running as root."""
    if _chmod_000_enforces_eacces():
        orig_mode = stat.S_IMODE(path.stat().st_mode)
        os.chmod(path, 0o000)
        try:
            yield
        finally:
            os.chmod(path, orig_mode)
        return

    target = path.resolve()
    orig_iterdir = Path.iterdir
    orig_read_bytes = Path.read_bytes
    orig_read_text = Path.read_text
    orig_os_open = os.open

    def _matches(p) -> bool:
        try:
            return Path(p).resolve() == target
        except OSError:
            return False

    def _patched_iterdir(self):
        if _matches(self):
            raise PermissionError(errno.EACCES, "Permission denied", str(self))
        return orig_iterdir(self)

    def _patched_read_bytes(self):
        if _matches(self):
            raise PermissionError(errno.EACCES, "Permission denied", str(self))
        return orig_read_bytes(self)

    def _patched_read_text(self, *args, **kwargs):
        if _matches(self):
            raise PermissionError(errno.EACCES, "Permission denied", str(self))
        return orig_read_text(self, *args, **kwargs)

    def _patched_os_open(p, flags, *args, **kwargs):
        if _matches(p):
            raise PermissionError(errno.EACCES, "Permission denied", str(p))
        return orig_os_open(p, flags, *args, **kwargs)

    with (
        mock.patch.object(Path, "iterdir", _patched_iterdir),
        mock.patch.object(Path, "read_bytes", _patched_read_bytes),
        mock.patch.object(Path, "read_text", _patched_read_text),
        mock.patch.object(os, "open", _patched_os_open),
    ):
        yield


def _snapshot_tree_hashes(root: Path) -> dict[str, str]:
    snap = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            snap[p.relative_to(root).as_posix()] = _sha256(p)
    return snap


def _freeze_tree(root: Path) -> None:
    for p in sorted(root.rglob("*"), reverse=True):
        if p.is_file() and not p.is_symlink():
            p.chmod(0o444)
        elif p.is_dir() and not p.is_symlink():
            p.chmod(0o555)
    root.chmod(0o555)


def _unfreeze_tree(root: Path) -> None:
    if not root.exists():
        return
    if root.is_dir() and not root.is_symlink():
        root.chmod(0o755)
        for p in sorted(root.iterdir()):
            _unfreeze_tree(p)
    elif root.is_file() and not root.is_symlink():
        root.chmod(0o644)


@contextlib.contextmanager
def _temp_root():
    td = tempfile.mkdtemp(prefix="plan153_test_")
    root = Path(td)
    try:
        yield root
    finally:
        _unfreeze_tree(root)
        shutil.rmtree(root, ignore_errors=True)


def _clone_writable_fixture(src: Path, dst: Path) -> Path:
    dst.mkdir(parents=True, exist_ok=True)
    for item in sorted(src.iterdir()):
        if item.is_file():
            target = dst / item.name
            target.write_bytes(item.read_bytes())
            target.chmod(0o644)
    return dst


def _write_executable(path: Path, body: str) -> None:
    path.write_text(body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _align_up(val: int, gran: int) -> int:
    return ((val + gran - 1) // gran) * gran


def _libtest_wrap(test_name: str, body_lines: list[str], filtered_out: int = 4) -> str:
    return "\n".join(
        [
            "",
            "running 1 test",
            f"test {test_name} ... {body_lines[0]}",
            *body_lines[1:],
            "ok",
            "",
            f"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; {filtered_out} filtered out; finished in 0.12s",
            "",
        ]
    )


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


def _make_planned_batches(
    plan_start: int,
    step_counts: list[int],
    *,
    include_live_fields: bool,
) -> tuple[list[dict], int, int, int, int]:
    """Build a continuous, realistic `planned_batches` array plus its exact aggregates."""
    cur = plan_start
    out = []
    max_delta = 0
    max_peak = plan_start
    max_rev = None
    for bi, steps in enumerate(step_counts):
        delta = 180_000 + steps * 95_000 + bi * 12_000
        peak = cur + delta
        end = cur + (20_000 if bi % 2 == 0 else -15_000)
        end = max(1, min(peak, end))
        is_final = bi == len(step_counts) - 1
        rev_peak = None if is_final else (end + 140_000 + steps * 40_000)
        entry = {
            "batch_index": bi,
            "steps": steps,
            "start": cur,
            "peak": peak,
            "peak_minus_start": peak - cur,
            "peak_minus_plan_start": max(0, peak - plan_start),
            "revert_peak": rev_peak,
            "end": end,
        }
        if include_live_fields:
            entry["is_joining_batch"] = steps >= 2
            entry["revert_headroom"] = False
        out.append(entry)
        max_delta = max(max_delta, peak - cur)
        max_peak = max(max_peak, peak)
        if rev_peak is not None:
            max_rev = rev_peak if max_rev is None else max(max_rev, rev_peak)
        cur = end
    return out, max_delta, max_peak, max(0, max_peak - plan_start), max_rev


def _make_synth_heap_case(
    cname: str,
    *,
    budget_mib: int,
    step_counts: list[int],
    peak_batch_idx: int,
    rss_observer_gap_kib: int = 0,
) -> dict:
    """Build one continuous, fully reconciled `HEAP_VERIFY_SUMMARY` case."""
    reserve = vc._expected_reserve_bytes(budget_mib)
    plan_start = max(8_000_000, budget_mib * (1 << 20) - 4 * (1 << 20))
    pb_entries, max_p_delta, max_p_peak, plan_pas, max_p_rev = _make_planned_batches(
        plan_start, step_counts, include_live_fields=False
    )
    plan_steady = pb_entries[-1]["end"]
    has_join = any(s >= 2 for s in step_counts)

    start_heap = 48_000_000 + budget_mib * 65_536
    start_rss_kib = 96_000 + budget_mib * 64
    cur_heap = start_heap
    cur_rss_kib = start_rss_kib

    per_batch = []
    recomp_all_h = []
    recomp_all_r_b = []
    recomp_all_r_m = []
    recomp_join_h = []
    recomp_join_r_b = []
    recomp_join_r_m = []
    batch_heap_peaks = []
    batch_rss_peaks = []

    for bi, p_entry in enumerate(pb_entries):
        steps = p_entry["steps"]
        is_join = steps >= 2
        p_start = p_entry["start"]
        p_peak = p_entry["peak"]
        p_end = p_entry["end"]
        p_delta = p_entry["peak_minus_start"]

        # Put the activation peak deliberately on `peak_batch_idx` (e.g. batch 0 leading work,
        # mid joining batch, or final commit batch) while staying within exact reserve bounds.
        if bi == peak_batch_idx:
            rise_from_start = p_delta + min(reserve // 3, 256_000)
        else:
            rise_from_start = max(32_768, p_delta // 2)
        dip = 16_384 if bi > 0 else 0
        b_start_h = cur_heap
        b_min_h = b_start_h - dip
        b_peak_h = b_start_h + rise_from_start
        b_end_h = b_start_h + (8_192 if bi < len(pb_entries) - 1 else 4_096)
        b_end_h = min(b_peak_h, max(b_min_h, b_end_h))
        # Causal rise lies within [max(peak-start, end-min), peak-min].
        h_delta_b = b_peak_h - b_start_h
        h_delta_m = max(h_delta_b, b_end_h - b_min_h)
        h_exc_b = h_delta_b - p_delta
        h_exc_m = h_delta_m - p_delta

        b_start_r = cur_rss_kib
        b_min_r = b_start_r - (4 if bi > 0 else 0)
        b_peak_r = b_start_r + (280 if bi == peak_batch_idx else 64)
        b_end_r = b_start_r + 16
        r_delta_b = (b_peak_r - b_start_r) * 1024
        r_delta_m = (b_peak_r - b_min_r) * 1024
        r_exc_b = r_delta_b - p_delta
        r_exc_m = r_delta_m - p_delta

        is_final = bi == len(pb_entries) - 1
        layer_bytes = 0 if is_final else 112_640
        trans_heads = 1 if is_final else 2
        obs_target = 2_450_000 + (layer_bytes if not is_final else 0)
        obs_acc = p_end + 4_096

        per_batch.append(
            {
                "batch_index": bi,
                "steps": steps,
                "is_joining_batch": is_join,
                "step_names": [f"b hot shard {bi * 10 + s}" for s in range(steps)],
                "planned_start": p_start,
                "planned_peak": p_peak,
                "planned_end": p_end,
                "planned_batch_delta": p_delta,
                "planned_peak_above_activation_start": p_entry["peak_minus_plan_start"],
                "planned_revert_peak": p_entry["revert_peak"],
                "obs_total_accounted_bytes": obs_acc,
                "obs_total_accounted_minus_planned_end": obs_acc - p_end,
                "obs_target_bundle_bytes": obs_target,
                "obs_layer_bytes": layer_bytes,
                "obs_transition_heads": trans_heads,
                "witness_blocked": False,
                "boundary_start_heap_bytes": b_start_h,
                "batch_min_heap_bytes": b_min_h,
                "batch_peak_heap_bytes": b_peak_h,
                "pub_end_heap_bytes": b_end_h,
                "batch_heap_delta_from_boundary_bytes": h_delta_b,
                "batch_heap_delta_from_min_bytes": h_delta_m,
                "batch_heap_excess_vs_planned_delta_from_boundary_bytes": h_exc_b,
                "batch_heap_excess_vs_planned_delta_from_min_bytes": h_exc_m,
                "boundary_start_rss_kib": b_start_r,
                "batch_min_rss_sampled_kib": b_min_r,
                "batch_peak_rss_kib": b_peak_r,
                "pub_end_rss_kib": b_end_r,
                "batch_rss_vm_hwm_backed": True,
                "batch_rss_from_boundary_measurement_kind": "proc_status_vm_hwm_and_500us_observed",
                "batch_rss_from_min_measurement_kind": "proc_status_vm_hwm_and_500us_observed",
                "batch_rss_delta_from_boundary_bytes": r_delta_b,
                "batch_rss_delta_from_min_observed_bytes": r_delta_m,
                "batch_rss_excess_vs_planned_delta_from_boundary_bytes": r_exc_b,
                "batch_rss_excess_vs_planned_delta_from_min_observed_bytes": r_exc_m,
                "batch_rss_from_boundary_observed_relation_to_reserve": vc._expected_rss_relation(
                    r_exc_b, reserve
                ),
                "batch_rss_from_min_observed_relation_to_reserve": vc._expected_rss_relation(
                    r_exc_m, reserve
                ),
                "reserve_covers_batch_heap_excess_from_min": h_exc_m <= reserve,
                "reserve_covers_batch_rss_excess_from_boundary": None,
                "reserve_covers_batch_rss_excess_from_min": None,
            }
        )
        batch_heap_peaks.append(b_peak_h)
        batch_rss_peaks.append(b_peak_r)
        recomp_all_h.append(h_exc_m)
        recomp_all_r_b.append(r_exc_b)
        recomp_all_r_m.append(r_exc_m)
        if is_join:
            recomp_join_h.append(h_exc_m)
            recomp_join_r_b.append(r_exc_b)
            recomp_join_r_m.append(r_exc_m)
        cur_heap = b_end_h
        cur_rss_kib = b_end_r

    peak_heap = max(batch_heap_peaks)
    delta_heap = peak_heap - start_heap
    excess_heap = delta_heap - plan_pas
    peak_rss_kib = max(batch_rss_peaks) + rss_observer_gap_kib
    delta_rss_bytes = (peak_rss_kib - start_rss_kib) * 1024
    excess_rss = delta_rss_bytes - plan_pas

    max_join_h = max(recomp_join_h) if has_join else None
    max_join_r_b = max(recomp_join_r_b) if has_join else None
    max_join_r_m = max(recomp_join_r_m) if has_join else None

    return {
        "case": cname,
        "plan_source": "runtime_plan_object",
        "heap_measurement": "linearizable_allocator_exact_rust_live_bytes",
        "rss_vm_hwm_window_backed": True,
        "rss_vm_hwm_reset_error": None,
        "activation_rss_measurement_kind": "proc_status_vm_hwm_and_500us_observed",
        "activation_rss_observed_relation_to_reserve": vc._expected_rss_relation(
            excess_rss, reserve
        ),
        "activation_rss_verdict_note": vc.RSS_VERDICT_NOTE,
        "budget_mib": budget_mib,
        "plan_all_at_once": False,
        "plan_start_bytes": plan_start,
        "plan_steady_bytes": plan_steady,
        "plan_reserve_bytes": reserve,
        "batch_reserve_bytes": reserve,
        "max_planned_batch_delta_bytes": max_p_delta,
        "max_planned_batch_peak_bytes": max_p_peak,
        "plan_peak_above_activation_start_bytes": plan_pas,
        "max_planned_revert_peak_bytes": max_p_rev,
        "executed_outcome": "normal",
        "executed_modes": {"b": "layer"},
        "batches_count": len(step_counts),
        "batch_step_counts": list(step_counts),
        "has_multi_step_joining_batch": has_join,
        "divergences": [],
        "publications_observed": len(step_counts),
        "max_layer_bytes_observed": max(b["obs_layer_bytes"] for b in per_batch),
        "max_transition_heads_observed": max(b["obs_transition_heads"] for b in per_batch),
        "witness_false_blocked_any_pub": False,
        "start_total_accounted_bytes": plan_start,
        "end_total_accounted_bytes": plan_steady,
        "start_target_accounted_bytes": 2_400_000,
        "max_published_target_accounted_bytes": max(b["obs_target_bundle_bytes"] for b in per_batch),
        "end_target_accounted_bytes": per_batch[-1]["obs_target_bundle_bytes"],
        "start_live_heap_bytes": start_heap,
        "peak_live_heap_bytes": peak_heap,
        "delta_live_heap_bytes": delta_heap,
        "excess_live_heap_vs_activation_plan_peak_bytes": excess_heap,
        "reserve_covers_activation_live_heap_excess": excess_heap <= reserve,
        "start_rss_kib": start_rss_kib,
        "peak_rss_kib": peak_rss_kib,
        "delta_rss_bytes": delta_rss_bytes,
        "excess_rss_vs_activation_plan_peak_bytes": excess_rss,
        "reserve_covers_activation_rss_excess": None,
        "max_all_batch_heap_excess_from_min_bytes": max(recomp_all_h),
        "max_all_batch_rss_excess_from_boundary_bytes": max(recomp_all_r_b),
        "max_all_batch_rss_excess_from_min_observed_bytes": max(recomp_all_r_m),
        "max_joining_batch_heap_excess_from_min_bytes": max_join_h,
        "max_joining_batch_rss_excess_from_boundary_bytes": max_join_r_b,
        "max_joining_batch_rss_excess_from_min_observed_bytes": max_join_r_m,
        "joining_batches_all_rss_hwm_backed": has_join,
        "reserve_covers_joining_batch_heap_excess": (
            None if max_join_h is None else (max_join_h <= reserve)
        ),
        "joining_batch_rss_from_boundary_observed_relation_to_reserve": (
            None if max_join_r_b is None else vc._expected_rss_relation(max_join_r_b, reserve)
        ),
        "joining_batch_rss_from_min_observed_relation_to_reserve": (
            None if max_join_r_m is None else vc._expected_rss_relation(max_join_r_m, reserve)
        ),
        "reserve_covers_joining_batch_rss_excess_from_boundary": None,
        "reserve_covers_joining_batch_rss_excess_from_min": None,
        "per_batch_observations": per_batch,
    }


def _default_bus_for_disk(block_dev: str) -> str:
    if block_dev.startswith("mmcblk"):
        return "mmc"
    if block_dev.startswith("sd"):
        return "scsi"
    if block_dev.startswith("hd"):
        return "ide"
    return "nvme"


def _default_controller_for_disk(block_dev: str) -> str:
    if block_dev.startswith("mmcblk"):
        return "mmc:platform"
    if block_dev.startswith("sd"):
        return "scsi:ata:pci"
    if block_dev.startswith("hd"):
        return "ide:pci"
    return "nvme:pcie:pci"


def _build_current_fixture(
    dst: Path,
    *,
    runner: str,
    block_dev: str = "nvme0n1",
    block_bus: str | None = None,
    block_controller: str | None = None,
    logical_block_size: int = 512,
    mount_source: str | None = None,
    mount_resolved: str | None = None,
    mount_source_kind: str | None = "direct",
    mount_fstype: str = "ext4",
    block_lineage: str | None = None,
    fs_members: str | None = None,
    fs_evidence: str | None = None,
    edge_sha256: str | None = None,
    repeats: int = 5,
    rounds: int = 15,
    inpage_rounds: int = 15,
    cold_rounds: int = 8,
    readonly: bool = False,
) -> Path:
    """Generate a self-contained, realistic synthetic `--schema current` campaign directory.

    Builds every artifact from scratch (never copying or mutating archived 2026-12-05 logs).
    When `readonly=True`, freezes all files (`0o444`) and directories (`0o555`) so tests can
    verify immutability across both campaign runners.
    """
    dst.mkdir(parents=True, exist_ok=True)
    arch = vc.RUNNER_EXPECTED_ARCH[runner]
    uname = (
        "Linux 6.8.0-synth x86_64 GNU/Linux"
        if arch == "x86_64"
        else "Linux 6.8.0-synth aarch64 GNU/Linux"
    )
    cpu_model = "Synthetic x86_64 CPU" if arch == "x86_64" else "Synthetic ARMv8 Cortex-A57"
    sha = edge_sha256 or DEFAULT_SYNTH_SHA
    base_machine = {"uname": uname, "cpu_model": cpu_model}
    live_machine = {
        "uname": uname,
        "cpu_model": cpu_model,
        "edge_prod_sha256": sha,
    }

    # 1. machine.txt
    m_lines = [
        "date_utc=2026-12-06T12:00:00Z",
        "product_sha=0123456789abcdef0123456789abcdef01234567",
        f"uname={uname}",
        "rustc=rustc 1.100.0 (synthetic)",
        f"edge_prod_sha256={sha}",
        "edge_prod_features=default_none_verified_no_testkit",
        f"model name\t: {cpu_model}",
        "nproc=4",
    ]
    if runner == "unifi-arm64":
        ms = mount_source or f"/dev/{block_dev}p1"
        mr = mount_resolved or (ms if ms.startswith("/dev/") and "/" not in ms[5:] else f"/dev/{block_dev}p1")
        lin = block_lineage or (
            f"whole_disk:{block_dev}->{block_dev}"
            if mr == f"/dev/{block_dev}"
            else f"partition:{mr[len('/dev/'):]}->{block_dev}"
        )
        if fs_evidence is None:
            if mount_fstype == "btrfs":
                n_mem = len([m for m in (fs_members or "").split(",") if m.strip()]) or 1
                ev = f"btrfs_devinfo:complete_healthy_{n_mem}"
            elif mount_fstype == "ext2":
                ev = "ext2_journal:none"
            else:
                ev = f"{mount_fstype}_journal:internal"
        else:
            ev = fs_evidence
        bus = _default_bus_for_disk(block_dev) if block_bus is None else block_bus
        ctrl = _default_controller_for_disk(block_dev) if block_controller is None else block_controller
        m_lines.append(f"storage_block_dev=/dev/{block_dev}")
        if bus != "":
            m_lines.append(f"storage_block_bus={bus}")
        if ctrl != "":
            m_lines.append(f"storage_block_controller={ctrl}")
        m_lines.extend(
            [
                f"storage_mount_source={ms}",
                f"storage_mount_resolved={mr}",
            ]
        )
        if mount_source_kind is not None:
            m_lines.append(f"storage_mount_source_kind={mount_source_kind}")
        m_lines.extend(
            [
                f"storage_mount_fstype={mount_fstype}",
                f"storage_logical_block_size={logical_block_size}",
            ]
        )
        if ev != "":
            m_lines.append(f"storage_fs_evidence={ev}")
        if fs_members is not None:
            m_lines.append(f"storage_fs_members={fs_members}")
        m_lines.extend(
            [
                f"storage_block_lineage={lin}",
                "storage_size_gib=931.5",
            ]
        )
    (dst / "machine.txt").write_text("\n".join(m_lines) + "\n")

    # 2. ip_deltas.json
    ip_cases = []
    for idx, cname in enumerate(vc.IP_DELTA_CASES):
        json_wire = 90_000 + idx * 12_000
        bin_wire = 24_000 + idx * 3_500
        decs = []
        for d_idx, enc in enumerate(vc.IP_DELTA_DECODERS):
            samples = [round(1.2 + idx * 0.2 + d_idx * 0.15 + (r % 3) * 0.02, 3) for r in range(rounds)]
            decs.append(
                {
                    "encoding": enc,
                    "wire_bytes": bin_wire if enc.startswith("binary") else json_wire,
                    "allocations": 120 + d_idx * 40,
                    "peak_live_bytes": 160_000 + d_idx * 24_000,
                    "per_shard_max_peak_live_bytes": 64_000 + d_idx * 8_000,
                    "per_shard_max_allocations": 48 + d_idx * 10,
                    "decode_ms": {
                        "samples": samples,
                        "median": round(statistics.median(samples), 3),
                    },
                }
            )
        ip_cases.append(
            {
                "case": cname,
                "total_ops": 4_100 + idx * 400,
                "shards": 4 + (idx % 3),
                "json_wire_bytes": json_wire,
                "binary_wire_bytes": bin_wire,
                "wire_ratio_bin_vs_json": round(bin_wire / json_wire, 4),
                "decoders": decs,
            }
        )
    (dst / "ip_deltas.json").write_text(
        json.dumps(
            {
                "measurement": "ip_range_deltas",
                "machine": base_machine,
                "rounds": rounds,
                "cases": ip_cases,
            },
            indent=2,
        )
        + "\n"
    )

    # 3. rich_and_overrides.json
    rich_rows = []
    for idx, fname in enumerate(vc.RICH_RULE_FIXTURES):
        rj = 64_000 + idx * 18_000
        ch = int(rj * 2.1)
        wall = [round(2.4 + idx * 0.35 + (r % 3) * 0.05, 3) for r in range(rounds)]
        cpu = [round(2.1 + idx * 0.3 + (r % 3) * 0.04, 3) for r in range(rounds)]
        rich_rows.append(
            {
                "fixture": fname,
                "compiled_rich_rules": 1_000 + idx * 2_000,
                "rich_json_bytes": rj,
                "charged_bytes": ch,
                "charged_to_json_ratio": round(ch / rj, 3),
                "peak_live_alloc_bytes": ch + 32_768,
                "total_allocations": 4_200 + idx * 800,
                "actual_parse_count": rounds,
                "parse_wall_ms": {"samples": wall, "median": round(statistics.median(wall), 3)},
                "parse_cpu_ms": {"samples": cpu, "median": round(statistics.median(cpu), 3)},
            }
        )
    ov_rows = []
    for idx, bname in enumerate(vc.OVERRIDE_BUNDLES):
        ov_rows.append(
            {
                "bundle": bname,
                "compiled_keys": 50_000 + idx * 15_000,
                "overrides": {
                    "blob_bytes": 48_000 + idx * 4_096,
                    "loaded_memory_usage": 96_000 + idx * 8_192,
                    "override_keys": 1_200 + idx * 150,
                    "pattern_cost": 12_288 + idx * 1_024,
                    "head_ram_hint": 96_000 + idx * 8_192,
                    "head_scratch_hint": 131_072,
                    "override_rich_rules": 120 + idx * 20,
                    "has_answers": False,
                },
            }
        )
    (dst / "rich_and_overrides.json").write_text(
        json.dumps(
            {
                "measurement": "rich_rules_and_overrides",
                "machine": base_machine,
                "rounds": rounds,
                "rich_rules": rich_rows,
                "overrides": ov_rows,
            },
            indent=2,
        )
        + "\n"
    )

    # 4. compaction_ssd_x86.json
    is_unifi = runner == "unifi-arm64"
    sims = []
    for idx, (mode, budget, copies) in enumerate(vc.COMPACTION_SIM_TUPLES):
        sims.append(
            {
                "mode": mode,
                "overlay_budget_mib": budget,
                "bundle_copies": copies,
                "budget_compaction_events": 0 if budget >= 16 else (4 + idx % 5),
                "budget_rebuilds_hot": 0 if budget >= 16 else (2 + idx % 3),
                "budget_rebuilds_cold": 0 if budget >= 16 else (1 + idx % 2),
                "split_merge_rebuilds_hot": 1,
                "split_merge_rebuilds_cold": 0,
                "peak_overlay_bytes": 1_200_000 + idx * 64_000,
                "end_overlay_bytes": 900_000 + idx * 32_000,
            }
        )

    def _ww(label: str, *, logical: int, files: int, raw: int, elapsed: float, idle: bool) -> dict:
        w = {
            "label": label,
            "logical_bytes": logical,
            "files_written": files,
            "proc_io_raw_write_bytes": raw,
            "proc_io_net_write_bytes": raw,
            "proc_io_wchar_bytes": logical,
            "elapsed_ms": elapsed,
        }
        if is_unifi:
            w["block_dev_host_write_bytes"] = (
                0
                if idle and label == "idle_before"
                else _align_up(max(4096, raw + 4096), logical_block_size)
            )
        else:
            w["block_dev_host_write_bytes"] = None
        return w

    churn_runs = []
    for idx, (tag, mode) in enumerate(vc.COMPACTION_CHURN_RUNS):
        base_b = 6_000_000 if "whole_base" in tag else (1_200_000 + idx * 120_000)
        delta_b = 0 if "whole_base" in tag else (420_000 + idx * 32_000)
        logical = base_b + delta_b
        raw = _align_up(logical + 65_536, 4096)
        churn_runs.append(
            {
                "tag": tag,
                "mode": mode,
                "base_logical_bytes": base_b,
                "delta_logical_bytes": delta_b,
                "write_window": _ww(
                    f"{tag}_{mode}",
                    logical=logical,
                    files=48 + idx * 4,
                    raw=raw,
                    elapsed=180.0 + idx * 25.0,
                    idle=False,
                ),
            }
        )
    ir_runs = [
        _ww(
            lbl,
            logical=4_096_000 + idx * 16_384,
            files=8,
            raw=4_128_768 + idx * 16_384,
            elapsed=42.5 + idx * 1.5,
            idle=False,
        )
        for idx, lbl in enumerate(vc.COMPACTION_IDENTICAL_LABELS)
    ]
    (dst / "compaction_ssd_x86.json").write_text(
        json.dumps(
            {
                "measurement": "compaction_and_ssd_writes",
                "machine": base_machine,
                "history": {"revisions": 69, "span_days": 30.0},
                "simulations": sims,
                "ssd_writes": {
                    "block_dev": block_dev if is_unifi else None,
                    "idle_before": _ww(
                        "idle_before", logical=0, files=0, raw=0, elapsed=100.0, idle=True
                    ),
                    "idle_after": _ww(
                        "idle_after", logical=0, files=0, raw=0, elapsed=100.0, idle=True
                    ),
                    "compacted_churn_runs": churn_runs,
                    "identical_replacement_scale1": {"runs": ir_runs},
                },
            },
            indent=2,
        )
        + "\n"
    )

    # 5. arm_cold_probe.json (aarch64 runners only)
    if runner in ("hosted-arm64", "unifi-arm64"):
        def _cold_sec(base_us: float) -> dict:
            sec = {
                "rounds": cold_rounds,
                "hits_per_round": 64,
                "misses_per_round": 64,
                "codec1_hit_rejected_rounds": 0,
                "codec2_hit_rejected_rounds": 0,
                "codec1_miss_rejected_rounds": 0,
                "codec2_miss_rejected_rounds": 0,
            }
            for metric, mult in (
                ("codec1_hit_wall_us_per_probe_by_round", 1.15),
                ("codec2_hit_wall_us_per_probe_by_round", 1.00),
                ("codec1_miss_wall_us_per_probe_by_round", 1.10),
                ("codec2_miss_wall_us_per_probe_by_round", 0.95),
                ("codec1_hit_cpu_us_per_probe_by_round", 0.25),
                ("codec2_hit_cpu_us_per_probe_by_round", 0.22),
                ("codec1_miss_cpu_us_per_probe_by_round", 0.20),
                ("codec2_miss_cpu_us_per_probe_by_round", 0.18),
            ):
                s = [round(base_us * mult + (r % 3) * 0.4, 2) for r in range(cold_rounds)]
                sec[metric] = {"samples": s, "median": round(statistics.median(s), 2)}
            sec["codec2_hit_wall_us_all_probes"] = {"p50_us": base_us, "p99_us": base_us * 1.4, "n": 512}
            return sec

        layouts = []
        for idx, lname in enumerate(vc.COLD_PROBE_LAYOUTS):
            warm = {"rounds": inpage_rounds}
            for m, val in (
                ("codec1_hit_ns_per_probe", 520.0),
                ("codec2_hit_ns_per_probe", 440.0),
                ("codec1_miss_ns_per_probe", 490.0),
                ("codec2_miss_ns_per_probe", 410.0),
                ("codec1_hit_cpu_ns_per_probe", 510.0),
                ("codec2_hit_cpu_ns_per_probe", 430.0),
                ("codec1_miss_cpu_ns_per_probe", 480.0),
                ("codec2_miss_cpu_ns_per_probe", 400.0),
            ):
                s = [round(val + idx * 15.0 + (r % 3) * 4.0, 1) for r in range(inpage_rounds)]
                warm[m] = {"samples": s, "median": round(statistics.median(s), 1)}
            layouts.append(
                {
                    "layout": lname,
                    "keys": 250_000 + idx * 50_000,
                    "codec1_pages_bytes": 6_400_000 + idx * 200_000,
                    "codec2_pages_bytes": 4_100_000 + idx * 150_000,
                    "codec1_record_pages": 1_560 + idx * 48,
                    "codec2_record_pages": 1_000 + idx * 36,
                    "miss_queries_inpage": 1_000,
                    "miss_filtered_by_bf8_no_disk_read": 988,
                    "inpage_decode": warm,
                    "os_cold_probe": _cold_sec(180.0 + idx * 12.0),
                    "end_to_end": _cold_sec(195.0 + idx * 12.0),
                }
            )
        (dst / "arm_cold_probe.json").write_text(
            json.dumps(
                {
                    "measurement": "arm_cold_probe",
                    "machine_before": base_machine,
                    "machine_after": base_machine,
                    "cpu_clock": "CLOCK_THREAD_CPUTIME_ID",
                    "read_ahead_kib": 128,
                    "min_page_spacing": 33,
                    "layouts": layouts,
                },
                indent=2,
            )
            + "\n"
        )

    # 6. rich_activation_cpu.log
    rich_act_results = []
    for idx, (fixture, ukind) in enumerate(vc.RICH_ACTIVATION_PAIRS):
        rj = 72_000 + idx * 9_000
        ch = int(rj * 2.05)
        parse_wall = [round(2.1 + idx * 0.12 + (r % 3) * 0.03, 3) for r in range(15)]
        act_wall = [round(120.0 + idx * 8.0 + r * 1.5, 2) for r in range(repeats)]
        act_cpu = [round(95.0 + idx * 6.0 + r * 1.0, 2) for r in range(repeats)]
        act_sched = [round(98.0 + idx * 6.2 + r * 1.1, 2) for r in range(repeats)]
        parse_wall_med = round(statistics.median(parse_wall), 3)
        parse_sched_med = round(parse_wall_med * 0.92, 3)
        act_wall_med = round(statistics.median(act_wall), 2)
        act_sched_med = round(statistics.median(act_sched), 2)
        rich_act_results.append(
            {
                "fixture": fixture,
                "update_kind": ukind,
                "cpu_clock": "clock_getcpuclockid",
                "rich_rules": 1_200 + idx * 500,
                "rich_json_bytes": rj,
                "rich_charged_bytes": ch,
                "charged_to_json_ratio": round(ch / rj, 3),
                "standalone_parse_wall_ms_samples": parse_wall,
                "standalone_parse_wall_ms_median": parse_wall_med,
                "standalone_parse_sched_cpu_ms_median": parse_sched_med,
                "activation_wall_ms_samples": act_wall,
                "activation_wall_ms_median": act_wall_med,
                "activation_cpu_ms_samples": act_cpu,
                "activation_sched_cpu_ms_samples": act_sched,
                "activation_sched_cpu_ms_median": act_sched_med,
                "parse_pct_of_activation_wall": round(parse_wall_med / act_wall_med * 100.0, 4),
                "parse_pct_of_activation_sched_cpu": round(
                    parse_sched_med / act_sched_med * 100.0, 4
                ),
            }
        )
    (dst / "rich_activation_cpu.log").write_text(
        _libtest_wrap(
            "rich_activation_cpu",
            [
                "RICH_ACTIVATION_SUMMARY "
                + json.dumps(
                    {
                        "measurement": "rich_activation_cpu",
                        "machine": live_machine,
                        "repeats": repeats,
                        "results": rich_act_results,
                    }
                )
            ],
        )
    )

    # 7. heap_verify.log (exercises leading-batch peak, mid joining-batch peak, final-batch peak,
    #    and observer-gap RSS >= batch peak while keeping exact PeakAlloc continuity!)
    heap_case_specs = [
        ("hagezi_delta_layered_tight", 48, [1, 2, 1], 0, 12),
        ("hagezi_delta_layered_128mib", 128, [1, 3, 1], 1, 8),
        ("hagezi_delta_layered_384mib", 384, [1, 4, 1], 2, 0),
        ("hagezi_base_layered_tight", 56, [1, 2, 1], 1, 4),
        ("adguard_delta_tight", 44, [1, 1, 1], 0, 0),
        ("adguard_base_tight", 44, [1, 1, 1], 2, 0),
    ]
    heap_cases = [
        _make_synth_heap_case(
            cname,
            budget_mib=bmib,
            step_counts=sc,
            peak_batch_idx=pidx,
            rss_observer_gap_kib=gap,
        )
        for cname, bmib, sc, pidx, gap in heap_case_specs
    ]
    (dst / "heap_verify.log").write_text(
        _libtest_wrap(
            "verify_layers_batches_and_reserve",
            [
                "HEAP_VERIFY_SUMMARY "
                + json.dumps(
                    {
                        "measurement": "layer_batch_reserve_verification",
                        "machine": base_machine,
                        "cases": heap_cases,
                    }
                )
            ],
        )
    )

    # 8. revert_verify.log
    rv_cases = []
    for idx, (cname, (bundle, mode, fixed_budget)) in enumerate(vc.REVERT_CASE_SPECS.items()):
        bmib = fixed_budget or 48
        plan_start = bmib * (1 << 20) - 3 * (1 << 20)
        sc = [1, 2, 1, 1]
        pb_entries, _, _, _, _ = _make_planned_batches(
            plan_start, sc, include_live_fields=False
        )
        ex_ran = [
            ["b hot shard 0"],
            ["b hot shard 1", "b hot shard 2"],
            ["revert b hot shard 2", "revert b hot shard 1"],
            ["revert b hot shard 0"],
        ]
        rv_cases.append(
            {
                "case": cname,
                "bundle": bundle,
                "mode": mode,
                "budget_mib": bmib,
                "plan_source": "runtime_plan_object",
                "plan_start_bytes": plan_start,
                "plan_reserve_bytes": vc._expected_reserve_bytes(bmib),
                "planned_batches": pb_entries,
                "fail_batch_index": 2,
                "tuned_fail_batch_index": 2,
                "fail_shard_num": 3,
                "forward_batches_published": 2,
                "revert_batches_published": 2,
                "publications_observed": 4,
                "executed_ran": ex_ran,
                "old_companion_heads_checked": 3,
                "unconditional_old_object_fetches": 0,
                "failed_blob_404_gets": 1,
                "target_new_blobs_200_distinct": 3,
                "target_new_blobs_200_total_gets": 3,
                "reverts_completed": 1,
                "reverting_ms": round(4.2 + idx * 0.4, 2),
            }
        )
    (dst / "revert_verify.log").write_text(
        _libtest_wrap(
            "verify_revert_publications",
            [
                "REVERT_VERIFY_SUMMARY "
                + json.dumps(
                    {
                        "measurement": "revert_publications_verification",
                        "machine": base_machine,
                        "cases": rv_cases,
                    }
                )
            ],
        )
    )

    # 9. live_window.log
    delta_tight_mib = 48
    base_tight_mib = 56
    variant_meta = {
        "no_update_384": (384, 0, False, None, None),
        "delta_fast_384": (384, 0, False, True, [3]),
        "no_update_tight": (delta_tight_mib, 3, False, None, None),
        "delta_layered_tight": (delta_tight_mib, 3, True, False, [1, 2, 1]),
        "base_layered_tight": (base_tight_mib, 2, True, False, [1, 2, 1]),
        "no_update_128_companions": (128, 4, False, None, None),
        "delta_layered_128_companions": (128, 4, True, False, [1, 3, 1]),
        "no_update_384_companions": (384, 6, False, None, None),
        "delta_layered_384_companions": (384, 6, True, False, [1, 4, 1]),
    }
    live_rows = []
    for pos, variant in enumerate(vc.LIVE_VARIANTS):
        bmib, comps, layered, all_at_once, step_counts = variant_meta[variant]
        reserve = vc._expected_reserve_bytes(bmib)
        for rep in range(repeats):
            start_rss = 88_000 + bmib * 64 + rep * 16
            delta_rss_kib = 320 + rep * 8 if variant in vc.LIVE_UPDATE_VARIANTS else 32
            peak_rss = start_rss + delta_rss_kib
            delta_rss_bytes = delta_rss_kib * 1024
            row = {
                "variant": variant,
                "rep": rep,
                "position": pos,
                "bundle_budget_mib": bmib,
                "batch_reserve_bytes": reserve,
                "companion_count": comps,
                "b1_steady_ram_bytes": 2_400_000,
                "layered_expected": layered,
                "delta_multi_batches_status": 1 if layered else 0,
                "initial_rss_kib": start_rss - 64,
                "activation_start_rss_kib": start_rss,
                "peak_rss_kib": peak_rss,
                "delta_rss_kib": delta_rss_kib,
                "delta_rss_bytes": delta_rss_bytes,
                "update_ms": 210.0 + rep * 4.0,
                "window_samples": 420 + rep * 5,
                "window_p99_us": 410.0 + rep * 6.0,
                "all_dns_p99_us": 380.0 + rep * 5.0,
                "sender_lag_p99_us": 18.0 + rep * 0.5,
                "edge_write_bytes": 65_536 if variant in vc.LIVE_UPDATE_VARIANTS else 0,
                "contended_gt_025_cores": False,
                "window_cpu_ms": 22.0 + rep * 0.5,
                "window_cpu_clock": "clock_getcpuclockid",
                "window_sched_cpu_ms": 24.0 + rep * 0.6,
                "foreign_cpu_cores": 0.02,
                "steal_cpu_cores": 0.0,
                "rss_measurement_kind": "proc_status_1ms_sampled_observed",
                "rss_verdict_note": vc.RSS_VERDICT_NOTE,
                "reserve_covers_activation_rss_excess": None,
                "status_after": {"activations": {"by_mode": {"several": 1}}},
            }
            if variant in vc.LIVE_UPDATE_VARIANTS:
                plan_start = bmib * (1 << 20) - 4 * (1 << 20)
                pb, max_d, max_p, pas, _ = _make_planned_batches(
                    plan_start, step_counts, include_live_fields=True
                )
                exc_rss = delta_rss_bytes - pas
                row.update(
                    {
                        "plan_start_bytes": plan_start,
                        "plan_steady_bytes": pb[-1]["end"],
                        "plan_all_at_once": all_at_once,
                        "plan_batches_count": len(step_counts),
                        "plan_batch_step_counts": list(step_counts),
                        "has_multi_step_joining_batch": any(s > 1 for s in step_counts),
                        "max_planned_batch_delta_bytes": max_d,
                        "max_planned_batch_peak_bytes": max_p,
                        "plan_peak_above_activation_start_bytes": pas,
                        "planned_batches": pb,
                        "excess_rss_vs_activation_plan_peak_bytes": exc_rss,
                        "rss_observed_relation_to_reserve": vc._expected_rss_relation(
                            exc_rss, reserve
                        ),
                    }
                )
            else:
                for k in (
                    "plan_start_bytes",
                    "plan_steady_bytes",
                    "plan_all_at_once",
                    "plan_batches_count",
                    "plan_batch_step_counts",
                    "has_multi_step_joining_batch",
                    "max_planned_batch_delta_bytes",
                    "max_planned_batch_peak_bytes",
                    "plan_peak_above_activation_start_bytes",
                    "planned_batches",
                    "excess_rss_vs_activation_plan_peak_bytes",
                    "rss_observed_relation_to_reserve",
                ):
                    row[k] = None
            live_rows.append(row)

    live_body = [f"LIVE_ROW {json.dumps(r)}" for r in live_rows]
    live_body.append(
        "LIVE_SUMMARY "
        + json.dumps(
            {
                "measurement": "live_update_window",
                "machine": live_machine,
                "repeats": repeats,
                "delta_tight_budget_mib": delta_tight_mib,
                "base_tight_budget_mib": base_tight_mib,
                "rows": live_rows,
            }
        )
    )
    (dst / "live_window.log").write_text(_libtest_wrap("live_window", live_body))

    # 10. overrides_revert.log
    ov_rev_cases = []
    for idx, (cname, (bundle, mode, fixed_budget)) in enumerate(vc.REVERT_CASE_SPECS.items()):
        bmib = fixed_budget or 48
        plan_start = bmib * (1 << 20) - 3 * (1 << 20)
        sc = [1, 2, 1, 1]
        pb, max_d, max_p, pas, max_rev = _make_planned_batches(
            plan_start, sc, include_live_fields=True
        )
        ov_rev_cases.append(
            {
                "case": cname,
                "bundle": bundle,
                "mode": mode,
                "budget_mib": bmib,
                "batches_count": len(sc),
                "batch_step_counts": sc,
                "has_multi_step_joining_batch": True,
                "plan_start_bytes": plan_start,
                "plan_reserve_bytes": vc._expected_reserve_bytes(bmib),
                "max_planned_batch_delta_bytes": max_d,
                "max_planned_batch_peak_bytes": max_p,
                "plan_peak_above_activation_start_bytes": pas,
                "max_planned_revert_peak_bytes": max_rev,
                "planned_batches": pb,
                "fail_batch_index": 2,
                "layer_ram_bytes": 112_640,
                "status_reverting_ms": [round(5.0 + idx * 0.2 + r * 0.1, 2) for r in range(repeats)],
                "attempt_plus_revert_wall_ms": [
                    round(45.0 + idx * 1.5 + r * 0.5, 2) for r in range(repeats)
                ],
                "store_cache_state": "warm_disk_store",
                "old_companion_heads_checked": 3,
                "unconditional_old_object_fetches_during_revert": 0,
                "failed_blob_404_gets": [1] * repeats,
                "target_new_blobs_200_distinct": [3] * repeats,
                "target_new_blobs_200_total_gets": [3] * repeats,
                "prior_batch_new_blobs_expected": 3,
                "prior_batch_new_blobs_200_fetched": [3] * repeats,
            }
        )
    ov_rev_body = [f"OVERRIDES_REVERT_CASE {json.dumps(c)}" for c in ov_rev_cases]
    ov_rev_body.append(
        "OVERRIDES_REVERT_SUMMARY "
        + json.dumps(
            {
                "measurement": "overrides_batches_and_revert",
                "machine": live_machine,
                "repeats": repeats,
                "cases": ov_rev_cases,
            }
        )
    )
    (dst / "overrides_revert.log").write_text(
        _libtest_wrap("overrides_batches_and_revert", ov_rev_body)
    )

    # 11. activations_counts.log
    (dst / "activations_counts.log").write_text(
        _libtest_wrap(
            "activations_counts_campaign",
            [
                "ACTIVATIONS_COUNTS_SUMMARY "
                + json.dumps(
                    {
                        "measurement": "status_activations_counts",
                        "machine": live_machine,
                        "routine_boot": {
                            "activations": {
                                "by_mode": {"several": 2, "all_at_once": 1},
                                "batches": {"completed": 6},
                                "taints": 0,
                                "reverts": {"completed": 0},
                                "unstaged": 0,
                                "resumes": 0,
                                "recovery_unavailable": 0,
                            }
                        },
                        "injected_fault_boot": {
                            "activations": {
                                "by_mode": {"several": 1, "refused": 1, "degraded": 1},
                                "batches": {"completed": 3},
                                "taints": 1,
                                "reverts": {"completed": 1},
                                "unstaged": 0,
                                "resumes": 0,
                                "recovery_unavailable": 0,
                            }
                        },
                    }
                )
            ],
        )
    )

    if readonly:
        _freeze_tree(dst)
    return dst


def _make_mock_sys_block(
    root: Path,
    block_dev: str,
    *,
    logical_block_size: int = 512,
    block_bus: str | None = None,
    controller_mode: str | None = None,
    nvme_transport: str | None = "pcie",
    controller_driver: str | None = None,
    scsi_proc_name: str | None = None,
    pci_vendor: str | None = None,
    pci_subsystem_vendor: str | None = None,
    pci_class: str | None = None,
    omit_pci_vendor: bool = False,
    omit_pci_class: bool = False,
    nvme_subsysnqn: str | None = None,
    scsi_vendor: str | None = None,
    omit_model: bool = False,
    omit_device_dir: bool = False,
    omit_subsystem: bool = False,
    dangling_subsystem: bool = False,
    omit_controller_driver: bool = False,
    virtual_backing: bool = False,
    raw_model: str = "FAKE-MODEL-SERIAL-9999\nstorage_injected=FAKE\n",
    raw_size: str = "1953525168\n",
    partitions: tuple[str, ...] = (),
    stacked_devices: dict[str, tuple[str, ...]] | None = None,
    stacked_partitions: dict[str, tuple[str, ...]] | None = None,
    md_bitmap_locations: dict[str, str | None] | None = None,
    other_disks: dict[str, tuple[str, ...]] | None = None,
    block_dev_slaves: tuple[str, ...] = (),
) -> Path:
    sys_block = root / "sys_block"
    sys_dev_block = root / "sys_dev_block"
    sys_block.mkdir(parents=True, exist_ok=True)
    sys_dev_block.mkdir(parents=True, exist_ok=True)

    def _bus_dir(name: str) -> Path:
        p = root / "sys_buses" / name
        p.mkdir(parents=True, exist_ok=True)
        return p

    def _drv_dir(name: str) -> Path:
        p = root / "sys_drivers" / name
        p.mkdir(parents=True, exist_ok=True)
        return p

    def _reg_dev(dev_path: Path, maj: int, minor: int) -> None:
        (dev_path / "dev").write_text(f"{maj}:{minor}\n")
        link = sys_dev_block / f"{maj}:{minor}"
        if link.is_symlink() or link.exists():
            link.unlink()
        link.symlink_to(dev_path)

    disk_cls = vc._physical_disk_class(block_dev) or "nvme"
    bus_name = _default_bus_for_disk(block_dev) if block_bus is None else block_bus
    mode = controller_mode or (
        "nvme_pcie"
        if disk_cls == "nvme"
        else "mmc_platform"
        if disk_cls == "mmcblk"
        else "scsi_ata_pci"
        if disk_cls == "sd"
        else "ide_pci"
    )

    def _write_pci_ids(dev_path: Path, default_vendor: str, default_class: str) -> None:
        if not omit_pci_vendor:
            (dev_path / "vendor").write_text(f"{pci_vendor or default_vendor}\n")
        if pci_subsystem_vendor is not None:
            (dev_path / "subsystem_vendor").write_text(f"{pci_subsystem_vendor}\n")
        if not omit_pci_class:
            (dev_path / "class").write_text(f"{pci_class or default_class}\n")

    if virtual_backing:
        real_dev_dir = root / "sys_devices" / "virtual" / "block" / block_dev
        real_dev_dir.mkdir(parents=True, exist_ok=True)
        dev_dir = sys_block / block_dev
        dev_dir.symlink_to(real_dev_dir)
        device_target = real_dev_dir / "device"
        if not omit_device_dir:
            device_target.mkdir(parents=True, exist_ok=True)
    elif mode == "nvme_pcie":
        root_port = root / "sys_devices" / "pci0000:00" / "0000:00:01.0"
        pci_dev = root_port / "0000:04:00.0"
        nvme_ctl = pci_dev / "nvme" / "nvme0"
        real_dev_dir = nvme_ctl / block_dev
        real_dev_dir.mkdir(parents=True, exist_ok=True)
        (root_port / "subsystem").symlink_to(_bus_dir("pci"))
        (root_port / "driver").symlink_to(_drv_dir("pcieport"))
        (root_port / "class").write_text("0x060400\n")
        (root_port / "vendor").write_text("0x8086\n")
        (pci_dev / "subsystem").symlink_to(_bus_dir("pci"))
        _write_pci_ids(pci_dev, "0x144d", "0x010802")
        if not omit_controller_driver:
            (pci_dev / "driver").symlink_to(_drv_dir(controller_driver or "nvme"))
        if nvme_transport is not None:
            (nvme_ctl / "transport").write_text(f"{nvme_transport}\n")
        if nvme_subsysnqn is not None:
            (nvme_ctl / "subsysnqn").write_text(f"{nvme_subsysnqn}\n")
        (nvme_ctl / "device").symlink_to(pci_dev)
        dev_dir = sys_block / block_dev
        dev_dir.symlink_to(real_dev_dir)
        device_target = pci_dev if bus_name == "pci" else nvme_ctl
        if not omit_device_dir:
            (real_dev_dir / "device").symlink_to(device_target)
    elif mode in ("mmc_platform", "mmc_pci"):
        host_bus = "platform" if mode == "mmc_platform" else "pci"
        if host_bus == "pci":
            root_port = root / "sys_devices" / "pci0000:00" / "0000:00:01.0"
            host_ctl = root_port / "0000:02:00.0"
        else:
            root_port = None
            host_ctl = root / "sys_devices" / host_bus / "10000000.mmc"
        card_dir = host_ctl / "mmc_host" / "mmc0" / "mmc0:0001"
        real_dev_dir = card_dir / "block" / block_dev
        real_dev_dir.mkdir(parents=True, exist_ok=True)
        if root_port is not None:
            (root_port / "subsystem").symlink_to(_bus_dir("pci"))
            (root_port / "driver").symlink_to(_drv_dir("pcieport"))
            (root_port / "class").write_text("0x060400\n")
            (root_port / "vendor").write_text("0x8086\n")
        (host_ctl / "subsystem").symlink_to(_bus_dir(host_bus))
        if host_bus == "pci":
            _write_pci_ids(host_ctl, "0x10ec", "0x080501")
        if not omit_controller_driver:
            (host_ctl / "driver").symlink_to(_drv_dir(controller_driver or "sdhci_pltfm"))
        dev_dir = sys_block / block_dev
        dev_dir.symlink_to(real_dev_dir)
        device_target = card_dir
        if not omit_device_dir:
            (real_dev_dir / "device").symlink_to(device_target)
    elif mode in (
        "scsi_ata_pci",
        "scsi_hba_pci",
        "scsi_megaraid_sas",
        "scsi_unbound_under_pcieport",
        "scsi_pcieport_only",
        "scsi_usb_pci",
        "scsi_usb_unbound_iface",
        "scsi_virtio",
        "scsi_debug",
        "scsi_hv_vmbus",
        "scsi_pvscsi",
        "scsi_tcm_loop",
        "scsi_iscsi",
        "scsi_vhci_usb",
        "scsi_xen",
        "scsi_no_ctrl_driver",
    ):
        def _setup_root_port():
            rp = root / "sys_devices" / "pci0000:00" / "0000:00:01.0"
            rp.mkdir(parents=True, exist_ok=True)
            if not (rp / "subsystem").exists():
                (rp / "subsystem").symlink_to(_bus_dir("pci"))
            if not (rp / "driver").exists():
                (rp / "driver").symlink_to(_drv_dir("pcieport"))
            (rp / "class").write_text("0x060400\n")
            return rp

        if mode == "scsi_ata_pci":
            rp = _setup_root_port()
            ctrl = rp / "0000:00:17.0"
            ctrl.mkdir(parents=True, exist_ok=True)
            host_dir = ctrl / "ata1" / "host0"
            (ctrl / "subsystem").symlink_to(_bus_dir("pci"))
            _write_pci_ids(ctrl, "0x8086", "0x010601")
            if not omit_controller_driver:
                (ctrl / "driver").symlink_to(_drv_dir(controller_driver or "ahci"))
        elif mode == "scsi_hba_pci":
            rp = _setup_root_port()
            ctrl = rp / "0000:03:00.0"
            ctrl.mkdir(parents=True, exist_ok=True)
            host_dir = ctrl / "host0"
            (ctrl / "subsystem").symlink_to(_bus_dir("pci"))
            if not omit_controller_driver:
                (ctrl / "driver").symlink_to(_drv_dir(controller_driver or "mpt3sas"))
        elif mode == "scsi_megaraid_sas":
            rp = _setup_root_port()
            ctrl = rp / "0000:03:00.0"
            ctrl.mkdir(parents=True, exist_ok=True)
            host_dir = ctrl / "host0"
            (ctrl / "subsystem").symlink_to(_bus_dir("pci"))
            if not omit_controller_driver:
                (ctrl / "driver").symlink_to(_drv_dir(controller_driver or "megaraid_sas"))
        elif mode == "scsi_unbound_under_pcieport":
            rp = _setup_root_port()
            ctrl = rp / "0000:03:00.0"
            ctrl.mkdir(parents=True, exist_ok=True)
            host_dir = ctrl / "host0"
            (ctrl / "subsystem").symlink_to(_bus_dir("pci"))
            # Intentionally NO driver symlink on `0000:03:00.0`; upstream `0000:00:01.0` has `pcieport`!
        elif mode == "scsi_pcieport_only":
            rp = _setup_root_port()
            host_dir = rp / "host0"
        elif mode in ("scsi_usb_pci", "scsi_usb_unbound_iface"):
            rp = _setup_root_port()
            ctrl = rp / "0000:00:14.0"
            ctrl.mkdir(parents=True, exist_ok=True)
            usb_dev = ctrl / "usb2" / "2-1"
            usb_iface = usb_dev / "2-1:1.0"
            host_dir = usb_iface / "host1"
            (ctrl / "subsystem").symlink_to(_bus_dir("pci"))
            if not omit_controller_driver:
                (ctrl / "driver").symlink_to(_drv_dir(controller_driver or "xhci_hcd"))
            usb_iface.mkdir(parents=True, exist_ok=True)
            (usb_dev / "subsystem").symlink_to(_bus_dir("usb"))
            (usb_iface / "subsystem").symlink_to(_bus_dir("usb"))
            if mode == "scsi_usb_pci":
                (usb_iface / "driver").symlink_to(_drv_dir("uas"))
        elif mode == "scsi_virtio":
            ctrl = root / "sys_devices" / "pci0000:00" / "0000:00:05.0"
            ctrl.mkdir(parents=True, exist_ok=True)
            virt = ctrl / "virtio2"
            host_dir = virt / "host0"
            (ctrl / "subsystem").symlink_to(_bus_dir("pci"))
            (ctrl / "driver").symlink_to(_drv_dir("virtio-pci"))
            virt.mkdir(parents=True, exist_ok=True)
            (virt / "subsystem").symlink_to(_bus_dir("virtio"))
            (virt / "driver").symlink_to(_drv_dir("virtio_scsi"))
        elif mode == "scsi_debug":
            host_dir = root / "sys_devices" / "pseudo_0" / "adapter0" / "host0"
            (host_dir.parent.parent).mkdir(parents=True, exist_ok=True)
            (host_dir.parent.parent / "driver").symlink_to(_drv_dir("scsi_debug"))
        elif mode == "scsi_hv_vmbus":
            vmb = root / "sys_devices" / "vmbus_0" / "00000000-0001"
            host_dir = vmb / "host0"
            vmb.mkdir(parents=True, exist_ok=True)
            (vmb / "subsystem").symlink_to(_bus_dir("vmbus"))
            (vmb / "driver").symlink_to(_drv_dir("hv_storvsc"))
        elif mode == "scsi_pvscsi":
            ctrl = root / "sys_devices" / "pci0000:00" / "0000:03:00.0"
            ctrl.mkdir(parents=True, exist_ok=True)
            host_dir = ctrl / "host0"
            (ctrl / "subsystem").symlink_to(_bus_dir("pci"))
            (ctrl / "driver").symlink_to(_drv_dir("vmw_pvscsi"))
        elif mode == "scsi_tcm_loop":
            host_dir = root / "sys_devices" / "tcm_loop_0" / "host0"
            host_dir.parent.mkdir(parents=True, exist_ok=True)
            (host_dir.parent / "driver").symlink_to(_drv_dir("tcm_loop"))
        elif mode == "scsi_iscsi":
            ctrl = root / "sys_devices" / "platform" / "host3"
            host_dir = ctrl / "session1" / "host3"
            ctrl.mkdir(parents=True, exist_ok=True)
            (ctrl / "subsystem").symlink_to(_bus_dir("platform"))
            (ctrl / "driver").symlink_to(_drv_dir("iscsi_tcp"))
        elif mode == "scsi_vhci_usb":
            ctrl = root / "sys_devices" / "platform" / "vhci_hcd.0"
            usb_dev = ctrl / "usb2" / "2-1"
            host_dir = usb_dev / "2-1:1.0" / "host1"
            ctrl.mkdir(parents=True, exist_ok=True)
            (ctrl / "subsystem").symlink_to(_bus_dir("platform"))
            (ctrl / "driver").symlink_to(_drv_dir("vhci_hcd"))
            usb_dev.mkdir(parents=True, exist_ok=True)
            (usb_dev / "subsystem").symlink_to(_bus_dir("usb"))
        elif mode == "scsi_xen":
            ctrl = root / "sys_devices" / "vbd-0"
            host_dir = ctrl / "host0"
            ctrl.mkdir(parents=True, exist_ok=True)
            (ctrl / "subsystem").symlink_to(_bus_dir("xen"))
            (ctrl / "driver").symlink_to(_drv_dir("xen_scsifront"))
        else:  # scsi_no_ctrl_driver
            ctrl = root / "sys_devices" / "pci0000:00" / "0000:00:17.0"
            ctrl.mkdir(parents=True, exist_ok=True)
            host_dir = ctrl / "ata1" / "host0"
            (ctrl / "subsystem").symlink_to(_bus_dir("pci"))
        lun_dir = host_dir / "target0:0:0" / "0:0:0:0"
        real_dev_dir = lun_dir / "block" / block_dev
        real_dev_dir.mkdir(parents=True, exist_ok=True)
        if scsi_proc_name is not None:
            pn = host_dir / "scsi_host" / host_dir.name / "proc_name"
            pn.parent.mkdir(parents=True, exist_ok=True)
            pn.write_text(f"{scsi_proc_name}\n")
        if scsi_vendor is not None:
            (lun_dir / "vendor").write_text(f"{scsi_vendor}\n")
        dev_dir = sys_block / block_dev
        dev_dir.symlink_to(real_dev_dir)
        device_target = lun_dir
        if not omit_device_dir:
            (real_dev_dir / "device").symlink_to(device_target)
    else:  # ide_pci
        ctrl = root / "sys_devices" / "pci0000:00" / "0000:00:01.1"
        ide_dev = ctrl / "ide0" / "0.0"
        real_dev_dir = ide_dev / "block" / block_dev
        real_dev_dir.mkdir(parents=True, exist_ok=True)
        (ctrl / "subsystem").symlink_to(_bus_dir("pci"))
        _write_pci_ids(ctrl, "0x8086", "0x01018a")
        if not omit_controller_driver:
            (ctrl / "driver").symlink_to(_drv_dir(controller_driver or "piix"))
        dev_dir = sys_block / block_dev
        dev_dir.symlink_to(real_dev_dir)
        device_target = ide_dev
        if not omit_device_dir:
            (real_dev_dir / "device").symlink_to(device_target)

    (dev_dir / "queue").mkdir(parents=True, exist_ok=True)
    (dev_dir / "stat").write_text("0 0 0 0 0 0 1024 0 0 0 0\n")
    _reg_dev(Path(os.path.realpath(dev_dir)), 259, 0)
    if not omit_device_dir:
        if not omit_model:
            (device_target / "model").write_text(raw_model)
        sub_link = device_target / "subsystem"
        if sub_link.is_symlink() or sub_link.exists():
            sub_link.unlink()
        if dangling_subsystem:
            sub_link.symlink_to(root / "no_such_subsystem")
        elif not omit_subsystem:
            sub_link.symlink_to(_bus_dir(bus_name))
    (dev_dir / "size").write_text(raw_size)
    (dev_dir / "queue/logical_block_size").write_text(f"{logical_block_size}\n")
    if block_dev_slaves:
        sdir = dev_dir / "slaves"
        sdir.mkdir(parents=True, exist_ok=True)
        for s in block_dev_slaves:
            (sdir / s).mkdir(exist_ok=True)
    for idx, part in enumerate(partitions, start=1):
        pdir = Path(os.path.realpath(dev_dir)) / part
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "partition").write_text(f"{idx}\n")
        _reg_dev(pdir, 259, idx)
    dm_minor = 0
    md_minor = 0
    for dm, slaves in (stacked_devices or {}).items():
        dm_dir = sys_block / dm
        (dm_dir / "queue").mkdir(parents=True, exist_ok=True)
        (dm_dir / "stat").write_text("0 0 0 0 0 0 1024 0 0 0 0\n")
        (dm_dir / "queue/logical_block_size").write_text(f"{logical_block_size}\n")
        if dm.startswith("md"):
            _reg_dev(dm_dir, 9, md_minor)
            md_minor += 1
            if md_bitmap_locations is not None and dm in md_bitmap_locations:
                bm_val = md_bitmap_locations[dm]
            else:
                bm_val = "none\n"
            if bm_val is not None:
                (dm_dir / "md/bitmap").mkdir(parents=True, exist_ok=True)
                (dm_dir / "md/bitmap/location").write_text(bm_val)
        else:
            _reg_dev(dm_dir, 253, dm_minor)
            dm_minor += 1
        slaves_dir = dm_dir / "slaves"
        slaves_dir.mkdir(parents=True, exist_ok=True)
        for s in slaves:
            (slaves_dir / s).mkdir(exist_ok=True)
    sp_minor = 100
    for parent_stacked, parts in (stacked_partitions or {}).items():
        for idx, p in enumerate(parts, start=1):
            pdir = sys_block / parent_stacked / p
            pdir.mkdir(parents=True, exist_ok=True)
            (pdir / "partition").write_text(f"{idx}\n")
            _reg_dev(pdir, 259, sp_minor)
            sp_minor += 1
    other_minor = 0
    for disk, dparts in (other_disks or {}).items():
        od = sys_block / disk
        (od / "queue").mkdir(parents=True, exist_ok=True)
        (od / "stat").write_text("0 0 0 0 0 0 1024 0 0 0 0\n")
        (od / "queue/logical_block_size").write_text("512\n")
        _reg_dev(od, 8, other_minor)
        for idx, p in enumerate(dparts, start=1):
            pdir = od / p
            pdir.mkdir(parents=True, exist_ok=True)
            (pdir / "partition").write_text(f"{idx}\n")
            _reg_dev(pdir, 8, other_minor + idx)
        other_minor += 16
    return sys_block


def _make_ext_superblock(mode: str = "internal") -> bytes:
    """Build a synthetic 2048-byte ext2/ext3/ext4 superblock image (magic 0xEF53 at 1024+0x38)."""
    if mode == "truncated":
        return b"\x00" * 512
    buf = bytearray(2048)
    sb_off = 1024
    if mode == "corrupt_magic":
        struct.pack_into("<H", buf, sb_off + 0x38, 0x1234)
        return bytes(buf)
    struct.pack_into("<H", buf, sb_off + 0x38, 0xEF53)
    compat = 0
    incompat = 0
    journal_inum = 0
    journal_dev = 0
    journal_uuid = b"\x00" * 16
    if mode == "internal":
        compat = 0x0004
        journal_inum = 8
    elif mode == "none":
        pass
    elif mode == "external_uuid":
        compat = 0x0004
        journal_uuid = b"FAKE_EXT_JRNL_ID"
    elif mode == "external_dev":
        compat = 0x0004
        journal_dev = 0x0801
    elif mode == "external_both_inum":
        compat = 0x0004
        journal_inum = 8
        journal_uuid = b"FAKE_EXT_JRNL_ID"
    elif mode == "external_inum0":
        compat = 0x0004
        journal_inum = 0
    elif mode == "journal_dev_incompat":
        incompat = 0x0008
    elif mode == "unexpected_meta_no_journal":
        journal_inum = 8
    else:
        raise ValueError(f"unknown ext superblock mode: {mode!r}")
    struct.pack_into("<I", buf, sb_off + 0x5C, compat)
    struct.pack_into("<I", buf, sb_off + 0x60, incompat)
    buf[sb_off + 0xD0 : sb_off + 0xE0] = journal_uuid
    struct.pack_into("<I", buf, sb_off + 0xE0, journal_inum)
    struct.pack_into("<I", buf, sb_off + 0xE4, journal_dev)
    return bytes(buf)


def _make_mock_dev_root(
    root: Path,
    nodes: tuple[str, ...] = (),
    symlinks: dict[str, str] | None = None,
    *,
    superblocks: dict[str, str | bytes] | None = None,
    default_superblock: str = "internal",
    unreadable_nodes: tuple[str, ...] = (),
) -> Path:
    """Create a synthetic `/dev`-shaped root with synthetic superblocks and relative symlinks."""
    dev_root = root / "dev_root"
    dev_root.mkdir(parents=True, exist_ok=True)
    default_sb_bytes = _make_ext_superblock(default_superblock)
    for n in nodes:
        p = dev_root / n
        p.parent.mkdir(parents=True, exist_ok=True)
        spec = (superblocks or {}).get(n)
        if spec is None:
            p.write_bytes(default_sb_bytes)
        elif isinstance(spec, bytes):
            p.write_bytes(spec)
        else:
            p.write_bytes(_make_ext_superblock(spec))
    for alias, target in (symlinks or {}).items():
        link = dev_root / alias
        link.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, link)
    for n in unreadable_nodes:
        (dev_root / n).chmod(0o000)
    return dev_root


def _make_mock_sys_fs_btrfs(
    root: Path,
    filesystems: dict[str, tuple[str, ...]] | None = None,
    *,
    devinfo_missing: dict[str, dict[int, str]] | None = None,
    devinfo_replace_target: dict[str, dict[int, str]] | None = None,
    extra_devinfo_ids: dict[str, tuple[int, ...]] | None = None,
    omit_devinfo: set[str] | frozenset[str] = frozenset(),
    omit_missing_file: dict[str, set[int]] | None = None,
    fewer_devinfo: dict[str, int] | None = None,
    unreadable_rel_paths: tuple[str, ...] = (),
) -> Path:
    """Create a synthetic `/sys/fs/btrfs`-shaped tree with `<fsid>/devices` and `devinfo`."""
    btrfs_root = root / "sys_fs_btrfs"
    btrfs_root.mkdir(parents=True, exist_ok=True)
    for fsid, members in (filesystems or {}).items():
        d_dir = btrfs_root / fsid / "devices"
        d_dir.mkdir(parents=True, exist_ok=True)
        for m in members:
            (d_dir / m).mkdir(parents=True, exist_ok=True)
        if fsid in omit_devinfo:
            continue
        di_root = btrfs_root / fsid / "devinfo"
        di_root.mkdir(parents=True, exist_ok=True)
        missing_map = (devinfo_missing or {}).get(fsid, {})
        replace_map = (devinfo_replace_target or {}).get(fsid, {})
        extra_ids = (extra_devinfo_ids or {}).get(fsid, ())
        omit_missing = (omit_missing_file or {}).get(fsid, set())
        base_count = (fewer_devinfo or {}).get(fsid, len(members))
        all_ids = set(range(1, base_count + 1)) | set(missing_map.keys()) | set(extra_ids)
        for devid in sorted(all_ids):
            di = di_root / str(devid)
            di.mkdir(parents=True, exist_ok=True)
            if devid not in omit_missing:
                (di / "missing").write_text(f"{missing_map.get(devid, '0')}\n")
            if devid in replace_map:
                (di / "replace_target").write_text(f"{replace_map[devid]}\n")
    for rel in unreadable_rel_paths:
        (btrfs_root / rel).chmod(0o000)
    return btrfs_root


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

    def test_valid_immutable_synthetic_fixtures_pass_strict_gate_and_summarise_cleanly(self):
        with _temp_root() as root:
            for runner in ("hosted-x86", "hosted-arm64", "unifi-arm64"):
                stage = _build_current_fixture(
                    root / runner, runner=runner, block_dev="nvme0n1", readonly=True
                )
                before_hashes = _snapshot_tree_hashes(stage)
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
                self.assertEqual(_snapshot_tree_hashes(stage), before_hashes)

    def test_current_summary_ignores_stale_sampled_rss_verdicts(self):
        with _temp_root() as root:
            stage = _build_current_fixture(root / "run", runner="hosted-x86")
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
        with _temp_root() as root:
            stage = _build_current_fixture(root / "stage", runner="hosted-arm64", readonly=True)
            for kind, fname in (
                ("ip_deltas", "ip_deltas.json"),
                ("rich_and_overrides", "rich_and_overrides.json"),
                ("compaction_ssd", "compaction_ssd_x86.json"),
                ("arm_cold_probe", "arm_cold_probe.json"),
            ):
                p = stage / fname
                raw = p.read_text()
                trunc = root / f"trunc_{fname}"
                trunc.write_text(raw[: len(raw) // 2])
                with self.assertRaisesRegex(vc.ValidationError, "malformed or truncated JSON"):
                    vc.validate_artifact(kind, trunc, schema="current", expected_arch="aarch64")

                garbage = root / f"garbage_{fname}"
                garbage.write_text(raw + "\nTRAILING_GARBAGE")
                with self.assertRaisesRegex(vc.ValidationError, "malformed or truncated JSON"):
                    vc.validate_artifact(kind, garbage, schema="current", expected_arch="aarch64")

            dup_key = root / "dup_key.json"
            dup_key.write_text('{"measurement": "ip_range_deltas", "measurement": "ip_range_deltas"}')
            with self.assertRaisesRegex(vc.ValidationError, "duplicate JSON object key"):
                vc.validate_ip_deltas(dup_key, schema="current")

    def test_live_window_negative_matrix_including_planned_batches_and_strict_json_types(self):
        with _temp_root() as root:
            base = _build_current_fixture(root / "base", runner="hosted-x86", readonly=True)
            src_live = base / "live_window.log"

            # 1. Omitted `planned_batches` on tight-delta repeats MUST be rejected!
            p_omit_pb = root / "omit_pb.log"
            p_omit_pb.write_bytes(src_live.read_bytes())

            def _omit_tight_pb(s):
                for r in s["rows"]:
                    if r["variant"] == "delta_layered_tight":
                        r.pop("planned_batches", None)

            _rewrite_stream_and_summary_log(p_omit_pb, "LIVE_ROW", "LIVE_SUMMARY", "rows", _omit_tight_pb)
            with self.assertRaisesRegex(vc.ValidationError, "planned_batches"):
                vc.validate_live_window(p_omit_pb, expected_repeats=5, schema="current", expected_arch="x86_64")

            # 1b. Empty dict entry and boolean batch_index in `planned_batches` rejected.
            p_empty_pb = root / "empty_pb.log"
            p_empty_pb.write_bytes(src_live.read_bytes())
            _rewrite_stream_and_summary_log(
                p_empty_pb,
                "LIVE_ROW",
                "LIVE_SUMMARY",
                "rows",
                lambda s: next(r for r in s["rows"] if r["variant"] == "delta_layered_tight")[
                    "planned_batches"
                ].__setitem__(0, {}),
            )
            with self.assertRaisesRegex(vc.ValidationError, "non-empty object"):
                vc.validate_live_window(p_empty_pb, expected_repeats=5, schema="current", expected_arch="x86_64")

            p_bool_pb = root / "bool_pb.log"
            p_bool_pb.write_bytes(src_live.read_bytes())
            _rewrite_stream_and_summary_log(
                p_bool_pb,
                "LIVE_ROW",
                "LIVE_SUMMARY",
                "rows",
                lambda s: next(r for r in s["rows"] if r["variant"] == "delta_layered_tight")[
                    "planned_batches"
                ][0].__setitem__("batch_index", False),
            )
            with self.assertRaisesRegex(vc.ValidationError, "batch_index"):
                vc.validate_live_window(p_bool_pb, expected_repeats=5, schema="current", expected_arch="x86_64")

            # 2. Missing / null window_p99_us rejected.
            p = root / "null_p99.log"
            p.write_bytes(src_live.read_bytes())
            _rewrite_stream_and_summary_log(
                p,
                "LIVE_ROW",
                "LIVE_SUMMARY",
                "rows",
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
                p_rss.write_bytes(src_live.read_bytes())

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
            p_pair.write_bytes(src_live.read_bytes())

            def _unpair(s):
                for r in s["rows"]:
                    if r["variant"] == "delta_layered_128_companions":
                        r["companion_count"] = r["companion_count"] + 1

            _rewrite_stream_and_summary_log(p_pair, "LIVE_ROW", "LIVE_SUMMARY", "rows", _unpair)
            with self.assertRaisesRegex(vc.ValidationError, "paired variants"):
                vc.validate_live_window(p_pair, expected_repeats=5, schema="current", expected_arch="x86_64")

    def test_heap_verify_continuity_typed_indices_and_peak_reconciliation_matrix(self):
        with _temp_root() as root:
            base = _build_current_fixture(root / "base", runner="hosted-x86", readonly=True)
            src_hv = base / "heap_verify.log"

            def _run_mut(name: str, mut, err_re: str):
                p = root / f"hv_{name}.log"
                p.write_bytes(src_hv.read_bytes())
                _rewrite_summary_log(p, "HEAP_VERIFY_SUMMARY", mut)
                with self.assertRaisesRegex(vc.ValidationError, err_re):
                    vc.validate_heap_verify(p, schema="current", expected_arch="x86_64")

            # 1. Batch peak 128 MiB above baseline with ZERO activation peak growth MUST be rejected!
            def _batch_128m_zero_act_growth(o):
                c = o["cases"][0]
                start_h = c["start_live_heap_bytes"]
                c["peak_live_heap_bytes"] = start_h
                c["delta_live_heap_bytes"] = 0
                c["excess_live_heap_vs_activation_plan_peak_bytes"] = (
                    0 - c["plan_peak_above_activation_start_bytes"]
                )
                c["reserve_covers_activation_live_heap_excess"] = (
                    c["excess_live_heap_vs_activation_plan_peak_bytes"] <= c["plan_reserve_bytes"]
                )
                b = c["per_batch_observations"][1]
                b["batch_peak_heap_bytes"] = start_h + 128 * (1 << 20)
                b["batch_heap_delta_from_boundary_bytes"] = (
                    b["batch_peak_heap_bytes"] - b["boundary_start_heap_bytes"]
                )
                b["batch_heap_delta_from_min_bytes"] = (
                    b["batch_peak_heap_bytes"] - b["batch_min_heap_bytes"]
                )
                b["batch_heap_excess_vs_planned_delta_from_boundary_bytes"] = (
                    b["batch_heap_delta_from_boundary_bytes"] - b["planned_batch_delta"]
                )
                b["batch_heap_excess_vs_planned_delta_from_min_bytes"] = (
                    b["batch_heap_delta_from_min_bytes"] - b["planned_batch_delta"]
                )
                b["reserve_covers_batch_heap_excess_from_min"] = False
                c["max_all_batch_heap_excess_from_min_bytes"] = max(
                    x["batch_heap_excess_vs_planned_delta_from_min_bytes"]
                    for x in c["per_batch_observations"]
                )
                if b["is_joining_batch"]:
                    c["max_joining_batch_heap_excess_from_min_bytes"] = b[
                        "batch_heap_excess_vs_planned_delta_from_min_bytes"
                    ]
                    c["reserve_covers_joining_batch_heap_excess"] = False

            _run_mut(
                "batch_128m_zero_act",
                _batch_128m_zero_act_growth,
                "peak_live_heap_bytes.*!= max per-batch",
            )

            # 2. Unreconciled phantom activation peak 128 MiB above all batch peaks MUST be rejected!
            def _phantom_act_peak(o):
                c = o["cases"][0]
                c["peak_live_heap_bytes"] = c["peak_live_heap_bytes"] + 128 * (1 << 20)
                c["delta_live_heap_bytes"] = c["peak_live_heap_bytes"] - c["start_live_heap_bytes"]
                c["excess_live_heap_vs_activation_plan_peak_bytes"] = (
                    c["delta_live_heap_bytes"] - c["plan_peak_above_activation_start_bytes"]
                )
                c["reserve_covers_activation_live_heap_excess"] = False

            _run_mut("phantom_act_peak", _phantom_act_peak, "peak_live_heap_bytes.*!= max per-batch")

            # 3. Boolean batch_index (`False` at 0 and `True` at 1) MUST be rejected!
            _run_mut(
                "bool_idx_0",
                lambda o: o["cases"][0]["per_batch_observations"][0].__setitem__("batch_index", False),
                "batch_index",
            )
            _run_mut(
                "bool_idx_1",
                lambda o: o["cases"][0]["per_batch_observations"][1].__setitem__("batch_index", True),
                "batch_index",
            )

            # 4. Leading continuity break (b[0].boundary_start_heap_bytes != start_live_heap_bytes)
            _run_mut(
                "leading_heap_gap",
                lambda o: o["cases"][0]["per_batch_observations"][0].__setitem__(
                    "boundary_start_heap_bytes", o["cases"][0]["start_live_heap_bytes"] + 4096
                ),
                "boundary_start_heap_bytes.*!= start_live_heap_bytes",
            )
            _run_mut(
                "leading_rss_gap",
                lambda o: o["cases"][0]["per_batch_observations"][0].__setitem__(
                    "boundary_start_rss_kib", o["cases"][0]["start_rss_kib"] + 4
                ),
                "boundary_start_rss_kib.*!= start_rss_kib",
            )

            # 5. Inter-batch continuity break (b[1].boundary_start != b[0].pub_end)
            _run_mut(
                "inter_batch_gap",
                lambda o: o["cases"][0]["per_batch_observations"][1].__setitem__(
                    "boundary_start_heap_bytes",
                    o["cases"][0]["per_batch_observations"][0]["pub_end_heap_bytes"] + 1024,
                ),
                "boundary_start_heap_bytes.*!= prior batch pub_end_heap_bytes",
            )

            # 6. Batch RSS peak 128 MiB above baseline with zero activation RSS growth rejected!
            def _batch_rss_exceeds_act(o):
                c = o["cases"][0]
                c["peak_rss_kib"] = c["start_rss_kib"]
                c["delta_rss_bytes"] = 0
                c["excess_rss_vs_activation_plan_peak_bytes"] = (
                    0 - c["plan_peak_above_activation_start_bytes"]
                )
                c["activation_rss_observed_relation_to_reserve"] = vc._expected_rss_relation(
                    c["excess_rss_vs_activation_plan_peak_bytes"], c["plan_reserve_bytes"]
                )

            _run_mut("rss_batch_gt_act", _batch_rss_exceeds_act, "peak_rss_kib.*< max per-batch RSS")

            # 7. Per-batch causal rise below `batch_peak - boundary_start` rejected!
            def _causal_under(o):
                b = o["cases"][0]["per_batch_observations"][0]
                b["batch_heap_delta_from_min_bytes"] = 0
                b["batch_heap_excess_vs_planned_delta_from_min_bytes"] = -b["planned_batch_delta"]

            _run_mut("causal_rise_under", _causal_under, "outside causal bounds")

            # 8. Non-monotone HWM backing (False -> True) rejected!
            def _hwm_non_mono(o):
                c = o["cases"][0]
                c["rss_vm_hwm_window_backed"] = False
                c["rss_vm_hwm_reset_error"] = "EPERM"
                c["activation_rss_measurement_kind"] = "proc_status_500us_sampled_observed"
                c["per_batch_observations"][0]["batch_rss_vm_hwm_backed"] = False
                c["per_batch_observations"][0]["batch_rss_from_boundary_measurement_kind"] = (
                    "proc_status_500us_sampled_observed"
                )
                c["per_batch_observations"][0]["batch_rss_from_min_measurement_kind"] = (
                    "proc_status_500us_sampled_observed"
                )

            _run_mut("hwm_non_mono", _hwm_non_mono, "after earlier HWM reset failure")

            # 9. Recomputed joining-batch reserve verdict lie rejected!
            def _lie_joining(o):
                c = next(x for x in o["cases"] if x["has_multi_step_joining_batch"])
                c["max_joining_batch_heap_excess_from_min_bytes"] = c["plan_reserve_bytes"] + 4096
                c["reserve_covers_joining_batch_heap_excess"] = False

            _run_mut("join_lie", _lie_joining, "max_joining_batch_heap_excess_from_min_bytes")

            def _lie_batch_verdict(o):
                c = next(x for x in o["cases"] if x["has_multi_step_joining_batch"])
                jb = next(b for b in c["per_batch_observations"] if b["is_joining_batch"])
                jb["reserve_covers_batch_heap_excess_from_min"] = not jb[
                    "reserve_covers_batch_heap_excess_from_min"
                ]

            _run_mut("batch_lie", _lie_batch_verdict, "reserve_covers_batch_heap_excess_from_min")

            # 10. Non-null RSS verdict (BOTH True AND False) rejected at activation, joining, and batch!
            for field, target in (
                ("reserve_covers_activation_rss_excess", "case"),
                ("reserve_covers_joining_batch_rss_excess_from_boundary", "case"),
                ("reserve_covers_joining_batch_rss_excess_from_min", "case"),
                ("reserve_covers_batch_rss_excess_from_boundary", "batch"),
                ("reserve_covers_batch_rss_excess_from_min", "batch"),
            ):
                for bad_v in (True, False):
                    _run_mut(
                        f"{field}_{bad_v}",
                        lambda obj, f=field, t=target, v=bad_v: (
                            obj["cases"][0].__setitem__(f, v)
                            if t == "case"
                            else obj["cases"][0]["per_batch_observations"][0].__setitem__(f, v)
                        ),
                        f"{field}.*must be null",
                    )

    def test_overrides_revert_and_revert_verify_empty_plan_entries_and_strict_types(self):
        with _temp_root() as root:
            base = _build_current_fixture(root / "base", runner="hosted-x86", readonly=True)

            # 1. Empty `{}` revert-plan entries rejected in BOTH overrides_revert and revert_verify!
            p_ov_empty = root / "ov_empty_pb.log"
            p_ov_empty.write_bytes((base / "overrides_revert.log").read_bytes())
            _rewrite_stream_and_summary_log(
                p_ov_empty,
                "OVERRIDES_REVERT_CASE",
                "OVERRIDES_REVERT_SUMMARY",
                "cases",
                lambda o: o["cases"][0]["planned_batches"].__setitem__(0, {}),
            )
            with self.assertRaisesRegex(vc.ValidationError, "non-empty object"):
                vc.validate_overrides_revert(p_ov_empty, expected_repeats=5, schema="current", expected_arch="x86_64")

            p_rv_empty = root / "rv_empty_pb.log"
            p_rv_empty.write_bytes((base / "revert_verify.log").read_bytes())
            _rewrite_summary_log(
                p_rv_empty,
                "REVERT_VERIFY_SUMMARY",
                lambda o: o["cases"][0]["planned_batches"].__setitem__(0, {}),
            )
            with self.assertRaisesRegex(vc.ValidationError, "non-empty object"):
                vc.validate_revert_verify(p_rv_empty, schema="current", expected_arch="x86_64")

            # 1b. Revert executed_ran forward/revert split mismatch rejected!
            p_rv_split = root / "rv_bad_split.log"
            p_rv_split.write_bytes((base / "revert_verify.log").read_bytes())
            _rewrite_summary_log(
                p_rv_split,
                "REVERT_VERIFY_SUMMARY",
                lambda o: o["cases"][0]["executed_ran"].__setitem__(2, ["b hot shard 2"]),
            )
            with self.assertRaisesRegex(vc.ValidationError, "forward/revert split"):
                vc.validate_revert_verify(p_rv_split, schema="current", expected_arch="x86_64")

            # 2. Streamed `false` vs numeric `0` in OVERRIDES_REVERT_CASE vs OVERRIDES_REVERT_SUMMARY!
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
                p.write_bytes((base / "overrides_revert.log").read_bytes())
                _rewrite_stream_and_summary_log(
                    p,
                    "OVERRIDES_REVERT_CASE",
                    "OVERRIDES_REVERT_SUMMARY",
                    "cases",
                    lambda o, k=arr_key: o["cases"][0][k].pop(),
                )
                with self.assertRaisesRegex(vc.ValidationError, f"{arr_key}.*expected 5 samples"):
                    vc.validate_overrides_revert(p, expected_repeats=5, schema="current", expected_arch="x86_64")

    def test_production_binary_sha256_checked_across_all_live_artifacts(self):
        with _temp_root() as root:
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

    def test_live_storage_rejects_a_substitute_btrfs_member_tree(self):
        with _temp_root() as root:
            sb = _make_mock_sys_block(root / "mix", "nvme0n1", partitions=("nvme0n1p1",))
            dr = _make_mock_dev_root(root / "mix", nodes=("nvme0n1", "nvme0n1p1"))
            sdb = root / "mix" / "sys_dev_block"
            mi = root / "mix" / "mountinfo"
            mi.write_text(f"1 0 259:1 / {os.path.realpath(root)} rw - ext4 /dev/nvme0n1p1 rw\n")
            fake_btrfs = _make_mock_sys_fs_btrfs(root / "members", {"FAKE-FSID-MIX": ("nvme0n1p1",)})

            # Default live mode (`allow_fixture_roots=False`) MUST require ALL five system evidence
            # roots together, refusing every substitute or mixed system+fixture combination!
            for label, kwargs in (
                ("substitute_btrfs_only", {"sys_fs_btrfs_dir": fake_btrfs}),
                ("system_sys_block_with_fixture_dev", {"dev_root": dr}),
                (
                    "system_sys_block_with_fixture_dev_and_btrfs",
                    {"dev_root": dr, "sys_fs_btrfs_dir": fake_btrfs},
                ),
                ("fixture_sys_block_with_system_dev", {"sys_block_dir": sb}),
                (
                    "all_fixture_roots_without_explicit_opt_in",
                    {
                        "sys_block_dir": sb,
                        "dev_root": dr,
                        "sys_fs_btrfs_dir": fake_btrfs,
                        "mountinfo_path": mi,
                        "sys_dev_block_dir": sdb,
                    },
                ),
            ):
                with self.subTest(live_mixed=label):
                    with self.assertRaisesRegex(
                        vc.ValidationError, "requires all system evidence roots together"
                    ):
                        vc.resolve_storage_lineage(
                            "/dev/nvme0n1p1",
                            "btrfs",
                            "nvme0n1",
                            mount_options="rw,relatime",
                            target_path=root,
                            **kwargs,
                        )

            # Even with explicit `allow_fixture_roots=True`, mixing ANY system root with fixture
            # roots is forbidden!
            for label, ft, kwargs in (
                (
                    "fixture_opt_in_with_system_sys_block",
                    "btrfs",
                    {"sys_block_dir": "/sys/block", "dev_root": dr, "sys_fs_btrfs_dir": fake_btrfs},
                ),
                (
                    "fixture_opt_in_with_system_dev",
                    "ext4",
                    {"sys_block_dir": sb, "dev_root": "/dev"},
                ),
                (
                    "fixture_opt_in_with_system_btrfs",
                    "btrfs",
                    {"sys_block_dir": sb, "dev_root": dr, "sys_fs_btrfs_dir": "/sys/fs/btrfs"},
                ),
                (
                    "fixture_opt_in_with_system_mountinfo",
                    "ext4",
                    {
                        "sys_block_dir": sb,
                        "dev_root": dr,
                        "target_path": root,
                        "mountinfo_path": "/proc/self/mountinfo",
                        "sys_dev_block_dir": sdb,
                    },
                ),
                (
                    "fixture_opt_in_with_system_sys_dev_block",
                    "ext4",
                    {
                        "sys_block_dir": sb,
                        "dev_root": dr,
                        "target_path": root,
                        "mountinfo_path": mi,
                        "sys_dev_block_dir": "/sys/dev/block",
                    },
                ),
            ):
                with self.subTest(fixture_mixed=label):
                    with self.assertRaisesRegex(
                        vc.ValidationError, "mixed system and fixture storage evidence roots"
                    ):
                        vc.resolve_storage_lineage(
                            "/dev/nvme0n1p1",
                            ft,
                            "nvme0n1",
                            mount_options="rw,relatime",
                            allow_fixture_roots=True,
                            **kwargs,
                        )

    def test_two_device_btrfs_substitution_redaction_and_chroot_mountinfo_controls(self):
        with _temp_root() as root:
            # 1) Real two-device substitution fixture refused both in live host mode (substituting
            #    a fake single-device `--sys-fs-btrfs` tree via API and CLI, AND mixed system
            #    `/sys/block` + fixture `--dev-root`/`--sys-fs-btrfs`) AND when kernel
            #    `BTRFS_IOC_FS_INFO` reports 2 devices vs a 1-device sysfs tree.
            fake_single_btrfs = _make_mock_sys_fs_btrfs(
                root / "fake_sub_btrfs",
                {"FAKE-TWO-DEV-FSID-1111": ("nvme0n1p1",)},
            )
            fake_dev_mix = _make_mock_dev_root(root / "fake_dev_mix", nodes=("nvme0n1", "nvme0n1p1"))
            for mix_label, extra_args in (
                ("sub_btrfs_live", ["--sys-fs-btrfs", str(fake_single_btrfs)]),
                (
                    "mixed_sys_block_fixture_dev_and_btrfs",
                    ["--dev-root", str(fake_dev_mix), "--sys-fs-btrfs", str(fake_single_btrfs)],
                ),
            ):
                with self.subTest(cli_live_mix=mix_label):
                    cli_live = subprocess.run(
                        [
                            sys.executable,
                            str(PLAN153_DIR / "verify_campaign.py"),
                            "check-storage",
                            "/dev/nvme0n1p1",
                            "btrfs",
                            "nvme0n1",
                            "--mount-options",
                            "rw,relatime",
                            "--target-path",
                            str(root),
                            *extra_args,
                        ],
                        capture_output=True,
                        text=True,
                    )
                    self.assertNotEqual(cli_live.returncode, 0)
                    self.assertEqual(cli_live.stdout, "")
                    self.assertIn("all system evidence roots together", cli_live.stderr)
                    self.assertNotIn("Traceback", cli_live.stderr)
                    self.assertNotIn("FAKE-", cli_live.stderr)
                    self.assertNotIn(str(root), cli_live.stderr)

            # Offline/mock two-device substitution (explicit `--allow-fixture-roots` + `--target-mount-id`):
            # kernel reports 2 devices vs 1-device sysfs tree, AND real two-device tree spanning two disks.
            sb = _make_mock_sys_block(
                root / "two_dev",
                "nvme0n1",
                partitions=("nvme0n1p1",),
                other_disks={"sda": ("sda1",)},
            )
            dr = _make_mock_dev_root(root / "two_dev", nodes=("nvme0n1", "nvme0n1p1", "sda", "sda1"))
            sdb = root / "two_dev" / "sys_dev_block"
            work_dir = root / "two_dev" / "work"
            work_dir.mkdir(parents=True)
            mi = root / "two_dev" / "mountinfo"
            mi.write_text(
                f"1 0 259:0 / / rw,relatime - ext4 /dev/nvme0n1 rw\n"
                f"2 1 0:42 /@work {os.path.realpath(work_dir)} rw,relatime - btrfs /dev/nvme0n1p1 rw,ssd\n"
            )
            cli_two_sub = subprocess.run(
                [
                    sys.executable,
                    str(PLAN153_DIR / "verify_campaign.py"),
                    "check-storage",
                    "/dev/nvme0n1p1",
                    "btrfs",
                    "nvme0n1",
                    "--allow-fixture-roots",
                    "--sys-block",
                    str(sb),
                    "--dev-root",
                    str(dr),
                    "--sys-fs-btrfs",
                    str(fake_single_btrfs),
                    "--target-path",
                    str(work_dir),
                    "--mountinfo",
                    str(mi),
                    "--sys-dev-block",
                    str(sdb),
                    "--target-st-dev",
                    "0:42",
                    "--target-mount-id",
                    "2",
                    "--btrfs-fs-info",
                    "FAKE-TWO-DEV-FSID-1111:2",
                    "--mount-options",
                    "rw,relatime",
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(cli_two_sub.returncode, 0)
            self.assertEqual(cli_two_sub.stdout, "")
            self.assertIn("BTRFS_IOC_FS_INFO reports 2 devices", cli_two_sub.stderr)
            self.assertNotIn("FAKE-", cli_two_sub.stderr)
            self.assertNotIn(str(root), cli_two_sub.stderr)

            real_two_btrfs = _make_mock_sys_fs_btrfs(
                root / "real_two_btrfs",
                {"FAKE-TWO-DEV-FSID-2222": ("nvme0n1p1", "sda1")},
            )
            cli_two_real = subprocess.run(
                [
                    sys.executable,
                    str(PLAN153_DIR / "verify_campaign.py"),
                    "check-storage",
                    "/dev/nvme0n1p1",
                    "btrfs",
                    "nvme0n1",
                    "--allow-fixture-roots",
                    "--sys-block",
                    str(sb),
                    "--dev-root",
                    str(dr),
                    "--sys-fs-btrfs",
                    str(real_two_btrfs),
                    "--target-path",
                    str(work_dir),
                    "--mountinfo",
                    str(mi),
                    "--sys-dev-block",
                    str(sdb),
                    "--target-st-dev",
                    "0:42",
                    "--target-mount-id",
                    "2",
                    "--btrfs-fs-info",
                    "FAKE-TWO-DEV-FSID-2222:2",
                    "--mount-options",
                    "rw,relatime",
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(cli_two_real.returncode, 0)
            self.assertEqual(cli_two_real.stdout, "")
            self.assertIn("unrelated block device", cli_two_real.stderr)
            self.assertNotIn("FAKE-", cli_two_real.stderr)
            self.assertNotIn(str(root), cli_two_real.stderr)

            # 2) Unreadable `slaves` directory (`chmod 000`) AND non-UTF-8 sysfs text files
            #    MUST NOT emit a Python traceback or private path on stdout OR stderr!
            sb_perm = _make_mock_sys_block(
                root / "perm_slaves",
                "nvme0n1",
                partitions=("nvme0n1p1",),
                stacked_devices={"dm-0": ("nvme0n1p1",)},
            )
            dr_perm = _make_mock_dev_root(root / "perm_slaves", nodes=("nvme0n1", "nvme0n1p1", "dm-0"))
            for dev_target, mount_src in (("nvme0n1", "/dev/nvme0n1p1"), ("dm-0", "/dev/dm-0")):
                slaves_dir = sb_perm / dev_target / "slaves"
                slaves_dir.mkdir(exist_ok=True)
                with self.subTest(unreadable_slaves=dev_target), _deny_access_path(slaves_dir):
                    with self.assertRaisesRegex(vc.ValidationError, "cannot list /sys/block/.*/slaves") as cm:
                        vc.resolve_storage_lineage(
                            mount_src,
                            "ext4",
                            "nvme0n1",
                            sys_block_dir=str(sb_perm),
                            dev_root=str(dr_perm),
                            mount_options="rw,relatime",
                            allow_fixture_roots=True,
                        )
                    self.assertNotIn(str(root), str(cm.exception))
                    if _chmod_000_enforces_eacces():
                        cli_perm = subprocess.run(
                            [
                                sys.executable,
                                str(PLAN153_DIR / "verify_campaign.py"),
                                "check-storage",
                                mount_src,
                                "ext4",
                                "nvme0n1",
                                "--allow-fixture-roots",
                                "--sys-block",
                                str(sb_perm),
                                "--dev-root",
                                str(dr_perm),
                                "--mount-options",
                                "rw,relatime",
                            ],
                            capture_output=True,
                            text=True,
                        )
                        self.assertNotEqual(cli_perm.returncode, 0)
                        self.assertEqual(cli_perm.stdout, "")
                        self.assertIn("cannot list /sys/block/", cli_perm.stderr)
                        self.assertNotIn("Traceback", cli_perm.stderr)
                        self.assertNotIn(str(root), cli_perm.stderr)

            # 2b) Non-UTF-8 bytes in sysfs text files (`model`, `stat`, `logical_block_size`,
            #     PCI `class`, and Btrfs `devinfo/1/missing`) -> redacted `not valid UTF-8` error
            #     with ZERO traceback and ZERO private paths!
            for bad_utf8_label, corrupt_fn, fs_type in (
                (
                    "sysfs_model",
                    lambda sb_d, _b_d: (Path(os.path.realpath(sb_d / "nvme0n1" / "device")) / "model").write_bytes(b"\xff\xfe\x80\n"),
                    "ext4",
                ),
                (
                    "sysfs_stat",
                    lambda sb_d, _b_d: (sb_d / "nvme0n1" / "stat").write_bytes(b"\xff\xfe\n"),
                    "ext4",
                ),
                (
                    "sysfs_logical_block_size",
                    lambda sb_d, _b_d: (sb_d / "nvme0n1" / "queue" / "logical_block_size").write_bytes(b"\xff\x80\n"),
                    "ext4",
                ),
                (
                    "sysfs_pci_class",
                    lambda sb_d, _b_d: (Path(os.path.realpath(sb_d / "nvme0n1" / "device" / "device")) / "class").write_bytes(b"\xff\x80\n"),
                    "ext4",
                ),
                (
                    "sysfs_btrfs_devinfo_missing",
                    lambda _sb_d, b_d: (b_d / "FAKE-UTF8-FSID" / "devinfo" / "1" / "missing").write_bytes(b"\xff\x80\n"),
                    "btrfs",
                ),
            ):
                with self.subTest(bad_sysfs_utf8=bad_utf8_label):
                    u_root = root / f"utf8_{bad_utf8_label}"
                    sb_u = _make_mock_sys_block(u_root, "nvme0n1", partitions=("nvme0n1p1",))
                    dr_u = _make_mock_dev_root(u_root, nodes=("nvme0n1", "nvme0n1p1"))
                    btrfs_u = _make_mock_sys_fs_btrfs(u_root / "btrfs", {"FAKE-UTF8-FSID": ("nvme0n1p1",)})
                    corrupt_fn(sb_u, btrfs_u)
                    cli_utf8 = subprocess.run(
                        [
                            sys.executable,
                            str(PLAN153_DIR / "verify_campaign.py"),
                            "check-storage",
                            "/dev/nvme0n1p1",
                            fs_type,
                            "nvme0n1",
                            "--allow-fixture-roots",
                            "--sys-block",
                            str(sb_u),
                            "--dev-root",
                            str(dr_u),
                            "--sys-fs-btrfs",
                            str(btrfs_u),
                            "--mount-options",
                            "rw,relatime",
                        ],
                        capture_output=True,
                        text=True,
                    )
                    self.assertNotEqual(cli_utf8.returncode, 0)
                    self.assertEqual(cli_utf8.stdout, "")
                    self.assertIn("not valid UTF-8", cli_utf8.stderr)
                    self.assertNotIn("Traceback", cli_utf8.stderr)
                    self.assertNotIn(str(root), cli_utf8.stderr)
                    self.assertNotIn("FAKE-", cli_utf8.stderr)

            # 3) Offline `--schema current` rejects BOTH disallowed keys AND invalid values on
            #    allowed keys in `machine.txt` (including `/dev/disk/by-id` marker as `CPU(s)`,
            #    non-UTF-8 `machine.txt`, etc.) WITHOUT echoing untrusted text or private paths!
            for bad_label, bad_line, expected_err in (
                ("bios_model_name", "BIOS Model name: FAKE-BIOS-MODEL-SECRET-7777", "disallowed metadata"),
                ("indented_bios_model_name", "    BIOS Model name: FAKE-INDENTED-BIOS-7778", "disallowed metadata"),
                ("bios_vendor_id", "BIOS Vendor ID: FAKE-BIOS-VENDOR-8888", "disallowed metadata"),
                ("hypervisor_vendor", "Hypervisor vendor: FAKE-HYPERVISOR-9999", "disallowed metadata"),
                ("unknown_kv_field", "host_secret_key=FAKE-HOST-SECRET-6666", "disallowed metadata"),
                ("smart_log_line", "critical_warning : 0 FAKE-SMART-5555", "disallowed metadata"),
                ("by_id_as_cpus", "CPU(s): /dev/disk/by-id/FAKE-CPU-MARKER-1111", "invalid value for 'CPU(s)'"),
                ("zero_cpus", "CPU(s): 0", "invalid value for 'CPU(s)'"),
                ("by_id_as_arch", "Architecture: aarch64 /dev/disk/by-id/FAKE-ARCH-2222", "invalid value for 'Architecture'"),
                ("by_id_as_vendor_id", "Vendor ID: /dev/disk/by-uuid/FAKE-VENDOR-3333", "invalid value for 'Vendor ID'"),
                ("by_id_as_model_name", "Model name: /dev/disk/by-id/FAKE-MODEL-4444", "invalid value for 'Model name'"),
                ("uuid_as_model_name", "Model name: 11111111-2222-3333-4444-555555555555", "invalid value for 'Model name'"),
            ):
                with self.subTest(bad_machine_line=bad_label):
                    st_bad = _build_current_fixture(
                        root / f"bad_m_{bad_label}", runner="unifi-arm64", readonly=False
                    )
                    m_path = st_bad / "machine.txt"
                    m_path.write_text(m_path.read_text() + bad_line + "\n")
                    cli_bad_m = subprocess.run(
                        [
                            sys.executable,
                            str(PLAN153_DIR / "verify_campaign.py"),
                            "stage",
                            str(st_bad),
                            "--runner",
                            "unifi-arm64",
                            "--schema",
                            "current",
                        ],
                        capture_output=True,
                        text=True,
                    )
                    self.assertNotEqual(cli_bad_m.returncode, 0)
                    self.assertEqual(cli_bad_m.stdout, "")
                    self.assertIn(expected_err, cli_bad_m.stderr)
                    self.assertNotIn("FAKE-", cli_bad_m.stderr)
                    self.assertNotIn("11111111-2222", cli_bad_m.stderr)
                    self.assertNotIn(str(root), cli_bad_m.stderr)
                    self.assertNotIn("Traceback", cli_bad_m.stderr)

            # 3b) Replace allowed KV values with poisoned strings (`date_utc`, `product_sha`,
            #     `uname`, `nproc`, `rustc`, `edge_prod_features`, `cgroup_*`, `cpu0_*`) AND
            #     non-UTF-8 `machine.txt` -> all refused with zero leak/traceback!
            for kv_key, bad_val, expected_err in (
                ("date_utc", "not-utc /dev/disk/by-id/FAKE-DATE", "invalid value for 'date_utc'"),
                ("product_sha", "FAKE-NOT-HEX-SHA", "invalid value for 'product_sha'"),
                ("uname", "Linux 6.1.0 aarch64 GNU/Linux FAKE-HOSTNAME", "invalid value for 'uname'"),
                ("nproc", "4 /dev/disk/by-id/FAKE-NPROC", "invalid value for 'nproc'"),
                ("rustc", "rustc 1.100.0 (/dev/disk/by-id/FAKE-RUSTC)", "invalid value for 'rustc'"),
                ("edge_prod_features", "/dev/disk/by-id/FAKE-FEATS", "invalid value for 'edge_prod_features'"),
            ):
                with self.subTest(bad_machine_kv=kv_key):
                    st_kv = _build_current_fixture(
                        root / f"bad_kv_{kv_key}", runner="unifi-arm64", readonly=False
                    )
                    m_path = st_kv / "machine.txt"
                    updated = [
                        f"{kv_key}={bad_val}" if l.startswith(f"{kv_key}=") else l
                        for l in m_path.read_text().splitlines()
                    ]
                    m_path.write_text("\n".join(updated) + "\n")
                    cli_kv = subprocess.run(
                        [
                            sys.executable,
                            str(PLAN153_DIR / "verify_campaign.py"),
                            "machine",
                            str(m_path),
                            "--runner",
                            "unifi-arm64",
                            "--schema",
                            "current",
                        ],
                        capture_output=True,
                        text=True,
                    )
                    self.assertNotEqual(cli_kv.returncode, 0)
                    self.assertEqual(cli_kv.stdout, "")
                    self.assertIn(expected_err, cli_kv.stderr)
                    self.assertNotIn("FAKE-", cli_kv.stderr)
                    self.assertNotIn(str(root), cli_kv.stderr)
                    self.assertNotIn("Traceback", cli_kv.stderr)

            non_utf8_m = root / "bad_utf8_machine.txt"
            non_utf8_m.write_bytes(b"date_utc=2026-12-06T00:00:00Z\n\xff\xfe\n")
            cli_m_utf8 = subprocess.run(
                [
                    sys.executable,
                    str(PLAN153_DIR / "verify_campaign.py"),
                    "machine",
                    str(non_utf8_m),
                    "--runner",
                    "hosted-x86",
                    "--schema",
                    "current",
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(cli_m_utf8.returncode, 0)
            self.assertEqual(cli_m_utf8.stdout, "")
            self.assertIn("not valid UTF-8", cli_m_utf8.stderr)
            self.assertNotIn(str(root), cli_m_utf8.stderr)
            self.assertNotIn("Traceback", cli_m_utf8.stderr)

            # 4) Python mountinfo reader binds directly to opened-fd `mount_id`, tolerates
            #    unrelated non-UTF-8 mount paths AND no-root chroot mounts, distinguishes hidden
            #    vs actually visible nested external-parent mounts, and rejects mount ID mismatches.
            ch_root = root / "chroot_mi"
            sb_ch = _make_mock_sys_block(ch_root, "nvme0n1", partitions=("nvme0n1p1", "nvme0n1p2"))
            dr_ch = _make_mock_dev_root(ch_root, nodes=("nvme0n1", "nvme0n1p1", "nvme0n1p2"))
            sdb_ch = ch_root / "sys_dev_block"
            ch_work = ch_root / "work"
            ch_sub = ch_work / "sub"
            ch_other = ch_root / "other"
            ch_sub.mkdir(parents=True)
            ch_other.mkdir(parents=True)
            ch_work_c = os.path.realpath(ch_work)
            ch_sub_c = os.path.realpath(ch_sub)
            mi_ch = ch_root / "mountinfo"

            # 4a) No-root chroot with `/work` (60, external parent 999, nvme0n1p1) over older
            #     hidden `/work/sub` (61, external parent 998, nvme0n1p2) + unrelated non-UTF-8:
            #     - Hidden sub (`target_mount_id=60`, `259:1`) binds to visible `nvme0n1p1`!
            #     - Actually visible nested sub (`target_mount_id=61`, `259:2`) binds to `nvme0n1p2`!
            mi_bytes_ext = (
                b"50 999 0:70 / /mnt/unrelated-\xff-\x80 rw - tmpfs tmpfs rw\n"
                + f"61 998 259:2 / {ch_sub_c} rw,relatime - ext4 /dev/nvme0n1p2 rw\n".encode("utf-8")
                + f"60 999 259:1 / {ch_work_c} rw,relatime - ext4 /dev/nvme0n1p1 rw\n".encode("utf-8")
            )
            mi_ch.write_bytes(mi_bytes_ext)
            res_hidden_sub = vc.resolve_storage_lineage(
                "/dev/nvme0n1p1",
                "ext4",
                "nvme0n1",
                sys_block_dir=str(sb_ch),
                dev_root=str(dr_ch),
                target_path=str(ch_sub),
                mountinfo_path=str(mi_ch),
                sys_dev_block_dir=str(sdb_ch),
                fixture_identity=vc.FixtureMountIdentity(target_st_dev="259:1", target_mount_id=60),
                mount_options="rw,relatime",
                allow_fixture_roots=True,
            )
            self.assertEqual(res_hidden_sub["mount_resolved"], "/dev/nvme0n1p1")
            res_visible_sub = vc.resolve_storage_lineage(
                "/dev/nvme0n1p2",
                "ext4",
                "nvme0n1",
                sys_block_dir=str(sb_ch),
                dev_root=str(dr_ch),
                target_path=str(ch_sub),
                mountinfo_path=str(mi_ch),
                sys_dev_block_dir=str(sdb_ch),
                fixture_identity=vc.FixtureMountIdentity(target_st_dev="259:2", target_mount_id=61),
                mount_options="rw,relatime",
                allow_fixture_roots=True,
            )
            self.assertEqual(res_visible_sub["mount_resolved"], "/dev/nvme0n1p2")

            # Mount ID mismatches fail closed: absent mount_id, out-of-prefix mount_id, st_dev mismatch!
            for mid_label, tpath, mid, stdev, err_re in (
                ("absent_mount_id", ch_sub, 9999, "259:1", "mount_id is not present in mountinfo"),
                ("unrelated_mount_id", ch_sub, 50, "0:70", "does not lie under its mountinfo mount point"),
                ("other_path_outside_mount", ch_other, 60, "259:1", "does not lie under its mountinfo mount point"),
                ("mount_id_st_dev_mismatch", ch_sub, 61, "259:1", "target st_dev disagrees"),
            ):
                with self.subTest(mount_id_mismatch=mid_label):
                    with self.assertRaisesRegex(vc.ValidationError, err_re):
                        vc.resolve_storage_lineage(
                            "/dev/nvme0n1p1",
                            "ext4",
                            "nvme0n1",
                            sys_block_dir=str(sb_ch),
                            dev_root=str(dr_ch),
                            target_path=str(tpath),
                            mountinfo_path=str(mi_ch),
                            sys_dev_block_dir=str(sdb_ch),
                            fixture_identity=vc.FixtureMountIdentity(target_st_dev=stdev, target_mount_id=mid),
                            mount_options="rw,relatime",
                            allow_fixture_roots=True,
                        )

            # 4b) In-table nested child (`61` has parent `60`): passing visible `61` succeeds,
            #     while passing parent `60` for `/work/sub` fails closed as a mount_id mismatch!
            mi_bytes = (
                b"50 999 0:70 / /mnt/unrelated-\xff-\x80 rw - tmpfs tmpfs rw\n"
                + f"60 999 259:1 / {ch_work_c} rw,relatime - ext4 /dev/nvme0n1p1 rw\n".encode("utf-8")
                + f"61 60 259:2 / {ch_sub_c} rw,relatime - ext4 /dev/nvme0n1p2 rw\n".encode("utf-8")
            )
            mi_ch.write_bytes(mi_bytes)
            res_ch2 = vc.resolve_storage_lineage(
                "/dev/nvme0n1p2",
                "ext4",
                "nvme0n1",
                sys_block_dir=str(sb_ch),
                dev_root=str(dr_ch),
                target_path=str(ch_sub),
                mountinfo_path=str(mi_ch),
                sys_dev_block_dir=str(sdb_ch),
                fixture_identity=vc.FixtureMountIdentity(target_st_dev="259:2", target_mount_id=61),
                mount_options="rw,relatime",
                allow_fixture_roots=True,
            )
            self.assertEqual(res_ch2["mount_resolved"], "/dev/nvme0n1p2")
            with self.assertRaisesRegex(vc.ValidationError, "disagrees with visible child mount"):
                vc.resolve_storage_lineage(
                    "/dev/nvme0n1p1",
                    "ext4",
                    "nvme0n1",
                    sys_block_dir=str(sb_ch),
                    dev_root=str(dr_ch),
                    target_path=str(ch_sub),
                    mountinfo_path=str(mi_ch),
                    sys_dev_block_dir=str(sdb_ch),
                    fixture_identity=vc.FixtureMountIdentity(target_st_dev="259:1", target_mount_id=60),
                    mount_options="rw,relatime",
                    allow_fixture_roots=True,
                )

            # 4c) Overmount safeguards STILL HOLD in chroot/no-`/` mode (both visible overmount
            #     `62`/`63` AND stale hidden submount `61`/`64`)!
            mi_ch.write_bytes(
                mi_bytes
                + f"62 60 0:65 / {ch_work_c} rw,nosuid - tmpfs tmpfs rw\n".encode("utf-8")
            )
            with self.assertRaisesRegex(vc.ValidationError, "non-block / virtual filesystem"):
                vc.resolve_storage_lineage(
                    "/dev/nvme0n1p2",
                    "ext4",
                    "nvme0n1",
                    sys_block_dir=str(sb_ch),
                    dev_root=str(dr_ch),
                    target_path=str(ch_sub),
                    mountinfo_path=str(mi_ch),
                    sys_dev_block_dir=str(sdb_ch),
                    fixture_identity=vc.FixtureMountIdentity(target_st_dev="0:65", target_mount_id=62),
                    mount_options="rw,relatime",
                    allow_fixture_roots=True,
                )
            with self.assertRaisesRegex(vc.ValidationError, "hidden beneath an overmount"):
                vc.resolve_storage_lineage(
                    "/dev/nvme0n1p2",
                    "ext4",
                    "nvme0n1",
                    sys_block_dir=str(sb_ch),
                    dev_root=str(dr_ch),
                    target_path=str(ch_sub),
                    mountinfo_path=str(mi_ch),
                    sys_dev_block_dir=str(sdb_ch),
                    fixture_identity=vc.FixtureMountIdentity(target_st_dev="259:2", target_mount_id=61),
                    mount_options="rw,relatime",
                    allow_fixture_roots=True,
                )

            mi_ch.write_bytes(
                f"60 999 259:1 / {ch_work_c} rw,relatime - ext4 /dev/nvme0n1p1 rw\n".encode("utf-8")
                + f"64 998 259:2 / {ch_sub_c} rw,relatime - ext4 /dev/nvme0n1p2 rw\n".encode("utf-8")
                + f"63 999 0:65 / {ch_work_c} rw,nosuid - tmpfs tmpfs rw\n".encode("utf-8")
            )
            with self.assertRaisesRegex(vc.ValidationError, "hidden beneath an overmount"):
                vc.resolve_storage_lineage(
                    "/dev/nvme0n1p2",
                    "ext4",
                    "nvme0n1",
                    sys_block_dir=str(sb_ch),
                    dev_root=str(dr_ch),
                    target_path=str(ch_sub),
                    mountinfo_path=str(mi_ch),
                    sys_dev_block_dir=str(sdb_ch),
                    fixture_identity=vc.FixtureMountIdentity(target_st_dev="259:2", target_mount_id=64),
                    mount_options="rw,relatime",
                    allow_fixture_roots=True,
                )

            # 4d) Live `/proc/self/fdinfo/<fd>` `mnt_id` resolves directly in real `/proc/self/mountinfo`!
            live_fd = os.open(str(ch_work), os.O_RDONLY | os.O_DIRECTORY)
            try:
                live_mid = vc._read_fd_mount_id(live_fd, "live_fd_test")
                live_path = os.readlink(f"/proc/self/fd/{live_fd}")
                live_vm = vc._find_visible_mount(
                    live_path, "/proc/self/mountinfo", "live_fd_test", target_mount_id=live_mid
                )
                self.assertEqual(live_vm["mount_id"], live_mid)
            finally:
                os.close(live_fd)

    def test_check_storage_requires_mount_options(self):
        with _temp_root() as root:
            sys_block = _make_mock_sys_block(root, "nvme0n1")
            dev_root = _make_mock_dev_root(root, ("nvme0n1",))
            args = [
                sys.executable, str(PLAN153_DIR / "verify_campaign.py"), "check-storage",
                "/dev/nvme0n1", "ext4", "nvme0n1",
                "--allow-fixture-roots",
                "--sys-block", str(sys_block), "--dev-root", str(dev_root),
            ]
            control = subprocess.run(args + ["--mount-options", "rw,relatime"], capture_output=True, text=True)
            self.assertEqual(control.returncode, 0, control.stderr)
            for extra in ([], ["--mount-options", ""], ["--mount-options", "   "], ["--mount-options", ", ,"]):
                with self.subTest(options=extra):
                    result = subprocess.run(args + extra, capture_output=True, text=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("cannot determine storage mount options", result.stderr)
                    self.assertFalse(result.stdout.strip())

    def test_unifi_storage_lineage_aliases_stacked_partitions_and_refusals(self):
        resolve = partial(vc.resolve_storage_lineage, mount_options="rw,relatime", allow_fixture_roots=True)
        with _temp_root() as root:
            sys_block = _make_mock_sys_block(
                root,
                "nvme0n1",
                logical_block_size=512,
                partitions=("nvme0n1p1", "nvme0n1p2"),
                stacked_devices={
                    "dm-0": ("nvme0n1p2",),
                    "dm-two-parts": ("nvme0n1p1", "nvme0n1p2"),
                    "dm-whole": ("nvme0n1",),
                    "dm-1": ("md0p1",),
                    "md0": ("nvme0n1p2",),
                    "md1": ("nvme0n1p1", "sda1"),
                    "dm-bad": ("sda1",),
                    "dm-mixed": ("nvme0n1p1", "sda1"),
                },
                stacked_partitions={
                    "md0": ("md0p1",),
                    "md1": ("md1p1",),
                    "dm-0": ("dm-0p1",),
                },
                other_disks={
                    "sda": ("sda1",),
                    "nvme0n10": ("nvme0n10p1",),
                    "nvme1n1": ("nvme1n1p1",),
                },
            )
            dev_root = _make_mock_dev_root(
                root,
                nodes=(
                    "nvme0n1",
                    "nvme0n1p1",
                    "nvme0n1p2",
                    "dm-0",
                    "dm-0p1",
                    "dm-1",
                    "dm-two-parts",
                    "dm-whole",
                    "dm-bad",
                    "dm-mixed",
                    "md0",
                    "md0p1",
                    "md1",
                    "md1p1",
                    "sda",
                    "sda1",
                    "nvme0n10",
                    "nvme1n1p1",
                ),
                symlinks={
                    "disk/by-id/FAKE-ID-MARKER-1111": "../../nvme0n1",
                    "disk/by-uuid/FAKE-UUID-MARKER-2222": "../../nvme0n1p1",
                    "mapper/FAKE-MAPPER-MARKER-3333": "../dm-0",
                    "mapper/FAKE-CRYPT-MARKER-3334": "../dm-0p1",
                    "vg0/FAKE-LV-MARKER-3335": "../dm-two-parts",
                    "md/FAKE-MD-MARKER-3336": "../md0p1",
                    "disk/by-uuid/FAKE-DANGLING-MARKER-8888": "../../no-such-dev",
                },
            )

            # --- 1. Online acceptance (whole disk, partition, aliases, stacked partitions, ext4 internal/none, ext2) ---
            accepted_online = [
                ("/dev/nvme0n1", "ext4", "whole_disk:nvme0n1->nvme0n1", "/dev/nvme0n1", "direct", "ext4_journal:internal"),
                ("/dev/disk/by-id/FAKE-ID-MARKER-1111", "ext4", "whole_disk:nvme0n1->nvme0n1", "/dev/nvme0n1", "disk_by_id", "ext4_journal:internal"),
                ("/dev/nvme0n1p1", "ext4", "partition:nvme0n1p1->nvme0n1", "/dev/nvme0n1p1", "direct", "ext4_journal:internal"),
                ("/dev/disk/by-uuid/FAKE-UUID-MARKER-2222", "ext4", "partition:nvme0n1p1->nvme0n1", "/dev/nvme0n1p1", "disk_by_uuid", "ext4_journal:internal"),
                ("/dev/mapper/FAKE-MAPPER-MARKER-3333", "ext4", "stacked_device:dm-0->nvme0n1p2->nvme0n1", "/dev/dm-0", "dev_mapper", "ext4_journal:internal"),
                ("/dev/md0p1", "ext4", "stacked_device:md0p1->md0->nvme0n1p2->nvme0n1", "/dev/md0p1", "direct", "ext4_journal:internal"),
                ("/dev/md/FAKE-MD-MARKER-3336", "ext4", "stacked_device:md0p1->md0->nvme0n1p2->nvme0n1", "/dev/md0p1", "dev_md", "ext4_journal:internal"),
                ("/dev/dm-0p1", "ext4", "stacked_device:dm-0p1->dm-0->nvme0n1p2->nvme0n1", "/dev/dm-0p1", "direct", "ext4_journal:internal"),
                ("/dev/mapper/FAKE-CRYPT-MARKER-3334", "ext4", "stacked_device:dm-0p1->dm-0->nvme0n1p2->nvme0n1", "/dev/dm-0p1", "dev_mapper", "ext4_journal:internal"),
                ("/dev/dm-1", "ext4", "stacked_device:dm-1->md0p1->md0->nvme0n1p2->nvme0n1", "/dev/dm-1", "direct", "ext4_journal:internal"),
            ]
            for src, fs, exp_lin, exp_res, exp_kind, exp_ev in accepted_online:
                with self.subTest(online_accept=src):
                    info = resolve(
                        src, fs, "nvme0n1", sys_block_dir=str(sys_block), dev_root=str(dev_root)
                    )
                    self.assertEqual(info["lineage"], exp_lin)
                    # Both mount_source and mount_resolved MUST be canonical kernel paths (never raw alias/UUID).
                    self.assertEqual(info["mount_source"], exp_res)
                    self.assertEqual(info["mount_resolved"], exp_res)
                    self.assertEqual(info["mount_source_kind"], exp_kind)
                    self.assertEqual(info["fs_evidence"], exp_ev)
                    self.assertIsNone(info["fs_members"])
                    serialized = json.dumps(info)
                    self.assertNotIn("FAKE-", serialized)

            # --- 1a. ext4 without journal + ext2 no-journal accepted; ext4 external journal / corrupt refused ---
            dev_root_no_j = _make_mock_dev_root(
                root / "ext_no_journal",
                nodes=("nvme0n1", "nvme0n1p1", "nvme0n1p2"),
                default_superblock="none",
            )
            info_ext4_none = resolve(
                "/dev/nvme0n1p1", "ext4", "nvme0n1", sys_block_dir=str(sys_block), dev_root=str(dev_root_no_j)
            )
            self.assertEqual(info_ext4_none["fs_evidence"], "ext4_journal:none")
            info_ext2_none = resolve(
                "/dev/nvme0n1p1", "ext2", "nvme0n1", sys_block_dir=str(sys_block), dev_root=str(dev_root_no_j)
            )
            self.assertEqual(info_ext2_none["fs_evidence"], "ext2_journal:none")

            # ext2 with HAS_JOURNAL superblock feature set -> refused!
            with self.assertRaisesRegex(vc.ValidationError, "HAS_JOURNAL"):
                resolve(
                    "/dev/nvme0n1p1", "ext2", "nvme0n1", sys_block_dir=str(sys_block), dev_root=str(dev_root)
                )

            # Every ext4 external-journal / invalid superblock / unreadable superblock case -> REFUSED!
            for sb_mode, err_re in (
                ("external_uuid", "uses an external journal"),
                ("external_dev", "uses an external journal"),
                ("external_both_inum", "uses an external journal"),
                ("external_inum0", "uses an external journal"),
                ("journal_dev_incompat", "JOURNAL_DEV"),
                ("unexpected_meta_no_journal", "unexpected journal metadata"),
                ("corrupt_magic", "invalid ext4 superblock magic"),
                ("truncated", "truncated ext4 superblock"),
            ):
                with self.subTest(ext4_bad_sb=sb_mode):
                    dr = _make_mock_dev_root(
                        root / f"ext4_bad_{sb_mode}",
                        nodes=("nvme0n1", "nvme0n1p1"),
                        superblocks={"nvme0n1p1": sb_mode},
                        symlinks={"disk/by-uuid/FAKE-SB-UUID-MARKER": "../../nvme0n1p1"},
                    )
                    with self.assertRaisesRegex(vc.ValidationError, err_re) as cm:
                        resolve(
                            "/dev/disk/by-uuid/FAKE-SB-UUID-MARKER",
                            "ext4",
                            "nvme0n1",
                            sys_block_dir=str(sys_block),
                            dev_root=str(dr),
                        )
                    self.assertNotIn("FAKE-", str(cm.exception))

            dr_unreadable = _make_mock_dev_root(
                root / "ext4_unreadable_sb",
                nodes=("nvme0n1", "nvme0n1p1"),
                symlinks={"disk/by-uuid/FAKE-UNREAD-EXT4-MARKER": "../../nvme0n1p1"},
            )
            with _deny_access_path(dr_unreadable / "nvme0n1p1"):
                with self.assertRaisesRegex(vc.ValidationError, "cannot read ext4 superblock") as cm:
                    resolve(
                        "/dev/disk/by-uuid/FAKE-UNREAD-EXT4-MARKER",
                        "ext4",
                        "nvme0n1",
                        sys_block_dir=str(sys_block),
                        dev_root=str(dr_unreadable),
                    )
                self.assertNotIn("FAKE-", str(cm.exception))

            # Explicit ext4 `journal_path=` and `journal_dev=` mount options -> REFUSED without leaking value!
            for bad_opt in (
                "rw,relatime,journal_path=/dev/disk/by-uuid/FAKE-JOURNAL-MARKER-6666",
                "rw,relatime,journal_dev=0x0801",
            ):
                with self.subTest(ext4_opt=bad_opt):
                    with self.assertRaisesRegex(vc.ValidationError, "external block device mount option") as cm:
                        resolve(
                            "/dev/disk/by-uuid/FAKE-UUID-MARKER-2222",
                            "ext4",
                            "nvme0n1",
                            sys_block_dir=str(sys_block),
                            dev_root=str(dev_root),
                            mount_options=bad_opt,
                        )
                    self.assertNotIn("FAKE-", str(cm.exception))

            # --- 1b. Btrfs complete member + devinfo health enumeration & sanitized diagnostics ---
            btrfs_single = _make_mock_sys_fs_btrfs(
                root / "btrfs_single",
                {"FAKE-BTRFS-FSID-1111": ("nvme0n1p1",)},
            )
            info_btrfs_1 = resolve(
                "/dev/disk/by-uuid/FAKE-UUID-MARKER-2222[/@FAKE-SUBVOL-5555]",
                "btrfs",
                "nvme0n1",
                sys_block_dir=str(sys_block),
                dev_root=str(dev_root),
                sys_fs_btrfs_dir=str(btrfs_single),
            )
            self.assertEqual(info_btrfs_1["mount_source"], "/dev/nvme0n1p1")
            self.assertEqual(info_btrfs_1["mount_resolved"], "/dev/nvme0n1p1")
            self.assertEqual(info_btrfs_1["mount_source_kind"], "disk_by_uuid")
            self.assertEqual(info_btrfs_1["fs_members"], "/dev/nvme0n1p1")
            self.assertEqual(info_btrfs_1["fs_evidence"], "btrfs_devinfo:complete_healthy_1")
            self.assertEqual(info_btrfs_1["lineage"], "btrfs_members:partition:nvme0n1p1->nvme0n1")
            self.assertNotIn("FAKE-", json.dumps(info_btrfs_1))

            # Same-disk multi-partition Btrfs (`nvme0n1p1` + `nvme0n1p2`) and mixed stacked Btrfs:
            btrfs_same_disk = _make_mock_sys_fs_btrfs(
                root / "btrfs_same_disk",
                {
                    "FAKE-BTRFS-FSID-2222": ("nvme0n1p1", "nvme0n1p2"),
                    "FAKE-BTRFS-FSID-3333": ("dm-0", "nvme0n1p1"),
                },
            )
            info_btrfs_2 = resolve(
                "/dev/nvme0n1p1[/@FAKE-SUBVOL-5555]",
                "btrfs",
                "nvme0n1",
                sys_block_dir=str(sys_block),
                dev_root=str(dev_root),
                sys_fs_btrfs_dir=str(btrfs_same_disk),
                fs_uuid="FAKE-BTRFS-FSID-2222",
            )
            self.assertEqual(info_btrfs_2["mount_source"], "/dev/nvme0n1p1")
            self.assertEqual(info_btrfs_2["fs_members"], "/dev/nvme0n1p1,/dev/nvme0n1p2")
            self.assertEqual(info_btrfs_2["fs_evidence"], "btrfs_devinfo:complete_healthy_2")
            self.assertEqual(
                info_btrfs_2["lineage"],
                "btrfs_members:partition:nvme0n1p1->nvme0n1;partition:nvme0n1p2->nvme0n1",
            )
            self.assertNotIn("FAKE-", json.dumps(info_btrfs_2))
            info_btrfs_mixed = resolve(
                "/dev/mapper/FAKE-MAPPER-MARKER-3333[/@FAKE-SUBVOL-5555]",
                "btrfs",
                "nvme0n1",
                sys_block_dir=str(sys_block),
                dev_root=str(dev_root),
                sys_fs_btrfs_dir=str(btrfs_same_disk),
                fs_uuid="FAKE-BTRFS-FSID-3333",
            )
            self.assertEqual(info_btrfs_mixed["mount_source"], "/dev/dm-0")
            self.assertEqual(info_btrfs_mixed["mount_resolved"], "/dev/dm-0")
            self.assertEqual(info_btrfs_mixed["mount_source_kind"], "dev_mapper")
            self.assertEqual(info_btrfs_mixed["fs_members"], "/dev/dm-0,/dev/nvme0n1p1")
            self.assertEqual(info_btrfs_mixed["fs_evidence"], "btrfs_devinfo:complete_healthy_2")
            self.assertEqual(
                info_btrfs_mixed["lineage"],
                "btrfs_members:stacked_device:dm-0->nvme0n1p2->nvme0n1;partition:nvme0n1p1->nvme0n1",
            )
            self.assertNotIn("FAKE-", json.dumps(info_btrfs_mixed))

            # Ambiguous Btrfs match across two filesystems sharing `nvme0n1p1` without `--fs-uuid` -> refused!
            with self.assertRaisesRegex(vc.ValidationError, "ambiguous btrfs member topology") as cm:
                resolve(
                    "/dev/nvme0n1p1[/@FAKE-SUBVOL-5555]",
                    "btrfs",
                    "nvme0n1",
                    sys_block_dir=str(sys_block),
                    dev_root=str(dev_root),
                    sys_fs_btrfs_dir=str(btrfs_same_disk),
                )
            self.assertNotIn("FAKE-", str(cm.exception))

            # Cross-disk multi-device Btrfs (`nvme0n1p1` + `sda1`) -> REFUSED!
            btrfs_cross_disk = _make_mock_sys_fs_btrfs(
                root / "btrfs_cross",
                {"FAKE-BTRFS-FSID-4444": ("nvme0n1p1", "sda1")},
            )
            with self.assertRaisesRegex(vc.ValidationError, "unrelated block device") as cm:
                resolve(
                    "/dev/nvme0n1p1[/@FAKE-SUBVOL-5555]",
                    "btrfs",
                    "nvme0n1",
                    sys_block_dir=str(sys_block),
                    dev_root=str(dev_root),
                    sys_fs_btrfs_dir=str(btrfs_cross_disk),
                )
            self.assertNotIn("FAKE-", str(cm.exception))

            # Missing `/sys/fs/btrfs`, empty `devices/`, omitted `devinfo/`, omitted `missing` file,
            # degraded `missing=1`, active `replace_target=1`, devinfo count mismatch, and unreadable
            # `/sys/fs/btrfs/<FAKE-FSID>/devices` -> ALL REFUSED with ZERO fake marker leakage!
            with self.assertRaisesRegex(vc.ValidationError, "unprovable btrfs member topology") as cm:
                resolve(
                    "/dev/nvme0n1p1[/@FAKE-SUBVOL-5555]",
                    "btrfs",
                    "nvme0n1",
                    sys_block_dir=str(sys_block),
                    dev_root=str(dev_root),
                    sys_fs_btrfs_dir=str(root / "no_such_btrfs_sysfs"),
                )
            self.assertNotIn("FAKE-", str(cm.exception))

            btrfs_empty = _make_mock_sys_fs_btrfs(
                root / "btrfs_empty",
                {"FAKE-BTRFS-FSID-5555": ()},
            )
            with self.assertRaisesRegex(vc.ValidationError, "no member devices") as cm:
                resolve(
                    "/dev/nvme0n1p1[/@FAKE-SUBVOL-5555]",
                    "btrfs",
                    "nvme0n1",
                    sys_block_dir=str(sys_block),
                    dev_root=str(dev_root),
                    sys_fs_btrfs_dir=str(btrfs_empty),
                    fs_uuid="FAKE-BTRFS-FSID-5555",
                )
            self.assertNotIn("FAKE-", str(cm.exception))

            btrfs_no_devinfo = _make_mock_sys_fs_btrfs(
                root / "btrfs_no_devinfo",
                {"FAKE-BTRFS-FSID-NODEVINFO": ("nvme0n1p1",)},
                omit_devinfo={"FAKE-BTRFS-FSID-NODEVINFO"},
            )
            with self.assertRaisesRegex(vc.ValidationError, "devinfo is missing") as cm:
                resolve(
                    "/dev/nvme0n1p1[/@FAKE-SUBVOL-5555]",
                    "btrfs",
                    "nvme0n1",
                    sys_block_dir=str(sys_block),
                    dev_root=str(dev_root),
                    sys_fs_btrfs_dir=str(btrfs_no_devinfo),
                    fs_uuid="FAKE-BTRFS-FSID-NODEVINFO",
                )
            self.assertNotIn("FAKE-", str(cm.exception))

            btrfs_no_missing_file = _make_mock_sys_fs_btrfs(
                root / "btrfs_no_missing_file",
                {"FAKE-BTRFS-FSID-NOMISS": ("nvme0n1p1",)},
                omit_missing_file={"FAKE-BTRFS-FSID-NOMISS": {1}},
            )
            with self.assertRaisesRegex(vc.ValidationError, "missing is absent") as cm:
                resolve(
                    "/dev/nvme0n1p1[/@FAKE-SUBVOL-5555]",
                    "btrfs",
                    "nvme0n1",
                    sys_block_dir=str(sys_block),
                    dev_root=str(dev_root),
                    sys_fs_btrfs_dir=str(btrfs_no_missing_file),
                    fs_uuid="FAKE-BTRFS-FSID-NOMISS",
                )
            self.assertNotIn("FAKE-", str(cm.exception))

            btrfs_degraded = _make_mock_sys_fs_btrfs(
                root / "btrfs_degraded",
                {"FAKE-BTRFS-FSID-6666": ("nvme0n1p1",)},
                devinfo_missing={"FAKE-BTRFS-FSID-6666": {1: "1"}},
            )
            with self.assertRaisesRegex(vc.ValidationError, "degraded btrfs filesystem") as cm:
                resolve(
                    "/dev/nvme0n1p1[/@FAKE-SUBVOL-5555]",
                    "btrfs",
                    "nvme0n1",
                    sys_block_dir=str(sys_block),
                    dev_root=str(dev_root),
                    sys_fs_btrfs_dir=str(btrfs_degraded),
                )
            self.assertNotIn("FAKE-", str(cm.exception))

            btrfs_replace = _make_mock_sys_fs_btrfs(
                root / "btrfs_replace",
                {"FAKE-BTRFS-FSID-REPL": ("nvme0n1p1",)},
                devinfo_replace_target={"FAKE-BTRFS-FSID-REPL": {1: "1"}},
            )
            with self.assertRaisesRegex(vc.ValidationError, "replace_target") as cm:
                resolve(
                    "/dev/nvme0n1p1[/@FAKE-SUBVOL-5555]",
                    "btrfs",
                    "nvme0n1",
                    sys_block_dir=str(sys_block),
                    dev_root=str(dev_root),
                    sys_fs_btrfs_dir=str(btrfs_replace),
                )
            self.assertNotIn("FAKE-", str(cm.exception))

            btrfs_extra_devinfo = _make_mock_sys_fs_btrfs(
                root / "btrfs_devinfo_mismatch",
                {"FAKE-BTRFS-FSID-7777": ("nvme0n1p1",)},
                extra_devinfo_ids={"FAKE-BTRFS-FSID-7777": (2,)},
            )
            with self.assertRaisesRegex(vc.ValidationError, "btrfs devinfo lists 2 devices") as cm:
                resolve(
                    "/dev/nvme0n1p1[/@FAKE-SUBVOL-5555]",
                    "btrfs",
                    "nvme0n1",
                    sys_block_dir=str(sys_block),
                    dev_root=str(dev_root),
                    sys_fs_btrfs_dir=str(btrfs_extra_devinfo),
                )
            self.assertNotIn("FAKE-", str(cm.exception))

            btrfs_fewer_devinfo = _make_mock_sys_fs_btrfs(
                root / "btrfs_fewer_devinfo",
                {"FAKE-BTRFS-FSID-FEW": ("nvme0n1p1", "nvme0n1p2")},
                fewer_devinfo={"FAKE-BTRFS-FSID-FEW": 1},
            )
            with self.assertRaisesRegex(vc.ValidationError, "btrfs devinfo lists 1 devices") as cm:
                resolve(
                    "/dev/nvme0n1p1",
                    "btrfs",
                    "nvme0n1",
                    sys_block_dir=str(sys_block),
                    dev_root=str(dev_root),
                    sys_fs_btrfs_dir=str(btrfs_fewer_devinfo),
                )
            self.assertNotIn("FAKE-", str(cm.exception))

            # Unreadable Btrfs paths (`devices`, `devinfo`, `missing`) MUST NOT leak `<FAKE-FSID>`!
            for rel_bad, err_re in (
                ("FAKE-BTRFS-FSID-UNREAD/devices", "unreadable btrfs devices directory"),
                ("FAKE-BTRFS-FSID-UNREAD/devinfo", "unreadable btrfs devinfo directory"),
                ("FAKE-BTRFS-FSID-UNREAD/devinfo/1/missing", "unreadable btrfs devinfo missing flag"),
            ):
                with self.subTest(btrfs_unreadable=rel_bad):
                    btrfs_unr = _make_mock_sys_fs_btrfs(
                        root / f"btrfs_unr_{rel_bad.replace('/', '_')}",
                        {"FAKE-BTRFS-FSID-UNREAD": ("nvme0n1p1",)},
                    )
                    with _deny_access_path(btrfs_unr / rel_bad):
                        with self.assertRaisesRegex(vc.ValidationError, err_re) as cm:
                            resolve(
                                "/dev/disk/by-uuid/FAKE-UUID-MARKER-2222",
                                "btrfs",
                                "nvme0n1",
                                sys_block_dir=str(sys_block),
                                dev_root=str(dev_root),
                                sys_fs_btrfs_dir=str(btrfs_unr),
                                fs_uuid="FAKE-BTRFS-FSID-UNREAD",
                            )
                        self.assertNotIn("FAKE-", str(cm.exception))

            # Unsupported / unprovable filesystems (`f2fs`, `xfs`, `zfs`, `bcachefs`) -> conservatively REFUSED!
            for bad_fs in ("f2fs", "xfs", "zfs", "bcachefs"):
                with self.subTest(unsupported_fs=bad_fs):
                    with self.assertRaisesRegex(vc.ValidationError, "unsupported or unprovable filesystem") as cm:
                        resolve(
                            "/dev/disk/by-uuid/FAKE-UUID-MARKER-2222",
                            bad_fs,
                            "nvme0n1",
                            sys_block_dir=str(sys_block),
                            dev_root=str(dev_root),
                        )
                    self.assertNotIn("FAKE-", str(cm.exception))

            # Same physical disk backing two partitions under one LVM volume (using valid dm-2 name):
            sys_block_lvm = _make_mock_sys_block(
                root / "lvm2",
                "nvme0n1",
                partitions=("nvme0n1p1", "nvme0n1p2"),
                stacked_devices={"dm-2": ("nvme0n1p1", "nvme0n1p2")},
            )
            dev_root_lvm = _make_mock_dev_root(
                root / "lvm2",
                nodes=("nvme0n1", "nvme0n1p1", "nvme0n1p2", "dm-2"),
                symlinks={"vg0/data": "../dm-2"},
            )
            info_lvm2 = resolve(
                "/dev/vg0/data",
                "ext4",
                "nvme0n1",
                sys_block_dir=str(sys_block_lvm),
                dev_root=str(dev_root_lvm),
            )
            self.assertEqual(
                info_lvm2["lineage"],
                "stacked_device:dm-2->nvme0n1p1->nvme0n1,dm-2->nvme0n1p2->nvme0n1",
            )

            # --- 2. Online refusal (multi-disk dm as block_dev, nullb0, multi-disk slaves, tmpfs, traps) ---
            refused_online = [
                # CRITICAL Finding (4): multi-disk dm passed as its own physical `block_dev`!
                ("/dev/dm-0", "ext4", "dm-0", "virtual/stacked block device"),
                ("/dev/dm-mixed", "ext4", "dm-mixed", "unrecognized block device name"),
                # Memory-backed null_blk / virtual / untrusted block devices MUST be refused without echoing!
                ("/dev/nullb0", "ext4", "nullb0", "virtual/stacked block device"),
                ("/dev/brd0", "ext4", "brd0", "virtual/stacked block device"),
                ("/dev/vda", "ext4", "vda", "virtual/stacked block device"),
                ("/dev/FAKE-DISK-MARKER-7777", "ext4", "FAKE-DISK-MARKER-7777", "unrecognized block device name"),
                # Partition passed as `block_dev`!
                ("/dev/nvme0n1p1", "ext4", "nvme0n1p1", "partition name"),
                # Multi-disk dm and multi-disk md stacked partition!
                ("/dev/dm-mixed", "ext4", "nvme0n1", "unrelated block device"),
                ("/dev/md1p1", "ext4", "nvme0n1", "unrelated block device"),
                # Virtual filesystems, untrusted fstype, unrelated disks, prefix traps, dangling link!
                ("tmpfs", "tmpfs", "nvme0n1", "non-block / virtual filesystem"),
                ("/dev/nvme0n1p1", "tmpfs", "nvme0n1", "non-block / virtual filesystem"),
                ("overlay", "overlay", "nvme0n1", "non-block / virtual filesystem"),
                ("/dev/nvme0n1p1", "fuse.FAKE-FUSE-MARKER", "nvme0n1", "non-block / virtual filesystem"),
                ("/dev/nvme0n1p1", "FAKE-FSTYPE-MARKER", "nvme0n1", "unsupported or unprovable filesystem"),
                ("/dev/sda1", "ext4", "nvme0n1", "unrelated block device"),
                ("/dev/nvme1n1p1", "ext4", "nvme0n1", "unrelated block device"),
                ("/dev/nvme0n10", "ext4", "nvme0n1", "not /dev/nvme0n1"),
                ("/dev/dm-bad", "ext4", "nvme0n1", "unrelated block device"),
                ("/dev/queue", "ext4", "nvme0n1", "not /dev/nvme0n1"),
                ("/dev/FAKE-DEV-MARKER-1234", "ext4", "nvme0n1", "not /dev/nvme0n1"),
                ("/dev/disk/by-uuid/FAKE-DANGLING-MARKER-8888", "ext4", "nvme0n1", "dangling device symlink"),
                ("/dev/disk/by-uuid/FAKE-MISSING-MARKER-8889", "ext4", "nvme0n1", "unresolved device alias"),
            ]
            for src, fs, bdev, err_re in refused_online:
                with self.subTest(online_refuse=(src, bdev)):
                    with self.assertRaisesRegex(vc.ValidationError, err_re) as cm:
                        resolve(
                            src, fs, bdev, sys_block_dir=str(sys_block), dev_root=str(dev_root)
                        )
                    self.assertNotIn("FAKE-", str(cm.exception))

            # Positive physical-disk hardware bus + single-physical endpoint controller checks
            # (accept real local NVMe/MMC/ATA-SCSI/IDE even under upstream pcieport bridges;
            # refuse USB storage/gadgets, AWS Elastic Block Store/cloud/virtual PCIe NVMe,
            # megaraid_sas/indeterminate SCSI HBAs, and unbound endpoints under pcieport):
            for disk_name, bus_name, ctrl_mode, expected_ctrl, part_name in (
                ("nvme0n1", "nvme", "nvme_pcie", "nvme:pcie:pci", "nvme0n1p1"),
                ("nvme0n1", "pci", "nvme_pcie", "nvme:pcie:pci", "nvme0n1p1"),
                ("mmcblk0", "mmc", "mmc_platform", "mmc:platform", "mmcblk0p1"),
                ("mmcblk0", "mmc", "mmc_pci", "mmc:pci", "mmcblk0p1"),
                ("sda", "scsi", "scsi_ata_pci", "scsi:ata:pci", "sda1"),
                ("hda", "ide", "ide_pci", "ide:pci", "hda1"),
            ):
                with self.subTest(physical_ctrl_accept=(disk_name, bus_name, ctrl_mode)):
                    sb = _make_mock_sys_block(
                        root / f"bus_ok_{disk_name}_{bus_name}_{ctrl_mode}",
                        disk_name,
                        block_bus=bus_name,
                        controller_mode=ctrl_mode,
                        partitions=(part_name,),
                    )
                    dr = _make_mock_dev_root(
                        root / f"bus_ok_{disk_name}_{bus_name}_{ctrl_mode}",
                        nodes=(disk_name, part_name),
                    )
                    res = resolve(
                        f"/dev/{part_name}", "ext4", disk_name, sys_block_dir=str(sb), dev_root=str(dr)
                    )
                    self.assertEqual(res["block_bus"], bus_name)
                    self.assertEqual(res["block_controller"], expected_ctrl)
                    self.assertNotIn("FAKE-", json.dumps(res))

            for bad_label, disk_name, part_name, sb_kwargs, err_re in (
                ("virtual_sysfs_backing", "nvme0n1", "nvme0n1p1", {"virtual_backing": True}, "resolves to a virtual block device"),
                ("missing_device_dir", "nvme0n1", "nvme0n1p1", {"omit_device_dir": True}, "/device missing"),
                ("missing_subsystem", "nvme0n1", "nvme0n1p1", {"omit_subsystem": True}, "/device/subsystem is missing"),
                ("dangling_subsystem", "nvme0n1", "nvme0n1p1", {"dangling_subsystem": True}, "/device/subsystem is dangling symlink"),
                ("virtio_bus_refused", "nvme0n1", "nvme0n1p1", {"block_bus": "virtio"}, "not a supported physical storage bus"),
                ("untrusted_bus_refused", "nvme0n1", "nvme0n1p1", {"block_bus": "FAKE-BUS-MARKER"}, "not a supported physical storage bus"),
                ("mismatched_scsi_on_nvme", "nvme0n1", "nvme0n1p1", {"block_bus": "scsi"}, "not a supported physical storage bus"),
                ("nvme_loop_transport_refused", "nvme0n1", "nvme0n1p1", {"nvme_transport": "loop"}, "not local PCIe"),
                ("nvme_tcp_transport_refused", "nvme0n1", "nvme0n1p1", {"nvme_transport": "tcp"}, "not local PCIe"),
                ("nvme_missing_transport_refused", "nvme0n1", "nvme0n1p1", {"nvme_transport": None}, "device/transport is missing"),
                ("nvme_unbound_under_pcieport_refused", "nvme0n1", "nvme0n1p1", {"omit_controller_driver": True}, "endpoint is unbound"),
                ("nvme_aws_ebs_vendor_and_model_refused", "nvme0n1", "nvme0n1p1", {"pci_vendor": "0x1d0f", "raw_model": "Amazon Elastic Block Store\n"}, "cloud, virtual, or emulated"),
                ("nvme_aws_ebs_model_even_generic_vendor_refused", "nvme0n1", "nvme0n1p1", {"pci_vendor": "0x144d", "raw_model": "Amazon Elastic Block Store\n"}, "cloud, virtual, emulated, or indeterminate"),
                ("nvme_aws_pci_vendor_neutral_model_refused", "nvme0n1", "nvme0n1p1", {"pci_vendor": "0x1d0f"}, "cloud, virtual, or emulated"),
                ("nvme_gcp_pci_vendor_refused", "nvme0n1", "nvme0n1p1", {"pci_vendor": "0x1ae0"}, "cloud, virtual, or emulated"),
                ("nvme_qemu_pci_vendor_refused", "nvme0n1", "nvme0n1p1", {"pci_vendor": "0x1b36"}, "cloud, virtual, or emulated"),
                ("nvme_aws_subsys_vendor_refused", "nvme0n1", "nvme0n1p1", {"pci_subsystem_vendor": "0x1d0f"}, "cloud, virtual, or emulated"),
                ("nvme_qemu_model_refused", "nvme0n1", "nvme0n1p1", {"raw_model": "QEMU NVMe Ctrl\n"}, "cloud, virtual, emulated, or indeterminate"),
                ("nvme_ebs_subsysnqn_refused", "nvme0n1", "nvme0n1p1", {"nvme_subsysnqn": "nqn.2014-08.org.nvmexpress:aws:ebs:vol-FAKE"}, "non-local NVMe subsystem identity"),
                ("nvme_missing_model_refused", "nvme0n1", "nvme0n1p1", {"omit_model": True}, "device/model is missing"),
                ("nvme_missing_pci_vendor_refused", "nvme0n1", "nvme0n1p1", {"omit_pci_vendor": True}, "PCI controller vendor is missing"),
                ("nvme_missing_pci_class_refused", "nvme0n1", "nvme0n1p1", {"omit_pci_class": True}, "PCI controller class is missing"),
                ("nvme_pci_raid_class_refused", "nvme0n1", "nvme0n1p1", {"pci_class": "0x010400"}, "PCI hardware RAID controller class"),
                ("scsi_usb_gadget_or_mass_storage_refused", "sda", "sda1", {"controller_mode": "scsi_usb_pci", "raw_model": "File-Stor Gadget\n"}, "USB mass-storage or USB gadget"),
                ("scsi_usb_pci_refused", "sda", "sda1", {"controller_mode": "scsi_usb_pci"}, "USB mass-storage or USB gadget"),
                ("scsi_usb_unbound_iface_refused", "sda", "sda1", {"controller_mode": "scsi_usb_unbound_iface"}, "USB mass-storage or USB gadget"),
                ("scsi_ata_qemu_vendor_refused", "sda", "sda1", {"controller_mode": "scsi_ata_pci", "scsi_vendor": "QEMU"}, "cloud, virtual, emulated, or gadget SCSI vendor"),
                ("scsi_ata_vbox_model_refused", "sda", "sda1", {"controller_mode": "scsi_ata_pci", "raw_model": "VBOX HARDDISK\n"}, "cloud, virtual, emulated, or indeterminate"),
                ("scsi_megaraid_sas_refused", "sda", "sda1", {"controller_mode": "scsi_megaraid_sas"}, "hardware RAID, SAN, or indeterminate SCSI HBA"),
                ("scsi_mpt3sas_hba_refused", "sda", "sda1", {"controller_mode": "scsi_hba_pci"}, "hardware RAID, SAN, or indeterminate SCSI HBA"),
                ("scsi_unbound_under_pcieport_refused", "sda", "sda1", {"controller_mode": "scsi_unbound_under_pcieport"}, "endpoint is unbound"),
                ("scsi_pcieport_only_refused", "sda", "sda1", {"controller_mode": "scsi_pcieport_only"}, "bridge or stub driver"),
                ("scsi_virtio_refused", "sda", "sda1", {"controller_mode": "scsi_virtio"}, "virtual or non-local"),
                ("scsi_debug_refused", "sda", "sda1", {"controller_mode": "scsi_debug"}, "virtual or non-local"),
                ("scsi_hv_vmbus_refused", "sda", "sda1", {"controller_mode": "scsi_hv_vmbus"}, "virtual or non-local"),
                ("scsi_pvscsi_refused", "sda", "sda1", {"controller_mode": "scsi_pvscsi"}, "virtual or simulated storage controller driver"),
                ("scsi_tcm_loop_refused", "sda", "sda1", {"controller_mode": "scsi_tcm_loop"}, "virtual or non-local"),
                ("scsi_iscsi_refused", "sda", "sda1", {"controller_mode": "scsi_iscsi"}, "virtual or non-local"),
                ("scsi_vhci_usb_refused", "sda", "sda1", {"controller_mode": "scsi_vhci_usb"}, "virtual or simulated storage controller driver"),
                ("scsi_xen_refused", "sda", "sda1", {"controller_mode": "scsi_xen"}, "virtual or non-local"),
                ("scsi_no_ctrl_driver_refused", "sda", "sda1", {"controller_mode": "scsi_no_ctrl_driver"}, "endpoint is unbound"),
                ("scsi_proc_name_debug_refused", "sda", "sda1", {"controller_mode": "scsi_ata_pci", "scsi_proc_name": "scsi_debug"}, "virtual or simulated SCSI host transport"),
                ("mmc_missing_host_driver", "mmcblk0", "mmcblk0p1", {"controller_mode": "mmc_platform", "omit_controller_driver": True}, "endpoint is unbound"),
                ("mmc_pci_unbound_under_pcieport", "mmcblk0", "mmcblk0p1", {"controller_mode": "mmc_pci", "omit_controller_driver": True}, "endpoint is unbound"),
            ):
                with self.subTest(sysfs_backing_refuse=bad_label):
                    sub_root = root / f"bus_bad_{bad_label}"
                    sb_bad = _make_mock_sys_block(
                        sub_root,
                        disk_name,
                        partitions=(part_name,),
                        **sb_kwargs,
                    )
                    dr_bad = _make_mock_dev_root(sub_root, nodes=(disk_name, part_name))
                    with self.assertRaisesRegex(vc.ValidationError, err_re) as cm:
                        resolve(
                            f"/dev/{part_name}", "ext4", disk_name, sys_block_dir=str(sb_bad), dev_root=str(dr_bad)
                        )
                    self.assertNotIn("FAKE-", str(cm.exception))
                    self.assertNotIn("Amazon", str(cm.exception))
                    self.assertNotIn("Elastic", str(cm.exception))

            # --- 2b. Live mount-object binding: reused aliases, overmounts, Btrfs subvol dev numbers ---
            live_root = root / "live_bind"
            sb_live = _make_mock_sys_block(
                live_root,
                "nvme0n1",
                partitions=("nvme0n1p1", "nvme0n1p2"),
                other_disks={"sda": ("sda1",)},
            )
            sdb_live = live_root / "sys_dev_block"
            dr_live = _make_mock_dev_root(
                live_root,
                nodes=("nvme0n1", "nvme0n1p1", "nvme0n1p2", "sda", "sda1"),
                symlinks={"mapper/FAKE-REUSED-ALIAS": "../nvme0n1p1"},
            )
            mnt_work = live_root / "mnt" / "work"
            mnt_work.mkdir(parents=True)
            mnt_work_c = os.path.realpath(mnt_work)
            mnt_parent_c = os.path.realpath(live_root / "mnt")
            mi_live = live_root / "mountinfo"

            # Valid ext4 live mount binding (259:1 -> nvme0n1p1).
            mi_live.write_text(
                f"1 0 259:0 / / rw,relatime - ext4 /dev/nvme0n1 rw\n"
                f"2 1 259:1 / {mnt_work_c} rw,relatime - ext4 /dev/nvme0n1p1 rw\n"
            )
            info_live = resolve(
                "/dev/nvme0n1p1",
                "ext4",
                "nvme0n1",
                sys_block_dir=str(sb_live),
                dev_root=str(dr_live),
                target_path=str(mnt_work),
                mountinfo_path=str(mi_live),
                sys_dev_block_dir=str(sdb_live),
                fixture_identity=vc.FixtureMountIdentity(target_st_dev="259:1", target_mount_id=2),
            )
            self.assertEqual(info_live["block_controller"], "nvme:pcie:pci")
            self.assertEqual(info_live["mount_resolved"], "/dev/nvme0n1p1")

            # Reused source alias (/dev/mapper/FAKE-REUSED-ALIAS -> nvme0n1p1) CANNOT override
            # a live mount actually on /dev/sda1 (st_dev=8:1)!
            mi_live.write_text(
                f"1 0 259:0 / / rw,relatime - ext4 /dev/nvme0n1 rw\n"
                f"2 1 8:1 / {mnt_work_c} rw,relatime - ext4 /dev/mapper/FAKE-REUSED-ALIAS rw\n"
            )
            with self.assertRaisesRegex(vc.ValidationError, "disagrees with live mounted kernel block device") as cm:
                resolve(
                    "/dev/mapper/FAKE-REUSED-ALIAS",
                    "ext4",
                    "nvme0n1",
                    sys_block_dir=str(sb_live),
                    dev_root=str(dr_live),
                    target_path=str(mnt_work),
                    mountinfo_path=str(mi_live),
                    sys_dev_block_dir=str(sdb_live),
                    fixture_identity=vc.FixtureMountIdentity(target_st_dev="8:1", target_mount_id=2),
                )
            self.assertNotIn("FAKE-", str(cm.exception))

            # Visible tmpfs overmount at `/mnt` hides deeper ext4 `/mnt/work` -> REFUSED!
            mi_live.write_text(
                f"1 0 259:0 / / rw,relatime - ext4 /dev/nvme0n1 rw\n"
                f"2 1 259:2 / {mnt_parent_c} rw,relatime - ext4 /dev/nvme0n1p2 rw\n"
                f"3 2 259:1 / {mnt_work_c} rw,relatime - ext4 /dev/nvme0n1p1 rw\n"
                f"4 2 0:65 / {mnt_parent_c} rw,nosuid - tmpfs tmpfs rw\n"
            )
            with self.assertRaisesRegex(vc.ValidationError, "non-block / virtual filesystem"):
                resolve(
                    "/dev/nvme0n1p1",
                    "ext4",
                    "nvme0n1",
                    sys_block_dir=str(sb_live),
                    dev_root=str(dr_live),
                    target_path=str(mnt_work),
                    mountinfo_path=str(mi_live),
                    sys_dev_block_dir=str(sdb_live),
                    fixture_identity=vc.FixtureMountIdentity(target_st_dev="0:65", target_mount_id=4),
                )
            with self.assertRaisesRegex(vc.ValidationError, "hidden beneath an overmount"):
                resolve(
                    "/dev/nvme0n1p1",
                    "ext4",
                    "nvme0n1",
                    sys_block_dir=str(sb_live),
                    dev_root=str(dr_live),
                    target_path=str(mnt_work),
                    mountinfo_path=str(mi_live),
                    sys_dev_block_dir=str(sdb_live),
                    fixture_identity=vc.FixtureMountIdentity(target_st_dev="259:1", target_mount_id=3),
                )

            # Alternate superblock `sb=` hidden in kernel mountinfo super_opts -> REFUSED even if
            # caller passed clean `mount_options="rw,relatime"`!
            mi_live.write_text(
                f"1 0 259:0 / / rw,relatime - ext4 /dev/nvme0n1 rw\n"
                f"2 1 259:1 / {mnt_work_c} rw,relatime - ext4 /dev/nvme0n1p1 rw,sb=32768\n"
            )
            with self.assertRaisesRegex(vc.ValidationError, "alternate superblock"):
                resolve(
                    "/dev/nvme0n1p1",
                    "ext4",
                    "nvme0n1",
                    sys_block_dir=str(sb_live),
                    dev_root=str(dr_live),
                    target_path=str(mnt_work),
                    mountinfo_path=str(mi_live),
                    sys_dev_block_dir=str(sdb_live),
                    fixture_identity=vc.FixtureMountIdentity(target_st_dev="259:1", target_mount_id=2),
                )

            # Live Btrfs binding: nested subvolume dev number (`0:43` under mount `0:42`) ACCEPTED,
            # while reused alias pointing to nvme0n1p1 when live BTRFS_IOC_FS_INFO fsid is on sda1
            # and mismatched `num_devices` are REFUSED!
            btrfs_live = _make_mock_sys_fs_btrfs(
                live_root / "btrfs_live",
                {
                    "FAKE-LIVE-NVME-FSID": ("nvme0n1p1",),
                    "FAKE-LIVE-SDA-FSID": ("sda1",),
                },
            )
            mi_live.write_text(
                f"1 0 259:0 / / rw,relatime - ext4 /dev/nvme0n1 rw\n"
                f"2 1 0:42 /@work {mnt_work_c} rw,relatime - btrfs /dev/nvme0n1p1 rw,ssd\n"
            )
            info_btrfs_sub = resolve(
                "/dev/nvme0n1p1[/@FAKE-NESTED-SUBVOL]",
                "btrfs",
                "nvme0n1",
                sys_block_dir=str(sb_live),
                dev_root=str(dr_live),
                sys_fs_btrfs_dir=str(btrfs_live),
                target_path=str(mnt_work),
                mountinfo_path=str(mi_live),
                sys_dev_block_dir=str(sdb_live),
                fixture_identity=vc.FixtureMountIdentity(
                    target_st_dev="0:43",
                    target_mount_id=2,
                    btrfs_fs_info=("FAKE-LIVE-NVME-FSID", 1),
                ),
            )
            self.assertEqual(info_btrfs_sub["fs_evidence"], "btrfs_devinfo:complete_healthy_1")
            self.assertNotIn("FAKE-", json.dumps(info_btrfs_sub))

            # Reused Btrfs alias -> live BTRFS_IOC_FS_INFO fsid belongs to `sda1`, NOT `nvme0n1p1`!
            with self.assertRaisesRegex(vc.ValidationError, "do not include resolved mount device") as cm:
                resolve(
                    "/dev/mapper/FAKE-REUSED-ALIAS",
                    "btrfs",
                    "nvme0n1",
                    sys_block_dir=str(sb_live),
                    dev_root=str(dr_live),
                    sys_fs_btrfs_dir=str(btrfs_live),
                    target_path=str(mnt_work),
                    mountinfo_path=str(mi_live),
                    sys_dev_block_dir=str(sdb_live),
                    fixture_identity=vc.FixtureMountIdentity(
                        target_st_dev="0:43",
                        target_mount_id=2,
                        btrfs_fs_info=("FAKE-LIVE-SDA-FSID", 1),
                    ),
                )
            self.assertNotIn("FAKE-", str(cm.exception))

            # Live BTRFS_IOC_FS_INFO `num_devices` mismatch vs sysfs -> REFUSED!
            with self.assertRaisesRegex(vc.ValidationError, "BTRFS_IOC_FS_INFO reports 2 devices") as cm:
                resolve(
                    "/dev/nvme0n1p1",
                    "btrfs",
                    "nvme0n1",
                    sys_block_dir=str(sb_live),
                    dev_root=str(dr_live),
                    sys_fs_btrfs_dir=str(btrfs_live),
                    target_path=str(mnt_work),
                    mountinfo_path=str(mi_live),
                    sys_dev_block_dir=str(sdb_live),
                    fixture_identity=vc.FixtureMountIdentity(
                        target_st_dev="0:42",
                        target_mount_id=2,
                        btrfs_fs_info=("FAKE-LIVE-NVME-FSID", 2),
                    ),
                )
            self.assertNotIn("FAKE-", str(cm.exception))

            # Even a non-dm-named block_dev with underlying slaves in sysfs is rejected without leaking slave names!
            sys_block_hidden = _make_mock_sys_block(
                root / "hidden_multi",
                "nvme0n1",
                block_dev_slaves=("FAKE-SLAVE-A", "FAKE-SLAVE-B"),
            )
            with self.assertRaisesRegex(vc.ValidationError, "has underlying slaves") as cm:
                resolve(
                    "/dev/nvme0n1",
                    "ext4",
                    "nvme0n1",
                    sys_block_dir=str(sys_block_hidden),
                    dev_root=str(dev_root),
                )
            self.assertNotIn("FAKE-", str(cm.exception))

            # --- 3. Offline stage acceptance (canonical kernel paths + sanitized provenance + fs evidence) ---
            for label, kwargs in (
                (
                    "whole_4k_disk_by_id_provenance",
                    {
                        "logical_block_size": 4096,
                        "mount_source": "/dev/nvme0n1",
                        "mount_resolved": "/dev/nvme0n1",
                        "mount_source_kind": "disk_by_id",
                        "fs_evidence": "ext4_journal:internal",
                        "block_lineage": "whole_disk:nvme0n1->nvme0n1",
                    },
                ),
                (
                    "part_uuid_provenance_no_journal",
                    {
                        "logical_block_size": 512,
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "mount_source_kind": "disk_by_uuid",
                        "fs_evidence": "ext4_journal:none",
                        "block_lineage": "partition:nvme0n1p1->nvme0n1",
                    },
                ),
                (
                    "stacked_md_part",
                    {
                        "logical_block_size": 512,
                        "mount_source": "/dev/md0p1",
                        "mount_resolved": "/dev/md0p1",
                        "mount_source_kind": "dev_md",
                        "block_lineage": "stacked_device:md0p1->md0->nvme0n1p2->nvme0n1",
                    },
                ),
                (
                    "stacked_dm_whole",
                    {
                        "logical_block_size": 4096,
                        "mount_source": "/dev/dm-0",
                        "mount_resolved": "/dev/dm-0",
                        "mount_source_kind": "dev_mapper",
                        "block_lineage": "stacked_device:dm-0->nvme0n1",
                    },
                ),
                (
                    "stacked_luks_on_md_part",
                    {
                        "logical_block_size": 512,
                        "mount_source": "/dev/dm-1",
                        "mount_resolved": "/dev/dm-1",
                        "mount_source_kind": "dev_mapper",
                        "block_lineage": "stacked_device:dm-1->md0p1->md0->nvme0n1p2->nvme0n1",
                    },
                ),
                (
                    "btrfs_single_partition",
                    {
                        "logical_block_size": 512,
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "mount_source_kind": "disk_by_uuid",
                        "mount_fstype": "btrfs",
                        "fs_members": "/dev/nvme0n1p1",
                        "fs_evidence": "btrfs_devinfo:complete_healthy_1",
                        "block_lineage": "btrfs_members:partition:nvme0n1p1->nvme0n1",
                    },
                ),
                (
                    "btrfs_same_disk_two_partitions",
                    {
                        "logical_block_size": 512,
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "mount_source_kind": "direct",
                        "mount_fstype": "btrfs",
                        "fs_members": "/dev/nvme0n1p1,/dev/nvme0n1p2",
                        "fs_evidence": "btrfs_devinfo:complete_healthy_2",
                        "block_lineage": "btrfs_members:partition:nvme0n1p1->nvme0n1;partition:nvme0n1p2->nvme0n1",
                    },
                ),
                (
                    "btrfs_stacked_mixed_same_disk",
                    {
                        "logical_block_size": 512,
                        "mount_source": "/dev/dm-0",
                        "mount_resolved": "/dev/dm-0",
                        "mount_source_kind": "dev_mapper",
                        "mount_fstype": "btrfs",
                        "fs_members": "/dev/dm-0,/dev/nvme0n1p1",
                        "fs_evidence": "btrfs_devinfo:complete_healthy_2",
                        "block_lineage": "btrfs_members:stacked_device:dm-0->nvme0n1p2->nvme0n1;partition:nvme0n1p1->nvme0n1",
                    },
                ),
            ):
                with self.subTest(offline_accept=label):
                    st = _build_current_fixture(
                        root / f"off_ok_{label}", runner="unifi-arm64", block_dev="nvme0n1", **kwargs
                    )
                    vc.validate_stage(
                        st,
                        runner="unifi-arm64",
                        expected_repeats=5,
                        schema="current",
                        expected_block_dev="nvme0n1",
                    )

            # --- 4. Offline stage refusal (leaked UUID aliases, missing/forged fs evidence, F2FS, Btrfs) ---
            offline_refusals = [
                (
                    "indeterminate_scsi_hba_controller_refused_offline",
                    {
                        "block_dev": "sda",
                        "block_bus": "scsi",
                        "block_controller": "scsi:hba:pci",
                        "mount_source": "/dev/sda1",
                        "mount_resolved": "/dev/sda1",
                        "mount_source_kind": "direct",
                        "block_lineage": "partition:sda1->sda",
                    },
                    "invalid storage_block_controller",
                ),
                (
                    "indeterminate_scsi_usb_controller_refused_offline",
                    {
                        "block_dev": "sda",
                        "block_bus": "scsi",
                        "block_controller": "scsi:usb:pci",
                        "mount_source": "/dev/sda1",
                        "mount_resolved": "/dev/sda1",
                        "mount_source_kind": "direct",
                        "block_lineage": "partition:sda1->sda",
                    },
                    "invalid storage_block_controller",
                ),
                (
                    "leaked_by_uuid_in_machine_txt",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/disk/by-uuid/FAKE-LEAK-MARKER-9999",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "mount_source_kind": "disk_by_uuid",
                        "block_lineage": "partition:nvme0n1p1->nvme0n1",
                    },
                    "must be a canonical /dev/<kernel_dev> path",
                ),
                (
                    "leaked_mapper_name_in_machine_txt",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/mapper/FAKE-MAPPER-LEAK-9998",
                        "mount_resolved": "/dev/dm-0",
                        "mount_source_kind": "dev_mapper",
                        "block_lineage": "stacked_device:dm-0->nvme0n1p2->nvme0n1",
                    },
                    "must be a canonical /dev/<kernel_dev> path",
                ),
                (
                    "leaked_subvol_in_machine_txt",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/nvme0n1p1[/@FAKE-SUBVOL-LEAK]",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "mount_source_kind": "direct",
                        "mount_fstype": "btrfs",
                        "fs_members": "/dev/nvme0n1p1",
                        "block_lineage": "btrfs_members:partition:nvme0n1p1->nvme0n1",
                    },
                    "must be a canonical /dev/<kernel_dev> path",
                ),
                (
                    "sda1_claimed_as_nvme_partition",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/sda1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "block_lineage": "partition:nvme0n1p1->nvme0n1",
                    },
                    "conflicts with storage_mount_resolved",
                ),
                (
                    "mapper_kind_claimed_for_direct_partition",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "mount_source_kind": "dev_mapper",
                        "block_lineage": "partition:nvme0n1p1->nvme0n1",
                    },
                    "not a valid alias for partition",
                ),
                (
                    "missing_mount_source_kind",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "mount_source_kind": None,
                        "block_lineage": "partition:nvme0n1p1->nvme0n1",
                    },
                    "missing non-empty 'storage_mount_source_kind='",
                ),
                (
                    "missing_ext4_fs_evidence",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "fs_evidence": "",
                        "block_lineage": "partition:nvme0n1p1->nvme0n1",
                    },
                    "missing non-empty 'storage_fs_evidence='",
                ),
                (
                    "ext4_external_journal_evidence",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "fs_evidence": "FAKE-INVALID-EVIDENCE",
                        "block_lineage": "partition:nvme0n1p1->nvme0n1",
                    },
                    "invalid storage_fs_evidence",
                ),
                (
                    "offline_f2fs_refused",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "mount_fstype": "f2fs",
                        "block_lineage": "partition:nvme0n1p1->nvme0n1",
                    },
                    "unsupported or unprovable filesystem",
                ),
                (
                    "offline_xfs_refused",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "mount_fstype": "xfs",
                        "block_lineage": "partition:nvme0n1p1->nvme0n1",
                    },
                    "unsupported or unprovable filesystem",
                ),
                (
                    "dm_as_block_dev",
                    {
                        "block_dev": "dm-0",
                        "mount_source": "/dev/dm-0",
                        "mount_resolved": "/dev/dm-0",
                        "block_lineage": "whole_disk:dm-0->dm-0",
                    },
                    "virtual/stacked block device",
                ),
                (
                    "tmpfs",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "tmpfs",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "mount_fstype": "tmpfs",
                        "block_lineage": "partition:nvme0n1p1->nvme0n1",
                    },
                    "non-block / virtual filesystem",
                ),
                (
                    "prefix_trap_nvme0n10",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/nvme0n10",
                        "mount_resolved": "/dev/nvme0n10",
                        "block_lineage": "partition:nvme0n10->nvme0n1",
                    },
                    "partition lineage",
                ),
                (
                    "forged_stacked_sda1",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/dm-0",
                        "mount_resolved": "/dev/dm-0",
                        "mount_source_kind": "dev_mapper",
                        "block_lineage": "stacked_device:dm-0->sda1->nvme0n1",
                    },
                    "neither a stacked device",
                ),
                (
                    "offline_btrfs_missing_members",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "mount_fstype": "btrfs",
                        "block_lineage": "partition:nvme0n1p1->nvme0n1",
                    },
                    "requires enumerated storage_fs_members",
                ),
                (
                    "offline_btrfs_wrong_devinfo_count",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "mount_fstype": "btrfs",
                        "fs_members": "/dev/nvme0n1p1,/dev/nvme0n1p2",
                        "fs_evidence": "btrfs_devinfo:complete_healthy_1",
                        "block_lineage": "btrfs_members:partition:nvme0n1p1->nvme0n1;partition:nvme0n1p2->nvme0n1",
                    },
                    "invalid storage_fs_evidence",
                ),
                (
                    "offline_btrfs_plain_lineage_with_members",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "mount_fstype": "btrfs",
                        "fs_members": "/dev/nvme0n1p1",
                        "block_lineage": "partition:nvme0n1p1->nvme0n1",
                    },
                    "btrfs_members:",
                ),
                (
                    "offline_btrfs_cross_disk_member",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "mount_fstype": "btrfs",
                        "fs_members": "/dev/nvme0n1p1,/dev/sda1",
                        "block_lineage": "btrfs_members:partition:nvme0n1p1->nvme0n1;partition:sda1->nvme0n1",
                    },
                    "partition lineage",
                ),
                (
                    "offline_btrfs_resolved_missing_from_members",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "mount_fstype": "btrfs",
                        "fs_members": "/dev/nvme0n1p2",
                        "block_lineage": "btrfs_members:partition:nvme0n1p2->nvme0n1",
                    },
                    "not listed in storage_fs_members",
                ),
                (
                    "offline_zfs_unprovable",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "mount_fstype": "zfs",
                        "block_lineage": "partition:nvme0n1p1->nvme0n1",
                    },
                    "unsupported or unprovable filesystem",
                ),
                (
                    "offline_ext4_unexpected_fs_members",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "mount_fstype": "ext4",
                        "fs_members": "/dev/nvme0n1p1",
                        "block_lineage": "partition:nvme0n1p1->nvme0n1",
                    },
                    "unexpected storage_fs_members",
                ),
                (
                    "forged_stacked_part_skip_parent",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/md0p1",
                        "mount_resolved": "/dev/md0p1",
                        "block_lineage": "stacked_device:md0p1->nvme0n1",
                    },
                    "must step directly to its stacked parent 'md0'",
                ),
                (
                    "forged_stacked_cycle",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/dm-0",
                        "mount_resolved": "/dev/dm-0",
                        "mount_source_kind": "dev_mapper",
                        "block_lineage": "stacked_device:dm-0->dm-0->nvme0n1",
                    },
                    "contains a cycle",
                ),
                (
                    "offline_nullb0_refused",
                    {
                        "block_dev": "nullb0",
                        "mount_source": "/dev/nullb0",
                        "mount_resolved": "/dev/nullb0",
                        "block_lineage": "whole_disk:nullb0->nullb0",
                    },
                    "virtual/stacked block device",
                ),
                (
                    "offline_untrusted_block_dev_sanitized",
                    {
                        "block_dev": "FAKE-OFFLINE-DISK",
                        "mount_source": "/dev/FAKE-OFFLINE-DISK",
                        "mount_resolved": "/dev/FAKE-OFFLINE-DISK",
                        "block_lineage": "whole_disk:FAKE-OFFLINE-DISK->FAKE-OFFLINE-DISK",
                    },
                    "unrecognized block device name",
                ),
                (
                    "offline_missing_block_bus",
                    {
                        "block_dev": "nvme0n1",
                        "block_bus": "",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "block_lineage": "partition:nvme0n1p1->nvme0n1",
                    },
                    "missing non-empty 'storage_block_bus='",
                ),
                (
                    "offline_untrusted_block_bus_sanitized",
                    {
                        "block_dev": "nvme0n1",
                        "block_bus": "FAKE-BUS-MARKER",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "block_lineage": "partition:nvme0n1p1->nvme0n1",
                    },
                    "invalid storage_block_bus",
                ),
                (
                    "offline_mismatched_block_bus",
                    {
                        "block_dev": "nvme0n1",
                        "block_bus": "scsi",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "block_lineage": "partition:nvme0n1p1->nvme0n1",
                    },
                    "invalid storage_block_bus",
                ),
                (
                    "offline_untrusted_fstype_sanitized",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "mount_fstype": "FAKE-FSTYPE-MARKER",
                        "block_lineage": "partition:nvme0n1p1->nvme0n1",
                    },
                    "unsupported or unprovable filesystem",
                ),
                (
                    "offline_untrusted_source_kind_sanitized",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "mount_source_kind": "FAKE-KIND-MARKER",
                        "block_lineage": "partition:nvme0n1p1->nvme0n1",
                    },
                    "invalid storage_mount_source_kind",
                ),
                (
                    "offline_untrusted_lineage_sanitized",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "block_lineage": "FAKE-KIND:FAKE-CHAIN-MARKER",
                    },
                    "unknown storage_block_lineage kind",
                ),
                (
                    "offline_untrusted_malformed_lineage_sanitized",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "block_lineage": "FAKE-MALFORMED-LINEAGE",
                    },
                    "malformed storage_block_lineage",
                ),
                (
                    "offline_untrusted_fs_members_sanitized",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "mount_fstype": "btrfs",
                        "fs_members": "/dev/FAKE-MEMBER-MARKER",
                        "block_lineage": "btrfs_members:partition:FAKE-MEMBER-MARKER->nvme0n1",
                    },
                    "not listed in storage_fs_members",
                ),
                (
                    "offline_untrusted_src_conflict_sanitized",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/FAKE-SRC-MARKER",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "block_lineage": "partition:nvme0n1p1->nvme0n1",
                    },
                    "conflicts with storage_mount_resolved",
                ),
                (
                    "offline_secondary_stacked_chain_sanitized",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/dm-0",
                        "mount_resolved": "/dev/dm-0",
                        "mount_source_kind": "dev_mapper",
                        "block_lineage": "stacked_device:dm-0->nvme0n1p2->nvme0n1,dm-0->FAKE-SECOND-SLAVE->nvme0n1",
                    },
                    "neither a stacked device",
                ),
                (
                    "offline_trailing_comma_lineage_rejected",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "block_lineage": "partition:nvme0n1p1->nvme0n1,",
                    },
                    "empty chain in storage_block_lineage",
                ),
                (
                    "offline_secondary_value_in_block_dev_sanitized",
                    {
                        "block_dev": "nvme0n1 /dev/FAKE-SECOND-DEV",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "block_lineage": "partition:nvme0n1p1->nvme0n1",
                    },
                    "invalid canonical block device name",
                ),
                (
                    "offline_secondary_member_on_ext4_sanitized",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "mount_fstype": "ext4",
                        "fs_members": "/dev/nvme0n1p1,/dev/FAKE-SECOND-MEMBER",
                        "block_lineage": "partition:nvme0n1p1->nvme0n1",
                    },
                    "unexpected storage_fs_members",
                ),
                (
                    "offline_trailing_semicolon_btrfs_lineage_rejected",
                    {
                        "block_dev": "nvme0n1",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "mount_fstype": "btrfs",
                        "fs_members": "/dev/nvme0n1p1",
                        "block_lineage": "btrfs_members:partition:nvme0n1p1->nvme0n1;",
                    },
                    "malformed empty entry in storage_block_lineage",
                ),
                (
                    "offline_missing_block_controller",
                    {
                        "block_dev": "nvme0n1",
                        "block_controller": "",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "block_lineage": "partition:nvme0n1p1->nvme0n1",
                    },
                    "missing non-empty 'storage_block_controller='",
                ),
                (
                    "offline_untrusted_block_controller_sanitized",
                    {
                        "block_dev": "nvme0n1",
                        "block_controller": "FAKE-CTRL-MARKER",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "block_lineage": "partition:nvme0n1p1->nvme0n1",
                    },
                    "invalid storage_block_controller",
                ),
                (
                    "offline_mismatched_block_controller",
                    {
                        "block_dev": "nvme0n1",
                        "block_controller": "scsi:ata:pci",
                        "mount_source": "/dev/nvme0n1p1",
                        "mount_resolved": "/dev/nvme0n1p1",
                        "block_lineage": "partition:nvme0n1p1->nvme0n1",
                    },
                    "invalid storage_block_controller",
                ),
            ]
            for label, kwargs, err_re in offline_refusals:
                with self.subTest(offline_refuse=label):
                    st = _build_current_fixture(root / f"off_bad_{label}", runner="unifi-arm64", **kwargs)
                    with self.assertRaisesRegex(vc.ValidationError, err_re) as cm:
                        vc.validate_stage(st, runner="unifi-arm64", expected_repeats=5, schema="current")
                    self.assertNotIn("FAKE-", str(cm.exception))

            # Additional offline sanitization & allowlist controls: disallowed storage_* keys
            # (including storage_nvme_model), malformed storage_size_gib, non-/dev/ storage_block_dev,
            # non-int lbs, whitespace-padded storage key, duplicate required keys, storage_* on x86!
            for label, runner_kind, mut_fn, err_re in (
                (
                    "disallowed_storage_nvme_model",
                    "unifi-arm64",
                    lambda txt: txt + "storage_nvme_model=FAKE-MODEL-SERIAL\n",
                    "disallowed storage metadata field",
                ),
                (
                    "disallowed_storage_unknown_key",
                    "unifi-arm64",
                    lambda txt: txt + "storage_FAKE_KEY=FAKE-VAL\n",
                    "disallowed storage metadata field",
                ),
                (
                    "invalid_storage_size_gib",
                    "unifi-arm64",
                    lambda txt: txt.replace("storage_size_gib=931.5", "storage_size_gib=FAKE-SIZE"),
                    "invalid storage_size_gib",
                ),
                (
                    "storage_key_on_hosted_x86",
                    "hosted-x86",
                    lambda txt: txt + "storage_nvme_model=FAKE-X86-MODEL\n",
                    "unexpected storage metadata field",
                ),
                (
                    "non_dev_block_dev",
                    "unifi-arm64",
                    lambda txt: txt.replace("storage_block_dev=/dev/nvme0n1", "storage_block_dev=FAKE-NO-DEV"),
                    "must start with '/dev/'",
                ),
                (
                    "non_int_lbs",
                    "unifi-arm64",
                    lambda txt: txt.replace("storage_logical_block_size=512", "storage_logical_block_size=FAKE-LBS"),
                    "must be integer",
                ),
                (
                    "ws_padded_storage_key",
                    "unifi-arm64",
                    lambda txt: txt + " storage_mount_source=/dev/FAKE-WS-DUP\n",
                    "malformed storage field name",
                ),
                (
                    "dup_edge_sha",
                    "unifi-arm64",
                    lambda txt: txt + "edge_prod_sha256=FAKE-DUP-SHA\n",
                    "duplicate required field 'edge_prod_sha256'",
                ),
                (
                    "untrusted_uname_arch",
                    "unifi-arm64",
                    lambda txt: txt.replace("aarch64", "FAKE-ARCH-UNAME"),
                    "does not match expected architecture",
                ),
            ):
                with self.subTest(machine_sanitized=label):
                    st = _build_current_fixture(root / f"san_{label}", runner=runner_kind)
                    m_path = st / "machine.txt"
                    m_path.write_text(mut_fn(m_path.read_text()))
                    with self.assertRaisesRegex(vc.ValidationError, err_re) as caught:
                        vc.validate_stage(st, runner=runner_kind, expected_repeats=5, schema="current")
                    self.assertNotIn("FAKE-", str(caught.exception))

            # compaction_ssd artifact validator refuses nullb0 AND never leaks untrusted got_dev!
            st_comp = _build_current_fixture(root / "comp_san", runner="unifi-arm64", block_dev="nvme0n1")
            with self.assertRaisesRegex(vc.ValidationError, "virtual/stacked block device"):
                vc.validate_artifact(
                    "compaction_ssd",
                    st_comp / "compaction_ssd_x86.json",
                    schema="current",
                    expected_arch="aarch64",
                    expected_block_dev="nullb0",
                )
            cs_san_p = st_comp / "compaction_ssd_x86.json"
            cs_san = json.loads(cs_san_p.read_text())
            cs_san["ssd_writes"]["block_dev"] = "FAKE-COMPACTION-DEV"
            cs_san_p.write_text(json.dumps(cs_san))
            with self.assertRaisesRegex(vc.ValidationError, "physical block_dev does not match") as caught:
                vc.validate_stage(st_comp, runner="unifi-arm64", expected_repeats=5, schema="current")
            self.assertNotIn("FAKE-", str(caught.exception))

            st = _build_current_fixture(root / "duplicate_storage", runner="unifi-arm64")
            with (st / "machine.txt").open("a") as machine:
                machine.write("storage_mount_source=/dev/disk/by-uuid/FAKE-DUPLICATE\n")
            with self.assertRaisesRegex(vc.ValidationError, "duplicate storage field") as caught:
                vc.validate_stage(st, runner="unifi-arm64", expected_repeats=5, schema="current")
            self.assertNotIn("FAKE-", str(caught.exception))

            # Sector granularity refusals (non-512B and non-4Kn)!
            u_bad_sec = _build_current_fixture(root / "u_bad_sec", runner="unifi-arm64", block_dev="nvme0n1")
            cs_p = u_bad_sec / "compaction_ssd_x86.json"
            cs = json.loads(cs_p.read_text())
            cs["ssd_writes"]["compacted_churn_runs"][0]["write_window"]["block_dev_host_write_bytes"] = 4097
            cs_p.write_text(json.dumps(cs))
            with self.assertRaisesRegex(vc.ValidationError, "multiple of 512-byte sectors"):
                vc.validate_stage(u_bad_sec, runner="unifi-arm64", expected_repeats=5, schema="current")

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
        with _temp_root() as root:
            x86 = _build_current_fixture(root / "x86_stray", runner="hosted-x86")
            arm = _build_current_fixture(root / "arm_src", runner="hosted-arm64", readonly=True)
            shutil.copy2(arm / "arm_cold_probe.json", x86 / "arm_cold_probe.json")
            with self.assertRaisesRegex(vc.ValidationError, "must not include arm_cold_probe.json"):
                vc.validate_stage(x86, runner="hosted-x86", expected_repeats=5, schema="current")

            arm_bad = _clone_writable_fixture(arm, root / "arm_bad")
            cp_p = arm_bad / "arm_cold_probe.json"
            cp_bad = json.loads(cp_p.read_text())
            cp_bad["machine_after"]["uname"] = "Linux 6.8.0 x86_64 GNU/Linux"
            cp_p.write_text(json.dumps(cp_bad))
            with self.assertRaisesRegex(vc.ValidationError, "does not match expected architecture 'aarch64'"):
                vc.validate_stage(arm_bad, runner="hosted-arm64", expected_repeats=5, schema="current")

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

    def test_md_write_intent_bitmap_location_enforced(self):
        with _temp_root() as root:
            # Valid bitmap locations ("none", "+8", "-16") are accepted on md arrays.
            for idx, loc in enumerate(("none\n", "+8\n", "-16\n")):
                with self.subTest(valid_bitmap_location=loc.strip()):
                    sub = root / f"ok_{idx}"
                    sb = _make_mock_sys_block(
                        sub,
                        "nvme0n1",
                        partitions=("nvme0n1p1",),
                        stacked_devices={"md0": ("nvme0n1p1",)},
                        md_bitmap_locations={"md0": loc},
                    )
                    dr = _make_mock_dev_root(sub, ("nvme0n1", "nvme0n1p1", "md0"))
                    res = vc.resolve_storage_lineage(
                        "/dev/md0",
                        "ext4",
                        "nvme0n1",
                        sys_block_dir=str(sb),
                        dev_root=str(dr),
                        mount_options="rw,relatime",
                        allow_fixture_roots=True,
                    )
                    self.assertEqual(res["lineage"], "stacked_device:md0->nvme0n1p1->nvme0n1")

            # External file bitmap, empty/malformed/non-ASCII/missing bitmap location must fail closed
            # on direct md arrays AND beneath stacked partitions / dm layers.
            for idx, (label, loc) in enumerate(
                (
                    ("external_file", "file\n"),
                    ("empty", "\n"),
                    ("malformed", "offset 8\n"),
                    ("non_ascii_digits", "+٨\n"),
                    ("missing", None),
                )
            ):
                with self.subTest(rejected_md_bitmap=label):
                    sub = root / f"bad_{idx}"
                    sb = _make_mock_sys_block(
                        sub,
                        "nvme0n1",
                        partitions=("nvme0n1p1",),
                        stacked_devices={"md0": ("nvme0n1p1",), "dm-0": ("md0p1",)},
                        stacked_partitions={"md0": ("md0p1",)},
                        md_bitmap_locations={"md0": loc},
                    )
                    dr = _make_mock_dev_root(sub, ("nvme0n1", "nvme0n1p1", "md0", "md0p1", "dm-0"))
                    for mount_src in ("/dev/md0", "/dev/md0p1", "/dev/dm-0"):
                        with self.assertRaisesRegex(vc.ValidationError, "bitmap"):
                            vc.resolve_storage_lineage(
                                mount_src,
                                "ext4",
                                "nvme0n1",
                                sys_block_dir=str(sb),
                                dev_root=str(dr),
                                mount_options="rw,relatime",
                                allow_fixture_roots=True,
                            )

    def test_mountinfo_visibility_matches_shared_fixture(self):
        fixture_path = PLAN153_DIR.parent.parent / "fixtures" / "mountinfo-visibility.txt"
        raw = fixture_path.read_text(encoding="utf-8")
        sections = [s for s in raw.split("\n===\n") if "\n---\n" in s]
        self.assertGreaterEqual(len(sections), 7)

        with _temp_root() as root:
            for sec_idx, section in enumerate(sections):
                meta, body = section.split("\n---\n", 1)
                mi_path = root / f"mountinfo_{sec_idx}"
                mi_path.write_text(body, encoding="utf-8")
                entries, _ = vc._parse_mountinfo_entries(str(mi_path), f"sec_{sec_idx}")
                queries = [
                    line.strip()[len("query:") :].strip()
                    for line in meta.splitlines()
                    if line.strip().startswith("query:")
                ]
                self.assertTrue(queries, f"section {sec_idx} missing queries")
                for row in queries:
                    qp, exp = (part.strip() for part in row.split("=>", 1))
                    accepted = []
                    for entry in entries:
                        try:
                            found = vc._find_visible_mount(
                                qp, str(mi_path), f"sec_{sec_idx}", target_mount_id=entry["mount_id"]
                            )
                            accepted.append((found["mount_id"], f"{found['major']}:{found['minor']}"))
                        except vc.ValidationError:
                            pass
                    if exp == "NONE":
                        self.assertEqual(accepted, [], f"{meta}: expected NONE for {qp}")
                    else:
                        self.assertEqual(
                            [mm for _, mm in accepted],
                            [exp],
                            f"{meta}: wrong visible mount set for {qp}: {accepted}",
                        )
                    if "hidden child listed after visible child" in meta and qp == "/volume1/.srv":
                        self.assertEqual(accepted, [(12, "259:4")])

    def test_json_constants_ip_delta_median_cold_probe_series_ascii_and_path_hardening(self):
        # 1) Nonstandard JSON constants (NaN/Infinity/-Infinity) rejected while null stays valid.
        self.assertEqual(vc._loads_strict('{"ok": null}', "ctx"), {"ok": None})
        for bad_json in ('{"x": NaN}', '{"x": Infinity}', '{"x": -Infinity}'):
            with self.subTest(bad_json=bad_json):
                with self.assertRaisesRegex(vc.ValidationError, "non-standard JSON constant"):
                    vc._loads_strict(bad_json, "ctx")

        with _temp_root() as root:
            stage = _build_current_fixture(root / "stage", runner="unifi-arm64", readonly=False)

            # 2) ip_deltas.json decode_ms median mismatch against samples must fail closed.
            ip_path = stage / "ip_deltas.json"
            ip_data = json.loads(ip_path.read_text(encoding="utf-8"))
            first_dec = ip_data["cases"][0]["decoders"][0]
            first_dec["decode_ms"]["median"] = first_dec["decode_ms"]["median"] + 1.5
            bad_ip = root / "bad_ip_deltas.json"
            bad_ip.write_text(json.dumps(ip_data), encoding="utf-8")
            with self.assertRaisesRegex(vc.ValidationError, "reported median"):
                vc.validate_ip_deltas(bad_ip, expected_rounds=15, schema="current", expected_arch="aarch64")

            # 3) Unexpected *_cpu_us_per_probe_by_round / *_wall_us_per_probe_by_round series in
            #    arm_cold_probe.json must fail closed, and summarise uses explicit COLD_PROBE_CPU_SERIES.
            self.assertEqual(
                summarise.COLD_PROBE_CPU_SERIES,
                (
                    "codec1_hit_cpu_us_per_probe_by_round",
                    "codec2_hit_cpu_us_per_probe_by_round",
                    "codec1_miss_cpu_us_per_probe_by_round",
                    "codec2_miss_cpu_us_per_probe_by_round",
                ),
            )
            cold_path = stage / "arm_cold_probe.json"
            for extra_key in ("extra_cpu_us_per_probe_by_round", "extra_wall_us_per_probe_by_round"):
                with self.subTest(extra_cold_series=extra_key):
                    cold_data = json.loads(cold_path.read_text(encoding="utf-8"))
                    cold_data["layouts"][0]["os_cold_probe"][extra_key] = [1.0] * 8
                    bad_cold = root / f"bad_{extra_key}.json"
                    bad_cold.write_text(json.dumps(cold_data), encoding="utf-8")
                    with self.assertRaisesRegex(vc.ValidationError, "unexpected cold-probe series"):
                        vc.validate_arm_cold_probe(
                            bad_cold,
                            expected_inpage_rounds=15,
                            expected_cold_rounds=8,
                            schema="current",
                            expected_arch="aarch64",
                        )

            # 4) Non-ASCII Unicode digits rejected in machine.txt and physical block device names.
            m_orig = (stage / "machine.txt").read_text(encoding="utf-8")
            for label, bad_text in (
                ("non_ascii_cpus", m_orig + "CPU(s): ٤\n"),
                (
                    "non_ascii_nproc",
                    "\n".join(
                        "nproc=٤" if line.startswith("nproc=") else line
                        for line in m_orig.splitlines()
                    )
                    + "\n",
                ),
            ):
                with self.subTest(non_ascii=label):
                    self.assertNotEqual(bad_text, m_orig)
                    bad_m = root / f"machine_{label}.txt"
                    bad_m.write_text(bad_text, encoding="utf-8")
                    with self.assertRaises(vc.ValidationError):
                        vc.validate_machine_txt(bad_m, "unifi-arm64", schema="current")
            self.assertIsNone(vc.PHYSICAL_WHOLE_DISK_RE.match("nvme٠n١"))
            with self.assertRaisesRegex(vc.ValidationError, "unrecognized block device name"):
                vc._check_physical_whole_disk_name("nvme٠n١", "ctx")

            # 5) Path containment & regular-file hardening: directory input, symlink escaping stage_dir,
            #    and symlink escaping dev_root for superblock read must all fail closed.
            with self.assertRaisesRegex(vc.ValidationError, "not a regular file"):
                vc.validate_machine_txt(stage, "unifi-arm64", schema="current")
            with self.assertRaisesRegex(vc.ValidationError, "not a regular file"):
                vc.validate_ip_deltas(stage, expected_rounds=15, schema="current")

            escaped_file = root / "outside_ip_deltas.json"
            shutil.copyfile(ip_path, escaped_file)
            ip_path.unlink()
            ip_path.symlink_to(escaped_file)
            with self.assertRaisesRegex(vc.ValidationError, "escapes expected directory root"):
                vc.validate_stage(
                    stage,
                    runner="unifi-arm64",
                    expected_repeats=5,
                    schema="current",
                    expected_block_dev="nvme0n1",
                )

            sb_esc = _make_mock_sys_block(root / "esc", "nvme0n1", partitions=("nvme0n1p1",))
            dr_esc = _make_mock_dev_root(root / "esc", ("nvme0n1",))
            outside_sb = root / "outside_superblock.bin"
            outside_sb.write_bytes(_make_ext_superblock("internal"))
            (dr_esc / "nvme0n1p1").symlink_to(outside_sb)
            with self.assertRaisesRegex(vc.ValidationError, "escapes device root"):
                vc.resolve_storage_lineage(
                    "/dev/nvme0n1p1",
                    "ext4",
                    "nvme0n1",
                    sys_block_dir=str(sb_esc),
                    dev_root=str(dr_esc),
                    mount_options="rw,relatime",
                    allow_fixture_roots=True,
                )

            # 6) Confined-root guard refuses reading paths outside allowed roots (e.g. /etc).
            with self.assertRaisesRegex(vc.ValidationError, "outside allowed directories"):
                vc.validate_machine_txt("/etc/hosts", "unifi-arm64", schema="current")
            with self.assertRaisesRegex(vc.ValidationError, "outside allowed directories"):
                vc._parse_mountinfo_entries("/etc/hosts", "ctx")
            with self.assertRaisesRegex(vc.ValidationError, "outside allowed directories"):
                vc._read_text_safe(Path("/etc/hosts"), "sysfs", "ctx")
            with self.assertRaisesRegex(vc.ValidationError, "outside allowed directories"):
                vc._read_ext_superblock_bytes(Path("/etc/hosts"), "ext4", "ctx")
            with self.assertRaisesRegex(vc.ValidationError, "outside allowed directories"):
                vc._open_confined_fd_raw(
                    "/etc", vc._campaign_allowed_roots(), os.O_RDONLY | os.O_DIRECTORY, "target", "ctx"
                )


class RunnerEndToEndTests(unittest.TestCase):
    def _stage_unifi_stubs(
        self,
        root: Path,
        *,
        block_dev: str = "nvme0n1",
        mount_source: str | None = None,
        mount_fstype: str = "ext4",
        mount_uuid: str | None = None,
        mount_options: str | None = None,
        btrfs_filesystems: dict[str, tuple[str, ...]] | None = None,
        btrfs_devinfo_missing: dict[str, dict[int, str]] | None = None,
        btrfs_omit_devinfo: set[str] | frozenset[str] = frozenset(),
        btrfs_omit_missing_file: dict[str, set[int]] | None = None,
        btrfs_unreadable_rel_paths: tuple[str, ...] = (),
        create_sys_fs_btrfs: bool = True,
        dev_superblocks: dict[str, str | bytes] | None = None,
        default_superblock: str = "internal",
        unreadable_dev_nodes: tuple[str, ...] = (),
        logical_block_size: int = 512,
        block_bus: str | None = None,
        controller_mode: str | None = None,
        nvme_transport: str | None = "pcie",
        pci_vendor: str | None = None,
        pci_class: str | None = None,
        omit_device_dir: bool = False,
        omit_subsystem: bool = False,
        dangling_subsystem: bool = False,
        omit_controller_driver: bool = False,
        virtual_backing: bool = False,
        raw_model: str = "FAKE-MODEL-SERIAL-9999\nstorage_injected=FAKE\n",
        raw_size: str = "1953525168\n",
        target_st_dev_override: str | None = None,
        target_mount_id_override: int | None = None,
        mountinfo_override: str | None = None,
        btrfs_fs_info_override: str | None = None,
        product_sha_env: str | None = None,
        lscpu_output: str | None = None,
        offline_fixture_mode: bool = True,
        stacked_devices: dict[str, tuple[str, ...]] | None = None,
        stacked_partitions: dict[str, tuple[str, ...]] | None = None,
        other_disks: dict[str, tuple[str, ...]] | None = None,
        block_dev_slaves: tuple[str, ...] = (),
        dev_nodes: tuple[str, ...] = (),
        dev_symlinks: dict[str, str] | None = None,
        uname_arch: str = "aarch64",
        create_sys_block: bool = True,
        mutate_fixtures=None,
        drop_companions_if_skipped: bool = True,
        force_drop_companions: bool = False,
        zero_match_heap: bool = False,
    ) -> tuple[Path, dict[str, str], Path]:
        tools_bin = root / "tools_bin"
        work = root / "work"
        (work / "bin").mkdir(parents=True)
        (work / "feeds").mkdir(parents=True)
        tools_bin.mkdir(parents=True)
        (work / "public_suffix_list.dat").write_text("")
        (work / "hagezi_nov_history.json").write_text("{}")

        ms = mount_source if mount_source is not None else f"/dev/{block_dev}p1"
        _write_executable(tools_bin / "fincore", "#!/usr/bin/env bash\nexit 0\n")
        lscpu_body = lscpu_output or """Architecture:                    aarch64
Vendor ID:                       ARM
  Model name:                    Cortex-A73
CPU(s):                          4
  BIOS Model name:               FAKE-BIOS-MODEL-SECRET-7777
  BIOS Vendor ID:                FAKE-BIOS-VENDOR-8888
BIOS CPU family:                 2
Hypervisor vendor:               FAKE-HYPERVISOR-9999"""
        _write_executable(
            tools_bin / "lscpu",
            f"#!/usr/bin/env bash\ncat <<'EOF'\n{lscpu_body}\nEOF\n",
        )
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
elif [[ "$*" == *"UUID"* ]]; then
  printf '%s\\n' '{mount_uuid or ""}'
elif [[ "$*" == *"OPTIONS"* ]]; then
  printf '%s\\n' '{mount_options if mount_options is not None else "rw,relatime"}'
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
            mount_source=f"/dev/{block_dev}p1",
            mount_resolved=f"/dev/{block_dev}p1",
            mount_fstype="ext4",
            edge_sha256=edge_sha,
            readonly=(mutate_fixtures is None),
        )
        if mutate_fixtures is not None:
            mutate_fixtures(fixtures)
            _freeze_tree(fixtures)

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
                block_bus=block_bus,
                controller_mode=controller_mode,
                nvme_transport=nvme_transport,
                pci_vendor=pci_vendor,
                pci_class=pci_class,
                omit_device_dir=omit_device_dir,
                omit_subsystem=omit_subsystem,
                dangling_subsystem=dangling_subsystem,
                omit_controller_driver=omit_controller_driver,
                virtual_backing=virtual_backing,
                raw_model=raw_model,
                raw_size=raw_size,
                partitions=(f"{block_dev}p1", f"{block_dev}p2"),
                stacked_devices=stacked_devices,
                stacked_partitions=stacked_partitions,
                other_disks=other_disks,
                block_dev_slaves=block_dev_slaves,
            )
            if create_sys_block
            else (root / "missing_sys")
        )
        sys_dev_block = root / "sys_dev_block"
        sys_dev_block.mkdir(parents=True, exist_ok=True)
        all_nodes = tuple(
            set(dev_nodes)
            | {block_dev, f"{block_dev}p1", f"{block_dev}p2"}
            | set((stacked_devices or {}).keys())
            | {p for ps in (stacked_partitions or {}).values() for p in ps}
            | {d for d in (other_disks or {}).keys()}
            | {p for ps in (other_disks or {}).values() for p in ps}
        )
        dev_root = _make_mock_dev_root(
            root,
            nodes=all_nodes,
            symlinks=dev_symlinks,
            superblocks=dev_superblocks,
            default_superblock=default_superblock,
            unreadable_nodes=unreadable_dev_nodes,
        )
        sys_fs_btrfs = (
            _make_mock_sys_fs_btrfs(
                root,
                btrfs_filesystems,
                devinfo_missing=btrfs_devinfo_missing,
                omit_devinfo=btrfs_omit_devinfo,
                omit_missing_file=btrfs_omit_missing_file,
                unreadable_rel_paths=btrfs_unreadable_rel_paths,
            )
            if create_sys_fs_btrfs
            else (root / "missing_sys_fs_btrfs")
        )

        # Build matching kernel-shaped mountinfo + live target st_dev / BTRFS_IOC_FS_INFO stub
        # so EVERY end-to-end runner test exercises live mount-object binding.
        work_c = os.path.realpath(work)
        kernel_opts = mount_options if mount_options is not None else "rw,relatime"
        stripped_ms = ms.split("[", 1)[0].strip()
        resolved_ms_dev = None
        if stripped_ms.startswith("/dev/"):
            cand_p = dev_root / stripped_ms[len("/dev/"):]
            if cand_p.exists():
                resolved_ms_dev = Path(os.path.realpath(cand_p)).name
            else:
                resolved_ms_dev = stripped_ms[len("/dev/"):].split("/")[-1]
        inferred_st_dev = "0:42" if mount_fstype == "btrfs" else "259:1"
        if mount_fstype != "btrfs" and resolved_ms_dev is not None:
            for entry in sys_dev_block.iterdir():
                if Path(os.path.realpath(entry)).name == resolved_ms_dev:
                    inferred_st_dev = entry.name
                    break
        effective_st_dev = target_st_dev_override or inferred_st_dev
        mountinfo_file = root / "mountinfo"
        if mountinfo_override is not None:
            mountinfo_file.write_text(mountinfo_override.replace("{WORK}", work_c).replace("{ROOT}", os.path.realpath(root)))
        else:
            mi_dev = "0:42" if mount_fstype == "btrfs" else effective_st_dev
            mi_opts = kernel_opts if kernel_opts.strip() else "rw"
            mountinfo_file.write_text(
                f"1 0 259:0 / / rw,relatime - ext4 /dev/{block_dev} rw\n"
                f"2 1 {mi_dev} / {work_c} {mi_opts} - {mount_fstype} {stripped_ms} {mi_opts}\n"
            )
        effective_btrfs_info = btrfs_fs_info_override
        if effective_btrfs_info is None and mount_fstype == "btrfs":
            if btrfs_filesystems:
                chosen_fsid = mount_uuid if mount_uuid in btrfs_filesystems else next(iter(btrfs_filesystems))
                effective_btrfs_info = f"{chosen_fsid}:{len(btrfs_filesystems[chosen_fsid])}"
            else:
                effective_btrfs_info = f"{mount_uuid or 'FAKE-BTRFS-MISSING-SYSFS'}:1"

        effective_mount_id = target_mount_id_override if target_mount_id_override is not None else 2
        env = os.environ.copy()
        env.update(
            {
                "PATH": f"{tools_bin}:{env.get('PATH', '')}",
                "PLAN153_SYS_BLOCK_DIR": str(sys_block),
                "PLAN153_DEV_DIR": str(dev_root),
                "PLAN153_SYS_FS_BTRFS_DIR": str(sys_fs_btrfs),
                "PLAN153_MOUNTINFO_PATH": str(mountinfo_file),
                "PLAN153_SYS_DEV_BLOCK_DIR": str(sys_dev_block),
                "PLAN153_TARGET_ST_DEV": effective_st_dev,
                "PLAN153_TARGET_MOUNT_ID": str(effective_mount_id),
                "PLAN153_EDGE_SHA256_VERIFIED": edge_sha,
                "PLAN153_BUNDLE_MEASURE_SHA256": _sha256(work / "bin/plan153_bundle_measure"),
                "PLAN153_EDGE_LIVE_SHA256": _sha256(work / "bin/plan153_edge_live"),
                "PLAN153_EDGE_HEAP_SHA256": _sha256(work / "bin/plan153_edge_heap"),
                "PLAN153_REPEATS": "5",
            }
        )
        if offline_fixture_mode:
            env["PLAN153_OFFLINE_FIXTURE_MODE"] = "1"
        else:
            env.pop("PLAN153_OFFLINE_FIXTURE_MODE", None)
        if effective_btrfs_info is not None:
            env["PLAN153_BTRFS_FS_INFO"] = effective_btrfs_info
        else:
            env.pop("PLAN153_BTRFS_FS_INFO", None)
        if product_sha_env is not None:
            env["PLAN153_PRODUCT_SHA"] = product_sha_env
        return work, env, fixtures

    def _stage_hosted_runner_repo(
        self,
        root: Path,
        *,
        runner: str = "hosted-x86",
        mutate_fixtures=None,
        lscpu_output: str | None = None,
    ) -> tuple[Path, Path, dict[str, str], Path]:
        arch = vc.RUNNER_EXPECTED_ARCH[runner]
        repo = root / "repo"
        (repo / "tools/plan153").mkdir(parents=True)
        (repo / "crates/picket-bundle/examples").mkdir(parents=True)
        (repo / "apps/picket-edge/tests").mkdir(parents=True)
        (repo / "apps/picket-core/data").mkdir(parents=True)
        (repo / "crates/picket-bundle/examples/.gitkeep").write_text("")
        (repo / "apps/picket-edge/tests/.gitkeep").write_text("")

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
            runner=runner,
            edge_sha256=edge_sha,
            readonly=(mutate_fixtures is None),
        )
        if mutate_fixtures is not None:
            mutate_fixtures(fixtures)
            _freeze_tree(fixtures)

        _write_executable(
            tools_bin / "nm",
            "#!/usr/bin/env bash\necho '0000000000001000 T picket_edge::main'\n",
        )
        lscpu_body = lscpu_output or f"""Architecture:                    {arch}
Vendor ID:                       AuthenticSynthetic
  Model name:                    Synthetic CPU
CPU(s):                          4
  BIOS Model name:               FAKE-BIOS-MODEL-HOSTED-7777
  BIOS Vendor ID:                FAKE-BIOS-VENDOR-HOSTED-8888
Hypervisor vendor:               FAKE-HYPERVISOR-HOSTED-9999"""
        _write_executable(
            tools_bin / "lscpu",
            f"#!/usr/bin/env bash\ncat <<'EOF'\n{lscpu_body}\nEOF\n",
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
        # Exercises Cargo JSON artifact selection by target name/kind against stale default paths.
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
  echo stale > "$CARGO_TARGET_DIR/release/examples/plan153_bundle_measure"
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
        return repo, work, env, fixtures

    def test_unifi_runner_accepts_all_valid_storage_topologies_end_to_end(self):
        configs = [
            (
                "partition_512_uuid_alias_ext4_internal",
                {
                    "mount_source": "/dev/disk/by-uuid/FAKE-BY-UUID-MARKER-9988",
                    "logical_block_size": 512,
                    "dev_symlinks": {"disk/by-uuid/FAKE-BY-UUID-MARKER-9988": "../../nvme0n1p1"},
                },
                "partition:nvme0n1p1->nvme0n1",
                "/dev/nvme0n1p1",
                "disk_by_uuid",
                "ext4_journal:internal",
            ),
            (
                "partition_512_ext4_no_journal",
                {
                    "mount_source": "/dev/nvme0n1p1",
                    "logical_block_size": 512,
                    "default_superblock": "none",
                },
                "partition:nvme0n1p1->nvme0n1",
                "/dev/nvme0n1p1",
                "direct",
                "ext4_journal:none",
            ),
            (
                "whole_disk_4k_by_id_alias",
                {
                    "mount_source": "/dev/disk/by-id/FAKE-DISK-ID-MARKER-1122",
                    "logical_block_size": 4096,
                    "dev_symlinks": {"disk/by-id/FAKE-DISK-ID-MARKER-1122": "../../nvme0n1"},
                },
                "whole_disk:nvme0n1->nvme0n1",
                "/dev/nvme0n1",
                "disk_by_id",
                "ext4_journal:internal",
            ),
            (
                "stacked_dm_mapper_alias",
                {
                    "mount_source": "/dev/mapper/FAKE-MAPPER-MARKER-7766",
                    "logical_block_size": 512,
                    "stacked_devices": {"dm-0": ("nvme0n1p2",)},
                    "dev_symlinks": {"mapper/FAKE-MAPPER-MARKER-7766": "../dm-0"},
                },
                "stacked_device:dm-0->nvme0n1p2->nvme0n1",
                "/dev/dm-0",
                "dev_mapper",
                "ext4_journal:internal",
            ),
            (
                "stacked_md_partition_alias",
                {
                    "mount_source": "/dev/md/FAKE-MD-MARKER-3344",
                    "logical_block_size": 512,
                    "stacked_devices": {"md0": ("nvme0n1p2",)},
                    "stacked_partitions": {"md0": ("md0p1",)},
                    "dev_symlinks": {"md/FAKE-MD-MARKER-3344": "../md0p1"},
                },
                "stacked_device:md0p1->md0->nvme0n1p2->nvme0n1",
                "/dev/md0p1",
                "dev_md",
                "ext4_journal:internal",
            ),
            (
                "stacked_dm_whole_disk",
                {
                    "mount_source": "/dev/dm-1",
                    "logical_block_size": 4096,
                    "stacked_devices": {"dm-1": ("dm-0",), "dm-0": ("nvme0n1",)},
                },
                "stacked_device:dm-1->dm-0->nvme0n1",
                "/dev/dm-1",
                "direct",
                "ext4_journal:internal",
            ),
            (
                "btrfs_single_partition_subvol",
                {
                    "mount_source": "/dev/disk/by-uuid/FAKE-BY-UUID-MARKER-9988[/@FAKE-SUBVOL-3322]",
                    "mount_fstype": "btrfs",
                    "mount_uuid": "FAKE-BTRFS-FSID-MARKER-5544",
                    "dev_symlinks": {"disk/by-uuid/FAKE-BY-UUID-MARKER-9988": "../../nvme0n1p1"},
                    "btrfs_filesystems": {
                        "FAKE-BTRFS-FSID-MARKER-5544": ("nvme0n1p1",),
                    },
                },
                "btrfs_members:partition:nvme0n1p1->nvme0n1",
                "/dev/nvme0n1p1",
                "disk_by_uuid",
                "btrfs_devinfo:complete_healthy_1",
            ),
            (
                "btrfs_same_disk_multi_partition",
                {
                    "mount_source": "/dev/nvme0n1p1[/@FAKE-SUBVOL-3322]",
                    "mount_fstype": "btrfs",
                    "mount_uuid": "FAKE-BTRFS-FSID-MARKER-5545",
                    "btrfs_filesystems": {
                        "FAKE-BTRFS-FSID-MARKER-5545": ("nvme0n1p1", "nvme0n1p2"),
                    },
                },
                "btrfs_members:partition:nvme0n1p1->nvme0n1;partition:nvme0n1p2->nvme0n1",
                "/dev/nvme0n1p1",
                "direct",
                "btrfs_devinfo:complete_healthy_2",
            ),
            (
                "btrfs_nested_subvolume_dev_number",
                {
                    "mount_source": "/dev/nvme0n1p1[/@FAKE-NESTED-SUBVOL]",
                    "mount_fstype": "btrfs",
                    "mount_uuid": "FAKE-BTRFS-FSID-NESTED",
                    "target_st_dev_override": "0:43",
                    "raw_size": "FAKE-BAD-SIZE\n",
                    "product_sha_env": "FAKE-BAD-SHA",
                    "btrfs_filesystems": {
                        "FAKE-BTRFS-FSID-NESTED": ("nvme0n1p1",),
                    },
                },
                "btrfs_members:partition:nvme0n1p1->nvme0n1",
                "/dev/nvme0n1p1",
                "direct",
                "btrfs_devinfo:complete_healthy_1",
            ),
            (
                "btrfs_same_disk_mixed_stacked",
                {
                    "mount_source": "/dev/mapper/FAKE-MAPPER-MARKER-7766[/@FAKE-SUBVOL-3322]",
                    "mount_fstype": "btrfs",
                    "mount_uuid": "FAKE-BTRFS-FSID-MARKER-5546",
                    "stacked_devices": {"dm-0": ("nvme0n1p2",)},
                    "dev_symlinks": {"mapper/FAKE-MAPPER-MARKER-7766": "../dm-0"},
                    "btrfs_filesystems": {
                        "FAKE-BTRFS-FSID-MARKER-5546": ("dm-0", "nvme0n1p1"),
                    },
                },
                "btrfs_members:stacked_device:dm-0->nvme0n1p2->nvme0n1;partition:nvme0n1p1->nvme0n1",
                "/dev/dm-0",
                "dev_mapper",
                "btrfs_devinfo:complete_healthy_2",
            ),
        ]
        for label, kwargs, expected_lineage, expected_canon, expected_kind, expected_ev in configs:
            with self.subTest(topology=label), _temp_root() as root:
                work, env, fixtures = self._stage_unifi_stubs(root, **kwargs)
                before_hashes = _snapshot_tree_hashes(fixtures)
                env["PLAN153_SKIP_COMPANIONS"] = "1"
                out = root / f"out_{label}"
                res = subprocess.run(
                    ["bash", str(PLAN153_DIR / "run_unifi_arm.sh"), str(work), str(out)],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, f"{label}: stdout={res.stdout}\nstderr={res.stderr}")
                self.assertEqual(_snapshot_tree_hashes(fixtures), before_hashes)
                m_txt = (out / "machine.txt").read_text()
                self.assertIn("storage_block_bus=nvme", m_txt)
                self.assertIn("storage_block_controller=nvme:pcie:pci", m_txt)
                self.assertNotIn("storage_nvme_model=", m_txt)
                self.assertIn(f"storage_mount_source={expected_canon}", m_txt)
                self.assertIn(f"storage_mount_resolved={expected_canon}", m_txt)
                self.assertIn(f"storage_mount_source_kind={expected_kind}", m_txt)
                self.assertIn(f"storage_fs_evidence={expected_ev}", m_txt)
                self.assertIn(f"storage_block_lineage={expected_lineage}", m_txt)
                self.assertIn("Model name:", m_txt)
                # Verify ZERO fake identifier/model/size/sha markers leak across stdout, stderr, or machine.txt!
                for surface_name, text in (("stdout", res.stdout), ("stderr", res.stderr), ("machine.txt", m_txt)):
                    self.assertNotIn("FAKE-", text, f"{label}: fake marker leaked to {surface_name}")
                vc.validate_stage(
                    out,
                    runner="unifi-arm64",
                    expected_repeats=5,
                    schema="current",
                    expected_block_dev="nvme0n1",
                )

    def test_unifi_runner_refusal_matrix_never_publishes_machine_txt(self):
        def _batch_128m_zero_act(fx: Path):
            def _mut(o):
                c = o["cases"][0]
                s_h = c["start_live_heap_bytes"]
                c["peak_live_heap_bytes"] = s_h
                c["delta_live_heap_bytes"] = 0
                c["excess_live_heap_vs_activation_plan_peak_bytes"] = (
                    0 - c["plan_peak_above_activation_start_bytes"]
                )
                c["reserve_covers_activation_live_heap_excess"] = True
                b = c["per_batch_observations"][1]
                b["batch_peak_heap_bytes"] = s_h + 128 * (1 << 20)
                b["batch_heap_delta_from_boundary_bytes"] = (
                    b["batch_peak_heap_bytes"] - b["boundary_start_heap_bytes"]
                )
                b["batch_heap_delta_from_min_bytes"] = (
                    b["batch_peak_heap_bytes"] - b["batch_min_heap_bytes"]
                )
                b["batch_heap_excess_vs_planned_delta_from_boundary_bytes"] = (
                    b["batch_heap_delta_from_boundary_bytes"] - b["planned_batch_delta"]
                )
                b["batch_heap_excess_vs_planned_delta_from_min_bytes"] = (
                    b["batch_heap_delta_from_min_bytes"] - b["planned_batch_delta"]
                )
                b["reserve_covers_batch_heap_excess_from_min"] = False
                c["max_all_batch_heap_excess_from_min_bytes"] = b[
                    "batch_heap_excess_vs_planned_delta_from_min_bytes"
                ]
                if b["is_joining_batch"]:
                    c["max_joining_batch_heap_excess_from_min_bytes"] = b[
                        "batch_heap_excess_vs_planned_delta_from_min_bytes"
                    ]
                    c["reserve_covers_joining_batch_heap_excess"] = False

            _rewrite_summary_log(fx / "heap_verify.log", "HEAP_VERIFY_SUMMARY", _mut)

        def _bool_batch_idx(fx: Path):
            _rewrite_summary_log(
                fx / "heap_verify.log",
                "HEAP_VERIFY_SUMMARY",
                lambda o: o["cases"][0]["per_batch_observations"][0].__setitem__(
                    "batch_index", False
                ),
            )

        def _omit_tight_pb(fx: Path):
            _rewrite_stream_and_summary_log(
                fx / "live_window.log",
                "LIVE_ROW",
                "LIVE_SUMMARY",
                "rows",
                lambda s: [
                    r.pop("planned_batches", None)
                    for r in s["rows"]
                    if r["variant"] == "delta_layered_tight"
                ],
            )

        def _empty_rev_plan(fx: Path):
            _rewrite_stream_and_summary_log(
                fx / "overrides_revert.log",
                "OVERRIDES_REVERT_CASE",
                "OVERRIDES_REVERT_SUMMARY",
                "cases",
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
            (
                "multi_disk_dm_as_block_dev",
                {
                    "block_dev": "dm-0",
                    "mount_source": "/dev/dm-0",
                    "block_dev_slaves": ("nvme0n1", "sda"),
                    "other_disks": {"nvme0n1": (), "sda": ()},
                },
                "dm-0",
                "invalid block device name",
            ),
            (
                "nullb0_refused_by_runner",
                {
                    "block_dev": "nullb0",
                    "mount_source": "/dev/nullb0",
                },
                "nullb0",
                "invalid block device name",
            ),
            (
                "untrusted_block_dev_no_slash_sanitized",
                {},
                "FAKE-UNTRUSTED-BLOCK-DEV",
                "invalid block device name",
            ),
            (
                "nvme_virtual_sysfs_backing_refused",
                {"virtual_backing": True},
                "nvme0n1",
                "resolves to a virtual block device",
            ),
            (
                "nvme_missing_subsystem_refused",
                {"omit_subsystem": True},
                "nvme0n1",
                "/device/subsystem is missing",
            ),
            (
                "nvme_untrusted_bus_refused_sanitized",
                {"block_bus": "FAKE-VIRT-BUS"},
                "nvme0n1",
                "not a supported physical storage bus",
            ),
            (
                "nvme_hidden_slaves_refused",
                {"block_dev_slaves": ("FAKE-SLAVE-0", "FAKE-SLAVE-1")},
                "nvme0n1",
                "has underlying slaves",
            ),
            (
                "nvme_loop_of_transport_refused",
                {"nvme_transport": "loop"},
                "nvme0n1",
                "not local PCIe",
            ),
            (
                "reused_source_alias_cannot_override_mount",
                {
                    "mount_source": "/dev/mapper/FAKE-REUSED-MAPPER",
                    "dev_symlinks": {"mapper/FAKE-REUSED-MAPPER": "../nvme0n1p1"},
                    "other_disks": {"sda": ("sda1",)},
                    "target_st_dev_override": "8:1",
                },
                "nvme0n1",
                "disagrees with live mounted kernel block device",
            ),
            (
                "tmpfs_overmount_hiding_ext4_work_refused",
                {
                    "mount_source": "/dev/nvme0n1p1",
                    "target_st_dev_override": "0:65",
                    "target_mount_id_override": 4,
                    "mountinfo_override": (
                        "1 0 259:0 / / rw,relatime - ext4 /dev/nvme0n1 rw\n"
                        "2 1 259:2 / {ROOT} rw,relatime - ext4 /dev/nvme0n1p2 rw\n"
                        "3 2 259:1 / {WORK} rw,relatime - ext4 /dev/nvme0n1p1 rw\n"
                        "4 2 0:65 / {ROOT} rw,nosuid - tmpfs tmpfs rw\n"
                    ),
                },
                "nvme0n1",
                "non-block / virtual filesystem",
            ),
            (
                "stale_hidden_mount_id_under_tmpfs_overmount_refused",
                {
                    "mount_source": "/dev/nvme0n1p1",
                    "target_st_dev_override": "259:1",
                    "target_mount_id_override": 3,
                    "mountinfo_override": (
                        "1 0 259:0 / / rw,relatime - ext4 /dev/nvme0n1 rw\n"
                        "2 1 259:2 / {ROOT} rw,relatime - ext4 /dev/nvme0n1p2 rw\n"
                        "3 2 259:1 / {WORK} rw,relatime - ext4 /dev/nvme0n1p1 rw\n"
                        "4 2 0:65 / {ROOT} rw,nosuid - tmpfs tmpfs rw\n"
                    ),
                },
                "nvme0n1",
                "hidden beneath an overmount",
            ),
            (
                "fixture_overrides_without_offline_mode_refused_by_runner",
                {"offline_fixture_mode": False},
                "nvme0n1",
                "storage fixture overrides are forbidden in live runs",
            ),
            (
                "nvme_aws_ebs_refused_by_runner",
                {"pci_vendor": "0x1d0f", "raw_model": "Amazon Elastic Block Store\n"},
                "nvme0n1",
                "cloud, virtual, or emulated",
            ),
            (
                "scsi_usb_gadget_refused_by_runner",
                {
                    "block_dev": "sda",
                    "mount_source": "/dev/sda1",
                    "controller_mode": "scsi_usb_pci",
                    "raw_model": "File-Stor Gadget\n",
                },
                "sda",
                "USB mass-storage or USB gadget",
            ),
            (
                "poisoned_lscpu_by_id_as_cpus_refused_by_unifi_runner",
                {
                    "lscpu_output": (
                        "Architecture:                    aarch64\n"
                        "Vendor ID:                       ARM\n"
                        "Model name:                      Cortex-A73\n"
                        "CPU(s):                          /dev/disk/by-id/FAKE-UNIFI-CPU-9999"
                    ),
                },
                "nvme0n1",
                "invalid value for 'CPU(s)'",
            ),
            (
                "scsi_virtio_disk_refused_by_runner",
                {
                    "block_dev": "sda",
                    "mount_source": "/dev/sda1",
                    "controller_mode": "scsi_virtio",
                },
                "sda",
                "virtual or non-local",
            ),
            (
                "scsi_megaraid_sas_refused_by_runner",
                {
                    "block_dev": "sda",
                    "mount_source": "/dev/sda1",
                    "controller_mode": "scsi_megaraid_sas",
                },
                "sda",
                "hardware RAID, SAN, or indeterminate SCSI HBA",
            ),
            (
                "scsi_unbound_under_pcieport_refused_by_runner",
                {
                    "block_dev": "sda",
                    "mount_source": "/dev/sda1",
                    "controller_mode": "scsi_unbound_under_pcieport",
                },
                "sda",
                "endpoint is unbound",
            ),
            (
                "untrusted_arch_sanitized_by_runner",
                {"uname_arch": "FAKE-ARCH-9999"},
                "nvme0n1",
                "requires aarch64",
            ),
            (
                "multi_disk_md_partition",
                {
                    "mount_source": "/dev/md1p1",
                    "stacked_devices": {"md1": ("nvme0n1p1", "sda1")},
                    "stacked_partitions": {"md1": ("md1p1",)},
                    "other_disks": {"sda": ("sda1",)},
                },
                "nvme0n1",
                "unrelated block device",
            ),
            (
                "tmpfs_plus_unrelated_nvme",
                {"mount_source": "tmpfs", "mount_fstype": "tmpfs"},
                "nvme0n1",
                "non-block / virtual filesystem",
            ),
            (
                "unrelated_sda1_disk",
                {"mount_source": "/dev/sda1", "other_disks": {"sda": ("sda1",)}},
                "nvme0n1",
                "unrelated block device",
            ),
            (
                "unrelated_dm_slave",
                {
                    "mount_source": "/dev/dm-bad",
                    "stacked_devices": {"dm-bad": ("sda1",)},
                    "other_disks": {"sda": ("sda1",)},
                },
                "nvme0n1",
                "unrelated block device",
            ),
            (
                "ext4_external_journal_superblock",
                {
                    "mount_source": "/dev/disk/by-uuid/FAKE-EXT4-EXTJ-UUID",
                    "mount_fstype": "ext4",
                    "dev_symlinks": {"disk/by-uuid/FAKE-EXT4-EXTJ-UUID": "../../nvme0n1p1"},
                    "dev_superblocks": {"nvme0n1p1": "external_uuid"},
                },
                "nvme0n1",
                "uses an external journal",
            ),
            (
                "blank_mount_options",
                {"mount_source": "/dev/nvme0n1p1", "mount_options": "   "},
                "nvme0n1",
                "cannot determine storage mount options",
            ),
            (
                "ext4_alternate_superblock",
                {"mount_source": "/dev/nvme0n1p1", "mount_options": "rw,sb=8193"},
                "nvme0n1",
                "alternate superblock",
            ),
            (
                "invalid_disk_argument",
                {},
                "/dev/disk/by-id/FAKE-DISK",
                "invalid block device name",
            ),
            (
                "ext4_external_journal_path_opt",
                {
                    "mount_source": "/dev/disk/by-uuid/FAKE-EXT4-JPATH-SRC",
                    "mount_fstype": "ext4",
                    "dev_symlinks": {"disk/by-uuid/FAKE-EXT4-JPATH-SRC": "../../nvme0n1p1"},
                    "mount_options": "rw,relatime,journal_path=/dev/disk/by-uuid/FAKE-EXT4-JPATH-TGT",
                },
                "nvme0n1",
                "external block device mount option 'journal_path=...'",
            ),
            (
                "ext4_unreadable_superblock",
                {
                    "mount_source": "/dev/disk/by-uuid/FAKE-EXT4-UNREAD-SB",
                    "mount_fstype": "ext4",
                    "dev_symlinks": {"disk/by-uuid/FAKE-EXT4-UNREAD-SB": "../../nvme0n1p1"},
                    "unreadable_dev_nodes": ("nvme0n1p1",),
                },
                "nvme0n1",
                "cannot read ext4 superblock",
            ),
            (
                "f2fs_refused_conservatively",
                {
                    "mount_source": "/dev/disk/by-uuid/FAKE-F2FS-UUID",
                    "mount_fstype": "f2fs",
                    "dev_symlinks": {"disk/by-uuid/FAKE-F2FS-UUID": "../../nvme0n1p1"},
                },
                "nvme0n1",
                "unsupported or unprovable filesystem",
            ),
            (
                "btrfs_multi_device_cross_disk",
                {
                    "mount_source": "/dev/nvme0n1p1[/@FAKE-SUBVOL-CROSS]",
                    "mount_fstype": "btrfs",
                    "mount_uuid": "FAKE-BTRFS-CROSS-UUID",
                    "other_disks": {"sda": ("sda1",)},
                    "btrfs_filesystems": {
                        "FAKE-BTRFS-CROSS-UUID": ("nvme0n1p1", "sda1"),
                    },
                },
                "nvme0n1",
                "unrelated block device",
            ),
            (
                "btrfs_unenumerable_missing_sysfs",
                {
                    "mount_source": "/dev/nvme0n1p1[/@FAKE-SUBVOL-NOSYS]",
                    "mount_fstype": "btrfs",
                    "create_sys_fs_btrfs": False,
                },
                "nvme0n1",
                "unprovable btrfs member topology",
            ),
            (
                "btrfs_missing_devinfo_dir",
                {
                    "mount_source": "/dev/nvme0n1p1[/@FAKE-SUBVOL-NODEVINFO]",
                    "mount_fstype": "btrfs",
                    "mount_uuid": "FAKE-BTRFS-NODEVINFO-UUID",
                    "btrfs_filesystems": {
                        "FAKE-BTRFS-NODEVINFO-UUID": ("nvme0n1p1",),
                    },
                    "btrfs_omit_devinfo": {"FAKE-BTRFS-NODEVINFO-UUID"},
                },
                "nvme0n1",
                "devinfo is missing",
            ),
            (
                "btrfs_missing_devinfo_missing_file",
                {
                    "mount_source": "/dev/nvme0n1p1[/@FAKE-SUBVOL-NOMISS]",
                    "mount_fstype": "btrfs",
                    "mount_uuid": "FAKE-BTRFS-NOMISS-UUID",
                    "btrfs_filesystems": {
                        "FAKE-BTRFS-NOMISS-UUID": ("nvme0n1p1",),
                    },
                    "btrfs_omit_missing_file": {"FAKE-BTRFS-NOMISS-UUID": {1}},
                },
                "nvme0n1",
                "missing is absent",
            ),
            (
                "btrfs_unreadable_devices_sanitized",
                {
                    "mount_source": "/dev/disk/by-uuid/FAKE-BTRFS-UNREAD-DEV",
                    "mount_fstype": "btrfs",
                    "mount_uuid": "FAKE-BTRFS-UNREAD-FSID",
                    "dev_symlinks": {"disk/by-uuid/FAKE-BTRFS-UNREAD-DEV": "../../nvme0n1p1"},
                    "btrfs_filesystems": {
                        "FAKE-BTRFS-UNREAD-FSID": ("nvme0n1p1",),
                    },
                    "btrfs_unreadable_rel_paths": ("FAKE-BTRFS-UNREAD-FSID/devices",),
                },
                "nvme0n1",
                "unreadable btrfs devices directory",
            ),
            (
                "btrfs_degraded_missing_member",
                {
                    "mount_source": "/dev/nvme0n1p1[/@FAKE-SUBVOL-DEG]",
                    "mount_fstype": "btrfs",
                    "mount_uuid": "FAKE-BTRFS-DEG-UUID",
                    "btrfs_filesystems": {
                        "FAKE-BTRFS-DEG-UUID": ("nvme0n1p1",),
                    },
                    "btrfs_devinfo_missing": {
                        "FAKE-BTRFS-DEG-UUID": {1: "1"},
                    },
                },
                "nvme0n1",
                "degraded btrfs filesystem",
            ),
            (
                "zfs_unprovable_multi_device",
                {
                    "mount_source": "/dev/nvme0n1p1",
                    "mount_fstype": "zfs",
                },
                "nvme0n1",
                "unsupported or unprovable filesystem",
            ),
            (
                "xfs_refused_conservatively",
                {
                    "mount_source": "/dev/nvme0n1p1",
                    "mount_fstype": "xfs",
                    "mount_options": "rw,relatime,logdev=/dev/disk/by-uuid/FAKE-XFS-LOGDEV",
                },
                "nvme0n1",
                "unsupported or unprovable filesystem",
            ),
            (
                "batch_128m_zero_act_growth",
                {"mutate_fixtures": _batch_128m_zero_act},
                "nvme0n1",
                "peak_live_heap_bytes",
            ),
            (
                "boolean_batch_index",
                {"mutate_fixtures": _bool_batch_idx},
                "nvme0n1",
                "batch_index",
            ),
            (
                "bad_sector_granularity",
                {"mutate_fixtures": _bad_sector_granularity},
                "nvme0n1",
                "multiple of 512-byte sectors",
            ),
            (
                "omit_tight_planned_batches",
                {"mutate_fixtures": _omit_tight_pb},
                "nvme0n1",
                "planned_batches",
            ),
            (
                "empty_revert_plan_entry",
                {"mutate_fixtures": _empty_rev_plan},
                "nvme0n1",
                "non-empty object",
            ),
            (
                "inconsistent_joining_verdict",
                {"mutate_fixtures": _bad_join_verdict},
                "nvme0n1",
                "max_joining_batch_heap_excess_from_min_bytes",
            ),
            (
                "streamed_false_vs_0",
                {"mutate_fixtures": _stream_bool_vs_int},
                "nvme0n1",
                "disagrees with LIVE_SUMMARY.rows",
            ),
            (
                "wrong_edge_prod_sha256",
                {"mutate_fixtures": _bad_edge_sha},
                "nvme0n1",
                "edge_prod_sha256",
            ),
            (
                "truncated_ip",
                {"mutate_fixtures": _trunc_ip},
                "nvme0n1",
                "malformed or truncated JSON",
            ),
            ("missing_companions", {"force_drop_companions": True}, "nvme0n1", "missing="),
            ("zero_match_heap", {"zero_match_heap": True}, "nvme0n1", "running 1 test"),
            ("wrong_arch", {"uname_arch": "x86_64"}, "nvme0n1", "requires aarch64"),
            (
                "missing_sys_block",
                {"create_sys_block": False},
                "nvme0n1",
                "physical block device counter unreadable",
            ),
        ]
        for label, kwargs, cli_bdev, expected_err in cases:
            if not _chmod_000_enforces_eacces() and (
                kwargs.get("unreadable_dev_nodes") or kwargs.get("btrfs_unreadable_rel_paths")
            ):
                continue
            with self.subTest(case=label), _temp_root() as root:
                work, env, _ = self._stage_unifi_stubs(root, **kwargs)
                out = root / f"out_{label}"
                res = subprocess.run(
                    ["bash", str(PLAN153_DIR / "run_unifi_arm.sh"), str(work), str(out), cli_bdev],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(res.returncode, 0, f"{label}: unexpectedly succeeded")
                self.assertIn(expected_err, res.stderr)
                self.assertNotIn("FAKE-", res.stdout, f"{label}: fake marker leaked to stdout")
                self.assertNotIn("FAKE-", res.stderr, f"{label}: fake marker leaked to stderr")
                self.assertNotIn("Traceback", res.stdout, f"{label}: traceback leaked to stdout")
                self.assertNotIn("Traceback", res.stderr, f"{label}: traceback leaked to stderr")
                self.assertFalse((out / "machine.txt").exists())

        # Unreadable `/sys/block/<dev>/slaves`, non-UTF-8 sysfs text, mixed system root under
        # fixture mode, and malformed build-host digest end-to-end through `run_unifi_arm.sh`:
        # must fail cleanly with zero traceback, zero private path/digest leak, and no machine.txt.
        if _chmod_000_enforces_eacces():
            with self.subTest(case="unreadable_slaves_end_to_end_runner"), _temp_root() as root:
                work, env, _ = self._stage_unifi_stubs(root)
                slaves_dir = Path(env["PLAN153_SYS_BLOCK_DIR"]) / "nvme0n1" / "slaves"
                slaves_dir.mkdir(exist_ok=True)
                os.chmod(slaves_dir, 0o000)
                try:
                    out = root / "out_unreadable_slaves"
                    res = subprocess.run(
                        ["bash", str(PLAN153_DIR / "run_unifi_arm.sh"), str(work), str(out), "nvme0n1"],
                        env=env,
                        capture_output=True,
                        text=True,
                    )
                    self.assertNotEqual(res.returncode, 0)
                    self.assertIn("cannot list /sys/block/nvme0n1/slaves", res.stderr)
                    for surface_name, text in (("stdout", res.stdout), ("stderr", res.stderr)):
                        self.assertNotIn("Traceback", text, f"traceback leaked to {surface_name}")
                        self.assertNotIn(str(root), text, f"private path leaked to {surface_name}")
                        self.assertNotIn("FAKE-", text, f"fake marker leaked to {surface_name}")
                    self.assertFalse((out / "machine.txt").exists())
                finally:
                    os.chmod(slaves_dir, 0o755)

        with self.subTest(case="non_utf8_sysfs_model_end_to_end_runner"), _temp_root() as root:
            work, env, _ = self._stage_unifi_stubs(root)
            model_file = Path(os.path.realpath(Path(env["PLAN153_SYS_BLOCK_DIR"]) / "nvme0n1" / "device")) / "model"
            model_file.write_bytes(b"\xff\xfe\x80\n")
            out = root / "out_bad_utf8"
            res = subprocess.run(
                ["bash", str(PLAN153_DIR / "run_unifi_arm.sh"), str(work), str(out), "nvme0n1"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("not valid UTF-8", res.stderr)
            for surface_name, text in (("stdout", res.stdout), ("stderr", res.stderr)):
                self.assertNotIn("Traceback", text, f"traceback leaked to {surface_name}")
                self.assertNotIn(str(root), text, f"private path leaked to {surface_name}")
                self.assertNotIn("FAKE-", text, f"fake marker leaked to {surface_name}")
            self.assertFalse((out / "machine.txt").exists())

        with self.subTest(case="malformed_build_host_digest_redacted_end_to_end_runner"), _temp_root() as root:
            work, env, _ = self._stage_unifi_stubs(root)
            env["PLAN153_EDGE_SHA256_VERIFIED"] = "FAKE-MALFORMED-DIGEST-SECRET-9999"
            out = root / "out_bad_digest"
            res = subprocess.run(
                ["bash", str(PLAN153_DIR / "run_unifi_arm.sh"), str(work), str(out), "nvme0n1"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("does not match the build host's digest", res.stderr)
            for surface_name, text in (("stdout", res.stdout), ("stderr", res.stderr)):
                self.assertNotIn("FAKE-MALFORMED-DIGEST", text, f"malformed digest leaked to {surface_name}")
                self.assertNotIn("FAKE-", text, f"fake marker leaked to {surface_name}")
                self.assertNotIn("Traceback", text, f"traceback leaked to {surface_name}")
            self.assertFalse((out / "machine.txt").exists())

        with self.subTest(case="mixed_system_root_in_offline_fixture_mode_refused"), _temp_root() as root:
            work, env, _ = self._stage_unifi_stubs(root)
            env["PLAN153_DEV_DIR"] = "/dev"
            out = root / "out_mixed_root"
            res = subprocess.run(
                ["bash", str(PLAN153_DIR / "run_unifi_arm.sh"), str(work), str(out), "nvme0n1"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("mixed system and fixture storage evidence roots", res.stderr)
            self.assertFalse((out / "machine.txt").exists())

    def test_hosted_runner_end_to_end_acceptance_and_refusal_both_arches(self):
        # 1. Acceptance end-to-end for BOTH hosted-x86 AND hosted-arm64 through real `run_campaign.sh`
        #    using immutable synthetic fixtures and stale default Cargo output paths.
        for runner in ("hosted-x86", "hosted-arm64"):
            with self.subTest(runner=runner), _temp_root() as root:
                repo, work, env, fixtures = self._stage_hosted_runner_repo(root, runner=runner)
                before_hashes = _snapshot_tree_hashes(fixtures)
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
                self.assertEqual(_snapshot_tree_hashes(fixtures), before_hashes)
                self.assertTrue((out / "machine.txt").is_file())
                m_txt = (out / "machine.txt").read_text()
                self.assertIn("Model name:", m_txt)
                for surface_name, text in (("stdout", res.stdout), ("stderr", res.stderr), ("machine.txt", m_txt)):
                    self.assertNotIn("FAKE-", text, f"{runner}: fake BIOS/hypervisor marker leaked to {surface_name}")
                vc.validate_stage(out, runner=runner, expected_repeats=5, schema="current")

        # 2. Refusal matrix end-to-end through real `run_campaign.sh` (never publishes machine.txt!).
        def _batch_128m_zero_act(fx: Path):
            def _mut(o):
                c = o["cases"][0]
                s_h = c["start_live_heap_bytes"]
                c["peak_live_heap_bytes"] = s_h
                c["delta_live_heap_bytes"] = 0
                c["excess_live_heap_vs_activation_plan_peak_bytes"] = (
                    0 - c["plan_peak_above_activation_start_bytes"]
                )
                c["reserve_covers_activation_live_heap_excess"] = True
                b = c["per_batch_observations"][1]
                b["batch_peak_heap_bytes"] = s_h + 128 * (1 << 20)
                b["batch_heap_delta_from_boundary_bytes"] = (
                    b["batch_peak_heap_bytes"] - b["boundary_start_heap_bytes"]
                )
                b["batch_heap_delta_from_min_bytes"] = (
                    b["batch_peak_heap_bytes"] - b["batch_min_heap_bytes"]
                )
                b["batch_heap_excess_vs_planned_delta_from_boundary_bytes"] = (
                    b["batch_heap_delta_from_boundary_bytes"] - b["planned_batch_delta"]
                )
                b["batch_heap_excess_vs_planned_delta_from_min_bytes"] = (
                    b["batch_heap_delta_from_min_bytes"] - b["planned_batch_delta"]
                )
                b["reserve_covers_batch_heap_excess_from_min"] = False
                c["max_all_batch_heap_excess_from_min_bytes"] = b[
                    "batch_heap_excess_vs_planned_delta_from_min_bytes"
                ]
                if b["is_joining_batch"]:
                    c["max_joining_batch_heap_excess_from_min_bytes"] = b[
                        "batch_heap_excess_vs_planned_delta_from_min_bytes"
                    ]
                    c["reserve_covers_joining_batch_heap_excess"] = False

            _rewrite_summary_log(fx / "heap_verify.log", "HEAP_VERIFY_SUMMARY", _mut)

        def _bool_batch_idx(fx: Path):
            _rewrite_summary_log(
                fx / "heap_verify.log",
                "HEAP_VERIFY_SUMMARY",
                lambda o: o["cases"][0]["per_batch_observations"][0].__setitem__(
                    "batch_index", False
                ),
            )

        def _omit_tight_pb(fx: Path):
            _rewrite_stream_and_summary_log(
                fx / "live_window.log",
                "LIVE_ROW",
                "LIVE_SUMMARY",
                "rows",
                lambda s: [
                    r.pop("planned_batches", None)
                    for r in s["rows"]
                    if r["variant"] == "delta_layered_tight"
                ],
            )

        def _empty_rev_plan(fx: Path):
            _rewrite_summary_log(
                fx / "revert_verify.log",
                "REVERT_VERIFY_SUMMARY",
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
            ("batch_128m_zero_act", _batch_128m_zero_act, "peak_live_heap_bytes"),
            ("bool_batch_idx", _bool_batch_idx, "batch_index"),
            ("omit_tight_pb", _omit_tight_pb, "planned_batches"),
            ("empty_rev_plan", _empty_rev_plan, "non-empty object"),
            ("bad_join_verdict", _bad_join_verdict, "max_joining_batch_heap_excess_from_min_bytes"),
            ("stream_false_vs_0", _stream_bool_vs_int, "disagrees with LIVE_SUMMARY.rows"),
            ("wrong_edge_sha", _wrong_edge_sha, "edge_prod_sha256"),
        ):
            with self.subTest(hosted_refusal=label), _temp_root() as root:
                repo, work, env, _ = self._stage_hosted_runner_repo(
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
                self.assertNotIn("FAKE-", res.stdout, f"{label}: fake marker leaked to stdout")
                self.assertNotIn("FAKE-", res.stderr, f"{label}: fake marker leaked to stderr")
                self.assertNotIn("Traceback", res.stdout, f"{label}: traceback leaked to stdout")
                self.assertNotIn("Traceback", res.stderr, f"{label}: traceback leaked to stderr")
                self.assertFalse((out / "machine.txt").exists())

        # Poisoned `lscpu` value (`CPU(s): /dev/disk/by-id/FAKE-...`) rejected BEFORE benchmarks or
        # publishing in `run_campaign.sh` without leaking the marker on stdout or stderr!
        with self.subTest(hosted_refusal="poisoned_lscpu_by_id_as_cpus"), _temp_root() as root:
            repo, work, env, _ = self._stage_hosted_runner_repo(
                root,
                runner="hosted-x86",
                lscpu_output=(
                    "Architecture:                    x86_64\n"
                    "Vendor ID:                       AuthenticSynthetic\n"
                    "Model name:                      Synthetic CPU\n"
                    "CPU(s):                          /dev/disk/by-id/FAKE-HOSTED-CPU-8888"
                ),
            )
            out = root / "out_poisoned_cpus"
            res = subprocess.run(
                ["bash", str(repo / "tools/plan153/run_campaign.sh"), str(out), str(work)],
                cwd=repo,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("invalid value for 'CPU(s)'", res.stderr)
            for surface_name, text in (("stdout", res.stdout), ("stderr", res.stderr)):
                self.assertNotIn("FAKE-", text, f"fake marker leaked to {surface_name}")
                self.assertNotIn("Traceback", text, f"traceback leaked to {surface_name}")
                self.assertNotIn(str(root), text, f"private path leaked to {surface_name}")
            self.assertFalse((out / "machine.txt").exists())

    def test_lock_contention_bad_repeats_and_unsupported_arch_fail_fast_on_both_runners(self):
        with _temp_root() as root:
            # UniFi lock contention & bad repeats & slash in block_dev
            work_u, env_u, _ = self._stage_unifi_stubs(root / "u")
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

    def test_unifi_runner_post_run_storage_recheck_validator_pinning_and_fixture_marker(self):
        # 1) Offline-fixture output writes `offline_fixture_mode.marker` and `summarise.incomplete`
        #    excludes it so offline-fixture runs can never be rendered as real hardware results.
        with self.subTest(case="offline_fixture_marker_and_summarise_exclusion"), _temp_root() as root:
            work, env, _ = self._stage_unifi_stubs(root)
            out = root / "out_marker"
            res = subprocess.run(
                ["bash", str(PLAN153_DIR / "run_unifi_arm.sh"), str(work), str(out)],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, f"stdout={res.stdout}\nstderr={res.stderr}")
            self.assertTrue((out / "offline_fixture_mode.marker").is_file())
            self.assertIn("offline fixture", summarise.incomplete(out))

        # 2) Mid-run storage topology drift (between initial check-storage and post-Step-8 recheck)
        #    must fail closed and NEVER publish `machine.txt`.
        with self.subTest(case="post_run_storage_recheck_catches_mid_run_drift"), _temp_root() as root:
            work, env, fixtures = self._stage_unifi_stubs(root)
            mi_path = Path(env["PLAN153_MOUNTINFO_PATH"])
            work_c = os.path.realpath(work)
            # Wrap `plan153_edge_live` so Step 8 mutates mountinfo to a different partition right
            # before the final storage recheck runs.
            orig_live = (work / "bin/plan153_edge_live").read_text(encoding="utf-8")
            mutated_live = orig_live.replace(
                f'  activations_counts_campaign) cat "{fixtures}/activations_counts.log" ;;',
                (
                    "  activations_counts_campaign)\n"
                    f'    printf "1 0 259:0 / / rw,relatime - ext4 /dev/nvme0n1 rw\\n2 1 259:2 / {work_c} rw,relatime - ext4 /dev/nvme0n1p2 rw\\n" > "{mi_path}"\n'
                    f'    cat "{fixtures}/activations_counts.log"\n'
                    "    ;;"
                ),
            )
            self.assertNotEqual(mutated_live, orig_live)
            _write_executable(work / "bin/plan153_edge_live", mutated_live)
            env["PLAN153_EDGE_LIVE_SHA256"] = _sha256(work / "bin/plan153_edge_live")

            out = root / "out_drift"
            res = subprocess.run(
                ["bash", str(PLAN153_DIR / "run_unifi_arm.sh"), str(work), str(out)],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0, "mid-run storage drift unexpectedly succeeded")
            self.assertFalse((out / "machine.txt").exists())

        # 3) Staged `$work_dir/verify_campaign.py` without colocated script requires an exact
        #    64-hex `PLAN153_VALIDATOR_SHA256` digest verified on a private temp copy.
        with self.subTest(case="validator_pinning_when_not_colocated"), _temp_root() as root:
            work, env, _ = self._stage_unifi_stubs(root)
            isolated_bin = root / "runner_only"
            isolated_bin.mkdir()
            isolated_runner = isolated_bin / "run_unifi_arm.sh"
            shutil.copy2(PLAN153_DIR / "run_unifi_arm.sh", isolated_runner)
            shutil.copyfile(PLAN153_DIR / "verify_campaign.py", work / "verify_campaign.py")
            good_sha = _sha256(PLAN153_DIR / "verify_campaign.py")

            # 3a) Missing PLAN153_VALIDATOR_SHA256 -> refused.
            env_no_pin = dict(env)
            env_no_pin.pop("PLAN153_VALIDATOR_SHA256", None)
            out_no_pin = root / "out_no_pin"
            r_no_pin = subprocess.run(
                ["bash", str(isolated_runner), str(work), str(out_no_pin)],
                env=env_no_pin,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r_no_pin.returncode, 0)
            self.assertIn("PLAN153_VALIDATOR_SHA256", r_no_pin.stderr)
            self.assertFalse((out_no_pin / "machine.txt").exists())

            # 3b) Wrong 64-hex PLAN153_VALIDATOR_SHA256 -> refused.
            env_bad_pin = dict(env, PLAN153_VALIDATOR_SHA256="0" * 64)
            out_bad_pin = root / "out_bad_pin"
            r_bad_pin = subprocess.run(
                ["bash", str(isolated_runner), str(work), str(out_bad_pin)],
                env=env_bad_pin,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(r_bad_pin.returncode, 0)
            self.assertIn("does not match PLAN153_VALIDATOR_SHA256", r_bad_pin.stderr)
            self.assertFalse((out_bad_pin / "machine.txt").exists())

            # 3c) Exact PLAN153_VALIDATOR_SHA256 -> accepted.
            env_good_pin = dict(env, PLAN153_VALIDATOR_SHA256=good_sha)
            out_good_pin = root / "out_good_pin"
            r_good_pin = subprocess.run(
                ["bash", str(isolated_runner), str(work), str(out_good_pin)],
                env=env_good_pin,
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                r_good_pin.returncode,
                0,
                f"pinned validator failed: stdout={r_good_pin.stdout}\nstderr={r_good_pin.stderr}",
            )
            self.assertTrue((out_good_pin / "machine.txt").is_file())
            self.assertTrue((out_good_pin / "offline_fixture_mode.marker").is_file())

    def test_rss_hwm_partial_and_sampled_bounds_arm_spacing_and_legacy_cpu_summary(self):
        with _temp_root() as root:
            stage = _build_current_fixture(root / "arm", runner="hosted-arm64", readonly=False)

            # 1. Sampled-only `batch_rss_delta_from_min_observed_bytes == 0` under an HWM-backed
            #    batch (`start=min=end=1000`, `peak=1200`) MUST PASS when declared sampled-only,
            #    and FAIL causal bounds when declared HWM+500us.
            orig_heap = (stage / "heap_verify.log").read_text()
            heap_obj = vc._extract_single_summary(
                orig_heap,
                "verify_layers_batches_and_reserve",
                "HEAP_VERIFY_SUMMARY",
                "layer_batch_reserve_verification",
                "t",
            )

            def _write_heap(tag: str, mut_fn) -> Path:
                clone = json.loads(json.dumps(heap_obj))
                mut_fn(clone)
                p = root / f"heap_{tag}.log"
                p.write_text(
                    _libtest_wrap(
                        "verify_layers_batches_and_reserve",
                        ["HEAP_VERIFY_SUMMARY " + json.dumps(clone)],
                    )
                )
                return p

            def _make_unsampled_hwm_spike(obj, from_min_kind: str):
                c = obj["cases"][0]
                b0 = c["per_batch_observations"][0]
                c["start_rss_kib"] = 1000
                b0["boundary_start_rss_kib"] = 1000
                b0["batch_min_rss_sampled_kib"] = 1000
                b0["pub_end_rss_kib"] = 1000
                b0["batch_peak_rss_kib"] = 1200
                b0["batch_rss_vm_hwm_backed"] = True
                b0["batch_rss_from_boundary_measurement_kind"] = vc.RSS_KIND_HWM_500US
                b0["batch_rss_from_min_measurement_kind"] = from_min_kind
                b0["batch_rss_delta_from_boundary_bytes"] = 200 * 1024
                b0["batch_rss_delta_from_min_observed_bytes"] = 0
                p_delta = b0["planned_batch_delta"]
                res = c["plan_reserve_bytes"]
                b0["batch_rss_excess_vs_planned_delta_from_boundary_bytes"] = 200 * 1024 - p_delta
                b0["batch_rss_excess_vs_planned_delta_from_min_observed_bytes"] = 0 - p_delta
                b0["batch_rss_from_boundary_observed_relation_to_reserve"] = vc._expected_rss_relation(
                    b0["batch_rss_excess_vs_planned_delta_from_boundary_bytes"], res
                )
                b0["batch_rss_from_min_observed_relation_to_reserve"] = vc._expected_rss_relation(
                    b0["batch_rss_excess_vs_planned_delta_from_min_observed_bytes"], res
                )
                # Recompute case-level RSS aggregates cleanly
                all_r_b = [
                    x["batch_rss_excess_vs_planned_delta_from_boundary_bytes"]
                    for x in c["per_batch_observations"]
                ]
                all_r_m = [
                    x["batch_rss_excess_vs_planned_delta_from_min_observed_bytes"]
                    for x in c["per_batch_observations"]
                ]
                c["max_all_batch_rss_excess_from_boundary_bytes"] = max(all_r_b)
                c["max_all_batch_rss_excess_from_min_observed_bytes"] = max(all_r_m)
                if c["has_multi_step_joining_batch"]:
                    jb = [x for x in c["per_batch_observations"] if x["is_joining_batch"]]
                    mj_b = max(x["batch_rss_excess_vs_planned_delta_from_boundary_bytes"] for x in jb)
                    mj_m = max(x["batch_rss_excess_vs_planned_delta_from_min_observed_bytes"] for x in jb)
                    c["max_joining_batch_rss_excess_from_boundary_bytes"] = mj_b
                    c["max_joining_batch_rss_excess_from_min_observed_bytes"] = mj_m
                    c["joining_batch_rss_from_boundary_observed_relation_to_reserve"] = (
                        vc._expected_rss_relation(mj_b, res)
                    )
                    c["joining_batch_rss_from_min_observed_relation_to_reserve"] = (
                        vc._expected_rss_relation(mj_m, res)
                    )
                c["delta_rss_bytes"] = (c["peak_rss_kib"] - c["start_rss_kib"]) * 1024
                c["excess_rss_vs_activation_plan_peak_bytes"] = (
                    c["delta_rss_bytes"] - c["plan_peak_above_activation_start_bytes"]
                )
                c["activation_rss_observed_relation_to_reserve"] = vc._expected_rss_relation(
                    c["excess_rss_vs_activation_plan_peak_bytes"], res
                )

            p_sampled_ok = _write_heap(
                "hwm_spike_sampled_ok",
                lambda o: _make_unsampled_hwm_spike(o, vc.RSS_KIND_SAMPLED_500US),
            )
            vc.validate_heap_verify(p_sampled_ok, schema="current", expected_arch="aarch64")

            p_hwm_fail = _write_heap(
                "hwm_spike_hwm_fail",
                lambda o: _make_unsampled_hwm_spike(o, vc.RSS_KIND_HWM_500US),
            )
            with self.assertRaisesRegex(vc.ValidationError, "outside causal bounds"):
                vc.validate_heap_verify(p_hwm_fail, schema="current", expected_arch="aarch64")

            # 2. Partial vs all-sampled activation RSS measurement kind labels.
            def _make_partial_hwm(obj, act_kind: str, first_batch_hwm: bool):
                c = obj["cases"][0]
                c["rss_vm_hwm_window_backed"] = False
                c["rss_vm_hwm_reset_error"] = "EPERM"
                c["activation_rss_measurement_kind"] = act_kind
                for bi, b in enumerate(c["per_batch_observations"]):
                    hwm = first_batch_hwm and bi == 0
                    kind = vc.RSS_KIND_HWM_500US if hwm else vc.RSS_KIND_SAMPLED_500US
                    b["batch_rss_vm_hwm_backed"] = hwm
                    b["batch_rss_from_boundary_measurement_kind"] = kind
                    b["batch_rss_from_min_measurement_kind"] = kind
                if c["has_multi_step_joining_batch"]:
                    c["joining_batches_all_rss_hwm_backed"] = all(
                        b["batch_rss_vm_hwm_backed"]
                        for b in c["per_batch_observations"]
                        if b["is_joining_batch"]
                    )

            p_partial_ok = _write_heap(
                "partial_ok", lambda o: _make_partial_hwm(o, vc.RSS_KIND_PARTIAL_HWM_500US, True)
            )
            vc.validate_heap_verify(p_partial_ok, schema="current", expected_arch="aarch64")
            p_partial_wrong = _write_heap(
                "partial_wrong", lambda o: _make_partial_hwm(o, vc.RSS_KIND_SAMPLED_500US, True)
            )
            with self.assertRaisesRegex(vc.ValidationError, "activation_rss_measurement_kind"):
                vc.validate_heap_verify(p_partial_wrong, schema="current", expected_arch="aarch64")
            p_sampled_ok2 = _write_heap(
                "sampled_ok", lambda o: _make_partial_hwm(o, vc.RSS_KIND_SAMPLED_500US, False)
            )
            vc.validate_heap_verify(p_sampled_ok2, schema="current", expected_arch="aarch64")
            p_sampled_wrong = _write_heap(
                "sampled_wrong", lambda o: _make_partial_hwm(o, vc.RSS_KIND_PARTIAL_HWM_500US, False)
            )
            with self.assertRaisesRegex(vc.ValidationError, "activation_rss_measurement_kind"):
                vc.validate_heap_verify(p_sampled_wrong, schema="current", expected_arch="aarch64")

            # 2b. `rss_vm_hwm_window_backed=False` when EVERY batch claims `batch_rss_vm_hwm_backed=True`
            #     MUST be rejected (not classified as partial).
            def _make_all_true_but_window_false(obj):
                c = obj["cases"][0]
                c["rss_vm_hwm_window_backed"] = False
                c["rss_vm_hwm_reset_error"] = "EPERM"
                c["activation_rss_measurement_kind"] = vc.RSS_KIND_PARTIAL_HWM_500US

            p_all_true_false_win = _write_heap("all_true_false_win", _make_all_true_but_window_false)
            with self.assertRaisesRegex(vc.ValidationError, "conflicts with all batches"):
                vc.validate_heap_verify(p_all_true_false_win, schema="current", expected_arch="aarch64")

            # 2c. Hidden duplicate child mount listed after visible mount at same path must not cover it.
            mi_path = root / "hidden_dup_mountinfo"
            mi_path.write_text(
                "10 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
                "20 10 8:2 / /mnt rw - ext4 /dev/sda2 rw\n"
                "40 10 8:3 / /mnt rw - ext4 /dev/sda3 rw\n"
                "50 40 8:4 / /mnt/sub rw - ext4 /dev/sda4 rw\n"
                "30 20 8:5 / /mnt/sub rw - ext4 /dev/sda5 rw\n"
            )
            vis_entry = vc._find_visible_mount(
                "/mnt/sub/work", mi_path, "dup-test", target_mount_id=50
            )
            self.assertEqual(vis_entry["mount_id"], 50)
            with self.assertRaisesRegex(vc.ValidationError, "hidden|overmount"):
                vc._find_visible_mount("/mnt/sub/work", mi_path, "dup-test", target_mount_id=30)

            # 3. `arm_cold_probe.json` min_page_spacing == max(8, read_ahead_kib // 4 + 1).
            arm_obj = json.loads((stage / "arm_cold_probe.json").read_text())
            for ra, spacing, should_pass in (
                (128, 33, True),
                (128, 1, False),
                (0, 8, True),
                (0, 7, False),
            ):
                probe = json.loads(json.dumps(arm_obj))
                probe["read_ahead_kib"] = ra
                probe["min_page_spacing"] = spacing
                pp = root / f"arm_probe_{ra}_{spacing}.json"
                pp.write_text(json.dumps(probe))
                if should_pass:
                    vc.validate_arm_cold_probe(pp, schema="current", expected_arch="aarch64")
                else:
                    with self.assertRaisesRegex(vc.ValidationError, "min_page_spacing"):
                        vc.validate_arm_cold_probe(pp, schema="current", expected_arch="aarch64")

            # 4. Legacy `rich_activation_cpu.log` with empty `activation_sched_cpu_ms_samples: []`
            #    and omitted sched medians passes `legacy-archive` AND renders `-` in `summarise.item5`.
            legacy_dir = root / "legacy_cpu_stage"
            shutil.copytree(ARCHIVED_X86, legacy_dir)
            rcpu_path = legacy_dir / "rich_activation_cpu.log"
            rcpu_obj = vc._extract_single_summary(
                rcpu_path.read_text(),
                "rich_activation_cpu",
                "RICH_ACTIVATION_SUMMARY",
                "rich_activation_cpu",
                "legacy",
            )
            for row in rcpu_obj["results"]:
                row["activation_sched_cpu_ms_samples"] = []
                row.pop("standalone_parse_sched_cpu_ms_median", None)
                row.pop("activation_sched_cpu_ms_median", None)
                row.pop("parse_pct_of_activation_sched_cpu", None)
            rcpu_path.write_text(
                _libtest_wrap("rich_activation_cpu", ["RICH_ACTIVATION_SUMMARY " + json.dumps(rcpu_obj)])
            )
            vc.validate_rich_activation_cpu(rcpu_path, schema="legacy-archive")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                summarise.item5(legacy_dir)
            rendered = buf.getvalue()
            self.assertIn("| - | - |", rendered)
            self.assertIn("adguard_dns_filter_plus_1_rich", rendered)


if __name__ == "__main__":
    unittest.main()
