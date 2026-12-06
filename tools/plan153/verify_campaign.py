#!/usr/bin/env python3
"""Semantic validator for Plan 153 §7 campaign outputs.

Invoked by both `run_campaign.sh` and `run_unifi_arm.sh` after each step and across the whole
staging directory before `machine.txt` is published. Standard library only.

Schema modes:
- `current` (default; publication gate used by both runners): enforces every current producer and
  consumer invariant, including whole-process `clock_getcpuclockid` CPU evidence, non-definitive
  (`null`) sampled `/proc` RSS coverage verdicts with observational relations, exact linearized
  `PeakAlloc` live-heap verdicts, runtime `ObjectPlan` provenance, full `LIVE_ROW`/`LIVE_SUMMARY`
  and `OVERRIDES_REVERT_CASE`/`OVERRIDES_REVERT_SUMMARY` stream equivalence, complete per-repeat
  arrays, per-variant budget and companion contracts, runner-architecture matching across
  `machine.txt` and every artifact, and physical block-device write counters on `unifi-arm64`.
- `legacy-archive`: explicit compatibility mode for historical archived runs (e.g. `2026-12-05-*`
  before #108/#117). Never used by the campaign publication runners.
"""

import argparse
import json
import math
import re
import sys
from pathlib import Path

SCHEMAS = ("current", "legacy-archive")

RUNNER_EXPECTED_ARCH = {
    "hosted-x86": "x86_64",
    "hosted-arm64": "aarch64",
    "unifi-arm64": "aarch64",
}
VALID_ARCHS = ("x86_64", "aarch64")

IP_DELTA_CASES = (
    "control_gate_v4_4100",
    "control_gate_v6_4100",
    "real_hagezi_tif_v4",
    "real_rir_us_v4_cidr",
    "real_rir_us_v6_cidr",
)
IP_DELTA_DECODERS = (
    "json_unlisted",
    "json_production_listed",
    "binary_production_listed",
)

RICH_RULE_FIXTURES = (
    "adguard_dns_filter",
    "custom_10k_shared_with_psl_entities",
    "custom_10k_shared_no_entities",
    "custom_10k_unique_da_with_psl_entities",
    "custom_10k_unique_da_no_entities",
)
OVERRIDE_BUNDLES = RICH_RULE_FIXTURES + (
    "hagezi_ultimate_plus_adguard_exc",
    "hagezi_ultimate_plus_custom_10k",
)

COMPACTION_SIM_TUPLES = tuple(
    (mode, budget, copies)
    for budget, copies in ((0.0, 1), (16.0, 1), (4.0, 1), (2.0, 1), (1.0, 1), (16.0, 4), (4.0, 4))
    for mode in ("exact_overlay", "legacy_slot_only")
)
COMPACTION_CHURN_RUNS = (
    ("16mib_1bundle_unifi_default", "exact_codec2"),
    ("16mib_1bundle_unifi_default", "legacy_codec1"),
    ("1mib_1bundle", "exact_codec2"),
    ("1mib_1bundle", "legacy_codec1"),
    ("4mib_4bundle", "exact_codec2"),
    ("4mib_4bundle", "legacy_codec1"),
    ("whole_base_by_default_1bundle", "exact_codec2"),
)
COMPACTION_IDENTICAL_LABELS = tuple(
    f"identical_{codec}_rep{rep}" for codec in ("c1", "c2") for rep in range(3)
)

COLD_PROBE_LAYOUTS = (
    "scale1_1shard",
    "scale1_16shard_dir",
    "old_1shard",
)

RICH_ACTIVATION_FIXTURES = (
    "adguard_dns_filter_plus_1_rich",
    "custom_10k_shared_with_psl_entities",
    "custom_10k_shared_no_entities",
    "custom_10k_unique_da_with_psl_entities",
    "custom_10k_unique_da_no_entities",
)
RICH_ACTIVATION_UPDATE_KINDS = ("delta_update", "base_replacement")
RICH_ACTIVATION_PAIRS = tuple(
    (fixture, kind) for fixture in RICH_ACTIVATION_FIXTURES for kind in RICH_ACTIVATION_UPDATE_KINDS
)

HEAP_VERIFY_CASES = (
    "hagezi_delta_layered_tight",
    "hagezi_delta_layered_128mib",
    "hagezi_delta_layered_384mib",
    "hagezi_base_layered_tight",
    "adguard_delta_tight",
    "adguard_base_tight",
)
HEAP_FIXED_BUDGETS = {
    "hagezi_delta_layered_128mib": 128,
    "hagezi_delta_layered_384mib": 384,
}

REVERT_CASE_SPECS = {
    f"{bundle}_{mode}_{budget}": (bundle, mode, 384 if budget == "384mib" else None)
    for bundle in ("adguard_dns_filter", "hagezi_plus_adguard_exc")
    for mode in ("delta_update", "base_replacement")
    for budget in ("tight", "384mib")
}
REVERT_CASES = tuple(REVERT_CASE_SPECS.keys())

LIVE_CONTROL_VARIANTS = (
    "no_update_384",
    "no_update_tight",
    "no_update_128_companions",
    "no_update_384_companions",
)
LIVE_UPDATE_VARIANTS = (
    "delta_fast_384",
    "delta_layered_tight",
    "base_layered_tight",
    "delta_layered_128_companions",
    "delta_layered_384_companions",
)
LIVE_VARIANTS = LIVE_CONTROL_VARIANTS + LIVE_UPDATE_VARIANTS
LIVE_COMPANION_PAIRS = (
    ("no_update_tight", "delta_layered_tight"),
    ("no_update_128_companions", "delta_layered_128_companions"),
    ("no_update_384_companions", "delta_layered_384_companions"),
)

ACTIVATION_COUNTER_KEYS = (
    "by_mode",
    "batches",
    "taints",
    "reverts",
    "unstaged",
    "resumes",
    "recovery_unavailable",
)

BASE_STAGE_FILES = (
    "machine.txt",
    "ip_deltas.json",
    "rich_and_overrides.json",
    "compaction_ssd_x86.json",
    "rich_activation_cpu.log",
    "heap_verify.log",
    "revert_verify.log",
    "live_window.log",
    "overrides_revert.log",
    "activations_counts.log",
)

RSS_VERDICT_NOTE = "unbounded_proc_rss_endpoint_error_no_definitive_verdict"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class ValidationError(ValueError):
    """Raised when a Plan 153 campaign artifact fails syntactic or semantic validation."""


def _check_schema(schema):
    if schema not in SCHEMAS:
        raise ValidationError(f"unknown schema mode: {schema!r} (expected one of {SCHEMAS!r})")


def _check_arch_arg(expected_arch):
    if expected_arch is not None and expected_arch not in VALID_ARCHS:
        raise ValidationError(
            f"unknown architecture: {expected_arch!r} (expected one of {VALID_ARCHS!r})"
        )


def _check_block_dev_name(dev, context):
    if not isinstance(dev, str) or not dev or "/" in dev or dev in (".", ".."):
        raise ValidationError(f"{context}: invalid block device name {dev!r}")
    return dev


def _reject_duplicate_keys(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValidationError(f"duplicate JSON object key: {k!r}")
        obj[k] = v
    return obj


def _loads_strict(text, context):
    if not text or not text.strip():
        raise ValidationError(f"{context}: empty JSON payload")
    try:
        val = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"{context}: malformed or truncated JSON: {exc}") from exc
    if not isinstance(val, dict):
        raise ValidationError(f"{context}: expected top-level JSON object, got {type(val).__name__}")
    return val


def _is_int(val):
    return isinstance(val, int) and not isinstance(val, bool)


def _is_num(val):
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val)


def _require_int(obj, key, context, *, min_val=None, exact=None):
    if key not in obj or not _is_int(obj[key]):
        raise ValidationError(f"{context}: missing or non-integer field {key!r}")
    v = obj[key]
    if min_val is not None and v < min_val:
        raise ValidationError(f"{context}: field {key!r} must be >= {min_val}, got {v}")
    if exact is not None and v != exact:
        raise ValidationError(f"{context}: field {key!r} expected {exact}, got {v}")
    return v


def _require_num(obj, key, context, *, min_val=None, gt_zero=False):
    if key not in obj or not _is_num(obj[key]):
        raise ValidationError(f"{context}: missing or non-finite numeric field {key!r}")
    v = obj[key]
    if min_val is not None and v < min_val:
        raise ValidationError(f"{context}: field {key!r} must be >= {min_val}, got {v}")
    if gt_zero and v <= 0:
        raise ValidationError(f"{context}: field {key!r} must be > 0, got {v}")
    return v


def _require_bool(obj, key, context, *, exact=None):
    if key not in obj or not isinstance(obj[key], bool):
        raise ValidationError(f"{context}: missing or non-boolean field {key!r}")
    v = obj[key]
    if exact is not None and v is not exact:
        raise ValidationError(f"{context}: field {key!r} expected {exact!r}, got {v!r}")
    return v


def _require_str(obj, key, context, *, exact=None, non_empty=True):
    if key not in obj or not isinstance(obj[key], str):
        raise ValidationError(f"{context}: missing or non-string field {key!r}")
    v = obj[key]
    if non_empty and not v.strip():
        raise ValidationError(f"{context}: field {key!r} must be non-empty")
    if exact is not None and v != exact:
        raise ValidationError(f"{context}: field {key!r} expected {exact!r}, got {v!r}")
    return v


def _require_null(obj, key, context):
    if key not in obj:
        raise ValidationError(f"{context}: missing field {key!r} (expected null)")
    if obj[key] is not None:
        raise ValidationError(f"{context}: field {key!r} must be null, got {obj[key]!r}")


def _require_dict(obj, key, context):
    if key not in obj or not isinstance(obj[key], dict):
        raise ValidationError(f"{context}: missing or non-object field {key!r}")
    return obj[key]


def _require_list(obj, key, context):
    if key not in obj or not isinstance(obj[key], list):
        raise ValidationError(f"{context}: missing or non-list field {key!r}")
    return obj[key]


def _require_num_samples(obj, key, expected_len, context, *, gt_zero=False):
    arr = _require_list(obj, key, context)
    if len(arr) != expected_len:
        raise ValidationError(
            f"{context}: {key!r} expected {expected_len} samples, got {len(arr)}"
        )
    for idx, x in enumerate(arr):
        if not _is_num(x) or x < 0 or (gt_zero and x <= 0):
            bound = "> 0" if gt_zero else ">= 0"
            raise ValidationError(f"{context}: {key!r}[{idx}] must be finite {bound}, got {x!r}")
    return arr


def _require_int_samples(obj, key, expected_len, context, *, min_val=0, exact=None):
    arr = _require_list(obj, key, context)
    if len(arr) != expected_len:
        raise ValidationError(
            f"{context}: {key!r} expected {expected_len} samples, got {len(arr)}"
        )
    for idx, x in enumerate(arr):
        if not _is_int(x) or x < min_val:
            raise ValidationError(f"{context}: {key!r}[{idx}] must be int >= {min_val}, got {x!r}")
        if exact is not None and x != exact:
            raise ValidationError(f"{context}: {key!r}[{idx}] expected {exact}, got {x!r}")
    return arr


def _expected_reserve_bytes(budget_mib):
    return (budget_mib * (1 << 20)) * 2 // 100


def _expected_rss_relation(excess_bytes, reserve_bytes):
    return "observed_above_reserve" if excess_bytes > reserve_bytes else "observed_within_reserve"


def _check_uname_arch(uname, expected_arch, context):
    if not isinstance(uname, str) or not uname.strip():
        raise ValidationError(f"{context}: missing or empty uname")
    if expected_arch is None:
        return
    tokens = uname.split()
    if expected_arch not in tokens:
        raise ValidationError(
            f"{context}: uname {uname!r} does not match expected architecture {expected_arch!r}"
        )
    other_archs = [a for a in VALID_ARCHS if a != expected_arch and a in tokens]
    if other_archs:
        raise ValidationError(
            f"{context}: uname {uname!r} contains conflicting architecture(s) {other_archs!r}"
        )


def _check_machine_arch(obj, expected_arch, context, *, key="machine"):
    meta = _require_dict(obj, key, context)
    uname = _require_str(meta, "uname", f"{context}.{key}")
    _check_uname_arch(uname, expected_arch, f"{context}.{key}")


def _check_exact_keys(observed, expected, context):
    seen = set()
    dups = []
    for k in observed:
        if k in seen:
            dups.append(k)
        seen.add(k)
    if dups:
        raise ValidationError(f"{context}: duplicate entries: {sorted(set(dups))!r}")
    exp_set = set(expected)
    missing = sorted(exp_set - seen)
    extra = sorted(seen - exp_set)
    if missing or extra:
        raise ValidationError(
            f"{context}: entry mismatch (missing={missing!r}, unexpected={extra!r})"
        )


def _validate_libtest_header(text, test_name, context):
    lines = text.splitlines()
    running_1 = sum(1 for l in lines if l == "running 1 test")
    if running_1 != 1:
        raise ValidationError(
            f"{context}: expected exactly 1 'running 1 test' line (found {running_1}); "
            "filter may have matched 0 or multiple tests"
        )
    header_pat = re.compile(rf"^test {re.escape(test_name)} \.\.\. ")
    headers = sum(1 for l in lines if header_pat.match(l))
    if headers != 1:
        raise ValidationError(
            f"{context}: expected exactly 1 'test {test_name} ... ' line (found {headers})"
        )
    result_pat = re.compile(r"^test result: ok\. 1 passed; 0 failed; 0 ignored;")
    results = sum(1 for l in lines if result_pat.match(l))
    if results != 1:
        raise ValidationError(
            f"{context}: expected exactly 1 'test result: ok. 1 passed; 0 failed; 0 ignored;' "
            f"line (found {results})"
        )


def _extract_tagged_objects(text, test_name, tag, context):
    inline_prefix = f"test {test_name} ... {tag} "
    plain_prefix = f"{tag} "
    found = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if line.startswith(plain_prefix):
            payload = line[len(plain_prefix):]
        elif line.startswith(inline_prefix):
            payload = line[len(inline_prefix):]
        elif f"{tag} " in line:
            raise ValidationError(
                f"{context}: unexpected prefix before {tag!r} on line {lineno}"
            )
        else:
            continue
        found.append(_loads_strict(payload, f"{context}:{lineno} ({tag})"))
    return found


def _extract_single_summary(text, test_name, tag, expected_measurement, context):
    objs = _extract_tagged_objects(text, test_name, tag, context)
    if len(objs) != 1:
        raise ValidationError(
            f"{context}: expected exactly 1 {tag} object, found {len(objs)}"
        )
    obj = objs[0]
    if obj.get("measurement") != expected_measurement:
        raise ValidationError(
            f"{context}: expected measurement={expected_measurement!r}, "
            f"got {obj.get('measurement')!r}"
        )
    return obj


def _check_stream_equals_summary(stream_items, summary_items, stream_tag, summary_tag, context):
    if len(stream_items) != len(summary_items):
        raise ValidationError(
            f"{context}: {stream_tag} count ({len(stream_items)}) != "
            f"{summary_tag} count ({len(summary_items)})"
        )
    for idx, (s_item, sum_item) in enumerate(zip(stream_items, summary_items)):
        if s_item != sum_item:
            keys = sorted(set(s_item.keys()) | set(sum_item.keys()))
            diffs = [k for k in keys if s_item.get(k) != sum_item.get(k)]
            raise ValidationError(
                f"{context}: {stream_tag}[{idx}] disagrees with {summary_tag}[{idx}] on fields {diffs!r}"
            )


def validate_ip_deltas(path, expected_rounds=15, *, schema="current", expected_arch=None):
    _check_schema(schema)
    _check_arch_arg(expected_arch)
    ctx = str(path)
    data = _loads_strict(Path(path).read_text(), ctx)
    if data.get("measurement") != "ip_range_deltas":
        raise ValidationError(f"{ctx}: unexpected measurement {data.get('measurement')!r}")
    _check_machine_arch(data, expected_arch, ctx)
    rounds = _require_int(data, "rounds", ctx, min_val=1)
    if rounds != expected_rounds:
        raise ValidationError(f"{ctx}: expected rounds={expected_rounds}, got {rounds}")
    cases = _require_list(data, "cases", ctx)
    names = []
    for idx, c in enumerate(cases):
        if not isinstance(c, dict) or not isinstance(c.get("case"), str):
            raise ValidationError(f"{ctx}: cases[{idx}] missing string 'case'")
        cname = c["case"]
        names.append(cname)
        cctx = f"{ctx}:case[{cname}]"
        _require_int(c, "total_ops", cctx, min_val=1)
        _require_int(c, "shards", cctx, min_val=1)
        _require_int(c, "json_wire_bytes", cctx, min_val=1)
        _require_int(c, "binary_wire_bytes", cctx, min_val=1)
        _require_num(c, "wire_ratio_bin_vs_json", cctx, gt_zero=True)
        decs = _require_list(c, "decoders", cctx)
        enc_names = []
        for d_idx, dec in enumerate(decs):
            if not isinstance(dec, dict) or not isinstance(dec.get("encoding"), str):
                raise ValidationError(f"{cctx}: decoders[{d_idx}] missing string 'encoding'")
            ename = dec["encoding"]
            enc_names.append(ename)
            dctx = f"{cctx}:decoder[{ename}]"
            _require_int(dec, "allocations", dctx, min_val=0)
            _require_int(dec, "peak_live_bytes", dctx, min_val=0)
            if schema == "current":
                _require_int(dec, "wire_bytes", dctx, min_val=1)
                _require_int(dec, "per_shard_max_peak_live_bytes", dctx, min_val=0)
                _require_int(dec, "per_shard_max_allocations", dctx, min_val=0)
            dm = _require_dict(dec, "decode_ms", dctx)
            _require_num_samples(dm, "samples", expected_rounds, f"{dctx}.decode_ms")
            _require_num(dm, "median", f"{dctx}.decode_ms", gt_zero=True)
        _check_exact_keys(enc_names, IP_DELTA_DECODERS, f"{cctx}.decoders")
    _check_exact_keys(names, IP_DELTA_CASES, f"{ctx}.cases")


def validate_rich_and_overrides(path, expected_rounds=15, *, schema="current", expected_arch=None):
    _check_schema(schema)
    _check_arch_arg(expected_arch)
    ctx = str(path)
    data = _loads_strict(Path(path).read_text(), ctx)
    if data.get("measurement") != "rich_rules_and_overrides":
        raise ValidationError(f"{ctx}: unexpected measurement {data.get('measurement')!r}")
    _check_machine_arch(data, expected_arch, ctx)
    rounds = _require_int(data, "rounds", ctx, min_val=1)
    if rounds != expected_rounds:
        raise ValidationError(f"{ctx}: expected rounds={expected_rounds}, got {rounds}")

    rich_list = _require_list(data, "rich_rules", ctx)
    fixtures = []
    for idx, r in enumerate(rich_list):
        if not isinstance(r, dict) or not isinstance(r.get("fixture"), str):
            raise ValidationError(f"{ctx}: rich_rules[{idx}] missing string 'fixture'")
        fname = r["fixture"]
        fixtures.append(fname)
        rctx = f"{ctx}:rich_rules[{fname}]"
        _require_int(r, "compiled_rich_rules", rctx, min_val=0)
        _require_int(r, "rich_json_bytes", rctx, min_val=1)
        _require_int(r, "charged_bytes", rctx, min_val=0)
        _require_int(r, "peak_live_alloc_bytes", rctx, min_val=0)
        _require_int(r, "total_allocations", rctx, min_val=0)
        _require_num(r, "charged_to_json_ratio", rctx, min_val=0)
        pw = _require_dict(r, "parse_wall_ms", rctx)
        _require_num_samples(pw, "samples", expected_rounds, f"{rctx}.parse_wall_ms")
        if schema == "current":
            _require_int(r, "actual_parse_count", rctx, exact=expected_rounds)
            pc = _require_dict(r, "parse_cpu_ms", rctx)
            _require_num_samples(pc, "samples", expected_rounds, f"{rctx}.parse_cpu_ms")
    _check_exact_keys(fixtures, RICH_RULE_FIXTURES, f"{ctx}.rich_rules")

    ov_list = _require_list(data, "overrides", ctx)
    bundles = []
    for idx, o in enumerate(ov_list):
        if not isinstance(o, dict) or not isinstance(o.get("bundle"), str):
            raise ValidationError(f"{ctx}: overrides[{idx}] missing string 'bundle'")
        bname = o["bundle"]
        bundles.append(bname)
        octx = f"{ctx}:overrides[{bname}]"
        _require_int(o, "compiled_keys", octx, min_val=1)
        ov = _require_dict(o, "overrides", octx)
        for field in ("blob_bytes", "loaded_memory_usage", "override_keys", "pattern_cost"):
            _require_int(ov, field, f"{octx}.overrides", min_val=0)
        if schema == "current":
            for field in ("head_ram_hint", "head_scratch_hint", "override_rich_rules"):
                _require_int(ov, field, f"{octx}.overrides", min_val=0)
            _require_bool(ov, "has_answers", f"{octx}.overrides")
    _check_exact_keys(bundles, OVERRIDE_BUNDLES, f"{ctx}.overrides")


def _validate_write_window(
    ww,
    context,
    *,
    is_idle,
    schema,
    require_physical_block_dev,
):
    if is_idle:
        _require_int(ww, "logical_bytes", context, exact=0)
        _require_int(ww, "files_written", context, exact=0)
        _require_int(ww, "proc_io_raw_write_bytes", context, min_val=0)
        _require_num(ww, "elapsed_ms", context, min_val=0)
    else:
        _require_int(ww, "logical_bytes", context, min_val=1)
        _require_int(ww, "files_written", context, min_val=1)
        _require_int(
            ww,
            "proc_io_raw_write_bytes",
            context,
            min_val=1 if schema == "current" else 0,
        )
        _require_num(ww, "elapsed_ms", context, gt_zero=(schema == "current"), min_val=0)

    if schema == "current":
        _require_str(ww, "label", context)
        _require_int(ww, "proc_io_net_write_bytes", context, min_val=0)
        _require_int(ww, "proc_io_wchar_bytes", context, min_val=0)

    if require_physical_block_dev:
        # Physical block-device counter (`/sys/block/<dev>/stat`) MUST be an integer:
        # >= 0 for idle controls and strictly > 0 for every active synced write window.
        _require_int(
            ww,
            "block_dev_host_write_bytes",
            context,
            min_val=0 if is_idle else 1,
        )


def validate_compaction_ssd(
    path,
    *,
    schema="current",
    expected_arch=None,
    expected_block_dev=None,
):
    _check_schema(schema)
    _check_arch_arg(expected_arch)
    ctx = str(path)
    if expected_block_dev is not None:
        _check_block_dev_name(expected_block_dev, ctx)
    data = _loads_strict(Path(path).read_text(), ctx)
    if data.get("measurement") != "compaction_and_ssd_writes":
        raise ValidationError(f"{ctx}: unexpected measurement {data.get('measurement')!r}")
    _check_machine_arch(data, expected_arch, ctx)
    hist = _require_dict(data, "history", ctx)
    _require_int(hist, "revisions", f"{ctx}.history", min_val=1)
    _require_num(hist, "span_days", f"{ctx}.history", gt_zero=True)

    sims = _require_list(data, "simulations", ctx)
    sim_keys = []
    for idx, s in enumerate(sims):
        if not isinstance(s, dict) or not isinstance(s.get("mode"), str):
            raise ValidationError(f"{ctx}: simulations[{idx}] missing string 'mode'")
        sctx = f"{ctx}:simulations[{idx}]"
        budget = float(_require_num(s, "overlay_budget_mib", sctx, min_val=0))
        copies = _require_int(s, "bundle_copies", sctx, min_val=1)
        sim_keys.append((s["mode"], budget, copies))
        for field in (
            "budget_compaction_events",
            "budget_rebuilds_hot",
            "budget_rebuilds_cold",
            "split_merge_rebuilds_hot",
            "split_merge_rebuilds_cold",
            "peak_overlay_bytes",
            "end_overlay_bytes",
        ):
            _require_int(s, field, sctx, min_val=0)
    _check_exact_keys(sim_keys, COMPACTION_SIM_TUPLES, f"{ctx}.simulations")

    sw = _require_dict(data, "ssd_writes", ctx)
    require_phys = expected_block_dev is not None
    if require_phys:
        got_dev = sw.get("block_dev")
        if got_dev != expected_block_dev:
            raise ValidationError(
                f"{ctx}.ssd_writes: expected physical block_dev={expected_block_dev!r}, got {got_dev!r}"
            )
    if schema == "current" or require_phys:
        for idle_key in ("idle_before", "idle_after"):
            idle_w = _require_dict(sw, idle_key, f"{ctx}.ssd_writes")
            _validate_write_window(
                idle_w,
                f"{ctx}.ssd_writes.{idle_key}",
                is_idle=True,
                schema=schema,
                require_physical_block_dev=require_phys,
            )

    churn = _require_list(sw, "compacted_churn_runs", f"{ctx}.ssd_writes")
    churn_keys = []
    for idx, r in enumerate(churn):
        if not isinstance(r, dict) or not isinstance(r.get("tag"), str) or not isinstance(r.get("mode"), str):
            raise ValidationError(f"{ctx}: compacted_churn_runs[{idx}] missing tag/mode")
        rctx = f"{ctx}:churn[{r['tag']}/{r['mode']}]"
        churn_keys.append((r["tag"], r["mode"]))
        _require_int(r, "base_logical_bytes", rctx, min_val=0)
        _require_int(r, "delta_logical_bytes", rctx, min_val=0)
        ww = _require_dict(r, "write_window", rctx)
        _validate_write_window(
            ww,
            f"{rctx}.write_window",
            is_idle=False,
            schema=schema,
            require_physical_block_dev=require_phys,
        )
    _check_exact_keys(churn_keys, COMPACTION_CHURN_RUNS, f"{ctx}.ssd_writes.compacted_churn_runs")

    ir = _require_dict(sw, "identical_replacement_scale1", f"{ctx}.ssd_writes")
    ir_runs = _require_list(ir, "runs", f"{ctx}.ssd_writes.identical_replacement_scale1")
    ir_labels = []
    for idx, r in enumerate(ir_runs):
        if not isinstance(r, dict) or not isinstance(r.get("label"), str):
            raise ValidationError(f"{ctx}: identical_replacement_scale1.runs[{idx}] missing label")
        lbl = r["label"]
        ir_labels.append(lbl)
        rctx = f"{ctx}:identical[{lbl}]"
        _validate_write_window(
            r,
            rctx,
            is_idle=False,
            schema=schema,
            require_physical_block_dev=require_phys,
        )
    _check_exact_keys(ir_labels, COMPACTION_IDENTICAL_LABELS, f"{ctx}.identical_replacement_scale1.runs")


def _validate_cold_probe_section(sec, expected_cold_rounds, context, *, schema):
    rounds = _require_int(sec, "rounds", context, min_val=1)
    if rounds != expected_cold_rounds:
        raise ValidationError(f"{context}: expected rounds={expected_cold_rounds}, got {rounds}")
    _require_int(sec, "hits_per_round", context, min_val=1)
    _require_int(sec, "misses_per_round", context, min_val=1)
    for metric in (
        "codec1_hit_wall_us_per_probe_by_round",
        "codec2_hit_wall_us_per_probe_by_round",
        "codec1_miss_wall_us_per_probe_by_round",
        "codec2_miss_wall_us_per_probe_by_round",
        "codec1_hit_cpu_us_per_probe_by_round",
        "codec2_hit_cpu_us_per_probe_by_round",
        "codec1_miss_cpu_us_per_probe_by_round",
        "codec2_miss_cpu_us_per_probe_by_round",
    ):
        m = _require_dict(sec, metric, context)
        _require_num_samples(m, "samples", expected_cold_rounds, f"{context}.{metric}")
    if schema == "current":
        for rej in (
            "codec1_hit_rejected_rounds",
            "codec2_hit_rejected_rounds",
            "codec1_miss_rejected_rounds",
            "codec2_miss_rejected_rounds",
        ):
            _require_int(sec, rej, context, min_val=0)


def validate_arm_cold_probe(
    path,
    expected_inpage_rounds=15,
    expected_cold_rounds=8,
    *,
    schema="current",
    expected_arch="aarch64",
):
    _check_schema(schema)
    _check_arch_arg(expected_arch)
    ctx = str(path)
    data = _loads_strict(Path(path).read_text(), ctx)
    if data.get("measurement") != "arm_cold_probe":
        raise ValidationError(f"{ctx}: unexpected measurement {data.get('measurement')!r}")
    _check_machine_arch(data, expected_arch, ctx, key="machine_before")
    _check_machine_arch(data, expected_arch, ctx, key="machine_after")
    if schema == "current":
        _require_str(data, "cpu_clock", ctx, exact="CLOCK_THREAD_CPUTIME_ID")
        _require_int(data, "read_ahead_kib", ctx, min_val=0)
        _require_int(data, "min_page_spacing", ctx, min_val=1)

    layouts = _require_list(data, "layouts", ctx)
    names = []
    for idx, lay in enumerate(layouts):
        if not isinstance(lay, dict) or not isinstance(lay.get("layout"), str):
            raise ValidationError(f"{ctx}: layouts[{idx}] missing string 'layout'")
        lname = lay["layout"]
        names.append(lname)
        lctx = f"{ctx}:layout[{lname}]"
        for field in (
            "keys",
            "codec1_pages_bytes",
            "codec2_pages_bytes",
            "codec1_record_pages",
            "codec2_record_pages",
            "miss_queries_inpage",
        ):
            _require_int(lay, field, lctx, min_val=1)
        _require_int(lay, "miss_filtered_by_bf8_no_disk_read", lctx, min_val=0)

        w = _require_dict(lay, "inpage_decode", lctx)
        w_rounds = _require_int(w, "rounds", f"{lctx}.inpage_decode", min_val=1)
        if w_rounds != expected_inpage_rounds:
            raise ValidationError(
                f"{lctx}.inpage_decode: expected rounds={expected_inpage_rounds}, got {w_rounds}"
            )
        warm_metrics = [
            "codec1_hit_ns_per_probe",
            "codec2_hit_ns_per_probe",
            "codec1_miss_ns_per_probe",
            "codec2_miss_ns_per_probe",
        ]
        if schema == "current":
            warm_metrics.extend(
                [
                    "codec1_hit_cpu_ns_per_probe",
                    "codec2_hit_cpu_ns_per_probe",
                    "codec1_miss_cpu_ns_per_probe",
                    "codec2_miss_cpu_ns_per_probe",
                ]
            )
        for metric in warm_metrics:
            m = _require_dict(w, metric, f"{lctx}.inpage_decode")
            _require_num_samples(m, "samples", expected_inpage_rounds, f"{lctx}.inpage_decode.{metric}")

        o = _require_dict(lay, "os_cold_probe", lctx)
        _validate_cold_probe_section(
            o, expected_cold_rounds, f"{lctx}.os_cold_probe", schema=schema
        )
        if schema == "current":
            e2e = _require_dict(lay, "end_to_end", lctx)
            _validate_cold_probe_section(
                e2e, expected_cold_rounds, f"{lctx}.end_to_end", schema=schema
            )
    _check_exact_keys(names, COLD_PROBE_LAYOUTS, f"{ctx}.layouts")


def validate_rich_activation_cpu(
    path,
    expected_repeats=5,
    *,
    schema="current",
    expected_arch=None,
):
    _check_schema(schema)
    _check_arch_arg(expected_arch)
    ctx = str(path)
    text = Path(path).read_text()
    _validate_libtest_header(text, "rich_activation_cpu", ctx)
    obj = _extract_single_summary(
        text, "rich_activation_cpu", "RICH_ACTIVATION_SUMMARY", "rich_activation_cpu", ctx
    )
    _check_machine_arch(obj, expected_arch, ctx)
    reps = _require_int(obj, "repeats", ctx, min_val=1)
    if reps != expected_repeats:
        raise ValidationError(f"{ctx}: expected repeats={expected_repeats}, got {reps}")
    results = _require_list(obj, "results", ctx)
    pairs = []
    for idx, r in enumerate(results):
        if (
            not isinstance(r, dict)
            or not isinstance(r.get("fixture"), str)
            or not isinstance(r.get("update_kind"), str)
        ):
            raise ValidationError(f"{ctx}: results[{idx}] missing fixture/update_kind")
        pair = (r["fixture"], r["update_kind"])
        pairs.append(pair)
        rctx = f"{ctx}:result[{pair[0]}/{pair[1]}]"
        _require_int(r, "rich_rules", rctx, min_val=1)
        _require_int(r, "rich_json_bytes", rctx, min_val=1)
        _require_int(r, "rich_charged_bytes", rctx, min_val=1)
        _require_num(r, "charged_to_json_ratio", rctx, gt_zero=True)
        _require_num_samples(r, "standalone_parse_wall_ms_samples", 15, rctx, gt_zero=True)
        _require_num(r, "standalone_parse_wall_ms_median", rctx, gt_zero=True)
        _require_num_samples(r, "activation_wall_ms_samples", expected_repeats, rctx, gt_zero=True)
        _require_num(r, "activation_wall_ms_median", rctx, gt_zero=True)
        _require_num_samples(r, "activation_cpu_ms_samples", expected_repeats, rctx)
        _require_num(r, "parse_pct_of_activation_wall", rctx, min_val=0)
        if schema == "current":
            _require_str(r, "cpu_clock", rctx, exact="clock_getcpuclockid")
            _require_num_samples(
                r, "activation_sched_cpu_ms_samples", expected_repeats, rctx, gt_zero=True
            )
            _require_num(r, "standalone_parse_sched_cpu_ms_median", rctx, gt_zero=True)
            _require_num(r, "activation_sched_cpu_ms_median", rctx, gt_zero=True)
            _require_num(r, "parse_pct_of_activation_sched_cpu", rctx, min_val=0)
        else:
            sched_samples = _require_list(r, "activation_sched_cpu_ms_samples", rctx)
            if sched_samples:
                _require_num_samples(r, "activation_sched_cpu_ms_samples", expected_repeats, rctx)
                _require_num(r, "standalone_parse_sched_cpu_ms_median", rctx, gt_zero=True)
                _require_num(r, "activation_sched_cpu_ms_median", rctx, gt_zero=True)
                _require_num(r, "parse_pct_of_activation_sched_cpu", rctx, min_val=0)
    _check_exact_keys(pairs, RICH_ACTIVATION_PAIRS, f"{ctx}.results")


def validate_heap_verify(path, *, schema="current", expected_arch=None):
    _check_schema(schema)
    _check_arch_arg(expected_arch)
    ctx = str(path)
    text = Path(path).read_text()
    _validate_libtest_header(text, "verify_layers_batches_and_reserve", ctx)
    obj = _extract_single_summary(
        text,
        "verify_layers_batches_and_reserve",
        "HEAP_VERIFY_SUMMARY",
        "layer_batch_reserve_verification",
        ctx,
    )
    _check_machine_arch(obj, expected_arch, ctx)
    cases = _require_list(obj, "cases", ctx)
    names = []
    for idx, c in enumerate(cases):
        if not isinstance(c, dict) or not isinstance(c.get("case"), str):
            raise ValidationError(f"{ctx}: cases[{idx}] missing string 'case'")
        cname = c["case"]
        names.append(cname)
        cctx = f"{ctx}:case[{cname}]"

        budget_mib = _require_int(c, "budget_mib", cctx, min_val=24)
        fixed_b = HEAP_FIXED_BUDGETS.get(cname)
        if fixed_b is not None and budget_mib != fixed_b:
            raise ValidationError(f"{cctx}: expected budget_mib={fixed_b}, got {budget_mib}")
        expected_reserve = _expected_reserve_bytes(budget_mib)
        batch_reserve = _require_int(c, "batch_reserve_bytes", cctx, exact=expected_reserve)
        plan_reserve = _require_int(c, "plan_reserve_bytes", cctx, exact=expected_reserve)
        _require_bool(c, "plan_all_at_once", cctx, exact=False)
        _require_int(c, "plan_start_bytes", cctx, min_val=1)
        _require_int(c, "plan_steady_bytes", cctx, min_val=1)
        plan_peak_above_start = _require_int(c, "plan_peak_above_activation_start_bytes", cctx, min_val=0)

        batches = _require_int(c, "batches_count", cctx, min_val=2)
        pubs = _require_int(c, "publications_observed", cctx, exact=batches)
        step_counts = _require_int_samples(c, "batch_step_counts", batches, cctx, min_val=1)
        has_join = _require_bool(c, "has_multi_step_joining_batch", cctx)
        if has_join != any(n > 1 for n in step_counts):
            raise ValidationError(
                f"{cctx}: has_multi_step_joining_batch={has_join} disagrees with batch_step_counts={step_counts}"
            )
        divs = _require_list(c, "divergences", cctx)
        if divs:
            raise ValidationError(f"{cctx}: unexpected divergences: {divs!r}")
        _require_int(c, "max_layer_bytes_observed", cctx, min_val=1)
        _require_int(c, "max_transition_heads_observed", cctx, min_val=2)
        if _require_bool(c, "witness_false_blocked_any_pub", cctx):
            raise ValidationError(f"{cctx}: witness_false_blocked_any_pub is True")

        start_heap = _require_int(c, "start_live_heap_bytes", cctx)
        peak_heap = _require_int(c, "peak_live_heap_bytes", cctx)
        delta_heap = _require_int(c, "delta_live_heap_bytes", cctx, min_val=0)
        excess_heap = _require_int(c, "excess_live_heap_vs_activation_plan_peak_bytes", cctx)
        covers_heap = _require_bool(c, "reserve_covers_activation_live_heap_excess", cctx)
        if schema == "current":
            if delta_heap != max(0, peak_heap - start_heap):
                raise ValidationError(
                    f"{cctx}: delta_live_heap_bytes ({delta_heap}) != max(0, peak - start)"
                )
            if excess_heap != delta_heap - plan_peak_above_start:
                raise ValidationError(
                    f"{cctx}: excess_live_heap ({excess_heap}) != delta_heap - plan_peak_above_start"
                )
            if covers_heap != (excess_heap <= plan_reserve):
                raise ValidationError(
                    f"{cctx}: reserve_covers_activation_live_heap_excess ({covers_heap}) inconsistent with excess={excess_heap} reserve={plan_reserve}"
                )

        start_rss = _require_int(c, "start_rss_kib", cctx, min_val=1)
        peak_rss = _require_int(c, "peak_rss_kib", cctx, min_val=start_rss)
        delta_rss = _require_int(c, "delta_rss_bytes", cctx, exact=(peak_rss - start_rss) * 1024)
        excess_rss = _require_int(c, "excess_rss_vs_activation_plan_peak_bytes", cctx)
        if excess_rss != delta_rss - plan_peak_above_start:
            raise ValidationError(
                f"{cctx}: excess_rss_vs_activation_plan_peak_bytes ({excess_rss}) != delta_rss - plan_peak_above_start"
            )

        if schema == "current":
            _require_str(c, "plan_source", cctx, exact="runtime_plan_object")
            _require_str(
                c, "heap_measurement", cctx, exact="linearizable_allocator_exact_rust_live_bytes"
            )
            hwm_backed = _require_bool(c, "rss_vm_hwm_window_backed", cctx)
            reset_err = c.get("rss_vm_hwm_reset_error")
            if reset_err is not None and (not isinstance(reset_err, str) or not reset_err.strip()):
                raise ValidationError(
                    f"{cctx}: rss_vm_hwm_reset_error must be null or non-empty string, got {reset_err!r}"
                )
            expected_kind = (
                "proc_status_vm_hwm_and_500us_observed"
                if hwm_backed
                else "proc_status_500us_sampled_observed"
            )
            _require_str(c, "activation_rss_measurement_kind", cctx, exact=expected_kind)
            _require_str(c, "activation_rss_verdict_note", cctx, exact=RSS_VERDICT_NOTE)
            _require_str(
                c,
                "activation_rss_observed_relation_to_reserve",
                cctx,
                exact=_expected_rss_relation(excess_rss, plan_reserve),
            )
            # Sampled `/proc` RSS MUST NEVER emit a definitive `true` or `false` coverage verdict.
            _require_null(c, "reserve_covers_activation_rss_excess", cctx)
            _require_null(c, "reserve_covers_joining_batch_rss_excess_from_boundary", cctx)
            _require_null(c, "reserve_covers_joining_batch_rss_excess_from_min", cctx)

            _require_int(c, "max_all_batch_heap_excess_from_min_bytes", cctx)
            _require_int(c, "max_all_batch_rss_excess_from_boundary_bytes", cctx)
            _require_int(c, "max_all_batch_rss_excess_from_min_observed_bytes", cctx)
            _require_bool(c, "joining_batches_all_rss_hwm_backed", cctx)
            if has_join:
                mj_heap = _require_int(c, "max_joining_batch_heap_excess_from_min_bytes", cctx)
                _require_bool(
                    c,
                    "reserve_covers_joining_batch_heap_excess",
                    cctx,
                    exact=(mj_heap <= plan_reserve),
                )
                mj_rss_b = _require_int(c, "max_joining_batch_rss_excess_from_boundary_bytes", cctx)
                mj_rss_m = _require_int(c, "max_joining_batch_rss_excess_from_min_observed_bytes", cctx)
                _require_str(
                    c,
                    "joining_batch_rss_from_boundary_observed_relation_to_reserve",
                    cctx,
                    exact=_expected_rss_relation(mj_rss_b, plan_reserve),
                )
                _require_str(
                    c,
                    "joining_batch_rss_from_min_observed_relation_to_reserve",
                    cctx,
                    exact=_expected_rss_relation(mj_rss_m, plan_reserve),
                )
            else:
                _require_null(c, "max_joining_batch_heap_excess_from_min_bytes", cctx)
                _require_null(c, "reserve_covers_joining_batch_heap_excess", cctx)
                _require_null(c, "max_joining_batch_rss_excess_from_boundary_bytes", cctx)
                _require_null(c, "max_joining_batch_rss_excess_from_min_observed_bytes", cctx)
                _require_null(c, "joining_batch_rss_from_boundary_observed_relation_to_reserve", cctx)
                _require_null(c, "joining_batch_rss_from_min_observed_relation_to_reserve", cctx)
        else:
            rss_cov = c.get("reserve_covers_activation_rss_excess")
            if rss_cov is not None and not isinstance(rss_cov, bool):
                raise ValidationError(
                    f"{cctx}: reserve_covers_activation_rss_excess must be bool or null, got {rss_cov!r}"
                )

        per_batch = _require_list(c, "per_batch_observations", cctx)
        if len(per_batch) != batches:
            raise ValidationError(
                f"{cctx}: per_batch_observations len ({len(per_batch)}) != batches_count ({batches})"
            )
        for bi, b in enumerate(per_batch):
            bctx = f"{cctx}.per_batch_observations[{bi}]"
            if not isinstance(b, dict) or b.get("batch_index") != bi:
                raise ValidationError(f"{bctx}: missing or wrong batch_index")
            if schema == "current":
                steps = _require_int(b, "steps", bctx, exact=step_counts[bi])
                _require_bool(b, "is_joining_batch", bctx, exact=(steps >= 2))
                snames = _require_list(b, "step_names", bctx)
                if len(snames) != steps or any(not isinstance(s, str) or not s for s in snames):
                    raise ValidationError(f"{bctx}: step_names must have {steps} non-empty strings")
                p_start = _require_int(b, "planned_start", bctx, min_val=0)
                p_peak = _require_int(b, "planned_peak", bctx, min_val=0)
                _require_int(b, "planned_end", bctx, min_val=0)
                p_delta = _require_int(b, "planned_batch_delta", bctx, exact=max(0, p_peak - p_start))
                _require_int(b, "obs_total_accounted_bytes", bctx, min_val=0)
                _require_int(b, "obs_target_bundle_bytes", bctx, min_val=0)
                _require_int(b, "obs_layer_bytes", bctx, min_val=0)
                _require_int(b, "obs_transition_heads", bctx, min_val=0)
                wb = _require_bool(b, "witness_blocked", bctx)
                if cname.startswith("hagezi_") and wb:
                    raise ValidationError(f"{bctx}: hagezi case has witness_blocked=True")
                _require_int(b, "boundary_start_heap_bytes", bctx)
                b_min_h = _require_int(b, "batch_min_heap_bytes", bctx)
                b_peak_h = _require_int(b, "batch_peak_heap_bytes", bctx)
                if b_peak_h < b_min_h:
                    raise ValidationError(f"{bctx}: batch_peak_heap_bytes < batch_min_heap_bytes")
                _require_int(b, "pub_end_heap_bytes", bctx)
                _require_int(b, "batch_heap_delta_from_boundary_bytes", bctx, min_val=0)
                h_delta_m = _require_int(b, "batch_heap_delta_from_min_bytes", bctx, min_val=0)
                _require_int(b, "batch_heap_excess_vs_planned_delta_from_boundary_bytes", bctx)
                h_exc_m = _require_int(
                    b,
                    "batch_heap_excess_vs_planned_delta_from_min_bytes",
                    bctx,
                    exact=h_delta_m - p_delta,
                )
                _require_bool(
                    b,
                    "reserve_covers_batch_heap_excess_from_min",
                    bctx,
                    exact=(h_exc_m <= batch_reserve),
                )
                b_start_r = _require_int(b, "boundary_start_rss_kib", bctx, min_val=1)
                b_min_r = _require_int(b, "batch_min_rss_sampled_kib", bctx, min_val=1)
                b_peak_r = _require_int(b, "batch_peak_rss_kib", bctx, min_val=b_min_r)
                _require_int(b, "pub_end_rss_kib", bctx, min_val=1)
                b_hwm = _require_bool(b, "batch_rss_vm_hwm_backed", bctx)
                _require_str(
                    b,
                    "batch_rss_from_boundary_measurement_kind",
                    bctx,
                    exact=(
                        "proc_status_vm_hwm_and_500us_observed"
                        if b_hwm
                        else "proc_status_500us_sampled_observed"
                    ),
                )
                _require_str(
                    b,
                    "batch_rss_from_min_measurement_kind",
                    bctx,
                    exact="proc_status_500us_sampled_observed",
                )
                r_delta_b = _require_int(
                    b,
                    "batch_rss_delta_from_boundary_bytes",
                    bctx,
                    exact=max(0, b_peak_r - b_start_r) * 1024,
                )
                r_delta_m = _require_int(b, "batch_rss_delta_from_min_observed_bytes", bctx, min_val=0)
                r_exc_b = _require_int(
                    b,
                    "batch_rss_excess_vs_planned_delta_from_boundary_bytes",
                    bctx,
                    exact=r_delta_b - p_delta,
                )
                r_exc_m = _require_int(
                    b,
                    "batch_rss_excess_vs_planned_delta_from_min_observed_bytes",
                    bctx,
                    exact=r_delta_m - p_delta,
                )
                _require_str(
                    b,
                    "batch_rss_from_boundary_observed_relation_to_reserve",
                    bctx,
                    exact=_expected_rss_relation(r_exc_b, batch_reserve),
                )
                _require_str(
                    b,
                    "batch_rss_from_min_observed_relation_to_reserve",
                    bctx,
                    exact=_expected_rss_relation(r_exc_m, batch_reserve),
                )
                _require_null(b, "reserve_covers_batch_rss_excess_from_boundary", bctx)
                _require_null(b, "reserve_covers_batch_rss_excess_from_min", bctx)
        assert pubs == batches
    _check_exact_keys(names, HEAP_VERIFY_CASES, f"{ctx}.cases")


def validate_revert_verify(path, *, schema="current", expected_arch=None):
    _check_schema(schema)
    _check_arch_arg(expected_arch)
    ctx = str(path)
    text = Path(path).read_text()
    _validate_libtest_header(text, "verify_revert_publications", ctx)
    obj = _extract_single_summary(
        text,
        "verify_revert_publications",
        "REVERT_VERIFY_SUMMARY",
        "revert_publications_verification",
        ctx,
    )
    _check_machine_arch(obj, expected_arch, ctx)
    cases = _require_list(obj, "cases", ctx)
    names = []
    for idx, c in enumerate(cases):
        if not isinstance(c, dict) or not isinstance(c.get("case"), str):
            raise ValidationError(f"{ctx}: cases[{idx}] missing string 'case'")
        cname = c["case"]
        names.append(cname)
        cctx = f"{ctx}:case[{cname}]"
        if cname in REVERT_CASE_SPECS:
            exp_bundle, exp_mode, exp_budget = REVERT_CASE_SPECS[cname]
            _require_str(c, "bundle", cctx, exact=exp_bundle)
            _require_str(c, "mode", cctx, exact=exp_mode)
            budget_mib = _require_int(c, "budget_mib", cctx, min_val=24)
            if exp_budget is not None and budget_mib != exp_budget:
                raise ValidationError(f"{cctx}: expected budget_mib={exp_budget}, got {budget_mib}")
        else:
            budget_mib = _require_int(c, "budget_mib", cctx, min_val=24)

        _require_int(c, "plan_start_bytes", cctx, min_val=1)
        fwd = _require_int(c, "forward_batches_published", cctx, min_val=2)
        rev = _require_int(c, "revert_batches_published", cctx, min_val=1)
        _require_int(c, "unconditional_old_object_fetches", cctx, exact=0)
        _require_int(c, "reverts_completed", cctx, min_val=1)
        _require_num(c, "reverting_ms", cctx, min_val=0)
        pb = c.get("planned_batches")
        if isinstance(pb, list):
            if len(pb) < 2:
                raise ValidationError(f"{cctx}: planned_batches has fewer than 2 batches")
            if "fail_batch_index" in c or schema == "current":
                fbi = _require_int(c, "fail_batch_index", cctx, min_val=0)
                if fbi >= len(pb):
                    raise ValidationError(
                        f"{cctx}: fail_batch_index ({fbi}) out of range for {len(pb)} batches"
                    )
        elif schema == "legacy-archive" and _is_int(pb):
            if pb < 2:
                raise ValidationError(f"{cctx}: planned_batches must be >= 2, got {pb}")
        else:
            raise ValidationError(f"{cctx}: missing or invalid 'planned_batches' list")

        if schema == "current":
            _require_str(c, "plan_source", cctx, exact="runtime_plan_object")
            _require_int(c, "plan_reserve_bytes", cctx, exact=_expected_reserve_bytes(budget_mib))
            _require_int(c, "tuned_fail_batch_index", cctx, min_val=0)
            _require_int(c, "fail_shard_num", cctx, min_val=0)
            _require_int(c, "old_companion_heads_checked", cctx, min_val=1)
            _require_int(c, "failed_blob_404_gets", cctx, min_val=1)
            _require_int(c, "target_new_blobs_200_distinct", cctx, min_val=0)
            _require_int(c, "target_new_blobs_200_total_gets", cctx, min_val=0)
            pubs = _require_int(c, "publications_observed", cctx, exact=fwd + rev)
            ex_ran = _require_list(c, "executed_ran", cctx)
            if len(ex_ran) != pubs:
                raise ValidationError(
                    f"{cctx}: executed_ran len ({len(ex_ran)}) != publications_observed ({pubs})"
                )
            for bi, steps in enumerate(ex_ran):
                if not isinstance(steps, list) or not steps or any(
                    not isinstance(s, str) or not s for s in steps
                ):
                    raise ValidationError(f"{cctx}: executed_ran[{bi}] must be non-empty list of strings")
            for bi, p_entry in enumerate(pb):
                pctx = f"{cctx}.planned_batches[{bi}]"
                if not isinstance(p_entry, dict) or p_entry.get("batch_index") != bi:
                    raise ValidationError(f"{pctx}: missing or wrong batch_index")
                _require_int(p_entry, "steps", pctx, min_val=1)
                _require_int(p_entry, "start", pctx, min_val=0)
                _require_int(p_entry, "peak", pctx, min_val=0)
                _require_int(p_entry, "end", pctx, min_val=0)
    _check_exact_keys(names, REVERT_CASES, f"{ctx}.cases")


def _validate_live_row(
    row,
    expected_repeats,
    context,
    *,
    schema,
    delta_tight_mib,
    base_tight_mib,
):
    if not isinstance(row, dict) or not isinstance(row.get("variant"), str):
        raise ValidationError(f"{context}: row missing string 'variant'")
    variant = row["variant"]
    rep = _require_int(row, "rep", context, min_val=0)
    if rep >= expected_repeats:
        raise ValidationError(
            f"{context}: rep={rep} out of expected range 0..{expected_repeats - 1}"
        )
    rctx = f"{context}[{variant} rep={rep}]"

    budget_mib = _require_int(row, "bundle_budget_mib", rctx, min_val=24)
    expected_reserve = _expected_reserve_bytes(budget_mib)
    reserve_bytes = _require_int(row, "batch_reserve_bytes", rctx, exact=expected_reserve)
    comp_count = _require_int(row, "companion_count", rctx, min_val=0)
    _require_int(row, "b1_steady_ram_bytes", rctx, min_val=1)
    layered_expected = _require_bool(row, "layered_expected", rctx)
    delta_multi = _require_int(row, "delta_multi_batches_status", rctx, min_val=0)

    # Per-variant budget, companion, and layered-mode invariants.
    if variant == "no_update_384":
        if budget_mib != 384 or comp_count != 0 or layered_expected or delta_multi != 0:
            raise ValidationError(
                f"{rctx}: no_update_384 requires budget=384, companion_count=0, layered_expected=False, delta_multi=0"
            )
    elif variant == "delta_fast_384":
        if budget_mib != 384 or comp_count != 0 or layered_expected:
            raise ValidationError(
                f"{rctx}: delta_fast_384 requires budget=384, companion_count=0, layered_expected=False"
            )
        _require_bool(row, "plan_all_at_once", rctx, exact=True)
        _require_int(row, "plan_batches_count", rctx, min_val=1)
    elif variant == "no_update_tight":
        if budget_mib != delta_tight_mib or comp_count < 1 or layered_expected or delta_multi != 0:
            raise ValidationError(
                f"{rctx}: no_update_tight requires budget={delta_tight_mib}, companion_count>=1, layered_expected=False, delta_multi=0"
            )
    elif variant == "delta_layered_tight":
        if budget_mib != delta_tight_mib or comp_count < 1 or not layered_expected or delta_multi < 1:
            raise ValidationError(
                f"{rctx}: delta_layered_tight requires budget={delta_tight_mib}, companion_count>=1, layered_expected=True, delta_multi>=1"
            )
        _require_bool(row, "plan_all_at_once", rctx, exact=False)
        _require_int(row, "plan_batches_count", rctx, min_val=2)
    elif variant == "base_layered_tight":
        if budget_mib != base_tight_mib or comp_count < 1 or not layered_expected or delta_multi < 1:
            raise ValidationError(
                f"{rctx}: base_layered_tight requires budget={base_tight_mib}, companion_count>=1, layered_expected=True, delta_multi>=1"
            )
        _require_bool(row, "plan_all_at_once", rctx, exact=False)
        _require_int(row, "plan_batches_count", rctx, min_val=2)
    elif variant == "no_update_128_companions":
        if budget_mib != 128 or comp_count < 1 or layered_expected or delta_multi != 0:
            raise ValidationError(
                f"{rctx}: no_update_128_companions requires budget=128, companion_count>=1, layered_expected=False, delta_multi=0"
            )
    elif variant == "delta_layered_128_companions":
        if budget_mib != 128 or comp_count < 1 or not layered_expected or delta_multi < 1:
            raise ValidationError(
                f"{rctx}: delta_layered_128_companions requires budget=128, companion_count>=1, layered_expected=True, delta_multi>=1"
            )
        _require_bool(row, "plan_all_at_once", rctx, exact=False)
        _require_int(row, "plan_batches_count", rctx, min_val=2)
    elif variant == "no_update_384_companions":
        if budget_mib != 384 or comp_count < 1 or layered_expected or delta_multi != 0:
            raise ValidationError(
                f"{rctx}: no_update_384_companions requires budget=384, companion_count>=1, layered_expected=False, delta_multi=0"
            )
    elif variant == "delta_layered_384_companions":
        if budget_mib != 384 or comp_count < 1 or not layered_expected or delta_multi < 1:
            raise ValidationError(
                f"{rctx}: delta_layered_384_companions requires budget=384, companion_count>=1, layered_expected=True, delta_multi>=1"
            )
        _require_bool(row, "plan_all_at_once", rctx, exact=False)
        _require_int(row, "plan_batches_count", rctx, min_val=2)

    start_rss = _require_int(row, "activation_start_rss_kib", rctx, min_val=1)
    peak_rss = _require_int(row, "peak_rss_kib", rctx, min_val=start_rss)
    delta_rss_kib = _require_int(row, "delta_rss_kib", rctx, exact=peak_rss - start_rss)
    delta_rss_bytes = _require_int(row, "delta_rss_bytes", rctx, exact=delta_rss_kib * 1024)
    _require_num(row, "update_ms", rctx, gt_zero=True)
    _require_int(row, "window_samples", rctx, min_val=1)
    # `window_p99_us` is directly consumed by summarise.py and must be finite >= 0 (never null).
    _require_num(row, "window_p99_us", rctx, min_val=0)
    _require_num(row, "all_dns_p99_us", rctx, min_val=0)
    _require_num(row, "sender_lag_p99_us", rctx, min_val=0)
    _require_int(row, "edge_write_bytes", rctx, min_val=0)
    _require_bool(row, "contended_gt_025_cores", rctx)
    _require_num(row, "window_cpu_ms", rctx, min_val=0)
    _require_num(row, "foreign_cpu_cores", rctx, min_val=0)
    _require_num(row, "steal_cpu_cores", rctx, min_val=0)

    if schema == "current":
        _require_str(row, "window_cpu_clock", rctx, exact="clock_getcpuclockid")
        _require_num(row, "window_sched_cpu_ms", rctx, gt_zero=True)
        _require_str(row, "rss_measurement_kind", rctx, exact="proc_status_1ms_sampled_observed")
        _require_str(row, "rss_verdict_note", rctx, exact=RSS_VERDICT_NOTE)
        # 1 ms `/proc/<pid>/status` polling MUST NOT emit a definitive `true` or `false` verdict.
        _require_null(row, "reserve_covers_activation_rss_excess", rctx)
        if variant in LIVE_UPDATE_VARIANTS:
            _require_int(row, "plan_start_bytes", rctx, min_val=1)
            plan_peak_above_start = _require_int(
                row, "plan_peak_above_activation_start_bytes", rctx, min_val=0
            )
            excess = _require_int(
                row,
                "excess_rss_vs_activation_plan_peak_bytes",
                rctx,
                exact=delta_rss_bytes - plan_peak_above_start,
            )
            _require_str(
                row,
                "rss_observed_relation_to_reserve",
                rctx,
                exact=_expected_rss_relation(excess, reserve_bytes),
            )
        elif variant in LIVE_CONTROL_VARIANTS:
            _require_null(row, "plan_all_at_once", rctx)
            _require_null(row, "excess_rss_vs_activation_plan_peak_bytes", rctx)
            _require_null(row, "rss_observed_relation_to_reserve", rctx)
    else:
        sched = row.get("window_sched_cpu_ms")
        if sched is not None and (not _is_num(sched) or sched < 0):
            raise ValidationError(f"{rctx}: invalid window_sched_cpu_ms={sched!r}")
        cov = row.get("reserve_covers_activation_rss_excess")
        if variant in LIVE_UPDATE_VARIANTS:
            if cov is not None and not isinstance(cov, bool):
                raise ValidationError(
                    f"{rctx}: update variant reserve_covers_activation_rss_excess must be bool or null"
                )
            _require_int(row, "excess_rss_vs_activation_plan_peak_bytes", rctx)
        elif variant in LIVE_CONTROL_VARIANTS:
            _require_null(row, "reserve_covers_activation_rss_excess", rctx)
            _require_null(row, "plan_all_at_once", rctx)
    return (variant, rep)


def validate_live_window(path, expected_repeats=5, *, schema="current", expected_arch=None):
    _check_schema(schema)
    _check_arch_arg(expected_arch)
    ctx = str(path)
    text = Path(path).read_text()
    _validate_libtest_header(text, "live_window", ctx)
    stream_rows = _extract_tagged_objects(text, "live_window", "LIVE_ROW", ctx)
    summary = _extract_single_summary(
        text, "live_window", "LIVE_SUMMARY", "live_update_window", ctx
    )
    _check_machine_arch(summary, expected_arch, ctx)
    reps = _require_int(summary, "repeats", ctx, min_val=1)
    if reps != expected_repeats:
        raise ValidationError(f"{ctx}: expected repeats={expected_repeats}, got {reps}")
    delta_tight_mib = _require_int(summary, "delta_tight_budget_mib", ctx, min_val=24)
    base_tight_mib = _require_int(summary, "base_tight_budget_mib", ctx, min_val=24)
    summary_rows = _require_list(summary, "rows", ctx)

    expected_pairs = tuple(
        (variant, rep) for variant in LIVE_VARIANTS for rep in range(expected_repeats)
    )
    stream_pairs = [
        _validate_live_row(
            r,
            expected_repeats,
            f"{ctx}:LIVE_ROW[{i}]",
            schema=schema,
            delta_tight_mib=delta_tight_mib,
            base_tight_mib=base_tight_mib,
        )
        for i, r in enumerate(stream_rows)
    ]
    summary_pairs = [
        _validate_live_row(
            r,
            expected_repeats,
            f"{ctx}:LIVE_SUMMARY.rows[{i}]",
            schema=schema,
            delta_tight_mib=delta_tight_mib,
            base_tight_mib=base_tight_mib,
        )
        for i, r in enumerate(summary_rows)
    ]
    _check_exact_keys(stream_pairs, expected_pairs, f"{ctx}.LIVE_ROW")
    _check_exact_keys(summary_pairs, expected_pairs, f"{ctx}.LIVE_SUMMARY.rows")
    _check_stream_equals_summary(stream_rows, summary_rows, "LIVE_ROW", "LIVE_SUMMARY.rows", ctx)

    # Cross-row consistency: every repeat of a variant has the same budget & companion_count,
    # and paired control/update variants share identical companion_count & budget.
    by_variant = {}
    for r in summary_rows:
        by_variant.setdefault(r["variant"], []).append(r)
    for variant, rows in by_variant.items():
        budgets = {r["bundle_budget_mib"] for r in rows}
        comps = {r["companion_count"] for r in rows}
        if len(budgets) != 1 or len(comps) != 1:
            raise ValidationError(
                f"{ctx}: variant {variant!r} has inconsistent budget/companion_count across repeats "
                f"(budgets={sorted(budgets)}, companions={sorted(comps)})"
            )
    for ctrl_v, upd_v in LIVE_COMPANION_PAIRS:
        ctrl_r = by_variant[ctrl_v][0]
        upd_r = by_variant[upd_v][0]
        if (
            ctrl_r["bundle_budget_mib"] != upd_r["bundle_budget_mib"]
            or ctrl_r["companion_count"] != upd_r["companion_count"]
        ):
            raise ValidationError(
                f"{ctx}: paired variants {ctrl_v!r} and {upd_v!r} disagree on budget/companions: "
                f"({ctrl_r['bundle_budget_mib']} MiB, {ctrl_r['companion_count']}) vs "
                f"({upd_r['bundle_budget_mib']} MiB, {upd_r['companion_count']})"
            )


def _validate_overrides_revert_case(c, expected_repeats, cctx, *, schema):
    cname = c["case"]
    if cname in REVERT_CASE_SPECS:
        exp_bundle, exp_mode, exp_budget = REVERT_CASE_SPECS[cname]
        _require_str(c, "bundle", cctx, exact=exp_bundle)
        _require_str(c, "mode", cctx, exact=exp_mode)
        budget_mib = _require_int(c, "budget_mib", cctx, min_val=24)
        if exp_budget is not None and budget_mib != exp_budget:
            raise ValidationError(f"{cctx}: expected budget_mib={exp_budget}, got {budget_mib}")
    else:
        budget_mib = _require_int(c, "budget_mib", cctx, min_val=24)

    batches = _require_int(c, "batches_count", cctx, min_val=2)
    plan_start = _require_int(c, "plan_start_bytes", cctx, min_val=1)
    _require_int(c, "plan_reserve_bytes", cctx, exact=_expected_reserve_bytes(budget_mib))
    _require_int(c, "max_planned_batch_peak_bytes", cctx, min_val=plan_start)
    _require_int(c, "max_planned_revert_peak_bytes", cctx, min_val=1)
    _require_int(c, "layer_ram_bytes", cctx, min_val=0)
    _require_num_samples(c, "status_reverting_ms", expected_repeats, cctx)
    _require_num_samples(c, "attempt_plus_revert_wall_ms", expected_repeats, cctx, gt_zero=True)
    _require_str(c, "store_cache_state", cctx)

    if schema == "current":
        _require_int(c, "old_companion_heads_checked", cctx, min_val=1)
        _require_int(c, "unconditional_old_object_fetches_during_revert", cctx, exact=0)
        _require_int_samples(c, "failed_blob_404_gets", expected_repeats, cctx, min_val=1)
        _require_int_samples(c, "target_new_blobs_200_distinct", expected_repeats, cctx, min_val=1)
        _require_int_samples(c, "target_new_blobs_200_total_gets", expected_repeats, cctx, min_val=1)
        exp_prior = _require_int(c, "prior_batch_new_blobs_expected", cctx, min_val=1)
        _require_int_samples(
            c,
            "prior_batch_new_blobs_200_fetched",
            expected_repeats,
            cctx,
            min_val=exp_prior,
            exact=exp_prior,
        )
        _require_int_samples(c, "batch_step_counts", batches, cctx, min_val=1)
        pb = _require_list(c, "planned_batches", cctx)
        if len(pb) != batches:
            raise ValidationError(
                f"{cctx}: planned_batches len ({len(pb)}) != batches_count ({batches})"
            )
        fbi = _require_int(c, "fail_batch_index", cctx, min_val=0)
        if fbi >= batches:
            raise ValidationError(
                f"{cctx}: fail_batch_index ({fbi}) out of range for {batches} batches"
            )
    else:
        if "unconditional_old_object_fetches_during_revert" in c:
            old_f = c["unconditional_old_object_fetches_during_revert"]
            if isinstance(old_f, list):
                if len(old_f) != expected_repeats or any(x != 0 for x in old_f):
                    raise ValidationError(
                        f"{cctx}: expected {expected_repeats} zero old-object fetch counts, got {old_f!r}"
                    )
            elif not _is_int(old_f) or old_f != 0:
                raise ValidationError(f"{cctx}: expected 0 old-object fetches, got {old_f!r}")


def validate_overrides_revert(path, expected_repeats=5, *, schema="current", expected_arch=None):
    _check_schema(schema)
    _check_arch_arg(expected_arch)
    ctx = str(path)
    text = Path(path).read_text()
    _validate_libtest_header(text, "overrides_batches_and_revert", ctx)
    stream_cases = _extract_tagged_objects(
        text, "overrides_batches_and_revert", "OVERRIDES_REVERT_CASE", ctx
    )
    obj = _extract_single_summary(
        text,
        "overrides_batches_and_revert",
        "OVERRIDES_REVERT_SUMMARY",
        "overrides_batches_and_revert",
        ctx,
    )
    _check_machine_arch(obj, expected_arch, ctx)
    reps = _require_int(obj, "repeats", ctx, min_val=1)
    if reps != expected_repeats:
        raise ValidationError(f"{ctx}: expected repeats={expected_repeats}, got {reps}")
    cases = _require_list(obj, "cases", ctx)
    names = []
    for idx, c in enumerate(cases):
        if not isinstance(c, dict) or not isinstance(c.get("case"), str):
            raise ValidationError(f"{ctx}: cases[{idx}] missing string 'case'")
        cname = c["case"]
        names.append(cname)
        _validate_overrides_revert_case(c, expected_repeats, f"{ctx}:case[{cname}]", schema=schema)
    _check_exact_keys(names, REVERT_CASES, f"{ctx}.cases")
    if schema == "current" or stream_cases:
        _check_stream_equals_summary(
            stream_cases, cases, "OVERRIDES_REVERT_CASE", "OVERRIDES_REVERT_SUMMARY.cases", ctx
        )


def validate_activations_counts(path, *, schema="current", expected_arch=None):
    _check_schema(schema)
    _check_arch_arg(expected_arch)
    ctx = str(path)
    text = Path(path).read_text()
    _validate_libtest_header(text, "activations_counts_campaign", ctx)
    obj = _extract_single_summary(
        text,
        "activations_counts_campaign",
        "ACTIVATIONS_COUNTS_SUMMARY",
        "status_activations_counts",
        ctx,
    )
    _check_machine_arch(obj, expected_arch, ctx)
    for boot in ("routine_boot", "injected_fault_boot"):
        b = _require_dict(obj, boot, ctx)
        acts = _require_dict(b, "activations", f"{ctx}.{boot}")
        for key in ACTIVATION_COUNTER_KEYS:
            if key not in acts:
                raise ValidationError(f"{ctx}.{boot}.activations: missing key {key!r}")
    if schema == "current":
        r_mode = _require_dict(obj["routine_boot"]["activations"], "by_mode", f"{ctx}.routine_boot")
        _require_int(r_mode, "several", f"{ctx}.routine_boot.by_mode", min_val=1)
        f_acts = obj["injected_fault_boot"]["activations"]
        f_mode = _require_dict(f_acts, "by_mode", f"{ctx}.injected_fault_boot")
        _require_int(f_mode, "refused", f"{ctx}.injected_fault_boot.by_mode", min_val=1)
        _require_int(f_mode, "degraded", f"{ctx}.injected_fault_boot.by_mode", min_val=1)
        f_rev = _require_dict(f_acts, "reverts", f"{ctx}.injected_fault_boot")
        _require_int(f_rev, "completed", f"{ctx}.injected_fault_boot.reverts", min_val=1)


def validate_machine_txt(path, runner, *, schema="current", expected_block_dev=None):
    _check_schema(schema)
    if runner not in RUNNER_EXPECTED_ARCH:
        raise ValidationError(f"unknown runner kind: {runner!r}")
    ctx = str(path)
    text = Path(path).read_text()
    if not text.strip():
        raise ValidationError(f"{ctx}: empty machine.txt")
    expected_arch = RUNNER_EXPECTED_ARCH[runner]

    kv = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            kv.setdefault(k, []).append(v)

    required_keys = ["date_utc", "product_sha", "uname", "edge_prod_sha256", "edge_prod_features"]
    if runner == "unifi-arm64":
        required_keys.append("storage_block_dev")
        if schema == "current":
            required_keys.extend(["storage_mount_source", "storage_mount_fstype"])
    for key in required_keys:
        vals = [v for v in kv.get(key, []) if v.strip()]
        if not vals:
            raise ValidationError(f"{ctx}: missing non-empty '{key}=' line")

    _check_uname_arch(kv["uname"][0], expected_arch, f"{ctx}:uname")

    if schema == "current":
        sha = kv["edge_prod_sha256"][0].strip()
        if not HEX64_RE.match(sha):
            raise ValidationError(
                f"{ctx}: edge_prod_sha256 must be a 64-character lowercase hex digest, got {sha!r}"
            )

    parsed_block_dev = None
    if runner == "unifi-arm64":
        raw_dev = kv["storage_block_dev"][0].strip()
        if not raw_dev.startswith("/dev/"):
            raise ValidationError(
                f"{ctx}: storage_block_dev must start with '/dev/', got {raw_dev!r}"
            )
        parsed_block_dev = _check_block_dev_name(raw_dev[len("/dev/"):], f"{ctx}:storage_block_dev")
        if expected_block_dev is not None and parsed_block_dev != expected_block_dev:
            raise ValidationError(
                f"{ctx}: storage_block_dev={raw_dev!r} does not match expected '/dev/{expected_block_dev}'"
            )
    return parsed_block_dev


def validate_stage(
    stage_dir,
    runner,
    expected_repeats=5,
    expected_rounds=15,
    expected_inpage_rounds=15,
    expected_cold_rounds=8,
    *,
    schema="current",
    expected_block_dev=None,
):
    _check_schema(schema)
    stage = Path(stage_dir)
    if not stage.is_dir():
        raise ValidationError(f"stage directory does not exist: {stage}")
    if runner not in RUNNER_EXPECTED_ARCH:
        raise ValidationError(f"unknown runner kind: {runner!r}")
    if expected_block_dev is not None:
        _check_block_dev_name(expected_block_dev, str(stage))

    expected_arch = RUNNER_EXPECTED_ARCH[runner]
    required = list(BASE_STAGE_FILES)
    need_cold_probe = runner in ("hosted-arm64", "unifi-arm64")
    if need_cold_probe:
        required.append("arm_cold_probe.json")

    missing = [name for name in required if not (stage / name).is_file()]
    if missing:
        raise ValidationError(f"{stage}: missing required staged artifacts: {missing!r}")

    if not need_cold_probe and (stage / "arm_cold_probe.json").exists():
        raise ValidationError(
            f"{stage}: runner {runner!r} must not include arm_cold_probe.json"
        )

    parsed_block_dev = validate_machine_txt(
        stage / "machine.txt",
        runner,
        schema=schema,
        expected_block_dev=expected_block_dev,
    )
    effective_block_dev = (
        expected_block_dev or parsed_block_dev if runner == "unifi-arm64" else None
    )

    validate_ip_deltas(
        stage / "ip_deltas.json",
        expected_rounds=expected_rounds,
        schema=schema,
        expected_arch=expected_arch,
    )
    validate_rich_and_overrides(
        stage / "rich_and_overrides.json",
        expected_rounds=expected_rounds,
        schema=schema,
        expected_arch=expected_arch,
    )
    validate_compaction_ssd(
        stage / "compaction_ssd_x86.json",
        schema=schema,
        expected_arch=expected_arch,
        expected_block_dev=effective_block_dev if schema == "current" else expected_block_dev,
    )
    if need_cold_probe:
        validate_arm_cold_probe(
            stage / "arm_cold_probe.json",
            expected_inpage_rounds=expected_inpage_rounds,
            expected_cold_rounds=expected_cold_rounds,
            schema=schema,
            expected_arch=expected_arch,
        )
    validate_rich_activation_cpu(
        stage / "rich_activation_cpu.log",
        expected_repeats=expected_repeats,
        schema=schema,
        expected_arch=expected_arch,
    )
    validate_heap_verify(
        stage / "heap_verify.log",
        schema=schema,
        expected_arch=expected_arch,
    )
    validate_revert_verify(
        stage / "revert_verify.log",
        schema=schema,
        expected_arch=expected_arch,
    )
    validate_live_window(
        stage / "live_window.log",
        expected_repeats=expected_repeats,
        schema=schema,
        expected_arch=expected_arch,
    )
    validate_overrides_revert(
        stage / "overrides_revert.log",
        expected_repeats=expected_repeats,
        schema=schema,
        expected_arch=expected_arch,
    )
    validate_activations_counts(
        stage / "activations_counts.log",
        schema=schema,
        expected_arch=expected_arch,
    )


def validate_artifact(
    kind,
    path,
    expected_repeats=5,
    expected_rounds=15,
    expected_inpage_rounds=15,
    expected_cold_rounds=8,
    *,
    schema="current",
    expected_arch=None,
    expected_block_dev=None,
):
    _check_schema(schema)
    _check_arch_arg(expected_arch)
    if kind == "ip_deltas":
        validate_ip_deltas(
            path,
            expected_rounds=expected_rounds,
            schema=schema,
            expected_arch=expected_arch,
        )
    elif kind == "rich_and_overrides":
        validate_rich_and_overrides(
            path,
            expected_rounds=expected_rounds,
            schema=schema,
            expected_arch=expected_arch,
        )
    elif kind == "compaction_ssd":
        validate_compaction_ssd(
            path,
            schema=schema,
            expected_arch=expected_arch,
            expected_block_dev=expected_block_dev,
        )
    elif kind == "arm_cold_probe":
        validate_arm_cold_probe(
            path,
            expected_inpage_rounds=expected_inpage_rounds,
            expected_cold_rounds=expected_cold_rounds,
            schema=schema,
            expected_arch=expected_arch or "aarch64",
        )
    elif kind == "rich_activation_cpu":
        validate_rich_activation_cpu(
            path,
            expected_repeats=expected_repeats,
            schema=schema,
            expected_arch=expected_arch,
        )
    elif kind == "heap_verify":
        validate_heap_verify(
            path,
            schema=schema,
            expected_arch=expected_arch,
        )
    elif kind == "revert_verify":
        validate_revert_verify(
            path,
            schema=schema,
            expected_arch=expected_arch,
        )
    elif kind == "live_window":
        validate_live_window(
            path,
            expected_repeats=expected_repeats,
            schema=schema,
            expected_arch=expected_arch,
        )
    elif kind == "overrides_revert":
        validate_overrides_revert(
            path,
            expected_repeats=expected_repeats,
            schema=schema,
            expected_arch=expected_arch,
        )
    elif kind == "activations_counts":
        validate_activations_counts(
            path,
            schema=schema,
            expected_arch=expected_arch,
        )
    else:
        raise ValidationError(f"unknown artifact kind: {kind!r}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Validate Plan 153 campaign outputs.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_art = sub.add_parser("artifact", help="Validate a single artifact file.")
    p_art.add_argument("kind")
    p_art.add_argument("path")
    p_art.add_argument("--schema", choices=SCHEMAS, default="current")
    p_art.add_argument("--arch", choices=VALID_ARCHS, default=None)
    p_art.add_argument("--block-dev", default=None)
    p_art.add_argument("--repeats", type=int, default=5)
    p_art.add_argument("--rounds", type=int, default=15)
    p_art.add_argument("--inpage-rounds", type=int, default=15)
    p_art.add_argument("--cold-rounds", type=int, default=8)

    p_stage = sub.add_parser("stage", help="Validate a complete staged campaign directory.")
    p_stage.add_argument("stage_dir")
    p_stage.add_argument("--runner", choices=tuple(RUNNER_EXPECTED_ARCH.keys()), required=True)
    p_stage.add_argument("--schema", choices=SCHEMAS, default="current")
    p_stage.add_argument("--block-dev", default=None)
    p_stage.add_argument("--repeats", type=int, default=5)
    p_stage.add_argument("--rounds", type=int, default=15)
    p_stage.add_argument("--inpage-rounds", type=int, default=15)
    p_stage.add_argument("--cold-rounds", type=int, default=8)

    args = parser.parse_args(argv)
    try:
        if args.cmd == "artifact":
            validate_artifact(
                args.kind,
                args.path,
                expected_repeats=args.repeats,
                expected_rounds=args.rounds,
                expected_inpage_rounds=args.inpage_rounds,
                expected_cold_rounds=args.cold_rounds,
                schema=args.schema,
                expected_arch=args.arch,
                expected_block_dev=args.block_dev,
            )
        else:
            validate_stage(
                args.stage_dir,
                args.runner,
                expected_repeats=args.repeats,
                expected_rounds=args.rounds,
                expected_inpage_rounds=args.inpage_rounds,
                expected_cold_rounds=args.cold_rounds,
                schema=args.schema,
                expected_block_dev=args.block_dev,
            )
    except ValidationError as exc:
        print(f"ERROR: campaign validation failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
