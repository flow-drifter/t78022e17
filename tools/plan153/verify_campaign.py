#!/usr/bin/env python3
"""Semantic validator for Plan 153 §7 campaign outputs.

Invoked by both `run_campaign.sh` and `run_unifi_arm.sh` after each step and across the whole
staging directory before `machine.txt` is published. Standard library only.

Rejects:
- Empty, malformed, truncated, or duplicate-key JSON documents and tagged log payloads.
- Zero-match, wrong-test, ignored, failed, or duplicated `libtest` executions.
- Missing, extra, or duplicated variants, fixtures, layouts, simulation tuples, cases, or repeats
  (including companion variants dropped by an inherited `PLAN153_SKIP_COMPANIONS=1`).
- Inconsistent `LIVE_ROW` vs `LIVE_SUMMARY` streams or missing runner-specific artifacts
  (such as `arm_cold_probe.json` on aarch64 / UniFi runners).
"""

import argparse
import json
import math
import re
import sys
from pathlib import Path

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

REVERT_CASES = tuple(
    f"{bundle}_{mode}_{budget}"
    for bundle in ("adguard_dns_filter", "hagezi_plus_adguard_exc")
    for mode in ("delta_update", "base_replacement")
    for budget in ("tight", "384mib")
)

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


class ValidationError(ValueError):
    """Raised when a Plan 153 campaign artifact fails syntactic or semantic validation."""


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


def _require_int(obj, key, context, *, min_val=None):
    if key not in obj or not _is_int(obj[key]):
        raise ValidationError(f"{context}: missing or non-integer field {key!r}")
    v = obj[key]
    if min_val is not None and v < min_val:
        raise ValidationError(f"{context}: field {key!r} must be >= {min_val}, got {v}")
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


def _require_bool(obj, key, context):
    if key not in obj or not isinstance(obj[key], bool):
        raise ValidationError(f"{context}: missing or non-boolean field {key!r}")
    return obj[key]


def _require_dict(obj, key, context):
    if key not in obj or not isinstance(obj[key], dict):
        raise ValidationError(f"{context}: missing or non-object field {key!r}")
    return obj[key]


def _require_list(obj, key, context):
    if key not in obj or not isinstance(obj[key], list):
        raise ValidationError(f"{context}: missing or non-list field {key!r}")
    return obj[key]


def _require_num_samples(obj, key, expected_len, context):
    arr = _require_list(obj, key, context)
    if len(arr) != expected_len:
        raise ValidationError(
            f"{context}: {key!r} expected {expected_len} samples, got {len(arr)}"
        )
    for idx, x in enumerate(arr):
        if not _is_num(x) or x < 0:
            raise ValidationError(f"{context}: {key!r}[{idx}] must be finite >= 0, got {x!r}")
    return arr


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


def validate_ip_deltas(path, expected_rounds=15):
    ctx = str(path)
    data = _loads_strict(Path(path).read_text(), ctx)
    if data.get("measurement") != "ip_range_deltas":
        raise ValidationError(f"{ctx}: unexpected measurement {data.get('measurement')!r}")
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
            dm = _require_dict(dec, "decode_ms", dctx)
            _require_num_samples(dm, "samples", expected_rounds, f"{dctx}.decode_ms")
            _require_num(dm, "median", f"{dctx}.decode_ms", gt_zero=True)
        _check_exact_keys(enc_names, IP_DELTA_DECODERS, f"{cctx}.decoders")
    _check_exact_keys(names, IP_DELTA_CASES, f"{ctx}.cases")


def validate_rich_and_overrides(path, expected_rounds=15):
    ctx = str(path)
    data = _loads_strict(Path(path).read_text(), ctx)
    if data.get("measurement") != "rich_rules_and_overrides":
        raise ValidationError(f"{ctx}: unexpected measurement {data.get('measurement')!r}")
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
    _check_exact_keys(bundles, OVERRIDE_BUNDLES, f"{ctx}.overrides")


def validate_compaction_ssd(path):
    ctx = str(path)
    data = _loads_strict(Path(path).read_text(), ctx)
    if data.get("measurement") != "compaction_and_ssd_writes":
        raise ValidationError(f"{ctx}: unexpected measurement {data.get('measurement')!r}")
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
        _require_int(ww, "logical_bytes", f"{rctx}.write_window", min_val=1)
        _require_int(ww, "proc_io_raw_write_bytes", f"{rctx}.write_window", min_val=0)
        _require_int(ww, "files_written", f"{rctx}.write_window", min_val=1)
        _require_num(ww, "elapsed_ms", f"{rctx}.write_window", min_val=0)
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
        _require_int(r, "logical_bytes", rctx, min_val=1)
        _require_int(r, "proc_io_raw_write_bytes", rctx, min_val=0)
        _require_int(r, "files_written", rctx, min_val=1)
        _require_num(r, "elapsed_ms", rctx, min_val=0)
    _check_exact_keys(ir_labels, COMPACTION_IDENTICAL_LABELS, f"{ctx}.identical_replacement_scale1.runs")


def validate_arm_cold_probe(path, expected_inpage_rounds=15, expected_cold_rounds=8):
    ctx = str(path)
    data = _loads_strict(Path(path).read_text(), ctx)
    if data.get("measurement") != "arm_cold_probe":
        raise ValidationError(f"{ctx}: unexpected measurement {data.get('measurement')!r}")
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
        for metric in (
            "codec1_hit_ns_per_probe",
            "codec2_hit_ns_per_probe",
            "codec1_miss_ns_per_probe",
            "codec2_miss_ns_per_probe",
        ):
            m = _require_dict(w, metric, f"{lctx}.inpage_decode")
            _require_num_samples(m, "samples", expected_inpage_rounds, f"{lctx}.inpage_decode.{metric}")

        o = _require_dict(lay, "os_cold_probe", lctx)
        o_rounds = _require_int(o, "rounds", f"{lctx}.os_cold_probe", min_val=1)
        if o_rounds != expected_cold_rounds:
            raise ValidationError(
                f"{lctx}.os_cold_probe: expected rounds={expected_cold_rounds}, got {o_rounds}"
            )
        _require_int(o, "hits_per_round", f"{lctx}.os_cold_probe", min_val=1)
        _require_int(o, "misses_per_round", f"{lctx}.os_cold_probe", min_val=1)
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
            m = _require_dict(o, metric, f"{lctx}.os_cold_probe")
            _require_num_samples(m, "samples", expected_cold_rounds, f"{lctx}.os_cold_probe.{metric}")
    _check_exact_keys(names, COLD_PROBE_LAYOUTS, f"{ctx}.layouts")


def validate_rich_activation_cpu(path, expected_repeats=5):
    ctx = str(path)
    text = Path(path).read_text()
    _validate_libtest_header(text, "rich_activation_cpu", ctx)
    obj = _extract_single_summary(
        text, "rich_activation_cpu", "RICH_ACTIVATION_SUMMARY", "rich_activation_cpu", ctx
    )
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
        _require_num(r, "standalone_parse_wall_ms_median", rctx, gt_zero=True)
        _require_num_samples(r, "activation_wall_ms_samples", expected_repeats, rctx)
        _require_num_samples(r, "activation_cpu_ms_samples", expected_repeats, rctx)
        sched_samples = _require_list(r, "activation_sched_cpu_ms_samples", rctx)
        strict_clock = r.get("cpu_clock") == "clock_getcpuclockid"
        if strict_clock or sched_samples:
            _require_num_samples(r, "activation_sched_cpu_ms_samples", expected_repeats, rctx)
            _require_num(r, "standalone_parse_sched_cpu_ms_median", rctx, gt_zero=True)
            _require_num(r, "activation_sched_cpu_ms_median", rctx, gt_zero=True)
            _require_num(r, "parse_pct_of_activation_sched_cpu", rctx, min_val=0)
    _check_exact_keys(pairs, RICH_ACTIVATION_PAIRS, f"{ctx}.results")


def validate_heap_verify(path):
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
    cases = _require_list(obj, "cases", ctx)
    names = []
    for idx, c in enumerate(cases):
        if not isinstance(c, dict) or not isinstance(c.get("case"), str):
            raise ValidationError(f"{ctx}: cases[{idx}] missing string 'case'")
        cname = c["case"]
        names.append(cname)
        cctx = f"{ctx}:case[{cname}]"
        batches = _require_int(c, "batches_count", cctx, min_val=1)
        pubs = _require_int(c, "publications_observed", cctx, min_val=1)
        if pubs != batches:
            raise ValidationError(
                f"{cctx}: publications_observed ({pubs}) != batches_count ({batches})"
            )
        divs = _require_list(c, "divergences", cctx)
        if divs:
            raise ValidationError(f"{cctx}: unexpected divergences: {divs!r}")
        if _require_bool(c, "witness_false_blocked_any_pub", cctx):
            raise ValidationError(f"{cctx}: witness_false_blocked_any_pub is True")
        _require_int(c, "batch_reserve_bytes", cctx, min_val=1)
        _require_int(c, "excess_rss_vs_activation_plan_peak_bytes", cctx)
        _require_int(c, "excess_live_heap_vs_activation_plan_peak_bytes", cctx)
        _require_bool(c, "reserve_covers_activation_live_heap_excess", cctx)
        rss_cov = c.get("reserve_covers_activation_rss_excess")
        if rss_cov is not None and not isinstance(rss_cov, bool):
            raise ValidationError(
                f"{cctx}: reserve_covers_activation_rss_excess must be bool or null, got {rss_cov!r}"
            )
        if str(c.get("activation_rss_bound_kind", "")).endswith("_lower_bound") and rss_cov is True:
            raise ValidationError(
                f"{cctx}: lower-bound RSS observation must not report reserve_covers_activation_rss_excess=true"
            )
        per_batch = _require_list(c, "per_batch_observations", cctx)
        if len(per_batch) != batches:
            raise ValidationError(
                f"{cctx}: per_batch_observations len ({len(per_batch)}) != batches_count ({batches})"
            )
        for bi, b in enumerate(per_batch):
            if not isinstance(b, dict) or b.get("batch_index") != bi:
                raise ValidationError(f"{cctx}: per_batch_observations[{bi}] has wrong batch_index")
    _check_exact_keys(names, HEAP_VERIFY_CASES, f"{ctx}.cases")


def validate_revert_verify(path):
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
    cases = _require_list(obj, "cases", ctx)
    names = []
    for idx, c in enumerate(cases):
        if not isinstance(c, dict) or not isinstance(c.get("case"), str):
            raise ValidationError(f"{ctx}: cases[{idx}] missing string 'case'")
        cname = c["case"]
        names.append(cname)
        cctx = f"{ctx}:case[{cname}]"
        _require_int(c, "plan_start_bytes", cctx, min_val=1)
        _require_int(c, "forward_batches_published", cctx, min_val=2)
        _require_int(c, "revert_batches_published", cctx, min_val=1)
        old_fetches = _require_int(c, "unconditional_old_object_fetches", cctx, min_val=0)
        if old_fetches != 0:
            raise ValidationError(
                f"{cctx}: expected unconditional_old_object_fetches == 0, got {old_fetches}"
            )
        _require_int(c, "reverts_completed", cctx, min_val=1)
        _require_num(c, "reverting_ms", cctx, min_val=0)
        pb = c.get("planned_batches")
        if isinstance(pb, list):
            if len(pb) < 2:
                raise ValidationError(f"{cctx}: planned_batches has fewer than 2 batches")
            if "fail_batch_index" in c:
                fbi = _require_int(c, "fail_batch_index", cctx, min_val=0)
                if fbi >= len(pb):
                    raise ValidationError(
                        f"{cctx}: fail_batch_index ({fbi}) out of range for {len(pb)} batches"
                    )
        elif _is_int(pb):
            if pb < 2:
                raise ValidationError(f"{cctx}: planned_batches must be >= 2, got {pb}")
        else:
            raise ValidationError(f"{cctx}: missing or invalid 'planned_batches'")
    _check_exact_keys(names, REVERT_CASES, f"{ctx}.cases")


def _validate_live_row(row, expected_repeats, context):
    if not isinstance(row, dict) or not isinstance(row.get("variant"), str):
        raise ValidationError(f"{context}: row missing string 'variant'")
    variant = row["variant"]
    rep = _require_int(row, "rep", context, min_val=0)
    if rep >= expected_repeats:
        raise ValidationError(
            f"{context}: rep={rep} out of expected range 0..{expected_repeats - 1}"
        )
    rctx = f"{context}[{variant} rep={rep}]"
    start_rss = _require_int(row, "activation_start_rss_kib", rctx, min_val=1)
    peak_rss = _require_int(row, "peak_rss_kib", rctx, min_val=start_rss)
    if peak_rss < start_rss:
        raise ValidationError(f"{rctx}: peak_rss_kib < activation_start_rss_kib")
    _require_int(row, "delta_rss_kib", rctx, min_val=0)
    _require_num(row, "update_ms", rctx, gt_zero=True)
    _require_int(row, "window_samples", rctx, min_val=1)
    _require_num(row, "all_dns_p99_us", rctx, min_val=0)
    _require_num(row, "sender_lag_p99_us", rctx, min_val=0)
    _require_int(row, "edge_write_bytes", rctx, min_val=0)
    _require_bool(row, "contended_gt_025_cores", rctx)
    sched = row.get("window_sched_cpu_ms")
    if row.get("window_cpu_clock") == "clock_getcpuclockid":
        _require_num(row, "window_sched_cpu_ms", rctx, min_val=0)
    elif sched is not None and (not _is_num(sched) or sched < 0):
        raise ValidationError(f"{rctx}: invalid window_sched_cpu_ms={sched!r}")

    cov = row.get("reserve_covers_activation_rss_excess")
    if variant in LIVE_UPDATE_VARIANTS:
        if not isinstance(cov, bool):
            raise ValidationError(
                f"{rctx}: update variant must have boolean reserve_covers_activation_rss_excess"
            )
        _require_int(row, "batch_reserve_bytes", rctx, min_val=1)
        _require_int(row, "excess_rss_vs_activation_plan_peak_bytes", rctx)
    elif variant in LIVE_CONTROL_VARIANTS:
        if cov is not None:
            raise ValidationError(
                f"{rctx}: control variant must have null reserve_covers_activation_rss_excess"
            )
    return (variant, rep)


def validate_live_window(path, expected_repeats=5):
    ctx = str(path)
    text = Path(path).read_text()
    _validate_libtest_header(text, "live_window", ctx)
    stream_rows = _extract_tagged_objects(text, "live_window", "LIVE_ROW", ctx)
    summary = _extract_single_summary(
        text, "live_window", "LIVE_SUMMARY", "live_update_window", ctx
    )
    reps = _require_int(summary, "repeats", ctx, min_val=1)
    if reps != expected_repeats:
        raise ValidationError(f"{ctx}: expected repeats={expected_repeats}, got {reps}")
    summary_rows = _require_list(summary, "rows", ctx)

    expected_pairs = tuple(
        (variant, rep) for variant in LIVE_VARIANTS for rep in range(expected_repeats)
    )
    stream_pairs = [
        _validate_live_row(r, expected_repeats, f"{ctx}:LIVE_ROW[{i}]")
        for i, r in enumerate(stream_rows)
    ]
    summary_pairs = [
        _validate_live_row(r, expected_repeats, f"{ctx}:LIVE_SUMMARY.rows[{i}]")
        for i, r in enumerate(summary_rows)
    ]
    _check_exact_keys(stream_pairs, expected_pairs, f"{ctx}.LIVE_ROW")
    _check_exact_keys(summary_pairs, expected_pairs, f"{ctx}.LIVE_SUMMARY.rows")
    if stream_pairs != summary_pairs:
        raise ValidationError(f"{ctx}: LIVE_ROW sequence disagrees with LIVE_SUMMARY.rows")


def validate_overrides_revert(path, expected_repeats=5):
    ctx = str(path)
    text = Path(path).read_text()
    _validate_libtest_header(text, "overrides_batches_and_revert", ctx)
    obj = _extract_single_summary(
        text,
        "overrides_batches_and_revert",
        "OVERRIDES_REVERT_SUMMARY",
        "overrides_batches_and_revert",
        ctx,
    )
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
        cctx = f"{ctx}:case[{cname}]"
        _require_int(c, "batches_count", cctx, min_val=2)
        _require_int(c, "plan_start_bytes", cctx, min_val=1)
        _require_int(c, "plan_reserve_bytes", cctx, min_val=1)
        _require_int(c, "max_planned_batch_peak_bytes", cctx, min_val=1)
        _require_int(c, "layer_ram_bytes", cctx, min_val=0)
        _require_num_samples(c, "status_reverting_ms", expected_repeats, cctx)
        _require_num_samples(c, "attempt_plus_revert_wall_ms", expected_repeats, cctx)
        if not isinstance(c.get("store_cache_state"), str) or not c["store_cache_state"]:
            raise ValidationError(f"{cctx}: missing or empty 'store_cache_state'")
        if "unconditional_old_object_fetches_during_revert" in c:
            old_f = c["unconditional_old_object_fetches_during_revert"]
            if isinstance(old_f, list):
                if len(old_f) != expected_repeats or any(x != 0 for x in old_f):
                    raise ValidationError(
                        f"{cctx}: expected {expected_repeats} zero old-object fetch counts, got {old_f!r}"
                    )
            elif not _is_int(old_f) or old_f != 0:
                raise ValidationError(f"{cctx}: expected 0 old-object fetches, got {old_f!r}")
    _check_exact_keys(names, REVERT_CASES, f"{ctx}.cases")


def validate_activations_counts(path):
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
    for boot in ("routine_boot", "injected_fault_boot"):
        b = _require_dict(obj, boot, ctx)
        acts = _require_dict(b, "activations", f"{ctx}.{boot}")
        for key in ACTIVATION_COUNTER_KEYS:
            if key not in acts:
                raise ValidationError(f"{ctx}.{boot}.activations: missing key {key!r}")


def validate_machine_txt(path, runner):
    ctx = str(path)
    text = Path(path).read_text()
    if not text.strip():
        raise ValidationError(f"{ctx}: empty machine.txt")
    required_prefixes = ["date_utc=", "uname=", "edge_prod_sha256=", "edge_prod_features="]
    if runner == "unifi-arm64":
        required_prefixes.append("storage_block_dev=")
    lines = text.splitlines()
    for prefix in required_prefixes:
        if not any(l.startswith(prefix) and len(l) > len(prefix) for l in lines):
            raise ValidationError(f"{ctx}: missing non-empty {prefix!r} line")
    if runner in ("hosted-arm64", "unifi-arm64"):
        uname_lines = [l for l in lines if l.startswith("uname=")]
        if not any("aarch64" in l for l in uname_lines):
            raise ValidationError(f"{ctx}: {runner} machine.txt uname= does not contain 'aarch64'")


def validate_stage(
    stage_dir,
    runner,
    expected_repeats=5,
    expected_rounds=15,
    expected_inpage_rounds=15,
    expected_cold_rounds=8,
):
    stage = Path(stage_dir)
    if not stage.is_dir():
        raise ValidationError(f"stage directory does not exist: {stage}")
    if runner not in ("hosted-x86", "hosted-arm64", "unifi-arm64"):
        raise ValidationError(f"unknown runner kind: {runner!r}")

    required = list(BASE_STAGE_FILES)
    need_cold_probe = runner in ("hosted-arm64", "unifi-arm64")
    if need_cold_probe:
        required.append("arm_cold_probe.json")

    missing = [name for name in required if not (stage / name).is_file()]
    if missing:
        raise ValidationError(f"{stage}: missing required staged artifacts: {missing!r}")

    validate_machine_txt(stage / "machine.txt", runner)
    validate_ip_deltas(stage / "ip_deltas.json", expected_rounds=expected_rounds)
    validate_rich_and_overrides(stage / "rich_and_overrides.json", expected_rounds=expected_rounds)
    validate_compaction_ssd(stage / "compaction_ssd_x86.json")
    if need_cold_probe or (stage / "arm_cold_probe.json").is_file():
        validate_arm_cold_probe(
            stage / "arm_cold_probe.json",
            expected_inpage_rounds=expected_inpage_rounds,
            expected_cold_rounds=expected_cold_rounds,
        )
    validate_rich_activation_cpu(
        stage / "rich_activation_cpu.log", expected_repeats=expected_repeats
    )
    validate_heap_verify(stage / "heap_verify.log")
    validate_revert_verify(stage / "revert_verify.log")
    validate_live_window(stage / "live_window.log", expected_repeats=expected_repeats)
    validate_overrides_revert(stage / "overrides_revert.log", expected_repeats=expected_repeats)
    validate_activations_counts(stage / "activations_counts.log")


def validate_artifact(
    kind,
    path,
    expected_repeats=5,
    expected_rounds=15,
    expected_inpage_rounds=15,
    expected_cold_rounds=8,
):
    if kind == "ip_deltas":
        validate_ip_deltas(path, expected_rounds=expected_rounds)
    elif kind == "rich_and_overrides":
        validate_rich_and_overrides(path, expected_rounds=expected_rounds)
    elif kind == "compaction_ssd":
        validate_compaction_ssd(path)
    elif kind == "arm_cold_probe":
        validate_arm_cold_probe(
            path,
            expected_inpage_rounds=expected_inpage_rounds,
            expected_cold_rounds=expected_cold_rounds,
        )
    elif kind == "rich_activation_cpu":
        validate_rich_activation_cpu(path, expected_repeats=expected_repeats)
    elif kind == "heap_verify":
        validate_heap_verify(path)
    elif kind == "revert_verify":
        validate_revert_verify(path)
    elif kind == "live_window":
        validate_live_window(path, expected_repeats=expected_repeats)
    elif kind == "overrides_revert":
        validate_overrides_revert(path, expected_repeats=expected_repeats)
    elif kind == "activations_counts":
        validate_activations_counts(path)
    else:
        raise ValidationError(f"unknown artifact kind: {kind!r}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Validate Plan 153 campaign outputs.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_art = sub.add_parser("artifact", help="Validate a single artifact file.")
    p_art.add_argument("kind")
    p_art.add_argument("path")
    p_art.add_argument("--repeats", type=int, default=5)
    p_art.add_argument("--rounds", type=int, default=15)
    p_art.add_argument("--inpage-rounds", type=int, default=15)
    p_art.add_argument("--cold-rounds", type=int, default=8)

    p_stage = sub.add_parser("stage", help="Validate a complete staged campaign directory.")
    p_stage.add_argument("stage_dir")
    p_stage.add_argument("--runner", choices=("hosted-x86", "hosted-arm64", "unifi-arm64"), required=True)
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
            )
        else:
            validate_stage(
                args.stage_dir,
                args.runner,
                expected_repeats=args.repeats,
                expected_rounds=args.rounds,
                expected_inpage_rounds=args.inpage_rounds,
                expected_cold_rounds=args.cold_rounds,
            )
    except ValidationError as exc:
        print(f"ERROR: campaign validation failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
