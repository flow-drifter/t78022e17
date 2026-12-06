#!/usr/bin/env python3
"""Unit and runner-integration tests for Plan 153 semantic campaign validation.

Tests:
- Real valid archived runs (`2026-12-05-x86`, `2026-12-05-arm64`, and `2026-12-06-unifi`).
- Malformed, truncated, trailing-garbage, and duplicate-key JSON payloads.
- Missing, duplicate, extra, and mismatched cases/variants/repeats across bundle JSON and test logs.
- Zero-match, wrong-test, ignored-test, and duplicated `libtest` outputs.
- End-to-end `run_unifi_arm.sh` and `run_campaign.sh` helper/env tests, including inherited
  `PLAN153_SKIP_COMPANIONS=1`, truncated bundle JSON, missing companion variants, duplicate
  `(variant, rep)` rows, and non-publication of `machine.txt` on failure.
"""

import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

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


class VerifyCampaignArchivedTests(unittest.TestCase):
    def test_real_archived_x86_stage_passes(self):
        vc.validate_stage(ARCHIVED_X86, runner="hosted-x86", expected_repeats=5)

    def test_real_archived_arm64_stage_passes(self):
        vc.validate_stage(ARCHIVED_ARM64, runner="hosted-arm64", expected_repeats=5)

    def test_real_archived_unifi_cold_probe_passes(self):
        vc.validate_arm_cold_probe(
            ARCHIVED_UNIFI / "arm_cold_probe.json",
            expected_inpage_rounds=15,
            expected_cold_rounds=8,
        )

    def test_arm64_runner_requires_arm_cold_probe_json(self):
        with tempfile.TemporaryDirectory() as td:
            stage = _copy_run(ARCHIVED_X86, Path(td) / "stage")
            # Rewrite uname to aarch64, but leave arm_cold_probe.json missing.
            m = (stage / "machine.txt").read_text().replace("x86_64", "aarch64")
            (stage / "machine.txt").write_text(m)
            with self.assertRaisesRegex(vc.ValidationError, "arm_cold_probe.json"):
                vc.validate_stage(stage, runner="hosted-arm64", expected_repeats=5)
            with self.assertRaisesRegex(vc.ValidationError, "arm_cold_probe.json"):
                vc.validate_stage(stage, runner="unifi-arm64", expected_repeats=5)

    def test_unifi_runner_requires_storage_block_dev_in_machine_txt(self):
        with tempfile.TemporaryDirectory() as td:
            stage = _copy_run(ARCHIVED_ARM64, Path(td) / "stage")
            with self.assertRaisesRegex(vc.ValidationError, "storage_block_dev="):
                vc.validate_stage(stage, runner="unifi-arm64", expected_repeats=5)
            with (stage / "machine.txt").open("a") as f:
                f.write("storage_block_dev=/dev/nvme0n1\n")
            vc.validate_stage(stage, runner="unifi-arm64", expected_repeats=5)


class VerifyCampaignNegativeTests(unittest.TestCase):
    def test_truncated_and_malformed_bundle_json_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            stage = _copy_run(ARCHIVED_ARM64, Path(td) / "stage")
            for kind, fname in (
                ("ip_deltas", "ip_deltas.json"),
                ("rich_and_overrides", "rich_and_overrides.json"),
                ("compaction_ssd", "compaction_ssd_x86.json"),
                ("arm_cold_probe", "arm_cold_probe.json"),
            ):
                p = stage / fname
                raw = p.read_text()
                # Truncated mid-file (keeps `"measurement":` intact so grep would be fooled).
                trunc = Path(td) / f"trunc_{fname}"
                trunc.write_text(raw[: len(raw) // 2])
                with self.assertRaisesRegex(vc.ValidationError, "malformed or truncated JSON"):
                    vc.validate_artifact(kind, trunc)

                # Trailing garbage after valid JSON.
                garbage = Path(td) / f"garbage_{fname}"
                garbage.write_text(raw + "\nTRAILING_GARBAGE")
                with self.assertRaisesRegex(vc.ValidationError, "malformed or truncated JSON"):
                    vc.validate_artifact(kind, garbage)

            # Duplicate JSON object key rejected.
            dup_key = Path(td) / "dup_key.json"
            dup_key.write_text('{"measurement": "ip_range_deltas", "measurement": "ip_range_deltas"}')
            with self.assertRaisesRegex(vc.ValidationError, "duplicate JSON object key"):
                vc.validate_ip_deltas(dup_key)

    def test_bundle_json_missing_or_duplicate_entries_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            # Missing case in ip_deltas.json
            ip = json.loads((ARCHIVED_X86 / "ip_deltas.json").read_text())
            ip["cases"].pop()
            p = Path(td) / "ip_missing.json"
            p.write_text(json.dumps(ip))
            with self.assertRaisesRegex(vc.ValidationError, "missing="):
                vc.validate_ip_deltas(p)

            # Duplicate case in ip_deltas.json
            ip2 = json.loads((ARCHIVED_X86 / "ip_deltas.json").read_text())
            ip2["cases"][-1] = ip2["cases"][0]
            p2 = Path(td) / "ip_dup.json"
            p2.write_text(json.dumps(ip2))
            with self.assertRaisesRegex(vc.ValidationError, "duplicate entries"):
                vc.validate_ip_deltas(p2)

            # Wrong round sample count in ip_deltas.json
            ip3 = json.loads((ARCHIVED_X86 / "ip_deltas.json").read_text())
            ip3["cases"][0]["decoders"][0]["decode_ms"]["samples"].pop()
            p3 = Path(td) / "ip_short_samples.json"
            p3.write_text(json.dumps(ip3))
            with self.assertRaisesRegex(vc.ValidationError, "expected 15 samples"):
                vc.validate_ip_deltas(p3)

            # Missing simulation tuple in compaction_ssd_x86.json
            cs = json.loads((ARCHIVED_X86 / "compaction_ssd_x86.json").read_text())
            cs["simulations"].pop()
            p4 = Path(td) / "cs_missing_sim.json"
            p4.write_text(json.dumps(cs))
            with self.assertRaisesRegex(vc.ValidationError, "missing="):
                vc.validate_compaction_ssd(p4)

            # Missing layout in arm_cold_probe.json
            cp = json.loads((ARCHIVED_ARM64 / "arm_cold_probe.json").read_text())
            cp["layouts"].pop()
            p5 = Path(td) / "cp_missing_layout.json"
            p5.write_text(json.dumps(cp))
            with self.assertRaisesRegex(vc.ValidationError, "missing="):
                vc.validate_arm_cold_probe(p5)

    def test_live_window_missing_companions_duplicate_rep_and_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            src_text = (ARCHIVED_X86 / "live_window.log").read_text()
            lines = src_text.splitlines()
            summary_idx = next(i for i, l in enumerate(lines) if "LIVE_SUMMARY " in l)
            summary_obj = json.loads(lines[summary_idx].split("LIVE_SUMMARY ", 1)[1])

            # 1. Missing companion variants (simulates inherited PLAN153_SKIP_COMPANIONS=1).
            skip_lines = []
            for l in lines:
                if "LIVE_ROW " in l:
                    row = json.loads(l.split("LIVE_ROW ", 1)[1])
                    if "companions" in row["variant"]:
                        continue
                if "LIVE_SUMMARY " in l:
                    s = dict(summary_obj)
                    s["rows"] = [r for r in summary_obj["rows"] if "companions" not in r["variant"]]
                    skip_lines.append("LIVE_SUMMARY " + json.dumps(s))
                    continue
                skip_lines.append(l)
            p_skip = Path(td) / "live_skip_companions.log"
            p_skip.write_text("\n".join(skip_lines) + "\n")
            with self.assertRaisesRegex(vc.ValidationError, "missing="):
                vc.validate_live_window(p_skip, expected_repeats=5)

            # 2. Duplicate (variant, rep) pair replacing another rep (same total count 45!).
            dup_lines = list(lines)
            first_row_idx = next(i for i, l in enumerate(dup_lines) if "LIVE_ROW " in l)
            second_row_idx = next(
                i for i, l in enumerate(dup_lines) if i > first_row_idx and "LIVE_ROW " in l
            )
            first_row_json = dup_lines[first_row_idx].split("LIVE_ROW ", 1)[1]
            dup_lines[second_row_idx] = "LIVE_ROW " + first_row_json
            s_dup = dict(summary_obj)
            s_dup["rows"] = list(summary_obj["rows"])
            s_dup["rows"][1] = s_dup["rows"][0]
            dup_lines[summary_idx] = "LIVE_SUMMARY " + json.dumps(s_dup)
            p_dup = Path(td) / "live_dup_pair.log"
            p_dup.write_text("\n".join(dup_lines) + "\n")
            with self.assertRaisesRegex(vc.ValidationError, "duplicate entries"):
                vc.validate_live_window(p_dup, expected_repeats=5)

            # 3. LIVE_ROW disagrees with LIVE_SUMMARY.rows (dropped 1 LIVE_ROW line).
            mismatch_lines = [l for i, l in enumerate(lines) if i != second_row_idx]
            p_mis = Path(td) / "live_mismatch.log"
            p_mis.write_text("\n".join(mismatch_lines) + "\n")
            with self.assertRaisesRegex(vc.ValidationError, "missing="):
                vc.validate_live_window(p_mis, expected_repeats=5)

            # 4. Expected repeats mismatch (asked for 3, log has 5).
            with self.assertRaisesRegex(vc.ValidationError, "expected repeats=3, got 5"):
                vc.validate_live_window(ARCHIVED_X86 / "live_window.log", expected_repeats=3)

            # 5. Truncated LIVE_SUMMARY line rejected.
            trunc_lines = list(lines)
            trunc_lines[summary_idx] = trunc_lines[summary_idx][:120]
            p_trunc = Path(td) / "live_trunc.log"
            p_trunc.write_text("\n".join(trunc_lines) + "\n")
            with self.assertRaisesRegex(vc.ValidationError, "malformed or truncated JSON"):
                vc.validate_live_window(p_trunc, expected_repeats=5)

    def test_libtest_zero_match_wrong_test_and_ignored_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            zero = Path(td) / "zero.log"
            zero.write_text(
                "\nrunning 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; "
                "0 measured; 5 filtered out; finished in 0.00s\n"
            )
            with self.assertRaisesRegex(vc.ValidationError, "running 1 test"):
                vc.validate_heap_verify(zero)

            wrong = Path(td) / "wrong.log"
            wrong.write_text(
                (ARCHIVED_X86 / "heap_verify.log")
                .read_text()
                .replace("verify_layers_batches_and_reserve", "other_test")
            )
            with self.assertRaisesRegex(vc.ValidationError, "test verify_layers_batches_and_reserve"):
                vc.validate_heap_verify(wrong)

            ignored = Path(td) / "ignored.log"
            ignored.write_text(
                "\nrunning 1 test\ntest verify_layers_batches_and_reserve ... ignored\n\n"
                "test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
            )
            with self.assertRaisesRegex(vc.ValidationError, "1 passed; 0 failed; 0 ignored"):
                vc.validate_heap_verify(ignored)

    def test_heap_revert_rich_overrides_and_activations_semantic_failures(self):
        with tempfile.TemporaryDirectory() as td:
            # heap_verify: new-format null RSS verdict (unproven) is accepted; missing case rejected.
            hv_text = (ARCHIVED_X86 / "heap_verify.log").read_text()
            prefix, payload = hv_text.split("HEAP_VERIFY_SUMMARY ", 1)
            json_line, rest = payload.split("\n", 1)
            hv_obj = json.loads(json_line)
            hv_obj["cases"][0]["reserve_covers_activation_rss_excess"] = None
            hv_obj["cases"][0]["activation_rss_bound_kind"] = "kernel_vm_hwm_and_500us_lower_bound"
            p_null = Path(td) / "hv_null_rss.log"
            p_null.write_text(f"{prefix}HEAP_VERIFY_SUMMARY {json.dumps(hv_obj)}\n{rest}")
            vc.validate_heap_verify(p_null)

            # Lower-bound RSS must NEVER report a proven `true` coverage verdict.
            hv_obj["cases"][0]["reserve_covers_activation_rss_excess"] = True
            p_false_pass = Path(td) / "hv_false_pass.log"
            p_false_pass.write_text(f"{prefix}HEAP_VERIFY_SUMMARY {json.dumps(hv_obj)}\n{rest}")
            with self.assertRaisesRegex(vc.ValidationError, "must not report"):
                vc.validate_heap_verify(p_false_pass)
            hv_obj["cases"][0]["reserve_covers_activation_rss_excess"] = None

            hv_obj["cases"].pop()
            p_missing = Path(td) / "hv_missing.log"
            p_missing.write_text(f"{prefix}HEAP_VERIFY_SUMMARY {json.dumps(hv_obj)}\n{rest}")
            with self.assertRaisesRegex(vc.ValidationError, "missing="):
                vc.validate_heap_verify(p_missing)

            # revert_verify: out-of-range fail_batch_index rejected.
            rv_text = (ARCHIVED_X86 / "revert_verify.log").read_text()
            rpre, rpay = rv_text.split("REVERT_VERIFY_SUMMARY ", 1)
            rline, rrest = rpay.split("\n", 1)
            rv_obj = json.loads(rline)
            rv_obj["cases"][0]["fail_batch_index"] = len(rv_obj["cases"][0]["planned_batches"])
            p_rv = Path(td) / "rv_bad_fbi.log"
            p_rv.write_text(f"{rpre}REVERT_VERIFY_SUMMARY {json.dumps(rv_obj)}\n{rrest}")
            with self.assertRaisesRegex(vc.ValidationError, "out of range"):
                vc.validate_revert_verify(p_rv)

            # overrides_revert: wrong repeat sample count rejected.
            ov_text = (ARCHIVED_X86 / "overrides_revert.log").read_text()
            opre, opay = ov_text.split("OVERRIDES_REVERT_SUMMARY ", 1)
            oline, orest = opay.split("\n", 1)
            ov_obj = json.loads(oline)
            ov_obj["cases"][0]["status_reverting_ms"].pop()
            p_ov = Path(td) / "ov_short.log"
            p_ov.write_text(f"{opre}OVERRIDES_REVERT_SUMMARY {json.dumps(ov_obj)}\n{orest}")
            with self.assertRaisesRegex(vc.ValidationError, "expected 5 samples"):
                vc.validate_overrides_revert(p_ov, expected_repeats=5)

            # rich_activation_cpu: missing pair rejected.
            ra_text = (ARCHIVED_X86 / "rich_activation_cpu.log").read_text()
            rapre, rapay = ra_text.split("RICH_ACTIVATION_SUMMARY ", 1)
            raline, rarest = rapay.split("\n", 1)
            ra_obj = json.loads(raline)
            ra_obj["results"].pop()
            p_ra = Path(td) / "ra_missing.log"
            p_ra.write_text(f"{rapre}RICH_ACTIVATION_SUMMARY {json.dumps(ra_obj)}\n{rarest}")
            with self.assertRaisesRegex(vc.ValidationError, "missing="):
                vc.validate_rich_activation_cpu(p_ra, expected_repeats=5)


class RunnerEndToEndTests(unittest.TestCase):
    def _stage_unifi_stubs(
        self,
        root: Path,
        *,
        truncate_ip: bool = False,
        drop_companions_if_skipped: bool = True,
        duplicate_live_pair: bool = False,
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

        # Stub fincore, nm, uname (reporting aarch64 for unifi-arm64 machine.txt check).
        _write_executable(tools_bin / "fincore", "#!/usr/bin/env bash\nexit 0\n")
        _write_executable(
            tools_bin / "nm",
            "#!/usr/bin/env bash\necho '0000000000001000 T picket_edge::main'\n",
        )
        _write_executable(
            tools_bin / "uname",
            "#!/usr/bin/env bash\necho 'Linux 5.4.0 aarch64 GNU/Linux'\n",
        )

        # Copy archived arm64 artifacts as fixture payloads for the stub binaries.
        fixtures = root / "fixtures"
        _copy_run(ARCHIVED_ARM64, fixtures)
        if truncate_ip:
            p = fixtures / "ip_deltas.json"
            raw = p.read_text()
            p.write_text(raw[: len(raw) // 2])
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

        env = os.environ.copy()
        env.update(
            {
                "PATH": f"{tools_bin}:{env.get('PATH', '')}",
                "PLAN153_EDGE_SHA256_VERIFIED": _sha256(work / "bin/picket-edge-prod"),
                "PLAN153_BUNDLE_MEASURE_SHA256": _sha256(work / "bin/plan153_bundle_measure"),
                "PLAN153_EDGE_LIVE_SHA256": _sha256(work / "bin/plan153_edge_live"),
                "PLAN153_EDGE_HEAP_SHA256": _sha256(work / "bin/plan153_edge_heap"),
                "PLAN153_REPEATS": "5",
            }
        )
        return work, env

    def test_unifi_runner_overrides_inherited_skip_companions_and_publishes_valid_stage(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work, env = self._stage_unifi_stubs(root)
            # Inherited PLAN153_SKIP_COMPANIONS=1 MUST be overridden to 0 by run_unifi_arm.sh.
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
            vc.validate_stage(out, runner="unifi-arm64", expected_repeats=5)

    def test_unifi_runner_rejects_truncated_json_without_publishing_machine_txt(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work, env = self._stage_unifi_stubs(root, truncate_ip=True)
            out = root / "out_trunc"
            res = subprocess.run(
                ["bash", str(PLAN153_DIR / "run_unifi_arm.sh"), str(work), str(out)],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("malformed or truncated JSON", res.stderr)
            self.assertFalse((out / "machine.txt").exists())

    def test_unifi_runner_rejects_missing_companions_without_publishing_machine_txt(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work, env = self._stage_unifi_stubs(root, force_drop_companions=True)
            out = root / "out_missing_comp"
            res = subprocess.run(
                ["bash", str(PLAN153_DIR / "run_unifi_arm.sh"), str(work), str(out)],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("missing=", res.stderr)
            self.assertFalse((out / "machine.txt").exists())

    def test_unifi_runner_rejects_duplicate_live_pair_without_publishing_machine_txt(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work, env = self._stage_unifi_stubs(root, duplicate_live_pair=True)
            out = root / "out_dup_live"
            res = subprocess.run(
                ["bash", str(PLAN153_DIR / "run_unifi_arm.sh"), str(work), str(out)],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("duplicate entries", res.stderr)
            self.assertFalse((out / "machine.txt").exists())

    def test_unifi_runner_rejects_zero_match_without_publishing_machine_txt(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work, env = self._stage_unifi_stubs(root, zero_match_heap=True)
            out = root / "out_zero"
            res = subprocess.run(
                ["bash", str(PLAN153_DIR / "run_unifi_arm.sh"), str(work), str(out)],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertFalse((out / "machine.txt").exists())

    def test_hosted_runner_overrides_inherited_skip_companions_and_validates_artifacts(self):
        script = (PLAN153_DIR / "run_campaign.sh").read_text()
        # 1. Verify run_campaign.sh unconditionally resets PLAN153_SKIP_COMPANIONS=0 even when
        #    caller exports PLAN153_SKIP_COMPANIONS=1.
        self.assertIn("export PLAN153_SKIP_COMPANIONS=0", script)
        env_block = "\n".join(
            l
            for l in script.splitlines()
            if l.startswith("export PLAN153_REPEATS=")
            or l.startswith("export PLAN153_SKIP_COMPANIONS=")
        )
        env = os.environ.copy()
        env["PLAN153_SKIP_COMPANIONS"] = "1"
        res = subprocess.run(
            ["bash", "-euo", "pipefail", "-c", f"{env_block}\necho \"$PLAN153_SKIP_COMPANIONS\""],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout.strip(), "0")

        # 2. Extract and run run_campaign.sh's own run_exact_test and verify_json_output helpers
        #    against valid archived output, truncated JSON, and zero-match stubs.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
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

            # Valid live_window stub passes run_campaign.sh's run_exact_test.
            stub_ok = root / "stub_live_ok"
            _write_executable(
                stub_ok,
                f'#!/usr/bin/env bash\ncat "{ARCHIVED_X86}/live_window.log"\n',
            )
            ok_cmd = (
                f'scripts="{PLAN153_DIR}"; PLAN153_REPEATS=5; source "{funcs}"; '
                f'run_exact_test "{stub_ok}" live_window "{root}/lw.log" live_window'
            )
            r_ok = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", ok_cmd], capture_output=True, text=True
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)

            # Truncated JSON fails run_campaign.sh's verify_json_output.
            trunc_json = root / "trunc_ip.json"
            raw_ip = (ARCHIVED_X86 / "ip_deltas.json").read_text()
            trunc_json.write_text(raw_ip[: len(raw_ip) // 2])
            bad_json_cmd = (
                f'scripts="{PLAN153_DIR}"; source "{funcs}"; '
                f'verify_json_output ip_deltas "{trunc_json}" --rounds 15'
            )
            r_bad = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", bad_json_cmd], capture_output=True, text=True
            )
            self.assertNotEqual(r_bad.returncode, 0)
            self.assertIn("malformed or truncated JSON", r_bad.stderr)

            # Zero-match stub fails run_campaign.sh's run_exact_test.
            stub_zero = root / "stub_zero"
            _write_executable(
                stub_zero,
                "#!/usr/bin/env bash\nprintf '\\nrunning 0 tests\\n\\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 5 filtered out; finished in 0.00s\\n'\n",
            )
            zero_cmd = (
                f'scripts="{PLAN153_DIR}"; PLAN153_REPEATS=5; source "{funcs}"; '
                f'run_exact_test "{stub_zero}" verify_layers_batches_and_reserve "{root}/z.log" heap_verify'
            )
            r_zero = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", zero_cmd], capture_output=True, text=True
            )
            self.assertNotEqual(r_zero.returncode, 0)
            self.assertIn("running 1 test", r_zero.stderr)

        # 3. Verify run_campaign.sh validates the entire stage before publishing machine.txt.
        self.assertIn('verify_campaign.py" stage "$stage"', script)


if __name__ == "__main__":
    unittest.main()
