"""Unit and regression tests for scripts/check-packages.sh and .github/workflows/packages.yml."""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import pathlib
import re
import socketserver
import subprocess
import tempfile
import threading
import unittest
import zipfile

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
CHECK_PACKAGES = REPO_ROOT / "scripts" / "check-packages.sh"
PACKAGES_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "packages.yml"
DISPATCH_MARKER = "\ntrap write_summary EXIT\ncase \"$stage\" in\n"

# Mimics systemd's real multi-unit `is-active` behavior (exits 0 if ANY requested unit is active)
# so accidental multi-unit `systemctl is-active` calls are caught.
FAKE_SYSTEMCTL = """#!/bin/sh
set -eu
[ "${1:-}" = is-active ] || { echo "unexpected systemctl args: $*" >&2; exit 2; }
shift
quiet=0
[ "${1:-}" = --quiet ] && { quiet=1; shift; }
poll=0
[ -f "${FAKE_POLL_FILE:-}" ] && poll=$(cat "$FAKE_POLL_FILE")
state="${FAKE_STATE_PREFIX}.${poll}"
[ -f "$state" ] || state="${FAKE_STATE_PREFIX}.default"
any_active=0
for u in "$@"; do
    st=$(awk -v u="$u" '$1 == u { print $2; f = 1 } END { if (!f) print "inactive" }' "$state")
    [ "$quiet" -eq 0 ] && printf '%s\\n' "$st"
    [ "$st" = active ] && any_active=1
done
[ "$any_active" -eq 1 ] && exit 0
exit 3
"""

FAKE_SLEEP = """#!/bin/sh
set -eu
cur=0
[ -f "$FAKE_POLL_FILE" ] && cur=$(cat "$FAKE_POLL_FILE")
printf '%s\\n' "$((cur + 1))" > "$FAKE_POLL_FILE"
"""

FAKE_SUDO = """#!/bin/sh
set -eu
printf '%s\\n' "$*" >> "$FAKE_SUDO_LOG"
if [ -n "${FAKE_SUDO_OUTPUT:-}" ]; then
    printf '%s\\n' "$FAKE_SUDO_OUTPUT"
    exit 0
fi
exit "${FAKE_SUDO_EXIT:-99}"
"""


def extract_workflow_run_steps(workflow_text: str) -> list[tuple[str, str]]:
    """Return (job_name, run_script) pairs for every `run:` step in a GitHub Actions workflow."""
    steps: list[tuple[str, str]] = []
    lines = workflow_text.splitlines()
    job = ""
    i = 0
    while i < len(lines):
        line = lines[i]
        m_job = re.match(r"^  ([a-z0-9_-]+):\s*$", line)
        if m_job:
            job = m_job.group(1)
            i += 1
            continue
        m_run = re.match(r"^(\s+)(?:-\s+)?run:\s*(.*)$", line)
        if m_run and job:
            indent = len(m_run.group(1))
            val = m_run.group(2).strip()
            if val in ("|", "|-", "|+", ">", ">-", ">+"):
                block: list[str] = []
                i += 1
                body_indent: int | None = None
                while i < len(lines):
                    cur = lines[i]
                    if cur.strip() == "":
                        block.append("")
                        i += 1
                        continue
                    cur_indent = len(cur) - len(cur.lstrip(" "))
                    if cur_indent <= indent:
                        break
                    if body_indent is None:
                        body_indent = cur_indent
                    block.append(cur[min(cur_indent, body_indent) :])
                    i += 1
                steps.append((job, "\n".join(block)))
                continue
            steps.append((job, val))
        i += 1
    return steps


class CheckPackagesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir()
        for name, body in (
            ("systemctl", FAKE_SYSTEMCTL),
            ("sleep", FAKE_SLEEP),
            ("sudo", FAKE_SUDO),
        ):
            tool = self.bin_dir / name
            tool.write_text(body, encoding="utf-8")
            tool.chmod(0o755)
        self.sudo_log = self.root / "sudo.log"
        self.poll_file = self.root / "poll"
        self.state_prefix = self.root / "state"

        # Verify executable dispatch is unconditional at top level, then extract only the function
        # definitions into a temporary library file so helper tests exercise the real code without
        # adding any bypass flag to scripts/check-packages.sh.
        script_text = CHECK_PACKAGES.read_text(encoding="utf-8")
        self.assertEqual(script_text.count(DISPATCH_MARKER), 1)
        self.helpers_sh = self.root / "check-packages-helpers.sh"
        self.helpers_sh.write_text(script_text.split(DISPATCH_MARKER, 1)[0] + "\n", encoding="utf-8")

    def _base_env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = dict(os.environ)
        env["PATH"] = f"{self.bin_dir}{os.pathsep}{env.get('PATH', '')}"
        env["FAKE_POLL_FILE"] = str(self.poll_file)
        env["FAKE_STATE_PREFIX"] = str(self.state_prefix)
        env["FAKE_SUDO_LOG"] = str(self.sudo_log)
        if extra:
            env.update(extra)
        return env

    def _set_states(self, suffix: str, states: dict[str, str]) -> None:
        body = "".join(f"{unit} {st}\n" for unit, st in states.items())
        pathlib.Path(f"{self.state_prefix}.{suffix}").write_text(body, encoding="utf-8")

    def _run_helper(
        self, snippet: str, extra_env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        script = f'. "{self.helpers_sh}"\n{snippet}\n'
        return subprocess.run(
            ["/bin/sh", "-eu", "-c", script, str(CHECK_PACKAGES)],
            env=self._base_env(extra_env),
            capture_output=True,
            text=True,
            check=False,
        )

    def test_executable_dispatch_is_unconditional_and_fails_on_missing_manifest(self) -> None:
        empty_out = self.root / "empty-out"
        empty_out.mkdir()
        for extra in (
            {"PICKET_PACKAGES_OUT": str(empty_out)},
            {"PICKET_PACKAGES_OUT": str(empty_out), "PICKET_CHECK_PACKAGES_SOURCE_ONLY": "1"},
        ):
            env = dict(os.environ, GITHUB_STEP_SUMMARY=os.devnull, **extra)
            res = subprocess.run(
                [str(CHECK_PACKAGES), "contents"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("MANIFEST.sha256", res.stderr)

            bad_stage = subprocess.run(
                [str(CHECK_PACKAGES), "not-a-stage"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad_stage.returncode, 2)

    def test_wait_core_requires_a_successful_health_check(self) -> None:
        result = self._run_helper("""
            core_active() { return 0; }
            core_curl() {
                case "$*" in
                    *-f*https://127.0.0.1:8443/healthz) return "$health" ;;
                    *) return 0 ;;
                esac
            }
            sleep() { :; }
            health=22
            if wait_core 1; then exit 1; fi
            health=0
            wait_core 1
        """)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_update_result_can_precede_cleanup(self) -> None:
        unit = "picket-edge-update.service"
        self._set_states("0", {unit: "activating"})
        self._set_states("default", {unit: "inactive"})
        result = """
            as_root() { echo '{"request_id":"update"}'; }
            wait_result update 4
        """

        # E2 checks DNS as soon as the result appears, even during cleanup.
        offline = self._run_helper("stage=core-offline\n" + result)
        self.assertEqual(offline.returncode, 0, offline.stderr)
        self.assertFalse(self.poll_file.exists())

        # E1 checks for removed files and can then offer another update.
        rollback = self._run_helper("stage=edge-update\n" + result)
        self.assertEqual(rollback.returncode, 0, rollback.stderr)
        self.assertEqual(json.loads(rollback.stdout), {"request_id": "update"})
        self.assertTrue(self.poll_file.exists(), "returned before the updater finished")
        self.assertEqual(self.poll_file.read_text().strip(), "1")

    def test_edge_update_times_out_if_cleanup_never_finishes(self) -> None:
        self._set_states("default", {"picket-edge-update.service": "activating"})
        result = self._run_helper("""
            stage=edge-update
            as_root() { echo '{"request_id":"update"}'; }
            wait_result update 4
        """)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.poll_file.read_text().strip(), "2")

    def test_all_active_and_wait_active_require_every_unit_in_same_poll(self) -> None:
        units = "picket-edge-helper.service picket-edge.service picket-edge-update.path"
        self._set_states(
            "default",
            {
                "picket-edge-helper.service": "active",
                "picket-edge.service": "inactive",
                "picket-edge-update.path": "active",
            },
        )
        self.assertNotEqual(self._run_helper(f"all_active {units}").returncode, 0)
        self.assertNotEqual(self._run_helper("all_active").returncode, 0)

        self._set_states(
            "default",
            {
                "picket-edge-helper.service": "active",
                "picket-edge.service": "active",
                "picket-edge-update.path": "active",
            },
        )
        res = self._run_helper(f"all_active {units}")
        self.assertEqual(res.returncode, 0, res.stderr)

        # Alternating liveness across polls (never both active in the same poll) must fail.
        self._set_states("0", {"picket-edge-helper.service": "active", "picket-edge.service": "inactive"})
        self._set_states("1", {"picket-edge-helper.service": "inactive", "picket-edge.service": "active"})
        self._set_states("default", {"picket-edge-helper.service": "inactive", "picket-edge.service": "active"})
        res_fail = self._run_helper("wait_active 2 picket-edge-helper.service picket-edge.service")
        self.assertNotEqual(res_fail.returncode, 0)
        self.assertIn("picket-edge-helper.service: inactive", res_fail.stderr)
        self.assertIn("picket-edge.service: active", res_fail.stderr)

        # Poll 2 has both active together; wait_active 3 must succeed on poll 2.
        self.poll_file.unlink(missing_ok=True)
        self._set_states("2", {"picket-edge-helper.service": "active", "picket-edge.service": "active"})
        res_ok = self._run_helper("wait_active 3 picket-edge-helper.service picket-edge.service")
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
        self.assertEqual(self.poll_file.read_text(encoding="utf-8").strip(), "2")

    def test_current_and_active_checks_symlink_and_every_unit(self) -> None:
        link = self.root / "current"
        link.symlink_to("0.1.1")
        cmd = f'edge_current_link="{link}"\ncurrent_and_active'

        self._set_states("default", {"picket-edge-helper.service": "active", "picket-edge.service": "inactive"})
        self.assertNotEqual(
            self._run_helper(f"{cmd} 0.1.1 picket-edge-helper.service picket-edge.service").returncode,
            0,
        )

        self._set_states("default", {"picket-edge-helper.service": "active", "picket-edge.service": "active"})
        self.assertNotEqual(
            self._run_helper(f"{cmd} 0.1.0 picket-edge-helper.service picket-edge.service").returncode,
            0,
        )
        res = self._run_helper(f"{cmd} 0.1.1 picket-edge-helper.service picket-edge.service")
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_quiet_init_hides_stdout_and_preserves_errors(self) -> None:
        result = self._run_helper("""quiet_init sh -c 'echo private; echo failed >&2; exit 7'""")
        self.assertEqual(result.returncode, 7)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "failed\n")

    def test_read_first_line_direct_when_readable_and_elevated_otherwise(self) -> None:
        pw_file = self.root / "initial-password"
        pw_file.write_text("secret-pass-1\nsecond-line\n", encoding="utf-8")
        pw_file.chmod(0o600)

        res = self._run_helper(f'read_first_line "{pw_file}"')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout, "secret-pass-1\n")
        self.assertFalse(self.sudo_log.exists(), "sudo must not be called for readable files")

        if os.geteuid() != 0:
            unreadable = self.root / "root-password"
            unreadable.write_text("hidden\n", encoding="utf-8")
            unreadable.chmod(0o000)
            self.addCleanup(lambda: unreadable.chmod(0o600))
            res_root = self._run_helper(
                f'read_first_line "{unreadable}"',
                extra_env={"FAKE_SUDO_OUTPUT": "root-secret"},
            )
            self.assertEqual(res_root.returncode, 0, res_root.stderr)
            self.assertEqual(res_root.stdout, "root-secret\n")
            self.assertIn(f"head -n 1 {unreadable}", self.sudo_log.read_text(encoding="utf-8"))

    def test_sign_in_reads_user_file_without_sudo_and_restores_umask_on_failure(self) -> None:
        work = self.root / "work"
        work.mkdir()
        pw_file = self.root / "initial-password"
        pw_file.write_text("my-first-password\n", encoding="utf-8")
        pw_file.chmod(0o600)
        captured = self.root / "captured.json"

        snippet = f"""
work="{work}"
core_curl() {{
    case "$*" in
    *"-c $work/cookies"*)
        cp "$work/sign-in.json" "{captured}"
        printf 'picket-session=tok\\n' > "$work/cookies"
        ;;
    *"-w %{{http_code}}"*) printf '200' ;;
    *) return 1 ;;
    esac
}}
sign_in "https://127.0.0.1:8443" "{pw_file}"
"""
        res = self._run_helper(snippet)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(self.sudo_log.exists())
        self.assertEqual(
            json.loads(captured.read_text(encoding="utf-8")),
            {"user": "admin", "password": "my-first-password"},
        )
        self.assertFalse((work / "sign-in.json").exists())

        empty_pw = self.root / "empty-password"
        empty_pw.write_text("", encoding="utf-8")
        res_fail = self._run_helper(
            f'work="{work}"\n'
            f'if sign_in "https://127.0.0.1:8443" "{empty_pw}"; then exit 9; fi\n'
            "umask"
        )
        self.assertEqual(res_fail.returncode, 0, res_fail.stderr)
        self.assertEqual(res_fail.stdout.strip(), "0022")
        self.assertFalse((work / "sign-in.json").exists())

    def test_edge_release_ships_stripped_binaries_and_keeps_their_symbols(self) -> None:
        tdir = self.root / "release"
        out = self.root / "out"
        for d in (tdir, out / "edge", out / "edge-dbgsym"):
            d.mkdir(parents=True)
        source = self.root / "main.c"
        source.write_text('int main(void) { return 0; }\n', encoding="utf-8")
        stamp = self.root / "version"
        stamp.write_text("1.2.4", encoding="ascii")
        for name in ("picket-edge", "picket-edge-helper", "picket-edge-update"):
            subprocess.run(
                ["cc", "-g", "-Wl,--build-id", "-o", str(tdir / name), str(source)], check=True
            )
            # As stamp-package-version.py marks the next version's copies.
            subprocess.run(
                ["objcopy", "--add-section", f".picket_version={stamp}", str(tdir / name)], check=True
            )
        suricata = self.root / "suricata" / os.uname().machine
        suricata.mkdir(parents=True)
        for name in ("suricata", "suricata-licenses.txt"):
            (suricata / name).write_text(name, encoding="ascii")
        build = f'out="{out}"; tdir="{tdir}"; suricata_dir="{suricata.parent}"; epoch=0; '
        res = self._run_helper(
            build + 'edge_release 1.2.4 "$out/edge"; edge_symbols 1.2.4; edge_symbols_match 1.2.4'
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        (release,) = (out / "edge").glob("*.tar.gz")
        subprocess.run(["tar", "-xzf", str(release), "-C", str(self.root)], check=True)
        shipped = self.root / release.name.removesuffix(".tar.gz") / "picket-edge"
        binaries = out / "edge" / shipped.parent.name
        for name in ("picket-edge", "picket-edge-helper", "picket-edge-update"):
            self.assertEqual((binaries / name).read_bytes(), (shipped.parent / name).read_bytes())
        for name in ("suricata", "suricata-licenses.txt"):
            self.assertEqual((shipped.parent / name).read_text(encoding="ascii"), name)
        self.assertEqual(shipped.stat().st_mode & 0o777, 0o755)
        sections = subprocess.run(
            ["readelf", "-S", "--wide", str(shipped)], capture_output=True, text=True, check=True
        ).stdout
        self.assertNotIn(".debug_info", sections)
        self.assertNotIn(".symtab", sections)
        self.assertIn(".picket_version", sections)

        # Symbols of another build don't pass.
        source.write_text('int main(void) { return 1; }\n', encoding="utf-8")
        subprocess.run(
            ["cc", "-g", "-Wl,--build-id", "-o", str(tdir / "picket-edge"), str(source)], check=True
        )
        res = self._run_helper(build + "edge_symbols 1.2.4; edge_symbols_match 1.2.4")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("picket-edge is not the build's code", res.stderr)

    def test_unifi_guard_release_ships_stripped_binary_assets_and_matching_symbols(self) -> None:
        tdir = self.root / "release"
        out = self.root / "out"
        for d in (tdir, out / "unifi-guard", out / "unifi-guard-dbgsym"):
            d.mkdir(parents=True)
        source = self.root / "main.c"
        source.write_text("int main(void) { return 0; }\n", encoding="utf-8")
        subprocess.run(
            ["cc", "-g", "-Wl,--build-id", "-o", str(tdir / "picket-unifi-guard"), str(source)],
            check=True,
        )
        suricata = self.root / "suricata" / os.uname().machine
        suricata.mkdir(parents=True)
        for name in ("suricata", "suricata-licenses.txt"):
            (suricata / name).write_text(name, encoding="ascii")
        build = f'out="{out}"; tdir="{tdir}"; suricata_dir="{suricata.parent}"; epoch=0; '
        res = self._run_helper(
            build
            + 'unifi_guard_release 1.2.4 "$out/unifi-guard"; '
            + "unifi_guard_symbols 1.2.4; unifi_guard_symbols_match 1.2.4"
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        (release,) = (out / "unifi-guard").glob("*.tar.gz")
        self.assertEqual(release.name, "picket-unifi-guard-1.2.4-aarch64.tar.gz")
        self.assertTrue((out / "unifi-guard" / f"{release.name}.sha256").is_file())
        self.assertTrue(
            (out / "unifi-guard-dbgsym" / "picket-unifi-guard-1.2.4-aarch64-dbgsym.tar.gz.sha256").is_file()
        )
        subprocess.run(["tar", "-xzf", str(release), "-C", str(self.root)], check=True)
        unpacked_dir = self.root / "picket-unifi-guard-1.2.4-aarch64"
        shipped = unpacked_dir / "picket-unifi-guard"
        self.assertEqual(shipped.stat().st_mode & 0o777, 0o755)
        sections = subprocess.run(
            ["readelf", "-S", "--wide", str(shipped)], capture_output=True, text=True, check=True
        ).stdout
        self.assertNotIn(".debug_info", sections)
        self.assertNotIn(".symtab", sections)
        for rel_path in (
            "egress.example.json",
            "egress.ap.example.json",
            "README.md",
            "systemd/picket-unifi-guard.service",
            "systemd/picket-unifi-guard-files.service",
            "systemd/picket-unifi-guard-check.service",
            "systemd/picket-unifi-guard-check.timer",
            "systemd/picket-unifi-guard-watch.service",
            "systemd/unifi-core.service.d/picket-unifi-guard-files.conf",
        ):
            asset = unpacked_dir / rel_path
            self.assertTrue(asset.is_file(), f"missing {rel_path}")
            self.assertEqual(asset.stat().st_mode & 0o777, 0o644)
        self.assertEqual(
            self._run_helper(build + f'unifi_guard_dbgsym_matches "{shipped}" 1.2.4').returncode,
            0,
        )

        # Symbols of another build must fail both symbols_match and dbgsym_matches.
        source.write_text("int main(void) { return 1; }\n", encoding="utf-8")
        subprocess.run(
            ["cc", "-g", "-Wl,--build-id", "-o", str(tdir / "picket-unifi-guard"), str(source)],
            check=True,
        )
        res = self._run_helper(build + "unifi_guard_symbols 1.2.4; unifi_guard_symbols_match 1.2.4")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("picket-unifi-guard is not the build's code", res.stderr)
        self.assertNotEqual(
            self._run_helper(build + f'unifi_guard_dbgsym_matches "{shipped}" 1.2.4').returncode,
            0,
        )

    def test_next_guard_release_is_a_stamped_copy_that_reports_the_next_version(self) -> None:
        tdir = self.root / "guard-target"
        out = self.root / "out"
        current = out / "edge" / "picket-unifi-guard-1.2.4-aarch64"
        for d in (tdir, current, out / "next" / "edge"):
            d.mkdir(parents=True)
        source = self.root / "guard.c"

        def build_guard(prints: str) -> None:
            source.write_text(
                f'#include <stdio.h>\nint main(void) {{ puts("{prints}"); return 0; }}\n',
                encoding="utf-8",
            )
            subprocess.run(["cc", "-o", str(tdir / "picket-unifi-guard"), str(source)], check=True)
            (current / "picket-unifi-guard").write_bytes((tdir / "picket-unifi-guard").read_bytes())
            (current / "picket-unifi-guard").chmod(0o755)

        # Stand-ins for the build directory and for signing, which copies the stamped binary.
        setup = (
            f'out="{out}"; host_arch=aarch64; '
            f'unifi_guard_target_dir() {{ printf %s "{tdir}"; }}; '
            "sign_guard_release() { "
            'd="$2/picket-unifi-guard-$1-aarch64"; mkdir -p "$d"; '
            'cp "${SIGN_FROM:-$GUARD_TARGET_DIR}/picket-unifi-guard" "$d/"; }; '
        )
        build_guard("picket-unifi-guard 1.2.5")
        res = self._run_helper(setup + "sign_next_guard_release 1.2.4 1.2.5")
        self.assertEqual(res.returncode, 0, res.stderr)
        packaged = out / "next" / "edge" / "picket-unifi-guard-1.2.5-aarch64" / "picket-unifi-guard"
        section = self.root / "section"
        subprocess.run(
            ["objcopy", "--dump-section", f".picket_version={section}", str(packaged), str(self.root / "x")],
            check=True,
        )
        self.assertEqual(section.read_bytes(), b"1.2.5")

        # The next package holding the current, unstamped binary fails.
        res = self._run_helper(setup + f'SIGN_FROM="{tdir}"; sign_next_guard_release 1.2.4 1.2.5')
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("the guard releases 1.2.4 and 1.2.5 are the same binary", res.stderr)

        # A guard that ignores its stamp fails on an aarch64 runner.
        build_guard("picket-unifi-guard 1.2.4")
        res = self._run_helper(setup + "sign_next_guard_release 1.2.4 1.2.5")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("--version printed 'picket-unifi-guard 1.2.4'", res.stderr)

    def test_a_package_belongs_to_the_edges_of_its_version(self) -> None:
        tool = self.bin_dir / "dpkg-deb"
        tool.write_text(
            '#!/bin/sh\ncase "$1 $3" in\n"-f Package") echo picket-core ;;\n"-f Version") echo "$FAKE_VERSION" ;;\n'
            "*) exit 7 ;;\nesac\n",
            encoding="utf-8",
        )
        tool.chmod(0o755)
        deb = self.root / "core.deb"
        deb.touch()
        for version, package, same in (
            ("1.0.2", "1.0.2-1", True),
            ("1.0.2-build.3", "1.0.2~build.3-1", True),
            ("1.0.2-my-build.3", "1.0.2~my-build.3-1", True),
            ("1.0.2", "1.0.2~build.3-1", False),
            ("1.0.2-build.3", "1.0.2-1", False),
            ("1.0.2-build.3", "1.0.2-build.3-1", False),
            ("1.0.2-my", "1.0.2~my-build.3-1", False),
            ("1.0.2-a/b", "1.0.2-1", False),
            ("", "", False),
        ):
            res = subprocess.run(
                [REPO_ROOT / "scripts/bundle-edge-releases.sh", version, deb, self.root],
                env=self._base_env({"FAKE_VERSION": package}),
                capture_output=True,
                text=True,
                check=False,
            )
            # With the right version it goes on to unpack the package, which the stand-in refuses.
            self.assertEqual(res.returncode, 7 if same else 1, (version, package, res.stderr))
            self.assertEqual("versions differ" in res.stderr, not same)

    def test_profiled_edge_build_takes_a_relative_target_directory_and_cleans_up(self) -> None:
        # Stand-ins for the toolchain: the "built" load generator writes one raw profile.
        arch = os.uname().machine
        checkout = self.root / "checkout"
        target = checkout / "target"
        (checkout / "tools" / "workload").mkdir(parents=True)
        (target / "release").mkdir(parents=True)
        (target / "pgo").mkdir()
        (target / "pgo" / "kept").touch()
        tools = self.root / "sysroot" / "lib" / "rustlib" / f"{arch}-unknown-linux-gnu" / "bin"
        tools.mkdir(parents=True)
        symbol = "_RNvCsAb1_11picket_edge4main"
        for path, body in (
            (self.bin_dir / "rustc", f'echo "{self.root / "sysroot"}"'),
            (tools / "llvm-nm", f"echo {symbol}"),
            (
                self.bin_dir / "cargo",
                (
                    'case $PWD in\n'
                    '*/tools/workload) mkdir -p "$CARGO_TARGET_DIR/release"\n'
                    '  cp "$FAKE_LOAD" "$CARGO_TARGET_DIR/release/picket-workload" ;;\n'
                    '*) while [ "$1" != --target ]; do shift; done\n'
                    '  mkdir -p "$CARGO_TARGET_DIR/$2/release"\n'
                    '  cd "$CARGO_TARGET_DIR/$2/release"\n'
                    '  echo "$RUSTFLAGS" | tee picket-edge > picket-test-edge ;;\n'
                    "esac"
                ),
            ),
            (
                self.root / "load",
                (
                    'echo counters > "$LLVM_PROFILE_FILE"\n'
                    'while [ "$1" != --edge-bin ]; do shift; done\n'
                    'cat "$2" >> "$FAKE_EDGE"\n'
                    'while [ "$1" != --out ]; do shift; done\n'
                    'mkdir -p "$2"\n'
                    'echo "{\\"errors\\": [${FAKE_ERROR:-}]}" > "$2/run-1.json"'
                ),
            ),
            (
                tools / "llvm-profdata",
                (
                    'case $1 in\nmerge) cat "$4" > "$3" ;;\n'
                    f"show) printf '  {symbol}:\\nMaximum function count: %s\\n' \"$FAKE_COUNT\" ;;\nesac"
                ),
            ),
        ):
            path.write_text(f"#!/bin/sh\nset -eu\n{body}\n", encoding="utf-8")
            path.chmod(0o755)
        built = target / "release" / "picket-edge"
        for count, passes in (("12", False), ("5000000", True)):
            res = self._run_helper(
                f'cd "{checkout}"; root=$PWD; tdir=target/release; build_edge',
                {
                    "CARGO_TARGET_DIR": "target",
                    "PICKET_PACKAGES_PGO": "1",
                    "RUSTFLAGS": "-Ccaller",
                    "FAKE_LOAD": str(self.root / "load"),
                    "FAKE_EDGE": str(self.root / "trained"),
                    "FAKE_COUNT": count,
                },
            )
            self.assertEqual(res.returncode == 0, passes, res.stderr)
            self.assertEqual(built.exists(), passes)
            self.assertEqual((target / "release" / "picket-test-edge").exists(), passes)
            self.assertEqual(sorted(p.name for p in target.iterdir()), ["pgo", "release"])
            self.assertTrue((target / "pgo" / "kept").exists())
        self.assertRegex(built.read_text(encoding="utf-8"), "^-Ccaller -Cprofile-use=")

        # The harness succeeds even when part of the training was left out.
        for error, passes in (
            ('"tls: no DoT answer"', False),
            ('"restart: core stop exited uncleanly"', False),
            ('"drain: slow"', True),
        ):
            res = self._run_helper(
                f'cd "{checkout}"; root=$PWD; tdir=target/release; build_edge',
                {
                    "CARGO_TARGET_DIR": "target",
                    "PICKET_PACKAGES_PGO": "1",
                    "FAKE_LOAD": str(self.root / "load"),
                    "FAKE_EDGE": str(self.root / "trained"),
                    "FAKE_COUNT": "5000000",
                    "FAKE_ERROR": error,
                },
            )
            self.assertEqual(res.returncode == 0, passes, res.stderr)

    def test_core_takes_both_edges_of_its_commit_and_trusts_the_key_of_each(self) -> None:
        arch = {"arm64": "aarch64"}.get(os.uname().machine, os.uname().machine)
        checkout = self.root / "checkout"
        checkout.mkdir()
        git = ["git", "-C", str(checkout), "-c", "user.name=t", "-c", "user.email=t@example.org"]
        subprocess.run([*git, "init", "-q"], check=True)
        subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "x"], check=True)
        head = subprocess.run([*git, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()

        def take(**changed: str) -> tuple[subprocess.CompletedProcess[str], pathlib.Path]:
            """Takes the edges, with the arm64 one's BUILD-INFO.tsv changed."""
            work = pathlib.Path(tempfile.mkdtemp(dir=self.root))
            for a in ("x86_64", "aarch64"):
                edge = work / "edges" / a
                files = [edge / d / a for d in ("edge", "edge-dbgsym", "next/edge")] + [edge / "test/picket-test-edge"]
                if a == "aarch64":
                    files.append(edge / "unifi-guard" / a)
                for f in files:
                    f.parent.mkdir(parents=True, exist_ok=True)
                    f.write_text(a, encoding="ascii")
                info = {"commit": head, "uncommitted_changes": "no", f"release_key_{a}": f"key-{a}", f"edge_pgo_{a}": "no"}
                if a == "aarch64":
                    info |= changed
                (edge / "BUILD-INFO.tsv").write_text("".join(f"{k}\t{v}\n" for k, v in info.items()), encoding="ascii")
                sums = "".join(
                    f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.relative_to(edge)}\n" for f in files
                )
                (edge / "MANIFEST.sha256").write_text(sums, encoding="ascii")
                if changed.get("file") == a:
                    files[0].write_text("changed", encoding="ascii")
            out = work / "out"
            (out / "edge").mkdir(parents=True)
            (out / "next/deb").mkdir(parents=True)
            res = self._run_helper(
                f'cd "{checkout}"; out="{out}"; edges="{work}/edges"; dirty=no; take_edges || exit 1; '
                'echo "$dirty $PICKET_RELEASE_PUB"',
                {"PICKET_PACKAGES_PGO": "0"},
            )
            return res, out

        res, out = take()
        self.assertEqual((res.returncode, res.stdout), (0, "no key-x86_64 key-aarch64\n"), res.stderr)
        for d in ("edge", "edge-dbgsym", "next/edge"):
            self.assertEqual(sorted(p.name for p in (out / d).iterdir()), ["aarch64", "x86_64"])
        self.assertTrue((out / "unifi-guard" / "aarch64").exists())
        test_edge = out / "test" / "picket-test-edge"
        self.assertEqual((test_edge.read_text(encoding="ascii"), test_edge.stat().st_mode & 0o777), (arch, 0o755))

        res, _ = take(uncommitted_changes="yes")
        self.assertEqual((res.returncode, res.stdout.split()[0]), (0, "yes"), res.stderr)

        for changed, error in (
            ({"commit": "0" * 40}, "the aarch64 edge is of commit"),
            ({"edge_pgo_aarch64": "yes"}, "differ in PICKET_PACKAGES_PGO"),
            ({"release_key_aarch64": ""}, "no key in"),
            ({"file": "aarch64"}, "edge/aarch64: FAILED"),
        ):
            res, _ = take(**changed)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn(error, res.stdout + res.stderr)

    def test_each_edge_is_built_on_its_own_architecture_only(self) -> None:
        workflow = PACKAGES_WORKFLOW.read_text(encoding="utf-8")
        steps = extract_workflow_run_steps(workflow)
        self.assertEqual([job for job, body in steps if "check-packages.sh assemble-edge" in body], ["edge-release"])
        # Without them, assemble builds an edge itself.
        assembles = workflow.count("run: scripts/check-packages.sh assemble\n")
        edges = workflow.count("PICKET_PACKAGES_EDGES: ${{ runner.temp }}/edges\n")
        downloads = workflow.count('"packages-edge-$arch" "$RUNNER_TEMP/edges/$arch"\n')
        self.assertEqual((assembles, edges, downloads), (2, 2, 2))

    def test_a_release_without_a_profile_is_refused(self) -> None:
        res = self._run_helper(
            "assemble",
            {"PICKET_REQUIRE_RELEASE_KEYS": "1", "PICKET_PACKAGES_ALLOW_DIRTY": "1", "PICKET_PACKAGES_PGO": "0"},
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("set PICKET_PACKAGES_PGO=1", res.stderr)

    def test_profile_must_be_of_this_build_and_recorded_under_load(self) -> None:
        profile = self.root / "profile.txt"
        symbols = self.root / "symbols.txt"
        # The library, which the profile has, and the binary's own crate, which it hasn't.
        symbols.write_text(
            "0001 T _RNvNtCsAb1_11picket_edge3dns5serve\n0002 T _RNvCsBb2_11picket_edge4main\n",
            encoding="utf-8",
        )
        for crate, count, error in (
            ("CsAb1", 419270448, None),
            ("CsZz9", 419270448, "the profile is of another build"),
            ("CsAb1", 12, "the profile has no load in it"),
        ):
            profile.write_text(
                f"Counters:\n  _RNvNt{crate}_11picket_edge3dns5serve:\n"
                f"Total functions: 1\nMaximum function count: {count}\n",
                encoding="utf-8",
            )
            res = self._run_helper(f'profile_matches "{profile}" "{symbols}" picket_edge')
            if error is None:
                self.assertEqual(res.returncode, 0, res.stderr)
            else:
                self.assertNotEqual(res.returncode, 0)
                self.assertIn(error, res.stderr)

    def test_packages_workflow_installs_minisign_with_the_apt_script(self) -> None:
        # test_apt_install.py checks that the script updates the package lists first.
        steps = extract_workflow_run_steps(PACKAGES_WORKFLOW.read_text(encoding="utf-8"))
        self.assertCountEqual(
            [job for job, body in steps if re.match(r"scripts/apt-install\.sh .*\bminisign\b", body)],
            ["edge-release", "edge", "edge-arm64"],
        )

    def test_check_guard_elf_enforces_glibc_231_and_guard_needed_allowlist(self) -> None:
        gdir = self.root / "guard-bin"
        gdir.mkdir()
        # Fake 64-bit little-endian aarch64 ELF header (e_machine = 0x00b7 at bytes 18..20).
        (gdir / "picket-unifi-guard").write_bytes(
            b"\x7fELF\x02\x01\x01" + b"\x00" * 11 + b"\xb7\x00" + b"\x00" * 12
        )
        fake_objdump = self.bin_dir / "aarch64-linux-gnu-objdump"
        fake_objdump.write_text(
            "#!/bin/sh\n"
            'case "$1" in\n'
            '  -T) printf "0000000000000000 DF *UND* 0000000000000000 %s foo\\n" "$FAKE_GLIBC" ;;\n'
            '  -p) printf "  NEEDED               %s\\n" $FAKE_NEEDED ;;\n'
            '  *) exit 2 ;;\n'
            "esac\n",
            encoding="utf-8",
        )
        fake_objdump.chmod(0o755)

        ok = self._run_helper(
            f'check_guard_elf "{gdir}"',
            {
                "FAKE_GLIBC": "GLIBC_2.30",
                "FAKE_NEEDED": "libc.so.6 libpthread.so.0 libdl.so.2 ld-linux-aarch64.so.1",
            },
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)

        too_new = self._run_helper(
            f'check_guard_elf "{gdir}"',
            {
                "FAKE_GLIBC": "GLIBC_2.32",
                "FAKE_NEEDED": "libc.so.6 libpthread.so.0 ld-linux-aarch64.so.1",
            },
        )
        self.assertNotEqual(too_new.returncode, 0)
        self.assertIn("above 2.31", too_new.stderr)

        bad_lib = self._run_helper(
            f'check_guard_elf "{gdir}"',
            {
                "FAKE_GLIBC": "GLIBC_2.30",
                "FAKE_NEEDED": "libc.so.6 libssl.so.3",
            },
        )
        self.assertNotEqual(bad_lib.returncode, 0)
        self.assertIn("unexpected NEEDED library libssl.so.3", bad_lib.stderr)

    def test_packages_workflow_installs_zig_and_zigbuild_for_guard_builds(self) -> None:
        steps = extract_workflow_run_steps(PACKAGES_WORKFLOW.read_text(encoding="utf-8"))
        zigbuild_jobs = [job for job, body in steps if "install-ci-tool.sh cargo-zigbuild" in body]
        zig_jobs = [job for job, body in steps if "install-ci-tool.sh zig" in body]
        self.assertEqual((zigbuild_jobs, zig_jobs), (["edge-release"], ["edge-release"]))

    def _make_extension_archive(
        self,
        dest: pathlib.Path,
        manifest: dict[str, object],
        extra_entries: dict[str, bytes] | None = None,
    ) -> bytes:
        with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("manifest.json", json.dumps(manifest))
            zf.writestr("background.js", "console.log('ok');\n")
            for name, payload in (extra_entries or {}).items():
                zf.writestr(name, payload)
        data = dest.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        dest.with_name(f"{dest.name}.sha256").write_text(f"{digest}  {dest.name}\n", encoding="utf-8")
        return data

    def _build_fake_core_deb(
        self,
        name: str,
        ext_files: dict[str, tuple[bytes, int]],
    ) -> pathlib.Path:
        tree = self.root / f"deb-tree-{name}"
        (tree / "DEBIAN").mkdir(parents=True)
        (tree / "DEBIAN" / "control").write_text(
            "Package: picket-core\nVersion: 0.1.0-1\nArchitecture: all\n"
            "Maintainer: Picket <picket@localhost>\nDescription: test deb\n",
            encoding="utf-8",
        )
        ext_dir = tree / "usr" / "share" / "picket-core" / "browser-extension"
        ext_dir.mkdir(parents=True)
        for fname, (payload, mode) in ext_files.items():
            p = ext_dir / fname
            p.write_bytes(payload)
            p.chmod(mode)
        deb = self.root / f"{name}.deb"
        subprocess.run(["dpkg-deb", "--build", "--root-owner-group", str(tree), str(deb)], check=True)
        return deb

    def test_verify_deb_browser_extensions_checks_contents_bytes_modes_and_decision_0012(self) -> None:
        ext_dir = self.root / "ext-out"
        ext_dir.mkdir()
        brave_name = "picket-browser-extension-0.1.0-brave.zip"
        firefox_name = "picket-browser-extension-0.1.0-firefox.xpi"
        brave_manifest = {
            "manifest_version": 3,
            "version": "0.1.0",
            "key": "TESTKEY",
            "background": {"service_worker": "background.js"},
        }
        firefox_manifest = {
            "manifest_version": 3,
            "version": "0.1.0",
            "background": {"scripts": ["background.js"]},
            "browser_specific_settings": {
                "gecko": {
                    "id": "picket-browser-extension@picket.home.arpa",
                    "strict_min_version": "128.0",
                }
            },
        }
        brave_bytes = self._make_extension_archive(ext_dir / brave_name, brave_manifest)
        firefox_bytes = self._make_extension_archive(ext_dir / firefox_name, firefox_manifest)

        good_deb = self._build_fake_core_deb(
            "good",
            {brave_name: (brave_bytes, 0o644), firefox_name: (firefox_bytes, 0o644)},
        )
        ok = self._run_helper(f'verify_deb_browser_extensions "{good_deb}" 0.1.0 "{ext_dir}"')
        self.assertEqual(ok.returncode, 0, ok.stderr)

        # Packaging a .sha256 sidecar into the .deb must fail.
        with_sidecar = self._build_fake_core_deb(
            "sidecar",
            {
                brave_name: (brave_bytes, 0o644),
                firefox_name: (firefox_bytes, 0o644),
                f"{firefox_name}.sha256": (b"deadbeef\n", 0o644),
            },
        )
        res = self._run_helper(f'verify_deb_browser_extensions "{with_sidecar}" 0.1.0 "{ext_dir}"')
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("unexpected browser-extension entries", res.stderr)

        # Wrong file mode must fail.
        bad_mode = self._build_fake_core_deb(
            "mode",
            {brave_name: (brave_bytes, 0o755), firefox_name: (firefox_bytes, 0o644)},
        )
        res = self._run_helper(f'verify_deb_browser_extensions "{bad_mode}" 0.1.0 "{ext_dir}"')
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("expected -rw-r--r--", res.stderr)

        # Bytes mismatching build output must fail.
        tampered = self._build_fake_core_deb(
            "tampered",
            {brave_name: (brave_bytes, 0o644), firefox_name: (firefox_bytes + b"x", 0o644)},
        )
        res = self._run_helper(f'verify_deb_browser_extensions "{tampered}" 0.1.0 "{ext_dir}"')
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("bytes differ", res.stderr)

        # Decision 0012: signed Firefox XPI (META-INF/) must fail.
        signed_ext_dir = self.root / "ext-signed"
        signed_ext_dir.mkdir()
        signed_brave = self._make_extension_archive(signed_ext_dir / brave_name, brave_manifest)
        signed_xpi = self._make_extension_archive(
            signed_ext_dir / firefox_name,
            firefox_manifest,
            extra_entries={"META-INF/mozilla.rsa": b"sig"},
        )
        signed_deb = self._build_fake_core_deb(
            "signed",
            {brave_name: (signed_brave, 0o644), firefox_name: (signed_xpi, 0o644)},
        )
        res = self._run_helper(f'verify_deb_browser_extensions "{signed_deb}" 0.1.0 "{signed_ext_dir}"')
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("unsigned XPI without META-INF/", res.stderr)

        # Decision 0012: update_url in Firefox manifest must fail.
        upd_ext_dir = self.root / "ext-upd"
        upd_ext_dir.mkdir()
        upd_brave = self._make_extension_archive(upd_ext_dir / brave_name, brave_manifest)
        upd_manifest = {
            **firefox_manifest,
            "browser_specific_settings": {
                "gecko": {
                    "id": "picket-browser-extension@picket.home.arpa",
                    "strict_min_version": "128.0",
                    "update_url": "https://example.invalid/updates.json",
                }
            },
        }
        upd_xpi = self._make_extension_archive(upd_ext_dir / firefox_name, upd_manifest)
        upd_deb = self._build_fake_core_deb(
            "upd",
            {brave_name: (upd_brave, 0o644), firefox_name: (upd_xpi, 0o644)},
        )
        res = self._run_helper(f'verify_deb_browser_extensions "{upd_deb}" 0.1.0 "{upd_ext_dir}"')
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("update_url", res.stderr)

    def test_verify_served_browser_extensions_checks_listing_downloads_headers_and_boundaries(self) -> None:
        ext_dir = self.root / "served-ext"
        ext_dir.mkdir()
        brave_name = "picket-browser-extension-0.1.0-brave.zip"
        firefox_name = "picket-browser-extension-0.1.0-firefox.xpi"
        brave_bytes = b"PK\x03\x04fake-brave-zip-content"
        firefox_bytes = b"PK\x03\x04fake-firefox-xpi-content"
        for fname, payload in ((brave_name, brave_bytes), (firefox_name, firefox_bytes)):
            (ext_dir / fname).write_bytes(payload)
            digest = hashlib.sha256(payload).hexdigest()
            (ext_dir / f"{fname}.sha256").write_text(f"{digest}  {fname}\n", encoding="utf-8")

        state: dict[str, object] = {"corrupt_xpi": False, "leak_on_admin": False}

        class AdminHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                pass

            def do_GET(self) -> None:
                if self.path == "/api/ui/v1/browser-extension":
                    if "picket-session=ok" not in self.headers.get("Cookie", ""):
                        self.send_response(401)
                        self.end_headers()
                        return
                    items = [
                        {
                            "browser": "brave",
                            "version": "0.1.0",
                            "file": brave_name,
                            "path": f"/browser-extension/{brave_name}",
                            "size": len(brave_bytes),
                            "sha256": hashlib.sha256(brave_bytes).hexdigest(),
                        },
                        {
                            "browser": "firefox",
                            "version": "0.1.0",
                            "file": firefox_name,
                            "path": f"/browser-extension/{firefox_name}",
                            "size": len(firefox_bytes),
                            "sha256": hashlib.sha256(firefox_bytes).hexdigest(),
                        },
                    ]
                    body = json.dumps({"items": items}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if state["leak_on_admin"] and self.path.startswith("/browser-extension/"):
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"leaked")
                    return
                self.send_response(404)
                self.end_headers()

        class DownloadsHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                pass

            def do_GET(self) -> None:
                files = {
                    f"/browser-extension/{brave_name}": (brave_bytes, "application/zip", brave_name),
                    f"/browser-extension/{firefox_name}": (
                        firefox_bytes[:-1] + b"X" if state["corrupt_xpi"] else firefox_bytes,
                        "application/x-xpinstall",
                        firefox_name,
                    ),
                }
                entry = files.get(self.path)
                if entry is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                payload, ct, fname = entry
                self.send_response(200)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        class ReusableTCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

        admin_srv = ReusableTCPServer(("127.0.0.1", 0), AdminHandler)
        dl_srv = ReusableTCPServer(("127.0.0.1", 0), DownloadsHandler)
        self.addCleanup(admin_srv.server_close)
        self.addCleanup(dl_srv.server_close)
        for srv in (admin_srv, dl_srv):
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            self.addCleanup(srv.shutdown)

        cookies = self.root / "cookies"
        cookies.write_text("# Netscape HTTP Cookie File\n127.0.0.1\tFALSE\t/\tFALSE\t0\tpicket-session\tok\n", encoding="utf-8")
        # Plain curl wrapper translating https:// -> http:// for the local test servers.
        http_curl = self.root / "http-curl.sh"
        http_curl.write_text(
            "#!/bin/sh\nset -eu\n"
            "args=''\nfor a; do shift; case \"$a\" in https://*) a=\"http://${a#https://}\" ;; esac; set -- \"$@\" \"$a\"; done\n"
            "exec curl --noproxy '*' \"$@\"\n",
            encoding="utf-8",
        )
        http_curl.chmod(0o755)
        work = self.root / "work-ext"
        work.mkdir()
        admin_base = f"https://127.0.0.1:{admin_srv.server_address[1]}"
        dl_base = f"https://127.0.0.1:{dl_srv.server_address[1]}"
        snippet = (
            f'work="{work}"\n'
            "core_tls() { return 0; }\n"
            f'verify_served_browser_extensions "{admin_base}" "{dl_base}" "{cookies}" "{ext_dir}" 0.1.0 "{http_curl}"\n'
        )
        ok = self._run_helper(snippet)
        self.assertEqual(ok.returncode, 0, ok.stderr)

        state["corrupt_xpi"] = True
        bad_bytes = self._run_helper(snippet)
        self.assertNotEqual(bad_bytes.returncode, 0)
        self.assertIn("sha256=", bad_bytes.stderr)

        state["corrupt_xpi"] = False
        state["leak_on_admin"] = True
        leaked = self._run_helper(snippet)
        self.assertNotEqual(leaked.returncode, 0)
        self.assertIn("admin port GET", leaked.stderr)

    def test_clean_install_browser_extension_packaging_contract(self) -> None:
        script_text = CHECK_PACKAGES.read_text(encoding="utf-8")
        self.assertIsNone(
            re.search(
                r"^\s*(?:as_root\s+)?(?:install|cp)\s[^\n]*/usr/share/picket-core/browser-extension",
                script_text,
                re.MULTILINE,
            ),
            "check-packages.sh must not manually place files into /usr/share/picket-core/browser-extension",
        )
        cargo_toml = (REPO_ROOT / "apps" / "picket-core" / "Cargo.toml").read_text(encoding="utf-8")
        self.assertIn(
            '["../../browser-extension/dist/picket-browser-extension-*-brave.zip", "usr/share/picket-core/browser-extension/", "644"]',
            cargo_toml,
        )
        self.assertIn(
            '["../../browser-extension/dist/picket-browser-extension-*-firefox.xpi", "usr/share/picket-core/browser-extension/", "644"]',
            cargo_toml,
        )
        workflow_text = PACKAGES_WORKFLOW.read_text(encoding="utf-8")
        self.assertNotIn("!packaging/docker/**", workflow_text)
        self.assertIn("browser-extension/package.json", workflow_text)
        self.assertIn("browser-extension/package-lock.json", workflow_text)
        self.assertIn("'browser-extension/scripts/**'", workflow_text)
        steps = extract_workflow_run_steps(workflow_text)
        container_jobs = [job for job, body in steps if "check-packages.sh core-container" in body]
        self.assertCountEqual(container_jobs, ["core", "edge-arm64"])


if __name__ == "__main__":
    unittest.main()
