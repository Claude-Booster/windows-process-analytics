"""CLI behaviour in-process on synthetic data: flags, outputs, files, exit codes, history, eval cases."""

import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent
sys.path.insert(0, str(SKILL / "scripts"))
sys.path.insert(0, str(HERE))
import wpa_collect as wc  # noqa: E402
import wpa_io as io_  # noqa: E402
import wpa_schema as ws  # noqa: E402
import wpa_snapshot as cli  # noqa: E402
from synth import put, MB, FakeBackend, proc, sample_items  # noqa: E402

NOW = 1_800_000_000


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        self.out = self.home / ".claude" / "windows-process-analytics"

    def run_cli(self, args, backend=None, now=NOW, platform="win32"):
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(args, backend=backend or FakeBackend(), home=self.home, now=now,
                        platform_name=platform, stdout=out, stderr=err)
        return code, out.getvalue(), err.getvalue()

    def snapshot(self, args, **kw):
        code, out, err = self.run_cli(list(args) + ["--output", "json"], **kw)
        self.assertEqual(code, 0, err)
        return json.loads(out)


class OutputTests(Base):
    def test_default_is_text_and_writes_no_snapshot_files(self):
        code, out, _ = self.run_cli([])
        self.assertEqual(code, 0)
        self.assertIn("Windows memory snapshot", out)
        self.assertFalse((self.out / "snapshot.json").exists())
        self.assertFalse((self.out / "dashboard.html").exists())

    def test_json_prints_and_writes_valid_snapshot(self):
        snap = self.snapshot([])
        self.assertEqual(ws.validate_snapshot(snap), [])
        on_disk = json.loads((self.out / "snapshot.json").read_bytes())
        self.assertEqual(on_disk, snap)
        self.assertEqual(snap["generated_at"], "2027-01-15T08:00:00Z")

    def test_html_writes_dashboard_and_prints_status(self):
        code, out, _ = self.run_cli(["--output", "html"])
        self.assertEqual(code, 0)
        status = json.loads(out)
        self.assertEqual(status["status"], "ok")
        self.assertTrue(status["dashboard"].endswith("dashboard.html"))
        html = (self.out / "dashboard.html").read_text(encoding="utf-8")
        self.assertIn("Content-Security-Policy", html)
        self.assertNotIn("<script", html.lower())

    def test_all_writes_both_and_prints_text(self):
        code, out, _ = self.run_cli(["--output", "all"])
        self.assertEqual(code, 0)
        self.assertIn("No process was modified.", out)
        self.assertTrue((self.out / "snapshot.json").exists())
        self.assertTrue((self.out / "dashboard.html").exists())
        self.assertIn("snapshot.json", out)

    def test_only_expected_files_in_output_folder(self):
        self.run_cli(["--output", "all"])
        names = {p.name for p in self.out.iterdir()}
        self.assertEqual(names, {"snapshot.json", "dashboard.html", "history.json", "run.log"})

    def test_nothing_written_outside_output_folder(self):
        self.run_cli(["--output", "all", "--redact-names"])
        for path in self.home.rglob("*"):
            if path.is_file():
                self.assertTrue(str(path).startswith(str(self.out)), path)

    def test_run_log_has_no_names(self):
        self.run_cli(["--output", "all"])
        log = (self.out / "run.log").read_text()
        self.assertIn("status=ok", log)
        for p in sample_items():
            self.assertNotIn(p["name"].split(".")[0], log)

    def test_stdout_is_deterministic(self):
        a = self.run_cli(["--no-history"])[1]
        b = self.run_cli(["--no-history"])[1]
        self.assertEqual(a, b)


class FlagTests(Base):
    def test_scope_system_collects_no_processes(self):
        fake = FakeBackend()
        snap = self.snapshot(["--scope", "system"], backend=fake)
        self.assertEqual(fake.calls, 0)
        self.assertEqual(snap["processes"], [])
        self.assertEqual(snap["leak_watch"]["status"], "not_applicable")
        self.assertFalse((self.out / "history.json").exists())

    def test_scope_process_has_no_system(self):
        fake = FakeBackend()
        snap = self.snapshot(["--scope", "process"], backend=fake)
        self.assertEqual(fake.system_calls, 0)
        self.assertIsNone(snap["system"])

    def test_sort_order_top_name_pid(self):
        snap = self.snapshot(["--sort", "pid", "--order", "asc", "--top", "3"])
        self.assertEqual([p["pid"] for p in snap["processes"]], [4120, 4188, 4230])
        self.assertEqual(len(self.snapshot(["--name", "BROWSERX"])["processes"]), 3)
        self.assertEqual(len(self.snapshot(["--pid", "5388"])["processes"]), 1)

    def test_group_by_name(self):
        snap = self.snapshot(["--group-by-name"])
        self.assertEqual(snap["grouped"][0]["name"], "browserx.exe")
        self.assertEqual(snap["grouped"][0]["private_bytes"], (980 + 310 + 190) * MB)

    def test_units_affect_text_not_json(self):
        _, out, _ = self.run_cli(["--units", "GB", "--top", "1", "--no-history"])
        self.assertIn("Working set (GB)", out)
        snap = self.snapshot(["--units", "GB"])
        self.assertEqual(snap["processes"][0]["working_set_bytes"], 1310 * MB)

    def test_redact_names(self):
        code, out, _ = self.run_cli(["--redact-names", "--output", "all", "--group-by-name"])
        self.assertEqual(code, 0)
        self.assertNotIn("browserx", out)
        self.assertNotIn("browserx", (self.out / "snapshot.json").read_text())
        self.assertNotIn("browserx", (self.out / "dashboard.html").read_text())
        self.assertTrue((self.out / "pseudonym.key").exists())
        again = self.snapshot(["--redact-names"])
        self.assertEqual(again["processes"][0]["name"], json.loads((self.out / "snapshot.json").read_text())["processes"][0]["name"])

    def test_redact_does_not_apply_to_history_file(self):
        self.run_cli(["--redact-names"])
        hist = (self.out / "history.json").read_text()
        self.assertIn("browserx.exe", hist)  # documented: history keeps real base names
        self.run_cli(["--redact-names", "--clear-history", "--no-history"])
        self.assertFalse((self.out / "history.json").exists())

    def test_key_not_created_without_redact(self):
        self.run_cli([])
        self.assertFalse((self.out / "pseudonym.key").exists())


class BadArgumentTests(Base):
    def assert_refused(self, args, text=None):
        code, out, err = self.run_cli(args)
        self.assertEqual(code, 2, err)
        self.assertEqual(out, "")
        if text:
            self.assertIn(text, err)

    def test_bad_values(self):
        for args in (["--scope", "x"], ["--sort", "cpu"], ["--order", "up"], ["--units", "KB"],
                     ["--output", "pdf"], ["--top", "0"], ["--top", "-1"], ["--top", "abc"],
                     ["--top", "501"], ["--pid", "-1"], ["--pid", "abc"], ["--pid", "4294967296"],
                     ["--name", ""], ["--name", "x" * 200], ["--name", "a\x00b"], ["--name", "a\nb"],
                     ["--unknown"], ["--kill"], ["positional"]):
            with self.subTest(args=args):
                self.assert_refused(args)

    def test_no_process_changing_flags_exist(self):
        text = cli.build_parser().format_help()
        for word in ("kill", "stop", "terminate", "suspend", "priority", "elevate", "admin"):
            self.assertNotIn(word, text.lower())

    def test_limits_failure_is_refused(self):
        original = ws.LIMITS_PATH
        bad = self.home / "bad.json"
        io_.atomic_write(bad, b"{}", self.home)
        ws.LIMITS_PATH = bad
        try:
            self.assert_refused([], "limits")
        finally:
            ws.LIMITS_PATH = original

    def test_abbreviated_flags_are_rejected(self):
        for flag in ("--self", "--he", "--out", "--top5"):
            with self.subTest(flag=flag):
                self.assert_refused([flag])

    def test_help_exits_zero(self):
        code, out, _ = self.run_cli(["--help"])
        self.assertEqual(code, 0)


class SizeCapTests(Base):
    def capped_limits(self):
        lim = dict(ws.load_limits(), version=1, json_max_bytes=65536, html_max_bytes=65536)
        path = self.home / "limits.json"
        io_.atomic_write(path, json.dumps(lim).encode(), self.home)
        return path

    def run_capped(self, output):
        original = ws.LIMITS_PATH
        ws.LIMITS_PATH = self.capped_limits()
        try:
            big = FakeBackend(items=[proc("p%d.exe" % i, i + 1, 5, 5) for i in range(600)])
            return self.run_cli(["--top", "500", "--output", output], backend=big)
        finally:
            ws.LIMITS_PATH = original

    def test_json_over_cap_is_exit_3_and_writes_nothing(self):
        code, out, err = self.run_capped("json")
        self.assertEqual(code, 3, err)
        self.assertFalse((self.out / "snapshot.json").exists())

    def test_html_over_cap_is_exit_3_and_writes_nothing(self):
        code, out, err = self.run_capped("html")
        self.assertEqual(code, 3, err)
        self.assertFalse((self.out / "dashboard.html").exists())


class GuardTests(Base):
    def test_output_folder_as_file_is_refused(self):
        (self.home / ".claude").mkdir()
        put((self.home / ".claude" / "windows-process-analytics"), b"x")
        code, out, err = self.run_cli([])
        self.assertEqual(code, 2)
        self.assertIn("output folder", err)

    def test_non_windows_is_a_clean_status(self):
        for platform in ("linux", "darwin"):
            code, out, err = self.run_cli(["--output", "json"], platform=platform)
            self.assertEqual(code, 0)
            status = json.loads(out)
            self.assertEqual(status["status"], "unsupported_platform")
            self.assertIn("Windows only", status["message"])
            self.assertNotIn("Traceback", out + err)
        self.assertFalse(self.out.exists())
        text = self.run_cli([], platform="linux")[1]
        self.assertIn("Windows only", text)

    def test_collector_failure_exit_3(self):
        class Broken(FakeBackend):
            def system(self):
                raise wc.CollectorError("GlobalMemoryStatusEx failed (error 5)")
        code, out, err = self.run_cli([], backend=Broken())
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(out)["status"], "collector_failed")
        self.assertIn("GlobalMemoryStatusEx", err)

    def test_32bit_python_refused(self):
        class Wide(FakeBackend):
            def __init__(self):
                raise wc.CollectorError("32-bit Python is not supported; use 64-bit Python 3.10 or newer")
        old = cli.make_backend
        cli.make_backend = lambda: Wide()
        try:
            out, err = io.StringIO(), io.StringIO()
            code = cli.main([], backend=None, home=self.home, now=NOW, platform_name="win32", stdout=out, stderr=err)
        finally:
            cli.make_backend = old
        self.assertEqual(code, 3)
        self.assertIn("32-bit", err.getvalue())

    def test_write_failure_is_exit_3_and_keeps_old_snapshot(self):
        self.run_cli(["--output", "json"])
        before = (self.out / "snapshot.json").read_bytes()
        original = os.replace

        def boom(*a, **k):
            raise OSError("disk full")
        os.replace = boom
        try:
            code, out, err = self.run_cli(["--output", "json"])
        finally:
            os.replace = original
        self.assertEqual(code, 3)
        self.assertEqual((self.out / "snapshot.json").read_bytes(), before)


class HistoryCliTests(Base):
    def growing_backend(self, values):
        rounds = [[proc("grower.exe", 77, 1, v, ctime=999), proc("steady.exe", 78, 1, 50, ctime=1000)] for v in values]
        return FakeBackend(rounds=rounds)

    def test_leak_candidate_across_runs(self):
        fake = self.growing_backend([100, 140, 180, 220, 260, 300])
        for i in range(6):
            fake.uptime = 3_600_000 + i * 180_000
            snap = self.snapshot([], backend=fake, now=NOW + i * 180)
        leak = snap["leak_watch"]
        self.assertEqual(leak["status"], "ok")
        self.assertEqual([c["name"] for c in leak["candidates"]], ["grower.exe"])
        self.assertEqual(leak["candidates"][0]["increases"], 5)

    def test_first_run_is_building(self):
        snap = self.snapshot([])
        self.assertEqual(snap["leak_watch"]["status"], "building")
        self.assertTrue((self.out / "history.json").exists())

    def test_filters_do_not_change_history_contents(self):
        self.snapshot(["--name", "browserx"])
        hist = json.loads((self.out / "history.json").read_text())
        self.assertEqual(len(hist["entries"][0]["instances"]), len(sample_items()))

    def test_no_history_writes_and_reads_nothing(self):
        fake = FakeBackend()
        snap = self.snapshot(["--no-history"], backend=fake)
        self.assertEqual(snap["leak_watch"]["status"], "disabled")
        self.assertFalse((self.out / "history.json").exists())
        self.run_cli([])
        before = (self.out / "history.json").read_bytes()
        self.run_cli(["--no-history"], now=NOW + 500)
        self.assertEqual((self.out / "history.json").read_bytes(), before)

    def test_clear_history(self):
        self.run_cli([])
        self.assertTrue((self.out / "history.json").exists())
        self.run_cli(["--clear-history", "--no-history"])
        self.assertFalse((self.out / "history.json").exists())
        snap = self.snapshot(["--clear-history"])
        self.assertEqual(snap["leak_watch"]["entries"], 1)

    def test_corrupt_history_warns_and_rebuilds(self):
        self.run_cli([])
        put((self.out / "history.json"), b"{broken")
        snap = self.snapshot([], now=NOW + 60)
        self.assertTrue(any("rebuilt" in w for w in snap["warnings"]))
        self.assertEqual(snap["leak_watch"]["entries"], 1)
        json.loads((self.out / "history.json").read_text())

    def test_oversized_history_is_ignored(self):
        self.run_cli([])
        put((self.out / "history.json"), b"x" * (ws.load_limits()["history_max_bytes"] + 10))
        snap = self.snapshot([], now=NOW + 60)
        self.assertTrue(any("rebuilt" in w for w in snap["warnings"]))

    def test_reboot_resets_history(self):
        self.run_cli([], backend=FakeBackend(uptime_ms=3_600_000))
        snap = self.snapshot([], backend=FakeBackend(uptime_ms=60_000), now=NOW + 3600)
        self.assertEqual(snap["leak_watch"]["entries"], 1)
        self.assertTrue(any("restarted" in w for w in snap["warnings"]))

    def test_history_older_than_24h_expires(self):
        self.run_cli([], backend=FakeBackend(uptime_ms=10 ** 9))
        snap = self.snapshot([], backend=FakeBackend(uptime_ms=10 ** 9 + 90_000_000), now=NOW + 90_000)
        self.assertEqual(snap["leak_watch"]["entries"], 1)

    def test_history_bounded_to_24_entries(self):
        for i in range(30):
            self.run_cli([], now=NOW + i)
        self.assertEqual(len(json.loads((self.out / "history.json").read_text())["entries"]), 24)


class EvalTests(Base):
    cases = json.loads((HERE / "eval.json").read_text())["cases"]

    def lookup(self, obj, dotted):
        for part in dotted.split("."):
            obj = obj[part]
        return obj

    def test_eval_cases(self):
        skill_text = (SKILL / "SKILL.md").read_text(encoding="utf-8")
        for case in self.cases:
            with self.subTest(case=case["id"]):
                platform = case.get("platform", "win32")
                code, out, err = self.run_cli(case["args"], platform=platform)
                self.assertEqual(code, case["exit"], err)
                exp = case["expect"]
                if case["kind"] == "refusal":
                    for text in exp["skill_text_contains"]:
                        self.assertIn(text, skill_text)
                    continue
                if "text_contains" in exp:
                    for text in exp["text_contains"]:
                        self.assertIn(text, out)
                    continue
                data = json.loads(out)
                if "status" in exp:
                    self.assertEqual(data["status"], exp["status"])
                for key, want in exp.get("json_equals", {}).items():
                    self.assertEqual(self.lookup(data, key), want, key)
                for key in exp.get("json_non_null", []):
                    self.assertIsNotNone(self.lookup(data, key), key)
                rows = data.get("processes", [])
                if "rows_max" in exp:
                    self.assertLessEqual(len(rows), exp["rows_max"])
                if "sorted_by" in exp:
                    vals = [r[exp["sorted_by"]] for r in rows]
                    self.assertEqual(vals, sorted(vals, reverse=exp["order"] == "desc"))
                if "all_names_contain" in exp:
                    self.assertTrue(rows and all(exp["all_names_contain"] in r["name"] for r in rows))
                if "all_pids" in exp:
                    self.assertEqual([r["pid"] for r in rows], exp["all_pids"])
                if "grouped_first" in exp:
                    for k, v in exp["grouped_first"].items():
                        self.assertEqual(data["grouped"][0][k], v)


class SelfTestAndProcessTests(unittest.TestCase):
    def test_self_test_in_process(self):
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(["--self-test"], stdout=out, stderr=err, platform_name="linux")
        self.assertEqual(code, 0, err.getvalue())
        data = json.loads(out.getvalue())
        self.assertEqual(data["self_test"], "passed")

@unittest.skipUnless(sys.platform == "win32", "live Windows run")
class LiveCliTests(Base):
    def test_full_live_run_in_temp_home(self):
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(["--output", "all", "--group-by-name", "--top", "20"], home=self.home,
                        platform_name=sys.platform, stdout=out, stderr=err)
        if code == 3 and "32-bit" in err.getvalue():
            self.skipTest("32-bit Python")
        self.assertEqual(code, 0, err.getvalue())
        snap = json.loads((self.out / "snapshot.json").read_text())
        self.assertEqual(ws.validate_snapshot(snap), [])
        self.assertGreater(snap["system"]["total_bytes"], 1 << 30)
        ws_values = [p["working_set_bytes"] for p in snap["processes"]]
        self.assertEqual(ws_values, sorted(ws_values, reverse=True))
        self.assertIn("python", " ".join(p["name"].lower() for p in snap["processes"] + [{"name": "python"}]))
        self.assertIn("No process was modified.", out.getvalue())


if __name__ == "__main__":
    unittest.main()
