"""wpa_agg: labels, derived values, sorting, filtering, top-N, grouping, names, redaction."""

import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
sys.path.insert(0, str(HERE))
import wpa_agg as agg  # noqa: E402
import wpa_schema as ws  # noqa: E402
from synth import GB, MB, proc, sample_items  # noqa: E402

LIM = ws.load_limits()
KEY = b"k" * 32
SYS = {"total_bytes": 16 * GB, "available_bytes": 4 * GB, "memory_load_percent": 76}


def opts(**kw):
    base = dict(scope="both", sort="working_set", order="desc", top=15, name=None, pid=None,
                group_by_name=False, redact=False)
    base.update(kw)
    return agg.Options(**base)


def procs(items=None, **kw):
    return dict({"items": items if items is not None else sample_items(), "inaccessible": 2,
                 "exited": 1, "other_errors": 0}, **kw)


def snap(o=None, items=None, system=SYS, **kw):
    return agg.build_snapshot(system, procs(items), o or opts(), LIM, "2026-01-15T09:30:00Z", KEY, **kw)


class SystemTests(unittest.TestCase):
    def test_used_is_total_minus_available(self):
        s = agg.system_block(SYS)
        self.assertEqual(s["used_bytes"], 12 * GB)
        self.assertEqual(s["percent_used"], 75.0)
        self.assertEqual(s["memory_load_percent"], 76)  # kept separately, reported, not recomputed

    def test_percent_rounding_and_zero_total(self):
        s = agg.system_block({"total_bytes": 3, "available_bytes": 1, "memory_load_percent": 0})
        self.assertEqual(s["percent_used"], 66.7)
        z = agg.system_block({"total_bytes": 0, "available_bytes": 0, "memory_load_percent": 0})
        self.assertEqual(z["percent_used"], 0)

    def test_available_above_total_clamped(self):
        s = agg.system_block({"total_bytes": 10, "available_bytes": 20, "memory_load_percent": 0})
        self.assertEqual(s["used_bytes"], 0)

    def test_kb_inputs_are_not_used_here(self):
        # the backend reports bytes; 16 GB in bytes stays 16 GB (no KB scaling anywhere)
        self.assertEqual(agg.system_block(SYS)["total_bytes"], 16 * 1024 ** 3)


class SortFilterTests(unittest.TestCase):
    def names(self, s):
        return [(p["name"], p["pid"]) for p in s["processes"]]

    def test_default_sort_working_set_desc_with_ranks(self):
        s = snap()
        ws_values = [p["working_set_bytes"] for p in s["processes"]]
        self.assertEqual(ws_values, sorted(ws_values, reverse=True))
        self.assertEqual([p["rank"] for p in s["processes"]], list(range(1, len(ws_values) + 1)))

    def test_each_sort_key_and_order(self):
        for key, field in (("working_set", "working_set_bytes"), ("private_bytes", "private_bytes"),
                           ("pid", "pid")):
            for order in ("desc", "asc"):
                with self.subTest(key=key, order=order):
                    vals = [p[field] for p in snap(opts(sort=key, order=order))["processes"]]
                    self.assertEqual(vals, sorted(vals, reverse=order == "desc"))
        names = [p["name"].lower() for p in snap(opts(sort="name", order="asc"))["processes"]]
        self.assertEqual(names, sorted(names))

    def test_ties_break_by_pid_ascending(self):
        items = [proc("a.exe", 30, 5, 5), proc("a.exe", 10, 5, 5), proc("a.exe", 20, 5, 5)]
        s = snap(items=items)
        self.assertEqual([p["pid"] for p in s["processes"]], [10, 20, 30])

    def test_top_n(self):
        s = snap(opts(top=3))
        self.assertEqual(len(s["processes"]), 3)
        self.assertEqual(s["process_count"], len(sample_items()))
        self.assertEqual(s["top"], 3)

    def test_top_clamped_to_limit(self):
        s = snap(opts(top=10 ** 6))
        self.assertEqual(s["top"], LIM["max_top"])

    def test_name_filter_case_insensitive_substring(self):
        s = snap(opts(name="BROWSER"))
        self.assertEqual({p["name"] for p in s["processes"]}, {"browserx.exe"})
        self.assertEqual(s["process_count"], 3)  # duplicates kept, distinct pids
        self.assertEqual(s["filters"]["name"], "BROWSER")

    def test_pid_filter_exact(self):
        s = snap(opts(pid=5388))
        self.assertEqual(self.names(s), [("editorx.exe", 5388)])

    def test_name_and_pid_are_both_required(self):
        self.assertEqual(snap(opts(name="browser", pid=5388))["processes"], [])
        self.assertEqual(len(snap(opts(name="browser", pid=4188))["processes"]), 1)

    def test_no_match_is_empty_not_error(self):
        s = snap(opts(name="zzz"))
        self.assertEqual((s["processes"], s["process_count"]), ([], 0))

    def test_scope_system_and_process(self):
        s = agg.build_snapshot(SYS, None, opts(scope="system"), LIM, "t", KEY)
        self.assertEqual(s["processes"], [])
        self.assertIsNone(s["grouped"])
        self.assertIsNotNone(s["system"])
        p = agg.build_snapshot(None, procs(), opts(scope="process"), LIM, "t", KEY)
        self.assertIsNone(p["system"])
        self.assertTrue(p["processes"])


class GroupTests(unittest.TestCase):
    def test_group_sums_private_bytes_not_working_set(self):
        s = snap(opts(group_by_name=True))
        g = {row["name"]: row for row in s["grouped"]}
        self.assertEqual(g["browserx.exe"]["private_bytes"], (980 + 310 + 190) * MB)
        self.assertEqual(g["browserx.exe"]["instances"], 3)
        self.assertNotIn("working_set_bytes", g["browserx.exe"])
        self.assertEqual(s["labels"]["private_bytes"], "reported (commit, not RAM)")

    def test_group_sorted_by_commit_desc_and_case_insensitive(self):
        items = [proc("Aa.exe", 1, 1, 10), proc("aa.exe", 2, 1, 10), proc("bb.exe", 3, 1, 15)]
        rows = snap(opts(group_by_name=True), items=items)["grouped"]
        self.assertEqual([(r["name"], r["instances"]) for r in rows], [("Aa.exe", 2), ("bb.exe", 1)])

    def test_group_respects_filter_and_top(self):
        rows = snap(opts(group_by_name=True, name="x.exe", top=1))["grouped"]
        self.assertEqual(len(rows), 1)

    def test_grouped_null_when_not_requested(self):
        self.assertIsNone(snap()["grouped"])


class NameTests(unittest.TestCase):
    def test_control_and_bidi_characters_replaced(self):
        raw = "a\x00b\x1bc\u202ed\u200be\u2028f\ud800g"
        cleaned = agg.clean_name(raw, 128)
        self.assertEqual(cleaned, "a?b?c?d?e?f?g")

    def test_long_names_truncated(self):
        self.assertEqual(len(agg.clean_name("x" * 1000, 128)), 128)

    def test_non_string_name(self):
        self.assertEqual(agg.clean_name(None, 128), "?")

    def test_hostile_names_survive_build(self):
        frag = ["<scr", "ipt>alert(1)</scr", "ipt>"]
        items = [proc("".join(frag), 1, 1, 1), proc("\u202eevil\x00.exe", 2, 1, 1), proc("n" * 400, 3, 1, 1)]
        s = snap(items=items)
        self.assertTrue(all(len(p["name"]) <= 128 for p in s["processes"]))
        self.assertTrue(all("\x00" not in p["name"] and "\u202e" not in p["name"] for p in s["processes"]))
        self.assertEqual(ws.validate_snapshot(s), [])


class RedactTests(unittest.TestCase):
    def test_pseudonym_is_stable_keyed_and_not_the_name(self):
        a = agg.pseudonym(KEY, "browserx.exe")
        self.assertEqual(a, agg.pseudonym(KEY, "browserx.exe"))
        self.assertNotEqual(a, agg.pseudonym(b"z" * 32, "browserx.exe"))
        self.assertNotIn("browser", a)
        self.assertTrue(a.startswith("proc-") and len(a) == 15)
        self.assertEqual(agg.pseudonym(KEY, "BrowserX.exe"), a)  # case-insensitive like grouping

    def test_redact_applies_everywhere(self):
        leak = {"status": "ok", "entries": 3, "window_seconds": 1, "note": "n",
                "candidates": [dict(name="browserx.exe", pid=1, creation_time=1, start_bytes=1, end_bytes=2,
                                    growth_bytes=1, increases=4, window_seconds=700)],
                "growth": [dict(name="editorx.exe", kind="growth", previous_bytes=1, current_bytes=2,
                                growth_bytes=1)]}
        s = snap(opts(redact=True, group_by_name=True), leak=leak)
        text = repr(s)
        for real in ("browserx", "editorx", "buildsvc", "notesapp"):
            self.assertNotIn(real, text)
        self.assertTrue(s["redacted"])
        self.assertEqual(ws.validate_snapshot(s), [])

    def test_not_redacted_by_default(self):
        self.assertFalse(snap()["redacted"])


class SnapshotContractTests(unittest.TestCase):
    def test_validates_against_schema(self):
        for o in (opts(), opts(group_by_name=True), opts(scope="system"), opts(name="zzz")):
            with self.subTest(o=o):
                scope_system = o.scope == "system"
                s = agg.build_snapshot(SYS, None if scope_system else procs(), o, LIM, "t", KEY)
                self.assertEqual(ws.validate_snapshot(s), [])

    def test_constants_and_labels(self):
        s = snap()
        self.assertEqual(s["collector_used"], "win32-ctypes")
        self.assertEqual(s["platform"], "windows")
        self.assertEqual(s["pointer_size"], 8)
        self.assertEqual(s["labels"]["used"], "derived")
        self.assertEqual(s["labels"]["memory_load"], "reported, approximate")
        self.assertEqual(s["labels"]["total"], "reported")

    def test_counts_and_warnings(self):
        s = snap()
        self.assertEqual((s["inaccessible_process_count"], s["exited_process_count"]), (2, 1))
        self.assertEqual(s["collected_count"], len(sample_items()))
        joined = " ".join(s["warnings"])
        self.assertIn("2 processes", joined)
        self.assertIn("never elevated", joined)

    def test_notes_carry_caveats(self):
        notes = " ".join(snap()["notes"])
        self.assertIn("shared pages", notes)
        self.assertIn("not RAM", notes)
        self.assertIn("python", notes.lower())

    def test_never_exposes_a_working_set_sum(self):
        self.assertNotIn("total_working_set", repr(snap()))

    def test_max_processes_truncation_warns(self):
        lim = dict(LIM, max_processes=100)
        items = [proc("p%d.exe" % i, i + 1, 1 + i % 7, 1) for i in range(150)]
        s = agg.build_snapshot(SYS, procs(items), opts(top=500), lim, "t", KEY)
        self.assertEqual(s["collected_count"], 100)
        self.assertIn("100", " ".join(s["warnings"]))

    def test_deterministic(self):
        self.assertEqual(snap(), snap())

    def test_400_plus_processes_fast(self):
        import time
        items = [proc("p%d.exe" % (i % 40), i + 1, (i * 7) % 900, (i * 3) % 500) for i in range(600)]
        t = time.monotonic()
        snap(opts(group_by_name=True, top=500), items=items)
        self.assertLess(time.monotonic() - t, 1.0)


if __name__ == "__main__":
    unittest.main()
