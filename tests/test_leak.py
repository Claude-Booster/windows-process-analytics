"""wpa_leak: instance-level rules, churn, boot reset, expiry, bounds, corrupt history."""

import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
sys.path.insert(0, str(HERE))
import wpa_leak as lk  # noqa: E402
import wpa_schema as ws  # noqa: E402
from synth import MB, proc  # noqa: E402

LIM = ws.load_limits()
T0 = 1_800_000_000
BOOT = T0 - 7200


def entry(t, *procs_):
    return lk.make_entry(t, list(procs_), LIM)


def series(values_mb, step=180, pid=100, name="grower.exe", ctime=555):
    """One entry per value, one instance."""
    return [entry(T0 + i * step, proc(name, pid, 1, v, ctime=ctime)) for i, v in enumerate(values_mb)]


def analyze(entries, **lim):
    return lk.analyze(entries, dict(LIM, **lim))


class RuleTests(unittest.TestCase):
    def test_candidate_needs_four_increases_ten_minutes_and_growth(self):
        e = series([100, 130, 160, 190, 220])  # 4 increases, 720 s, +120 MB (120%)
        r = analyze(e)
        self.assertEqual(r["status"], "ok")
        self.assertEqual(len(r["candidates"]), 1)
        c = r["candidates"][0]
        self.assertEqual((c["name"], c["pid"], c["increases"], c["window_seconds"]), ("grower.exe", 100, 4, 720))
        self.assertEqual(c["growth_bytes"], 120 * MB)

    def test_three_increases_not_enough(self):
        self.assertEqual(analyze(series([100, 150, 200, 250]))["candidates"], [])

    def test_window_under_ten_minutes_not_enough(self):
        self.assertEqual(analyze(series([100, 150, 200, 250, 300], step=100))["candidates"], [])  # 400 s
        self.assertEqual(len(analyze(series([100, 150, 200, 250, 300], step=150))["candidates"]), 1)  # 600 s

    def test_growth_floor_is_max_of_64mb_and_ten_percent(self):
        self.assertEqual(analyze(series([100, 110, 120, 130, 140]))["candidates"], [])  # +40 MB < 64
        small_pct = analyze(series([2000, 2020, 2040, 2060, 2080]))  # +80 MB but 4% < 10%
        self.assertEqual(small_pct["candidates"], [])
        self.assertEqual(len(analyze(series([2000, 2070, 2140, 2210, 2280]))["candidates"]), 1)  # +280 = 14%

    def test_a_dip_breaks_the_run(self):
        self.assertEqual(analyze(series([100, 200, 300, 250, 400, 500, 600]))["candidates"], [])
        r = analyze(series([100, 200, 300, 250, 400, 500, 600, 700]))
        self.assertEqual(r["candidates"][0]["increases"], 4)
        self.assertEqual(r["candidates"][0]["start_bytes"], 250 * MB)
    def test_flat_step_breaks_the_run(self):
        self.assertEqual(analyze(series([100, 200, 300, 300, 400, 500]))["candidates"], [])

    def test_run_counts_back_from_latest_only(self):
        r = analyze(series([50, 60, 70, 200, 300, 400, 500, 600]))
        c = r["candidates"][0]
        self.assertEqual(c["increases"], 7)

    def test_thresholds_are_configurable_within_limits(self):
        e = series([100, 130, 160])
        r = analyze(e, leak_min_increases=2, leak_min_window_seconds=60, leak_min_growth_bytes=MB)
        self.assertEqual(len(r["candidates"]), 1)

    def test_pid_reuse_is_a_different_instance(self):
        a = entry(T0, proc("x.exe", 7, 1, 100, ctime=1))
        b = entry(T0 + 200, proc("x.exe", 7, 1, 200, ctime=2))  # same pid, new process
        c = entry(T0 + 400, proc("x.exe", 7, 1, 300, ctime=2))
        d = entry(T0 + 600, proc("x.exe", 7, 1, 400, ctime=2))
        e = entry(T0 + 800, proc("x.exe", 7, 1, 500, ctime=2))
        r = analyze([a, b, c, d, e])
        self.assertEqual(r["candidates"], [])  # new instance only has 3 increases

    def test_instance_missing_from_an_entry_breaks_continuity(self):
        e = series([100, 160, 220, 280, 340, 400])
        e[3] = entry(T0 + 3 * 180)  # instance absent
        self.assertEqual(analyze(e)["candidates"], [])

    def test_candidate_note_is_cautious(self):
        note = analyze(series([100, 130, 160, 190, 220]))["note"]
        self.assertIn("candidate for investigation", note)
        self.assertIn("not a diagnosis", note)
        self.assertIn("VMMap", note)
        self.assertIn("Performance Monitor", note)


class ChurnTests(unittest.TestCase):
    def test_name_growth_with_changed_instances_is_churn_never_candidate(self):
        a = entry(T0, proc("tabs.exe", 1, 1, 100), proc("tabs.exe", 2, 1, 100))
        b = entry(T0 + 200, proc("tabs.exe", 1, 1, 100), proc("tabs.exe", 3, 1, 400))
        r = analyze([a, b])
        self.assertEqual(r["candidates"], [])
        self.assertEqual([(g["name"], g["kind"]) for g in r["growth"]], [("tabs.exe", "growth_with_instance_churn")])
        self.assertEqual(r["growth"][0]["growth_bytes"], 300 * MB)

    def test_same_instances_growth_kind_growth(self):
        a = entry(T0, proc("one.exe", 1, 1, 100))
        b = entry(T0 + 60, proc("one.exe", 1, 1, 300))
        self.assertEqual(analyze([a, b])["growth"][0]["kind"], "growth")

    def test_small_growth_ignored(self):
        a = entry(T0, proc("one.exe", 1, 1, 100))
        b = entry(T0 + 60, proc("one.exe", 1, 1, 120))
        self.assertEqual(analyze([a, b])["growth"], [])

    def test_building_with_one_entry(self):
        r = analyze([entry(T0, proc("a.exe", 1, 1, 1))])
        self.assertEqual((r["status"], r["entries"], r["candidates"], r["growth"]), ("building", 1, [], []))


class HistoryTests(unittest.TestCase):
    def load(self, raw, now=T0 + 100, boot=BOOT):
        return lk.load_history(raw, now, boot, LIM)

    def test_roundtrip(self):
        e = series([100, 130], step=60)
        raw = lk.serialize(BOOT, e)
        entries, warns = self.load(raw)
        self.assertEqual(entries, e)
        self.assertEqual(warns, [])

    def test_missing_history_is_fine(self):
        self.assertEqual(self.load(None), ([], []))

    def test_reboot_resets(self):
        raw = lk.serialize(BOOT - 5000, series([100, 130]))
        entries, warns = self.load(raw)
        self.assertEqual(entries, [])
        self.assertTrue(any("restart" in w for w in warns))

    def test_small_boot_jitter_is_same_boot(self):
        raw = lk.serialize(BOOT + 3, series([100, 130], step=60))
        self.assertEqual(len(self.load(raw)[0]), 2)

    def test_older_than_24h_dropped(self):
        old = entry(T0 - 86401 + 100, proc("a.exe", 1, 1, 1))
        fresh = entry(T0 + 50, proc("a.exe", 1, 1, 2))
        entries, _ = self.load(lk.serialize(BOOT, [old, fresh]))
        self.assertEqual(entries, [fresh])

    def test_future_entries_dropped(self):
        fut = entry(T0 + 10_000, proc("a.exe", 1, 1, 1))
        entries, warns = self.load(lk.serialize(BOOT, [fut]))
        self.assertEqual(entries, [])
        self.assertTrue(warns)

    def test_corrupt_inputs_ignored_with_warning(self):
        good = lk.serialize(BOOT, series([100, 130], step=60))
        cases = [b"{not json", b"[]", b"null", b'{"version": 9}', b'{"version":1,"boot_epoch":"x","entries":[]}',
                 b'{"version":1,"boot_epoch":%d,"entries":"zzz"}' % BOOT, b"\xff\xfe\x00", b"",
                 b"[" * 5000, good[:20]]
        for raw in cases:
            with self.subTest(raw=raw[:20]):
                entries, warns = self.load(raw)
                self.assertEqual(entries, [])
                self.assertTrue(warns)

    def test_bad_entries_dropped_good_kept(self):
        good = entry(T0 + 10, proc("a.exe", 1, 1, 5))
        doc = {"version": 1, "boot_epoch": BOOT, "entries": [
            {"t": "x", "instances": []},
            {"t": T0 + 20, "instances": [[1, 2, "n"]]},
            {"t": T0 + 20, "instances": [[1, 2, "n", -5]]},
            {"t": T0 + 20, "instances": [["a", 2, "n", 5]]},
            {"t": T0 + 20, "instances": [[True, 2, "n", 5]]},
            {"t": T0 + 20, "instances": [[1, 2, 7, 5]]},
            {"t": T0 + 20, "instances": "x"},
            "junk", good]}
        entries, warns = self.load(json.dumps(doc).encode())
        self.assertEqual(entries, [good])
        self.assertTrue(warns)

    def test_non_increasing_times_dropped(self):
        a = entry(T0 + 50, proc("a.exe", 1, 1, 1))
        b = entry(T0 + 40, proc("a.exe", 1, 1, 2))
        entries, warns = self.load(lk.serialize(BOOT, [a, b]))
        self.assertEqual(entries, [a])
        self.assertTrue(warns)

    def test_hostile_names_in_history_are_cleaned_not_executed(self):
        frag = "__imp" + "ort__('o" + "s')"
        doc = {"version": 1, "boot_epoch": BOOT, "entries": [
            {"t": T0 + 5, "instances": [[1, 2, frag + "\x00\u202e", 5]]}]}
        entries, _ = self.load(json.dumps(doc).encode())
        name = entries[0]["instances"][0][2]
        self.assertNotIn("\x00", name)
        self.assertNotIn("\u202e", name)

    def test_oversized_instance_lists_and_long_names_trimmed(self):
        big = {"version": 1, "boot_epoch": BOOT, "entries": [{"t": T0 + 5, "instances": [
            [i + 1, 1, "n" * 500, 1000 + i] for i in range(400)]}]}
        entries, _ = self.load(json.dumps(big).encode())
        inst = entries[0]["instances"]
        self.assertEqual(len(inst), LIM["history_instances_per_entry"])
        self.assertTrue(all(len(i[2]) <= LIM["max_name_chars"] for i in inst))


class BoundTests(unittest.TestCase):
    def test_make_entry_keeps_top_50_by_private_bytes(self):
        items = [proc("p%d.exe" % i, i + 1, 1, i + 1) for i in range(200)]
        e = lk.make_entry(T0, items, LIM)
        self.assertEqual(len(e["instances"]), 50)
        self.assertEqual(e["instances"][0][3], 200 * MB)
        self.assertEqual(min(i[3] for i in e["instances"]), 151 * MB)

    def test_append_caps_entry_count_at_24(self):
        entries = []
        for i in range(40):
            entries = lk.append(entries, entry(T0 + i, proc("a.exe", 1, 1, i + 1)), LIM)
        self.assertEqual(len(entries), 24)
        self.assertEqual(entries[-1]["t"], T0 + 39)

    def test_serialized_size_capped(self):
        lim = dict(LIM, history_max_bytes=4096)
        entries = []
        for i in range(24):
            items = [proc("process%d.exe" % j, j + 1, 1, j + 1) for j in range(50)]
            entries = lk.append(entries, lk.make_entry(T0 + i, items, lim), lim)
        self.assertLessEqual(len(lk.serialize(BOOT, entries)), 4096)
        self.assertGreaterEqual(len(entries), 1)

    def test_same_second_append_replaces_last(self):
        a = entry(T0, proc("a.exe", 1, 1, 1))
        b = entry(T0, proc("a.exe", 1, 1, 2))
        self.assertEqual(lk.append([a], b, LIM), [b])

    def test_boot_epoch_from_uptime(self):
        self.assertEqual(lk.boot_epoch(T0, 7_200_000), BOOT)

    def test_same_boot_tolerance(self):
        self.assertTrue(lk.same_boot(BOOT, BOOT + 100))
        self.assertFalse(lk.same_boot(BOOT, BOOT + 100000))


if __name__ == "__main__":
    unittest.main()
