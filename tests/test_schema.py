"""wpa_schema: fail-closed limits and the snapshot schema checker."""

import copy
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
sys.path.insert(0, str(HERE))
from synth import put  # noqa: E402
import wpa_schema as ws  # noqa: E402

GOOD = json.loads((HERE.parent / "data" / "limits.json").read_text())


class LimitsTests(unittest.TestCase):
    def test_shipped_file_valid(self):
        lim = ws.load_limits()
        self.assertEqual(lim["default_top"], 15)
        self.assertEqual(lim["history_max_entries"], 24)
        self.assertEqual(lim["history_instances_per_entry"], 50)
        self.assertEqual(lim["history_max_age_seconds"], 86400)
        self.assertEqual(lim["leak_min_increases"], 4)
        self.assertEqual(lim["leak_min_window_seconds"], 600)
        self.assertEqual(lim["leak_min_growth_bytes"], 64 * 1024 * 1024)
        self.assertEqual(lim["leak_min_growth_percent"], 10)

    def test_missing_key_refused(self):
        bad = copy.deepcopy(GOOD)
        del bad["max_top"]
        with self.assertRaises(ws.LimitsError):
            ws.validate_limits(bad)

    def test_extra_key_refused(self):
        bad = dict(GOOD, surprise=1)
        with self.assertRaises(ws.LimitsError):
            ws.validate_limits(bad)

    def test_wrong_types_refused(self):
        for value in ("5", 5.0, True, None, [5]):
            with self.subTest(value=value):
                with self.assertRaises(ws.LimitsError):
                    ws.validate_limits(dict(GOOD, max_top=value))

    def test_every_key_bounds_enforced(self):
        for key, (low, high) in ws.LIMIT_BOUNDS.items():
            for value in (low - 1, high + 1):
                with self.subTest(key=key, value=value):
                    with self.assertRaises(ws.LimitsError):
                        ws.validate_limits(dict(GOOD, **{key: value}))

    def test_bounds_edges_accepted(self):
        for key, (low, high) in ws.LIMIT_BOUNDS.items():
            if key == "default_top":
                continue
            for value in (low, high):
                with self.subTest(key=key, value=value):
                    ws.validate_limits(dict(GOOD, **{key: value}, default_top=1))

    def test_default_top_above_max_refused(self):
        with self.assertRaises(ws.LimitsError):
            ws.validate_limits(dict(GOOD, default_top=100, max_top=50))

    def test_not_object_and_bad_version(self):
        with self.assertRaises(ws.LimitsError):
            ws.validate_limits([])
        with self.assertRaises(ws.LimitsError):
            ws.validate_limits(dict(GOOD, version=2))

    def test_missing_or_corrupt_file_refused(self):
        with self.assertRaises(ws.LimitsError):
            ws.load_limits(HERE / "nope.json")
        bad = HERE / "_tmp_bad_limits.json"
        put(bad, b"{not json")
        try:
            with self.assertRaises(ws.LimitsError):
                ws.load_limits(bad)
        finally:
            bad.unlink()


class CheckerTests(unittest.TestCase):
    schema = {
        "type": "object", "required": ["a"],
        "properties": {
            "a": {"type": "integer", "minimum": 1, "maximum": 5},
            "b": {"type": ["string", "null"], "enum": ["x", None]},
            "c": {"type": "array", "items": {"type": "object", "required": ["k"]}},
            "d": {"const": "v"},
        }}

    def check(self, obj):
        return ws.validate_snapshot(obj, self.schema)

    def test_valid(self):
        self.assertEqual(self.check({"a": 3, "b": None, "c": [{"k": 1}], "d": "v"}), [])

    def test_problems(self):
        self.assertTrue(self.check({}))
        self.assertTrue(self.check({"a": 0}))
        self.assertTrue(self.check({"a": 6}))
        self.assertTrue(self.check({"a": True}))
        self.assertTrue(self.check({"a": 2, "b": "y"}))
        self.assertTrue(self.check({"a": 2, "c": [{}]}))
        self.assertTrue(self.check({"a": 2, "d": "w"}))
        self.assertTrue(self.check([]))

    def test_messages_do_not_echo_values(self):
        msgs = " ".join(self.check({"a": 2, "b": "SECRET-VALUE"}))
        self.assertNotIn("SECRET-VALUE", msgs)

    def test_shipped_schema_loads_and_requires_core_keys(self):
        schema = ws.load_schema()
        for key in ("system", "processes", "leak_watch", "labels", "collector_used"):
            self.assertIn(key, schema["required"])
        self.assertTrue(ws.validate_snapshot({}))


if __name__ == "__main__":
    unittest.main()
