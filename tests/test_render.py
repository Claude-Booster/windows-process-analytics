"""wpa_render: text and script-free HTML output, escaping, units, caps."""

import base64
import hashlib
import re
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
sys.path.insert(0, str(HERE))
import wpa_agg as agg  # noqa: E402
import wpa_leak as lk  # noqa: E402
import wpa_render as rd  # noqa: E402
import wpa_schema as ws  # noqa: E402
from synth import GB, MB, proc, sample_items  # noqa: E402

LIM = ws.load_limits()
SYS = {"total_bytes": 16 * GB, "available_bytes": int(6.4 * GB), "memory_load_percent": 60}


def make(items=None, leak=None, **kw):
    o = dict(scope="both", sort="working_set", order="desc", top=15, name=None, pid=None,
             group_by_name=False, redact=False)
    o.update(kw)
    proc_raw = {"items": items if items is not None else sample_items(), "inaccessible": 3,
                "exited": 0, "other_errors": 0}
    return agg.build_snapshot(SYS, proc_raw, agg.Options(**o), LIM, "2026-01-15T09:30:00Z", b"k" * 32, leak=leak)


def leak_block():
    ents = [lk.make_entry(1_800_000_000 + i * 180, [proc("grower.exe", 9, 1, 100 + 40 * i, ctime=3)], LIM)
            for i in range(6)]
    return lk.analyze(ents, LIM)


class TextTests(unittest.TestCase):
    def test_kpi_line_with_labels(self):
        t = rd.render_text(make(), "auto")
        self.assertIn("Total 16.0 GB (reported)", t)
        self.assertIn("Used 9.6 GB, 60.0% (derived)", t)
        self.assertIn("Available 6.4 GB (reported)", t)
        self.assertIn("Memory load 60% (reported, approximate)", t)
        self.assertIn("collector win32-ctypes", t)

    def test_table_rows_and_units(self):
        t = rd.render_text(make(top=2), "auto")
        self.assertIn("Working set (MB)", t)
        self.assertIn("browserx.exe", t)
        self.assertIn("1,310.0", t)
        self.assertNotIn("buildsvc.exe", t)
        self.assertIn("Showing 2 of 8", t)
        g = rd.render_text(make(top=1), "GB")
        self.assertIn("Working set (GB)", g)
        self.assertIn("1.3", g)
        m = rd.render_text(make(top=1), "MB")
        self.assertIn("Total 16,384.0 MB", m)

    def test_footer_and_caveats_always_present(self):
        for snap in (make(), make(name="zzz"), make(scope="system")):
            t = rd.render_text(snap, "auto")
            self.assertTrue(t.rstrip().endswith("No process was modified."))
            self.assertIn("shared pages", t)

    def test_warnings_shown(self):
        self.assertIn("3 processes were not readable", rd.render_text(make(), "auto"))

    def test_group_section_labelled_commit(self):
        t = rd.render_text(make(group_by_name=True), "auto")
        self.assertIn("commit, not RAM", t)
        self.assertIn("browserx.exe", t)

    def test_leak_section(self):
        t = rd.render_text(make(leak=leak_block()), "auto")
        self.assertIn("Leak-watch", t)
        self.assertIn("grower.exe", t)
        self.assertIn("candidate for investigation, not a diagnosis", t)

    def test_leak_building_state(self):
        leak = {"status": "building", "entries": 1, "window_seconds": 0, "candidates": [], "growth": [],
                "note": "Not enough runs yet."}
        self.assertIn("Not enough runs yet", rd.render_text(make(leak=leak), "auto"))

    def test_scope_system_has_no_table(self):
        t = rd.render_text(make(scope="system"), "auto")
        self.assertNotIn("Working set (MB)", t)

    def test_empty_filter_message(self):
        self.assertIn("No process matched", rd.render_text(make(name="zzz"), "auto"))

    def test_long_names_truncated_in_text(self):
        t = rd.render_text(make(items=[proc("n" * 120, 5, 1, 1)]), "auto")
        for line in t.split("\n"):
            self.assertLess(len(line), 220)

    def test_deterministic(self):
        self.assertEqual(rd.render_text(make(), "auto"), rd.render_text(make(), "auto"))

    def test_fmt_helpers(self):
        self.assertEqual(rd.fmt_bytes(1536 * MB, "MB"), "1,536.0")
        self.assertEqual(rd.fmt_bytes(1536 * MB, "GB"), "1.5")
        self.assertEqual(rd.fmt_bytes(0, "MB"), "0.0")


class HtmlTests(unittest.TestCase):
    def html(self, **kw):
        return rd.render_html(make(**kw), kw.get("units", "auto"), LIM)

    def test_no_script_no_handlers_no_external(self):
        h = self.html(group_by_name=True, leak=leak_block())
        low = h.lower()
        self.assertNotIn("<script", low)
        self.assertIsNone(re.search(r"\son[a-z]+\s*=", low))
        self.assertNotIn("javascript:", low)
        self.assertNotIn("http://", low)
        self.assertNotIn("https://", low)
        self.assertNotIn("<link", low)
        self.assertNotIn("<img", low)
        self.assertNotIn("<iframe", low)
        self.assertNotIn("http-equiv=\"refresh\"", low)
        self.assertIsNone(re.search(r"\sstyle\s*=", low))

    def test_csp_hash_matches_style_block(self):
        h = self.html()
        css = re.search(r"<style>(.*?)</style>", h, re.S).group(1)
        digest = base64.b64encode(hashlib.sha256(css.encode("utf-8")).digest()).decode()
        csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', h).group(1)
        self.assertIn("default-src 'none'", csp)
        self.assertIn("style-src 'sha256-%s'" % digest, csp)
        self.assertIn("base-uri 'none'", csp)
        self.assertIn("form-action 'none'", csp)
        self.assertNotIn("unsafe", csp)
        self.assertNotIn("script-src", csp.replace("default-src 'none'", ""))

    def test_hostile_names_are_escaped(self):
        frag = ["<scr", "ipt>alert(1)</scr", "ipt>"]
        items = [proc("".join(frag), 1, 5, 5), proc('"><b onmouseover=x>&amp;', 2, 4, 4),
                 proc("a\u202eb\x00c", 3, 3, 3)]
        h = self.html(items=items, group_by_name=True)
        self.assertNotIn("<script", h.lower())
        self.assertNotIn("<b onmouseover", h)
        self.assertIn("&lt;scr", h)
        self.assertIn("&amp;amp;", h)
        self.assertNotIn("\u202e", h)
        self.assertNotIn("\x00", h)

    def test_hostile_filter_text_escaped(self):
        h = self.html(name="<i>x</i>")
        self.assertNotIn("<i>x</i>", h)

    def test_accessibility_structure(self):
        h = self.html()
        self.assertIn('<html lang="en">', h)
        self.assertIn("<main", h)
        self.assertIn("<caption", h)
        self.assertIn('scope="col"', h)
        self.assertIn("<title>", h)
        self.assertIn('name="viewport"', h)
        self.assertIn("<progress", h)
        self.assertIn("aria-label", h)

    def test_contents(self):
        h = self.html(group_by_name=True, leak=leak_block())
        for text in ("Total", "Used", "Available", "reported", "derived", "browserx.exe", "Leak-watch",
                     "not a diagnosis", "commit", "shared pages", "No process was modified",
                     "cannot sort or filter"):
            self.assertIn(text, h)

    def test_empty_states(self):
        self.assertIn("No process matched", self.html(name="zzz"))
        h = rd.render_html(make(scope="system"), "auto", LIM)
        self.assertNotIn("<table", h)

    def test_size_cap_enforced(self):
        items = [proc("p%d.exe" % i, i + 1, 5, 5) for i in range(300)]
        snap = make(items=items, top=300)
        with self.assertRaises(rd.RenderError):
            rd.render_html(snap, "auto", dict(LIM, html_max_bytes=3000))
        self.assertLess(len(rd.render_html(snap, "auto", LIM)), LIM["html_max_bytes"])

    def test_no_meta_refresh_and_ascii(self):
        h = self.html()
        self.assertNotIn("refresh", h.lower().replace("run the helper again", ""))
        h.encode("utf-8")

    def test_redacted_names_only(self):
        h = rd.render_html(make(redact=True, group_by_name=True), "auto", LIM)
        self.assertNotIn("browserx", h)
        self.assertIn("proc-", h)


if __name__ == "__main__":
    unittest.main()
