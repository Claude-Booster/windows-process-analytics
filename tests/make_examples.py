"""Generate the README graphics in assets/ from real helper output on synthetic data.

Run:  python -B tests/make_examples.py
All process names are fictional. No scorecard is made here: that graphic may only
come from a real scan result.
"""

import io
import json
import sys
import tempfile
from pathlib import Path
from xml.sax.saxutils import escape

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(SKILL / "scripts"))
sys.path.insert(0, str(HERE))
import wpa_collect  # noqa: E402
import wpa_io  # noqa: E402
import wpa_snapshot as cli  # noqa: E402
from synth import FakeBackend, proc, sample_items  # noqa: E402

ASSETS = SKILL / "assets"
PAPER, INK, SOFT, RULE = "#e8edf1", "#0f1f2e", "#46596b", "#9fb0c0"
COBALT, FREE, AMBER = "#214f8f", "#bccbdb", "#8f4a00"
SANS = "Bahnschrift, 'Segoe UI', sans-serif"
MONO = "'Cascadia Mono', Consolas, monospace"
NOW = 1_800_000_000


def run(args, backend, home, now=NOW):
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(args, backend=backend, home=home, now=now, platform_name="win32", stdout=out, stderr=err)
    if code != 0:
        raise SystemExit("helper failed: " + err.getvalue())
    return out.getvalue()


def svg(width, height, title, desc, body, extra_style=""):
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" role="img" '
            'aria-labelledby="t d"><title id="t">%s</title>\n<desc id="d">%s</desc>\n'
            '<style>text{font-family:%s;fill:%s}.m{font-family:%s}%s</style>\n'
            '<rect width="%d" height="%d" fill="%s"/>\n%s\n</svg>\n'
            % (width, height, width, height, escape(title), escape(desc), SANS, INK, MONO, extra_style,
               width, height, PAPER, body))


def text(x, y, s, size=16, weight=400, fill=None, mono=False, anchor="start", extra=""):
    return '<text x="%s" y="%s" font-size="%s" font-weight="%s"%s%s%s%s>%s</text>' % (
        x, y, size, weight, ' fill="%s"' % fill if fill else "", ' class="m"' if mono else "",
        ' text-anchor="%s"' % anchor if anchor != "start" else "", extra, escape(s))


def grid(width, height):
    lines = []
    for x in range(0, width, 32):
        lines.append('<line x1="%d" y1="0" x2="%d" y2="%d" stroke="%s" stroke-opacity=".07"/>' % (x, x, height, INK))
    for y in range(0, height, 32):
        lines.append('<line x1="0" y1="%d" x2="%d" y2="%d" stroke="%s" stroke-opacity=".07"/>' % (y, width, y, INK))
    return "\n".join(lines)


def mb(value):
    return "{:,.0f}".format(value / (1024 * 1024))


def make_snapshot(home):
    backend = FakeBackend()
    run(["--output", "json", "--group-by-name", "--top", "6"], backend, home)
    return json.loads((home / ".claude" / "windows-process-analytics" / "snapshot.json").read_text())


def banner(snap):
    s = snap["system"]
    gauge_w = 520
    used_w = gauge_w * s["percent_used"] / 100
    rows = snap["processes"][:4]
    top = rows[0]["working_set_bytes"]
    body = [grid(1200, 300),
            text(60, 110, "Windows Process Analytics", 52, 600),
            text(60, 156, "Where your RAM went: system totals, a ranked process table, a cautious leak-watch.", 21, 400, SOFT),
            text(60, 196, "Read-only. Local. Windows only. Nothing is ended, changed or sent anywhere.", 18, 400, INK),
            '<rect x="60" y="226" width="%d" height="16" fill="%s" stroke="%s"/>' % (gauge_w, FREE, INK),
            '<rect x="60" y="226" width="%.1f" height="16" fill="%s"/>' % (used_w, COBALT),
            text(60, 266, "%.1f GB used of %.1f GB (%.1f%%, derived)" % (
                s["used_bytes"] / 1024 ** 3, s["total_bytes"] / 1024 ** 3, s["percent_used"]), 16, 400, SOFT, True)]
    for i, r in enumerate(rows):
        y = 90 + i * 46
        w = 330 * r["working_set_bytes"] / top
        body.append('<rect x="760" y="%d" width="%.1f" height="22" fill="%s"/>' % (y, w, COBALT if i else INK))
        body.append(text(760, y - 6, "%s  pid %d" % (r["name"], r["pid"]), 14, 400, SOFT, True))
        body.append(text(760 + w + 8, y + 17, mb(r["working_set_bytes"]) + " MB", 14, 400, INK, True))
    return svg(1200, 300, "Windows Process Analytics banner",
               "Title banner with a memory gauge showing the share of RAM used and a bar for each of the four largest processes by working set.",
               "\n".join(body))


def box(x, y, w, h, title, sub, fill="#ffffff", stroke=INK):
    return ('<rect x="%d" y="%d" width="%d" height="%d" fill="%s" stroke="%s" stroke-width="1.5"/>\n%s\n%s'
            % (x, y, w, h, fill, stroke, text(x + 14, y + 28, title, 17, 600), text(x + 14, y + 52, sub, 13, 400, SOFT)))


def arrow(x1, y1, x2, y2):
    """Line with a filled head at (x2, y2); horizontal or vertical only."""
    if y1 == y2:
        d = 1 if x2 > x1 else -1
        head = "M%d %d l%d -5 v10 z" % (x2, y2, -9 * d)
        end = (x2 - 9 * d, y2)
    else:
        d = 1 if y2 > y1 else -1
        head = "M%d %d l-5 %d h10 z" % (x2, y2, -9 * d)
        end = (x2, y2 - 9 * d)
    return ('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s" stroke-width="2"/><path d="%s" fill="%s"/>'
            % (x1, y1, end[0], end[1], INK, head, INK))

def flow():
    body = [grid(1200, 420),
            text(40, 50, "How one run works", 28, 600),
            box(40, 100, 200, 80, "You ask Claude", "memory question"),
            box(300, 100, 240, 80, "wpa_snapshot.py", "flags checked, limits loaded"),
            box(600, 100, 240, 80, "wpa_collect.py", "kernel32, 9 read-only calls", "#dbe6f2"),
            box(900, 100, 260, 80, "wpa_agg.py", "used = total - available"),
            arrow(240, 140, 300, 140), arrow(540, 140, 600, 140), arrow(840, 140, 900, 140),
            box(300, 260, 240, 80, "wpa_leak.py", "history: 24 runs, 24 h, 50 each"),
            box(600, 260, 240, 80, "wpa_render.py", "text, JSON, script-free HTML"),
            box(900, 260, 260, 80, "one output folder", "under the home .claude folder", "#f3e4d0", AMBER),
            arrow(1030, 180, 1030, 260 - 0), arrow(900, 300, 840, 300), arrow(600, 300, 540, 300),
            text(40, 235, "Claude reads the", 15, 400, SOFT), text(40, 255, "snapshot and explains it.", 15, 400, SOFT),
            text(40, 390, "Backend is passed in: tests and these graphics use synthetic data on any system.", 15, 400, SOFT)]
    return svg(1200, 420, "Architecture and flow of one run",
               "Flow from the question to the helper script, the collector, aggregation, leak-watch history and renderers, ending in one output folder.",
               "\n".join(body))


def terminal(text_out):
    lines = text_out.rstrip("\n").split("\n")
    line_h, pad = 20, 24
    height = pad * 2 + 30 + line_h * len(lines)
    body = ['<rect x="20" y="20" width="1160" height="%d" fill="%s"/>' % (height - 40, INK),
            '<rect x="20" y="20" width="1160" height="30" fill="#25384b"/>',
            text(36, 41, "python -B scripts/wpa_snapshot.py --top 6 --group-by-name --no-history", 14, 400, "#c9d6e2", True)]
    for i, line in enumerate(lines):
        body.append('<text x="40" y="%d" font-size="12" class="m" fill="#e8edf1" xml:space="preserve">%s</text>'
                    % (50 + pad + i * line_h, escape(line)))
    return svg(1200, height, "Text snapshot example (synthetic data)",
               "Terminal view of the helper output: memory totals with labels, a ranked process table, commit by process name and the closing note that no process was modified.",
               "\n".join(body))


def dashboard(snap):
    s = snap["system"]
    rows = snap["processes"]
    body = [grid(1200, 640),
            text(60, 80, "Windows memory snapshot", 34, 600),
            text(60, 108, snap["generated_at"] + ", collector " + snap["collector_used"], 14, 400, SOFT, True),
            text(60, 170, "%.1f GB" % (s["used_bytes"] / 1024 ** 3), 48, 600, INK, True),
            text(250, 170, "used of %.1f GB (%.1f%%, derived)" % (s["total_bytes"] / 1024 ** 3, s["percent_used"]), 20, 400, SOFT),
            '<rect x="60" y="190" width="1080" height="18" fill="%s" stroke="%s"/>' % (FREE, INK),
            '<rect x="60" y="190" width="%.1f" height="18" fill="%s"/>' % (1080 * s["percent_used"] / 100, COBALT),
            text(60, 240, "Total %.1f GB (reported)   Available %.1f GB (reported)   Memory load %d%% (reported, approximate)" % (
                s["total_bytes"] / 1024 ** 3, s["available_bytes"] / 1024 ** 3, s["memory_load_percent"]), 14, 400, SOFT, True),
            '<line x1="60" y1="270" x2="1140" y2="270" stroke="%s" stroke-width="2"/>' % INK,
            text(60, 298, "Process", 15, 600), text(420, 298, "PID", 15, 600), text(560, 298, "Working set (MB)", 15, 600),
            text(760, 298, "Share of largest", 15, 600), text(1140, 298, "Private bytes (MB)", 15, 600, anchor="end")]
    top = rows[0]["working_set_bytes"]
    for i, r in enumerate(rows):
        y = 330 + i * 42
        body += [text(60, y, r["name"], 16, 400, INK, True), text(420, y, str(r["pid"]), 16, 400, INK, True),
                 text(560, y, mb(r["working_set_bytes"]), 16, 400, INK, True),
                 '<rect x="760" y="%d" width="%.1f" height="10" fill="%s"/>' % (y - 12, 220 * r["working_set_bytes"] / top, COBALT),
                 text(1140, y, mb(r["private_bytes"]), 16, 400, INK, True),
                 '<line x1="60" y1="%d" x2="1140" y2="%d" stroke="%s"/>' % (y + 14, y + 14, RULE)]
    body.append(text(60, 610, "No script, so no sorting here: ask Claude to run the helper again. No process was modified.", 14, 400, SOFT))
    return svg(1200, 640, "Dashboard example (synthetic data)",
               "Dashboard with used memory as a large figure and a gauge, reported and derived totals, and a ranked table of working set and private bytes.",
               "\n".join(body))


def leak_series(home):
    backend = FakeBackend(rounds=[[proc("buildsvc.exe", 7712, 640, v, ctime=777), proc("editorx.exe", 5388, 900, 720, ctime=778)]
                                  for v in (400, 440, 485, 530, 570, 615)])
    result = None
    for i in range(6):
        backend.uptime = 3_600_000 + i * 180_000
        run(["--output", "json"], backend, home, now=NOW + i * 180)
        result = json.loads((home / ".claude" / "windows-process-analytics" / "snapshot.json").read_text())
    return result["leak_watch"], [400, 440, 485, 530, 570, 615]


def leak_watch(leak, values):
    cand = leak["candidates"][0]
    x0, y0, w, h = 120, 90, 700, 250
    lo, hi = 300, 700
    pts = [(x0 + i * w / 5, y0 + h - (v - lo) * h / (hi - lo)) for i, v in enumerate(values)]
    path = "M" + " L".join("%.1f %.1f" % p for p in pts)
    flat = y0 + h - (720 - lo) * h / (hi - lo)
    cycle = 9
    notes = [text(x0 + 20, y0 + 28, "%s, pid %d: %d consecutive increases, +%d MB in %d s" % (
                 cand["name"], cand["pid"], cand["increases"], cand["growth_bytes"] // (1024 * 1024), cand["window_seconds"]),
                 17, 600, AMBER),
             text(x0 + 20, y0 + 52, "Leak candidate: a candidate for investigation, not a diagnosis.", 15, 400, INK),
             text(x0 + 20, y0 + 74, "Confirm with VMMap or Performance Monitor.", 15, 400, INK)]
    shared = [grid(1200, 420), text(40, 50, "Leak-watch: one instance, six runs", 28, 600),
              '<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s" stroke-width="1.5"/>' % (x0, y0 + h, x0 + w, y0 + h, INK),
              '<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s" stroke-width="1.5"/>' % (x0, y0, x0, y0 + h, INK),
              text(x0 - 10, y0 + 6, "700 MB", 13, 400, SOFT, True, "end"), text(x0 - 10, y0 + h + 4, "300 MB", 13, 400, SOFT, True, "end"),
              '<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="%s" stroke-dasharray="6 5"/>' % (x0, flat, x0 + w, flat, RULE),
              text(x0 + w + 12, flat + 4, "editorx.exe, flat", 14, 400, SOFT, True),
              text(40, 395, "Rule: same instance (pid and start time), 4 or more increases in a row, 10 minutes or more, growth of 64 MB and 10% or more.", 14, 400, SOFT)]
    for i, (px, py) in enumerate(pts):
        shared.append(text(px, y0 + h + 24, "run %d" % (i + 1), 13, 400, SOFT, True, "middle"))
    animated = ['<g class="anim">',
                '<path d="%s" pathLength="1" fill="none" stroke="%s" stroke-width="3" stroke-dasharray="1" stroke-dashoffset="1">'
                '<animate attributeName="stroke-dashoffset" values="1;0;0;1" keyTimes="0;0.5;0.95;1" dur="%ds" repeatCount="indefinite"/></path>'
                % (path, COBALT, cycle)]
    for i, (px, py) in enumerate(pts):
        begin = 0.5 * cycle * i / 5
        animated.append('<circle cx="%.1f" cy="%.1f" r="5" fill="%s" opacity="0"><animate attributeName="opacity" values="0;0;1;1;0" '
                        'keyTimes="0;%.3f;%.3f;0.95;1" dur="%ds" repeatCount="indefinite"/></circle>'
                        % (px, py, INK, begin / cycle, begin / cycle + 0.01, cycle))
    animated.append('<g opacity="0"><animate attributeName="opacity" values="0;0;1;1;0" keyTimes="0;0.55;0.65;0.95;1" dur="%ds" repeatCount="indefinite"/>'
                    % cycle)
    animated += notes + ["</g>", "</g>"]
    static = ['<g class="still">', '<path d="%s" fill="none" stroke="%s" stroke-width="3"/>' % (path, COBALT)]
    static += ['<circle cx="%.1f" cy="%.1f" r="5" fill="%s"/>' % (px, py, INK) for px, py in pts]
    static += notes + ["</g>"]
    style = (".still{display:none}"
             "@media (prefers-reduced-motion: reduce){.anim{display:none}.still{display:inline}}")
    return svg(1200, 420, "Animated leak-watch example (synthetic data)",
               "A line chart of one process instance over six runs. In motion, the private-bytes line draws itself, the run markers appear, "
               "then a leak candidate note appears. With reduced motion set, the finished picture is shown without animation.",
               "\n".join(shared + animated + static), style)


def guarantees():
    items = [("Read-only", "Nine query calls in kernel32. Nothing is ended, suspended or changed."),
             ("Local", "No network code in the skill. Nothing leaves the machine."),
             ("One folder", "Output only under the home .claude folder. Links and outside paths are refused."),
             ("Least access", "Query-limited access only. Never asks for elevation; other-account processes are counted, not read."),
             ("Base names only", "No paths, command lines, users or titles. History is bounded to 24 runs and 24 hours."),
             ("Pseudonyms", "Optional keyed pseudonyms for names, with a per-install key. Run log holds no names."),
             ("Script-free page", "Strict content policy, escaped values, no script, no external files."),
             ("Plain labels", "Every number is reported or derived. Private bytes are commit, never RAM.")]
    body = [grid(1200, 560), text(40, 56, "What this skill guarantees", 30, 600)]
    for i, (head, sub) in enumerate(items):
        col, row = i % 2, i // 2
        x, y = 40 + col * 570, 100 + row * 110
        body.append('<rect x="%d" y="%d" width="540" height="90" fill="#ffffff" stroke="%s"/>' % (x, y, INK))
        body.append('<rect x="%d" y="%d" width="8" height="90" fill="%s"/>' % (x, y, COBALT))
        body.append(text(x + 28, y + 34, head, 19, 600))
        words, lines, cur = sub.split(), [], ""
        for word in words:
            if len(cur) + len(word) + 1 > 62 and cur:
                lines.append(cur)
                cur = word
            else:
                cur = (cur + " " + word).strip()
        lines.append(cur)
        for j, line in enumerate(lines[:2]):
            body.append(text(x + 28, y + 58 + j * 20, line, 14, 400, SOFT))
    return svg(1200, 560, "Guarantees and privacy panel",
               "Eight guarantees: read-only, local, one output folder, least access, base names only, pseudonyms, a script-free page and plain labels.",
               "\n".join(body))


def main():
    ASSETS.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        snap = make_snapshot(home)
        text_out = run(["--top", "6", "--group-by-name", "--no-history"], FakeBackend(), home)
        leak_home = home / "leak"
        leak_home.mkdir()
        leak, values = leak_series(leak_home)
    wpa_collect.struct_sizes()
    files = {"banner.svg": banner(snap), "flow.svg": flow(), "snapshot-text.svg": terminal(text_out),
             "dashboard-example.svg": dashboard(snap), "leak-watch.svg": leak_watch(leak, values),
             "guarantees.svg": guarantees()}
    for name, content in files.items():
        wpa_io.atomic_write(ASSETS / name, content.encode("ascii"), ASSETS, suffixes=(".svg",))
        print("wrote", name, len(content))


if __name__ == "__main__":
    main()
