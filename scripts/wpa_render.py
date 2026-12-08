"""Renderers: plain text and one self-contained, script-free HTML page.

Every value that reaches HTML goes through html.escape. The page carries a
Content-Security-Policy that allows only its single style block, by SHA-256 hash.
"""

import base64
import hashlib
import html

MB = 1024 * 1024
GB = 1024 * MB
NAME_WIDTH = 40
FOOTER = "No process was modified."
CAVEAT = ("Working set includes shared pages, so working sets must never be added up as RAM use. "
          "Private bytes are commit, not RAM.")


class RenderError(Exception):
    """The rendered output exceeded its size cap."""


def fmt_bytes(value, unit):
    div = GB if unit == "GB" else MB
    return "{:,.1f}".format(value / div)


def _units(units, kind):
    if units == "auto":
        return "GB" if kind == "system" else "MB"
    return units


def _short(name, width=NAME_WIDTH):
    return name if len(name) <= width else name[:width - 3] + "..."


def _table(headers, rows, right):
    widths = [max(len(h), *(len(r[i]) for r in rows)) if rows else len(h) for i, h in enumerate(headers)]
    def line(cells):
        return " ".join(c.rjust(widths[i]) if i in right else c.ljust(widths[i]) for i, c in enumerate(cells)).rstrip()
    return [line(headers)] + [line(r) for r in rows]


def _leak_lines(leak):
    lines = ["", "Leak-watch (%s, %d runs in history)" % (leak["status"], leak["entries"])]
    if leak["status"] in ("disabled", "not_applicable"):
        lines.append(leak["note"])
        return lines
    for c in leak["candidates"]:
        lines.append("  leak candidate: %s (pid %d) private bytes %s MB -> %s MB (+%s MB) over %d consecutive "
                     "increases, %d s" % (_short(c["name"]), c["pid"], fmt_bytes(c["start_bytes"], "MB"),
                                          fmt_bytes(c["end_bytes"], "MB"), fmt_bytes(c["growth_bytes"], "MB"),
                                          c["increases"], c["window_seconds"]))
    for g in leak["growth"]:
        lines.append("  %s: %s private bytes %s MB -> %s MB (+%s MB)" % (
            "growth with instance churn" if g["kind"] == "growth_with_instance_churn" else "growth",
            _short(g["name"]), fmt_bytes(g["previous_bytes"], "MB"), fmt_bytes(g["current_bytes"], "MB"),
            fmt_bytes(g["growth_bytes"], "MB")))
    if leak["status"] == "ok" and not leak["candidates"] and not leak["growth"]:
        lines.append("  No leak candidates and no large growth.")
    lines.append(leak["note"])
    return lines


def render_text(snap, units):
    lines = ["Windows memory snapshot %s (collector %s)" % (snap["generated_at"], snap["collector_used"])]
    system = snap["system"]
    if system:
        u = _units(units, "system")
        lines.append("Total %s %s (reported) | Used %s %s, %.1f%% (derived) | Available %s %s (reported) | "
                     "Memory load %d%% (reported, approximate)" % (
                         fmt_bytes(system["total_bytes"], u), u, fmt_bytes(system["used_bytes"], u), u,
                         system["percent_used"], fmt_bytes(system["available_bytes"], u), u,
                         system["memory_load_percent"]))
    if snap["scope"] != "system":
        u = _units(units, "process")
        sort = snap["sort"]
        lines.append("")
        if not snap["processes"]:
            lines.append("No process matched the filter." if snap["collected_count"] else "No process data.")
        else:
            lines.append("Showing %d of %d matching processes (sorted by %s %s). Private bytes are commit, not RAM." % (
                len(snap["processes"]), snap["process_count"], sort["by"], sort["order"]))
            rows = [[str(p["rank"]), _short(p["name"]), str(p["pid"]), fmt_bytes(p["working_set_bytes"], u),
                     fmt_bytes(p["private_bytes"], u)] for p in snap["processes"]]
            lines += _table(["#", "Process", "PID", "Working set (%s)" % u, "Private bytes (%s)" % u], rows, {0, 2, 3, 4})
        if snap["grouped"]:
            lines += ["", "Commit by process name (private bytes, commit, not RAM)"]
            rows = [[_short(g["name"]), str(g["instances"]), fmt_bytes(g["private_bytes"], u)] for g in snap["grouped"]]
            lines += _table(["Process", "Instances", "Commit (%s)" % u], rows, {1, 2})
        lines += _leak_lines(snap["leak_watch"])
    for warning in snap["warnings"]:
        lines.append("Warning: " + warning)
    lines += ["", "Note: " + CAVEAT, FOOTER]
    return "\n".join(lines) + "\n"


CSS = """
:root{--paper:#e8edf1;--ink:#0f1f2e;--soft:#46596b;--rule:#9fb0c0;--used:#214f8f;--free:#bccbdb;--warn:#8f4a00}
*{box-sizing:border-box}
html{background:var(--paper);color:var(--ink)}
body{margin:0;font:1rem/1.55 Bahnschrift,"Segoe UI Variable Text","Segoe UI",sans-serif;
background-image:linear-gradient(to right,rgba(15,31,46,.05) 1px,transparent 1px),linear-gradient(to bottom,rgba(15,31,46,.05) 1px,transparent 1px);
background-size:2rem 2rem}
main{max-width:64rem;margin:0 auto;padding:2.5rem 1.25rem 4rem}
h1{font-size:2.1rem;line-height:1.1;margin:0 0 .35rem;font-weight:600;letter-spacing:-.01em}
h2{font-size:1.2rem;margin:2.5rem 0 .6rem;padding-top:.6rem;border-top:2px solid var(--ink)}
.stamp{margin:0;color:var(--soft)}
.num,td.n,th.n{font-family:"Cascadia Mono",Consolas,monospace;font-variant-numeric:tabular-nums}
.big{font-size:2.6rem;line-height:1.1;margin:1.4rem 0 .5rem;font-weight:600}
.big small{font-size:1.1rem;font-weight:400;color:var(--soft)}
progress{display:block;width:100%;height:1.1rem;appearance:none;border:1px solid var(--ink);background:var(--free);color:var(--used)}
progress::-webkit-progress-bar{background:var(--free)}
progress::-webkit-progress-value{background:var(--used)}
progress::-moz-progress-bar{background:var(--used)}
dl{display:grid;grid-template-columns:max-content 1fr;gap:.2rem 1.25rem;margin:1rem 0 0}
dt{color:var(--soft)}
dd{margin:0}
.tag{font-size:.85rem;color:var(--soft)}
table{width:100%;border-collapse:collapse;margin-top:.5rem}
caption{text-align:left;color:var(--soft);padding-bottom:.4rem}
th,td{padding:.35rem .6rem;border-bottom:1px solid var(--rule);text-align:left;vertical-align:middle}
th{border-bottom:2px solid var(--ink);font-weight:600}
th.n,td.n{text-align:right}
td.bar{width:22%}
td.bar progress{height:.6rem}
.warn{color:var(--warn);font-weight:600}
ul{padding-left:1.2rem}
.note{max-width:46rem;color:var(--soft)}
@media (max-width:40rem){h1{font-size:1.6rem}.big{font-size:2rem}td.bar{display:none}}
""".strip("\n")


def _e(value):
    return html.escape(str(value), quote=True)


def _fmt_html_system(snap, units):
    s = snap["system"]
    u = _units(units, "system")
    pct = s["percent_used"]
    return [
        '<h2>System memory</h2>',
        '<p class="big num">%s %s <small>used of %s %s (%.1f%%, derived)</small></p>' % (
            _e(fmt_bytes(s["used_bytes"], u)), u, _e(fmt_bytes(s["total_bytes"], u)), u, pct),
        '<progress max="100" value="%.1f" aria-label="Physical memory used, percent">%.1f%%</progress>' % (pct, pct),
        '<dl>',
        '<dt>Total</dt><dd class="num">%s %s <span class="tag">reported</span></dd>' % (_e(fmt_bytes(s["total_bytes"], u)), u),
        '<dt>Used</dt><dd class="num">%s %s <span class="tag">derived: total minus available</span></dd>' % (_e(fmt_bytes(s["used_bytes"], u)), u),
        '<dt>Available</dt><dd class="num">%s %s <span class="tag">reported: standby, free and zero pages</span></dd>' % (_e(fmt_bytes(s["available_bytes"], u)), u),
        '<dt>Memory load</dt><dd class="num">%d%% <span class="tag">reported, approximate</span></dd>' % s["memory_load_percent"],
        '</dl>',
    ]


def _fmt_html_processes(snap, units):
    u = _units(units, "process")
    out = ["<h2>Processes</h2>"]
    rows = snap["processes"]
    if not rows:
        out.append("<p>%s</p>" % ("No process matched the filter." if snap["collected_count"] else "No process data."))
    else:
        top = max(r["working_set_bytes"] for r in rows) or 1
        out.append('<table><caption>Showing %d of %d matching processes, sorted by %s %s. Private bytes are commit, not RAM.</caption>'
                   % (len(rows), snap["process_count"], _e(snap["sort"]["by"]), _e(snap["sort"]["order"])))
        out.append('<thead><tr><th scope="col" class="n">#</th><th scope="col">Process</th><th scope="col" class="n">PID</th>'
                   '<th scope="col" class="n">Working set (%s)</th><th scope="col">Share of largest shown</th>'
                   '<th scope="col" class="n">Private bytes (%s)</th></tr></thead><tbody>' % (u, u))
        for r in rows:
            out.append('<tr><td class="n">%d</td><td>%s</td><td class="n">%d</td><td class="n">%s</td>'
                       '<td class="bar"><progress max="%d" value="%d" aria-label="Working set relative to the largest shown">%s</progress></td>'
                       '<td class="n">%s</td></tr>' % (
                           r["rank"], _e(r["name"]), r["pid"], _e(fmt_bytes(r["working_set_bytes"], u)), top,
                           r["working_set_bytes"], _e(fmt_bytes(r["working_set_bytes"], u)),
                           _e(fmt_bytes(r["private_bytes"], u))))
        out.append("</tbody></table>")
    if snap["grouped"]:
        out.append("<h2>Commit by process name</h2>")
        out.append('<table><caption>Sum of private bytes per name: commit, not RAM. Do not compare with Used.</caption>'
                   '<thead><tr><th scope="col">Process</th><th scope="col" class="n">Instances</th>'
                   '<th scope="col" class="n">Commit (%s)</th></tr></thead><tbody>' % u)
        for g in snap["grouped"]:
            out.append('<tr><td>%s</td><td class="n">%d</td><td class="n">%s</td></tr>' % (
                _e(g["name"]), g["instances"], _e(fmt_bytes(g["private_bytes"], u))))
        out.append("</tbody></table>")
    return out


def _fmt_html_leak(leak):
    out = ["<h2>Leak-watch</h2>", "<p>Status: %s, %d runs in history.</p>" % (_e(leak["status"]), leak["entries"])]
    if leak["candidates"]:
        out.append("<ul>")
        for c in leak["candidates"]:
            out.append('<li class="warn">Leak candidate: %s (pid %d), private bytes %s MB to %s MB (+%s MB), '
                       '%d consecutive increases over %d s.</li>' % (
                           _e(c["name"]), c["pid"], _e(fmt_bytes(c["start_bytes"], "MB")),
                           _e(fmt_bytes(c["end_bytes"], "MB")), _e(fmt_bytes(c["growth_bytes"], "MB")),
                           c["increases"], c["window_seconds"]))
        out.append("</ul>")
    if leak["growth"]:
        out.append("<ul>")
        for g in leak["growth"]:
            label = "Growth with instance churn" if g["kind"] == "growth_with_instance_churn" else "Growth"
            out.append("<li>%s: %s, private bytes %s MB to %s MB (+%s MB).</li>" % (
                label, _e(g["name"]), _e(fmt_bytes(g["previous_bytes"], "MB")),
                _e(fmt_bytes(g["current_bytes"], "MB")), _e(fmt_bytes(g["growth_bytes"], "MB"))))
        out.append("</ul>")
    out.append('<p class="note">%s</p>' % _e(leak["note"]))
    return out


def render_html(snap, units, limits):
    body = ["<main>", "<header><h1>Windows memory snapshot</h1>",
            '<p class="stamp num">%s, collector %s</p></header>' % (_e(snap["generated_at"]), _e(snap["collector_used"]))]
    if snap["system"]:
        body += _fmt_html_system(snap, units)
    if snap["scope"] != "system":
        body += _fmt_html_processes(snap, units)
        body += _fmt_html_leak(snap["leak_watch"])
    if snap["warnings"]:
        body.append("<h2>Warnings</h2><ul>%s</ul>" % "".join('<li class="warn">%s</li>' % _e(w) for w in snap["warnings"]))
    body.append("<h2>Reading these numbers</h2>")
    body.append('<p class="note">%s</p>' % _e(CAVEAT))
    body.append('<p class="note">This page has no script, so it cannot sort or filter. Ask Claude to run the helper '
                "again with other options.</p>")
    body.append("<p><strong>%s</strong></p></main>" % FOOTER)
    digest = base64.b64encode(hashlib.sha256(CSS.encode("utf-8")).digest()).decode("ascii")
    csp = "default-src 'none'; style-src 'sha256-%s'; base-uri 'none'; form-action 'none'" % digest
    page = ('<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
            '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
            '<meta http-equiv="Content-Security-Policy" content="%s">\n'
            "<title>Windows memory snapshot</title>\n<style>%s</style>\n</head>\n<body>\n%s\n</body>\n</html>\n"
            % (csp, CSS, "\n".join(body)))
    if len(page.encode("utf-8")) > limits["html_max_bytes"]:
        raise RenderError("dashboard would exceed the size limit")
    return page
