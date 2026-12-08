"""Deterministic aggregation: derived values, sorting, filtering, grouping, names, redaction."""

import hashlib
import hmac
import unicodedata

SORT_FIELDS = {"working_set": "working_set_bytes", "private_bytes": "private_bytes", "pid": "pid"}
LABELS = {
    "total": "reported",
    "available": "reported",
    "used": "derived",
    "percent_used": "derived",
    "memory_load": "reported, approximate",
    "working_set": "reported",
    "private_bytes": "reported (commit, not RAM)",
}
NOTES = [
    "Working set includes pages shared with other processes (shared pages); never add working sets up as RAM use.",
    "Private bytes are committed private virtual memory (commit). They can be paged out and are not RAM; grouped totals are commit and must not be compared with Used.",
    "Task Manager's default Memory column is the private working set, which is neither number shown here.",
    "Counters are read at slightly different instants. The helper's own python process appears in the list.",
    "No process was modified.",
]
DISABLED_LEAK = {"status": "disabled", "entries": 0, "window_seconds": 0, "candidates": [], "growth": [],
                 "note": "Leak-watch is off for this run."}


class Options:
    """Plain holder for the run options."""

    def __init__(self, scope="both", sort="working_set", order="desc", top=15, name=None, pid=None,
                 group_by_name=False, redact=False):
        self.scope = scope
        self.sort = sort
        self.order = order
        self.top = top
        self.name = name
        self.pid = pid
        self.group_by_name = group_by_name
        self.redact = redact


def clean_name(raw, max_chars):
    """Replace control, format (bidi, zero width), surrogate and separator characters; truncate."""
    if not isinstance(raw, str):
        return "?"
    out = []
    for ch in raw:
        cat = unicodedata.category(ch)
        out.append("?" if cat[0] == "C" or cat in ("Zl", "Zp") else ch)
    return "".join(out)[:max_chars]


def pseudonym(key, name):
    """Stable keyed pseudonym (HMAC-SHA256) for a process name; case-insensitive."""
    digest = hmac.new(key, name.lower().encode("utf-8", "replace"), hashlib.sha256).hexdigest()
    return "proc-" + digest[:10]


def system_block(raw):
    total = int(raw["total_bytes"])
    avail = min(int(raw["available_bytes"]), total)
    used = total - avail
    pct = round(used * 100.0 / total, 1) if total else 0
    return {"total_bytes": total, "available_bytes": avail, "used_bytes": used, "percent_used": pct,
            "memory_load_percent": max(0, min(100, int(raw["memory_load_percent"])))}


def _clean_items(items, limits):
    rows = []
    for item in items:
        rows.append({
            "name": clean_name(item["name"], limits["max_name_chars"]),
            "pid": int(item["pid"]),
            "creation_time": int(item["creation_time"]),
            "working_set_bytes": int(item["working_set_bytes"]),
            "private_bytes": int(item["private_bytes"]),
        })
    return rows


def _matches(row, options):
    if options.pid is not None and row["pid"] != options.pid:
        return False
    if options.name is not None and options.name.lower() not in row["name"].lower():
        return False
    return True


def _sorted(rows, sort, order):
    desc = order == "desc"
    if sort == "name":
        return sorted(rows, key=lambda r: (r["name"].lower(), r["pid"]), reverse=desc)
    field = SORT_FIELDS[sort]
    if desc:
        return sorted(rows, key=lambda r: (-r[field], r["pid"]))
    return sorted(rows, key=lambda r: (r[field], r["pid"]))

def _group(rows, top):
    groups = {}
    for row in rows:
        entry = groups.setdefault(row["name"].lower(), {"name": row["name"], "instances": 0, "private_bytes": 0})
        entry["instances"] += 1
        entry["private_bytes"] += row["private_bytes"]
    ordered = sorted(groups.values(), key=lambda g: (-g["private_bytes"], g["name"].lower()))
    return ordered[:top]


def _redact(snapshot, key):
    for row in snapshot["processes"]:
        row["name"] = pseudonym(key, row["name"])
    for row in snapshot["grouped"] or []:
        row["name"] = pseudonym(key, row["name"])
    for row in snapshot["leak_watch"]["candidates"] + snapshot["leak_watch"]["growth"]:
        row["name"] = pseudonym(key, row["name"])
    if snapshot["filters"]["name"] is not None:
        snapshot["filters"]["name"] = "(redacted)"


def build_snapshot(system_raw, proc_raw, options, limits, generated_at, key, leak=None):
    """Build the snapshot dict. proc_raw is the collector result or None (scope system)."""
    top = max(1, min(int(options.top), limits["max_top"]))
    warnings = []
    system = system_block(system_raw) if system_raw is not None and options.scope != "process" else None
    rows, matched, collected = [], 0, 0
    grouped = None
    counts = {"inaccessible": 0, "exited": 0, "other_errors": 0}
    if proc_raw is not None and options.scope != "system":
        all_rows = _clean_items(proc_raw["items"], limits)
        if len(all_rows) > limits["max_processes"]:
            all_rows = _sorted(all_rows, "working_set", "desc")[:limits["max_processes"]]
            warnings.append("More than %d processes were found; only the %d largest by working set are kept."
                            % (limits["max_processes"], limits["max_processes"]))
        collected = len(all_rows)
        counts = {k: int(proc_raw[k]) for k in counts}
        picked = [r for r in all_rows if _matches(r, options)]
        matched = len(picked)
        ordered = _sorted(picked, options.sort, options.order)
        rows = [dict(r, rank=i + 1) for i, r in enumerate(ordered[:top])]
        grouped = _group(picked, top) if options.group_by_name else None
        if counts["inaccessible"]:
            warnings.append("%d processes were not readable at normal privilege and are omitted (never elevated)."
                            % counts["inaccessible"])
        if counts["exited"]:
            warnings.append("%d processes ended before they could be read." % counts["exited"])
        if counts["other_errors"]:
            warnings.append("%d processes could not be read for other reasons." % counts["other_errors"])
    snapshot = {
        "schema_version": "1.0.0",
        "generated_at": generated_at,
        "status": "ok",
        "collector_used": "win32-ctypes",
        "platform": "windows",
        "pointer_size": 8,
        "scope": options.scope,
        "filters": {"name": options.name, "pid": options.pid},
        "sort": {"by": options.sort, "order": options.order},
        "top": top,
        "system": system,
        "processes": rows,
        "process_count": matched,
        "collected_count": collected,
        "inaccessible_process_count": counts["inaccessible"],
        "exited_process_count": counts["exited"],
        "other_error_count": counts["other_errors"],
        "grouped": grouped,
        "leak_watch": dict(DISABLED_LEAK) if leak is None else leak,
        "redacted": bool(options.redact),
        "labels": dict(LABELS),
        "warnings": warnings,
        "notes": list(NOTES),
    }
    if options.redact:
        _redact(snapshot, key)
    return snapshot
