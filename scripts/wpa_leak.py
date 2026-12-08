"""Leak-watch: bounded history of per-instance private bytes and a cautious analysis.

An instance is identified by (pid, creation_time), never by pid alone. History
holds base names only (no paths, command lines or users). Anything read from the
history file is validated and treated as data.
"""

import json

from wpa_agg import clean_name

HISTORY_VERSION = 1
BOOT_TOLERANCE_SECONDS = 120
FUTURE_SLACK_SECONDS = 60
NOTE = ("Leak candidates are a candidate for investigation, not a diagnosis; "
        "confirm with VMMap or Performance Monitor.")


def boot_epoch(now, uptime_ms):
    return int(now - uptime_ms // 1000)


def same_boot(stored, current):
    return abs(int(stored) - int(current)) <= BOOT_TOLERANCE_SECONDS


def make_entry(now, items, limits):
    """Compact record of the top instances by private bytes."""
    ranked = sorted(items, key=lambda r: (-int(r["private_bytes"]), int(r["pid"])))
    rows = [[int(r["pid"]), int(r["creation_time"]), clean_name(r["name"], limits["max_name_chars"]),
             int(r["private_bytes"])] for r in ranked[:limits["history_instances_per_entry"]]]
    return {"t": int(now), "instances": rows}


def serialize(boot, entries):
    doc = {"version": HISTORY_VERSION, "boot_epoch": int(boot), "entries": entries}
    return json.dumps(doc, separators=(",", ":")).encode("ascii")


def _is_int(value):
    return type(value) is int


def _valid_instance(row):
    return (isinstance(row, list) and len(row) == 4 and _is_int(row[0]) and row[0] > 0
            and _is_int(row[1]) and row[1] >= 0 and isinstance(row[2], str)
            and _is_int(row[3]) and row[3] >= 0)


def _clean_entry(raw, limits):
    """Return a validated entry or None."""
    if not isinstance(raw, dict) or not _is_int(raw.get("t")) or raw["t"] < 0:
        return None
    rows = raw.get("instances")
    if not isinstance(rows, list) or not all(_valid_instance(r) for r in rows):
        return None
    rows = sorted(rows, key=lambda r: (-r[3], r[0]))[:limits["history_instances_per_entry"]]
    return {"t": raw["t"], "instances": [[r[0], r[1], clean_name(r[2], limits["max_name_chars"]), r[3]]
                                         for r in rows]}


def load_history(raw, now, boot, limits):
    """Return (entries, warnings). Corrupt input is ignored with a warning, never trusted."""
    if raw is None:
        return [], []
    rebuilt = "History file was unreadable or invalid and was ignored; it will be rebuilt."
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        return [], [rebuilt]
    if (not isinstance(doc, dict) or doc.get("version") != HISTORY_VERSION or not _is_int(doc.get("boot_epoch"))
            or not isinstance(doc.get("entries"), list)):
        return [], [rebuilt]
    if not same_boot(doc["boot_epoch"], boot):
        return [], ["The system restarted since the last run; leak-watch history was reset."]
    kept, dropped, last_t = [], 0, None
    for item in doc["entries"]:
        entry = _clean_entry(item, limits)
        if entry is None or entry["t"] > now + FUTURE_SLACK_SECONDS or (last_t is not None and entry["t"] <= last_t):
            dropped += 1
            continue
        if now - entry["t"] > limits["history_max_age_seconds"]:
            continue  # expired (older than the age limit): silently dropped
        kept.append(entry)
        last_t = entry["t"]
    kept = kept[-limits["history_max_entries"]:]
    warnings = ["%d invalid history entries were dropped." % dropped] if dropped else []
    return kept, warnings


def append(entries, new, limits):
    """Add an entry, keeping order, the entry cap and the byte cap."""
    entries = list(entries)
    if entries and entries[-1]["t"] == new["t"]:
        entries[-1] = new
    elif entries and entries[-1]["t"] > new["t"]:
        entries = [new]
    else:
        entries.append(new)
    entries = entries[-limits["history_max_entries"]:]
    while len(serialize(0, entries)) > limits["history_max_bytes"]:
        if len(entries) > 1:
            entries = entries[1:]
        elif len(entries[0]["instances"]) > 1:
            entries = [{"t": entries[0]["t"], "instances": entries[0]["instances"][:len(entries[0]["instances"]) // 2]}]
        else:
            break
    return entries


def _threshold(start, limits):
    return max(limits["leak_min_growth_bytes"], start * limits["leak_min_growth_percent"] // 100)


def _instance_candidates(entries, limits):
    latest = entries[-1]
    series = []
    for e in entries:
        series.append({(r[0], r[1]): r[3] for r in e["instances"]})
    found = []
    for pid, ctime, name, end in latest["instances"]:
        key = (pid, ctime)
        increases, idx, value = 0, len(entries) - 1, end
        while idx > 0 and key in series[idx - 1] and series[idx - 1][key] < value:
            value = series[idx - 1][key]
            idx -= 1
            increases += 1
        window = latest["t"] - entries[idx]["t"]
        if (increases >= limits["leak_min_increases"] and window >= limits["leak_min_window_seconds"]
                and end - value >= _threshold(value, limits)):
            found.append({"name": name, "pid": pid, "creation_time": ctime, "start_bytes": value,
                          "end_bytes": end, "growth_bytes": end - value, "increases": increases,
                          "window_seconds": window})
    found.sort(key=lambda c: (-c["growth_bytes"], c["pid"]))
    return found[:10]


def _by_name(entry):
    sums, members = {}, {}
    for pid, ctime, name, priv in entry["instances"]:
        low = name.lower()
        sums[low] = sums.get(low, 0) + priv
        members.setdefault(low, set()).add((pid, ctime))
    return sums, members


def _name_growth(entries, limits):
    prev_sums, prev_members = _by_name(entries[-2])
    cur_sums, cur_members = _by_name(entries[-1])
    display = {r[2].lower(): r[2] for r in entries[-1]["instances"]}
    out = []
    for low, cur in cur_sums.items():
        prev = prev_sums.get(low, 0)
        if cur - prev >= _threshold(prev, limits):
            churn = prev_members.get(low, set()) != cur_members[low]
            out.append({"name": display[low], "kind": "growth_with_instance_churn" if churn else "growth",
                        "previous_bytes": prev, "current_bytes": cur, "growth_bytes": cur - prev})
    out.sort(key=lambda g: (-g["growth_bytes"], g["name"].lower()))
    return out[:10]


def analyze(entries, limits):
    """Leak-watch block for the snapshot (entries include the current run, last)."""
    block = {"status": "building", "entries": len(entries), "window_seconds": 0, "candidates": [],
             "growth": [], "note": NOTE}
    if len(entries) < 2:
        block["note"] = "Not enough runs yet. Run again in a few minutes. " + NOTE
        return block
    block["status"] = "ok"
    block["window_seconds"] = entries[-1]["t"] - entries[0]["t"]
    block["candidates"] = _instance_candidates(entries, limits)
    block["growth"] = _name_growth(entries, limits)
    return block
