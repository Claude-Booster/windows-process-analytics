"""Windows Process Analytics: one read-only memory snapshot per run.

Exit codes: 0 ok (also status unsupported_platform off Windows), 2 bad argument
or refused folder or limits, 3 collector or file failure.
"""

import argparse
import datetime
import json
import sys
import time
from pathlib import Path

import wpa_agg
import wpa_collect
import wpa_io
import wpa_leak
import wpa_render
import wpa_schema

HISTORY_FILE = "history.json"
MAX_NAME_ARG = 128


class ArgError(Exception):
    """A command-line value was refused."""


def _top(value):
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a whole number")
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def _pid(value):
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a whole number")
    if not 0 <= number <= 0xFFFFFFFF:
        raise argparse.ArgumentTypeError("out of range")
    return number


def _name(value):
    if not 1 <= len(value) <= MAX_NAME_ARG:
        raise argparse.ArgumentTypeError("must be 1 to %d characters" % MAX_NAME_ARG)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise argparse.ArgumentTypeError("must not contain control characters")
    return value


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ArgError(message)


def build_parser():
    p = _Parser(prog="wpa_snapshot.py", description="Read-only Windows memory snapshot.", allow_abbrev=False)
    p.add_argument("--scope", choices=("system", "process", "both"), default="both")
    p.add_argument("--sort", choices=("working_set", "private_bytes", "name", "pid"), default="working_set")
    p.add_argument("--order", choices=("desc", "asc"), default="desc")
    p.add_argument("--top", type=_top, default=None, help="rows to show (default and limit in data/limits.json)")
    p.add_argument("--name", type=_name, default=None, help="keep names containing this text")
    p.add_argument("--pid", type=_pid, default=None, help="keep one process id")
    p.add_argument("--group-by-name", action="store_true", help="add commit totals per process name")
    p.add_argument("--units", choices=("auto", "MB", "GB"), default="auto")
    p.add_argument("--output", choices=("text", "json", "html", "all"), default="text")
    p.add_argument("--redact-names", action="store_true", help="pseudonymise process names")
    p.add_argument("--no-history", action="store_true", help="do not read or write leak-watch history")
    p.add_argument("--clear-history", action="store_true", help="delete leak-watch history first")
    p.add_argument("--self-test", action="store_true", help="check bundled data; writes nothing")
    return p


def make_backend():
    return wpa_collect.Win32Backend()


def _iso(now):
    return datetime.datetime.fromtimestamp(now, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _emit(stream, text):
    stream.write(text if text.endswith("\n") else text + "\n")


def _status(stream, **fields):
    _emit(stream, json.dumps(fields, sort_keys=True))


def self_test(stdout):
    """Check limits, schema, struct sizes and a synthetic round trip. Writes nothing."""
    limits = wpa_schema.load_limits()
    wpa_schema.load_schema()
    sizes = wpa_collect.struct_sizes()
    if sizes != {"MEMORYSTATUSEX": 64, "PROCESSENTRY32W": 568, "PROCESS_MEMORY_COUNTERS_EX": 80}:
        raise wpa_collect.CollectorError("unexpected struct sizes (64-bit Python is required)")
    items = [{"name": "demo.exe", "pid": 10 + i, "creation_time": 1 + i, "working_set_bytes": 1000 * (i + 1),
              "private_bytes": 900 * (i + 1)} for i in range(5)]
    system = {"total_bytes": 8 << 30, "available_bytes": 3 << 30, "memory_load_percent": 62}
    raw = {"items": items, "inaccessible": 0, "exited": 0, "other_errors": 0}
    snap = wpa_agg.build_snapshot(system, raw, wpa_agg.Options(group_by_name=True), limits,
                                  "2026-01-01T00:00:00Z", b"k" * 32)
    problems = wpa_schema.validate_snapshot(snap)
    if problems:
        raise wpa_collect.CollectorError("schema check failed: " + problems[0])
    wpa_render.render_text(snap, "auto")
    wpa_render.render_html(snap, "auto", limits)
    _status(stdout, status="ok", self_test="passed",
            checks=["limits", "schema", "struct_sizes", "aggregation", "render"])


def _args(argv, limits):
    args = build_parser().parse_args(argv)
    if args.top is None:
        args.top = limits["default_top"]
    if args.top > limits["max_top"]:
        raise ArgError("--top is above the limit of %d" % limits["max_top"])
    return args


def _history(args, out_dir, backend, items, now, warnings, limits):
    """Return the leak-watch block, updating history unless disabled."""
    path = out_dir / HISTORY_FILE
    if args.clear_history:
        wpa_io.delete_file(path, out_dir)
    if args.no_history:
        return dict(wpa_agg.DISABLED_LEAK)
    boot = wpa_leak.boot_epoch(now, backend.uptime_ms())
    try:
        raw = wpa_io.read_bounded(path, limits["history_max_bytes"])
    except wpa_io.GuardError:
        raw = b"\xff"  # unreadable, link or too large: treated as corrupt and rebuilt
    entries, warns = wpa_leak.load_history(raw, now, boot, limits)
    warnings.extend(warns)
    entries = wpa_leak.append(entries, wpa_leak.make_entry(now, items, limits), limits)
    wpa_io.atomic_write(path, wpa_leak.serialize(boot, entries), out_dir)
    return wpa_leak.analyze(entries, limits)


def _run(args, limits, backend, home, now, stdout, stderr):
    out_dir = wpa_io.output_dir(home)
    started = time.monotonic()
    if backend is None:
        backend = make_backend()
    system_raw = backend.system() if args.scope != "process" else None
    proc_raw = backend.processes() if args.scope != "system" else None
    warnings = []
    if proc_raw is None:
        leak = dict(wpa_agg.DISABLED_LEAK, status="not_applicable",
                    note="Leak-watch needs process data; this run used scope system.")
        if args.clear_history:
            wpa_io.delete_file(out_dir / HISTORY_FILE, out_dir)
    else:
        leak = _history(args, out_dir, backend, proc_raw["items"], now, warnings, limits)
    key = wpa_io.load_or_create_key(out_dir) if args.redact_names else b"\x00" * 32
    options = wpa_agg.Options(scope=args.scope, sort=args.sort, order=args.order, top=args.top, name=args.name,
                              pid=args.pid, group_by_name=args.group_by_name, redact=args.redact_names)
    snap = wpa_agg.build_snapshot(system_raw, proc_raw, options, limits, _iso(now), key, leak=leak)
    snap["warnings"].extend(warnings)
    wrote = []
    if args.output in ("json", "all"):
        data = (json.dumps(snap, indent=2, sort_keys=False) + "\n").encode("utf-8")
        if len(data) > limits["json_max_bytes"]:
            raise wpa_render.RenderError("snapshot would exceed the size limit")
        wpa_io.atomic_write(out_dir / "snapshot.json", data, out_dir)
        wrote.append(out_dir / "snapshot.json")
    if args.output in ("html", "all"):
        page = wpa_render.render_html(snap, args.units, limits).encode("utf-8")
        wpa_io.atomic_write(out_dir / "dashboard.html", page, out_dir)
        wrote.append(out_dir / "dashboard.html")
    if args.output == "json":
        _emit(stdout, json.dumps(snap, indent=2))
    elif args.output == "html":
        _status(stdout, status="ok", dashboard=str(wrote[0]), history=not args.no_history)
    else:
        stdout.write(wpa_render.render_text(snap, args.units))
        for path in wrote:
            _emit(stdout, "Wrote: " + str(path))
    millis = int((time.monotonic() - started) * 1000)
    line = "%s status=ok scope=%s processes=%d inaccessible=%d duration_ms=%d history=%s" % (
        _iso(now), args.scope, snap["collected_count"], snap["inaccessible_process_count"], millis,
        "off" if args.no_history else "on")
    try:
        wpa_io.append_log(out_dir, line, limits["log_max_lines"])
    except (OSError, wpa_io.GuardError):
        _emit(stderr, "warning: run log was not written")


def main(argv=None, backend=None, home=None, now=None, platform_name=None, stdout=None, stderr=None):
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    argv = sys.argv[1:] if argv is None else list(argv)
    platform_name = sys.platform if platform_name is None else platform_name
    try:
        if "--help" in argv or "-h" in argv:
            _emit(stdout, build_parser().format_help())
            return 0
        if "--self-test" in argv:
            build_parser().parse_args(argv)
            self_test(stdout)
            return 0
        if platform_name != "win32":
            message = "windows-process-analytics works on Windows only (detected: %s). Nothing was collected." % platform_name
            parsed = build_parser().parse_args(argv)
            if parsed.output == "text":
                _emit(stdout, message)
            else:
                _status(stdout, status="unsupported_platform", platform=platform_name, message=message)
            return 0
        limits = wpa_schema.load_limits()
        args = _args(argv, limits)
        _run(args, limits, backend, Path.home() if home is None else home,
             int(time.time()) if now is None else now, stdout, stderr)
        return 0
    except ArgError as exc:
        _emit(stderr, "error: " + str(exc))
        return 2
    except wpa_schema.LimitsError as exc:
        _emit(stderr, "error: data/limits.json refused (limits): " + str(exc))
        return 2
    except wpa_io.GuardError as exc:
        _emit(stderr, "error: refused (output folder or file guard): " + str(exc))
        return 2
    except wpa_collect.CollectorError as exc:
        _status(stdout, status="collector_failed", reason=str(exc))
        _emit(stderr, "error: collector failed: " + str(exc))
        return 3
    except (OSError, wpa_render.RenderError) as exc:
        _emit(stderr, "error: could not complete the run (%s)" % type(exc).__name__)
        return 3


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
