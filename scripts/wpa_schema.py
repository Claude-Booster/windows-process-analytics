"""Fail-closed limits loading and a small stdlib checker for the snapshot schema.

The schema checker supports the subset of JSON Schema used by
schemas/snapshot.schema.json: type (single or list), const, enum, minimum,
maximum, required, properties, items. Error messages never echo checked values.
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIMITS_PATH = ROOT / "data" / "limits.json"
SCHEMA_PATH = ROOT / "schemas" / "snapshot.schema.json"

# key -> (minimum, maximum), inclusive. A file with any other key is refused.
LIMIT_BOUNDS = {
    "default_top": (1, 500),
    "max_top": (1, 500),
    "max_processes": (100, 20000),
    "max_name_chars": (16, 260),
    "history_max_entries": (2, 24),
    "history_instances_per_entry": (5, 50),
    "history_max_bytes": (4096, 1048576),
    "history_max_age_seconds": (600, 86400),
    "leak_min_increases": (2, 20),
    "leak_min_window_seconds": (60, 86400),
    "leak_min_growth_bytes": (1048576, 68719476736),
    "leak_min_growth_percent": (1, 1000),
    "json_max_bytes": (65536, 8388608),
    "html_max_bytes": (65536, 4194304),
    "log_max_lines": (10, 1000),
}


class LimitsError(Exception):
    """data/limits.json is missing, malformed or out of bounds."""


def validate_limits(obj):
    """Return the limits dict if valid, else raise LimitsError (fail closed)."""
    if not isinstance(obj, dict):
        raise LimitsError("limits must be a JSON object")
    if obj.get("version") != 1 or isinstance(obj.get("version"), bool):
        raise LimitsError("limits version must be 1")
    keys = set(obj) - {"version"}
    if keys != set(LIMIT_BOUNDS):
        raise LimitsError("limits keys do not match the expected set")
    out = {}
    for key, (low, high) in LIMIT_BOUNDS.items():
        value = obj[key]
        if type(value) is not int:
            raise LimitsError("limit %s must be an integer" % key)
        if not low <= value <= high:
            raise LimitsError("limit %s is out of bounds" % key)
        out[key] = value
    if out["default_top"] > out["max_top"]:
        raise LimitsError("default_top exceeds max_top")
    return out


def load_limits(path=None):
    target = LIMITS_PATH if path is None else Path(path)
    try:
        raw = json.loads(target.read_bytes().decode("utf-8"))
    except (OSError, ValueError):
        raise LimitsError("limits file is missing or not valid JSON")
    return validate_limits(raw)


def load_schema(path=None):
    target = SCHEMA_PATH if path is None else Path(path)
    schema = json.loads(target.read_bytes().decode("utf-8"))
    if not isinstance(schema, dict):
        raise ValueError("schema must be a JSON object")
    return schema


def _type_name(value):
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return "unknown"


def _type_ok(value, expected):
    actual = _type_name(value)
    return actual == expected or (expected == "number" and actual == "integer")


def _check(value, spec, path, errors):
    if not isinstance(spec, dict):
        return
    want = spec.get("type")
    if want is not None:
        wanted = want if isinstance(want, list) else [want]
        if not any(_type_ok(value, w) for w in wanted):
            errors.append("%s: expected %s, got %s" % (path, "|".join(wanted), _type_name(value)))
            return
    if "const" in spec and value != spec["const"]:
        errors.append("%s: value is not the allowed constant" % path)
    if "enum" in spec and value not in spec["enum"]:
        errors.append("%s: value is not one of the allowed values" % path)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in spec and value < spec["minimum"]:
            errors.append("%s: below minimum %s" % (path, spec["minimum"]))
        if "maximum" in spec and value > spec["maximum"]:
            errors.append("%s: above maximum %s" % (path, spec["maximum"]))
    if isinstance(value, dict):
        for name in spec.get("required", []):
            if name not in value:
                errors.append("%s.%s: missing required key" % (path, name))
        props = spec.get("properties", {})
        for name in sorted(value, key=str):
            if name in props:
                _check(value[name], props[name], "%s.%s" % (path, name), errors)
    elif isinstance(value, list):
        items = spec.get("items")
        if isinstance(items, dict):
            for index, item in enumerate(value):
                _check(item, items, "%s[%d]" % (path, index), errors)


def validate_snapshot(obj, schema=None):
    """Return a list of problems (empty list means valid)."""
    if not isinstance(obj, dict):
        return ["snapshot: expected object, got %s" % _type_name(obj)]
    spec = schema if schema is not None else load_schema()
    errors = []
    _check(obj, spec, "snapshot", errors)
    return errors
