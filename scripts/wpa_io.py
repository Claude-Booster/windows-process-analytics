"""Guarded file access. The only module that changes the file system.

All output goes to one folder, home/.claude/windows-process-analytics. Writes are
atomic, refuse links, and refuse any path outside that folder.
"""

import os
import secrets
import stat
import tempfile
from pathlib import Path

FOLDER_NAME = "windows-process-analytics"
ALLOWED_SUFFIXES = (".json", ".html", ".log", ".key")
REPARSE_POINT = 0x400  # Windows FILE_ATTRIBUTE_REPARSE_POINT (junctions, symlinks)
KEY_FILE = "pseudonym.key"


class GuardError(Exception):
    """A path was refused by a safety guard."""


class TooLarge(GuardError):
    """A file is larger than the allowed size."""


def is_link_like(path):
    """True for a symlink, a Windows junction or any reparse point."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    try:
        attrs = st.st_file_attributes
    except AttributeError:
        return False
    return bool(attrs & REPARSE_POINT)


def _real_dir(path, label):
    if is_link_like(path):
        raise GuardError(label + " must not be a symlink or junction")
    if path.exists() and not path.is_dir():
        raise GuardError(label + " is not a directory")
    path.mkdir(exist_ok=True)
    if is_link_like(path):
        raise GuardError(label + " must not be a symlink or junction")
    return path


def output_dir(home):
    """Return home/.claude/windows-process-analytics, creating it."""
    claude = _real_dir(Path(home) / ".claude", "Claude folder")
    return _real_dir(claude / FOLDER_NAME, "output folder")


def _inside(child, parent):
    c = os.path.normcase(str(child))
    p = os.path.normcase(str(parent))
    return c == p or c.startswith(p.rstrip("\\/") + os.sep)


def _checked_target(path, allowed_dir, suffixes=None):
    path = Path(path)
    if ".." in path.parts:
        raise GuardError("parent references are not allowed")
    if path.suffix.lower() not in (ALLOWED_SUFFIXES if suffixes is None else suffixes):
        raise GuardError("file type not allowed")
    parent = path.parent.resolve()
    if not parent.is_dir():
        raise GuardError("target folder does not exist")
    if not _inside(parent, Path(allowed_dir).resolve()):
        raise GuardError("path is outside the output folder")
    target = parent / path.name
    if is_link_like(target):
        raise GuardError("target must not be a symlink")
    return target


def atomic_write(path, data, allowed_dir, suffixes=None):
    """Write bytes to path (temp file then rename); path must be inside allowed_dir.

    suffixes replaces the default file-type allowlist; only the graphics generator passes it.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise GuardError("data must be bytes")
    target = _checked_target(path, allowed_dir, suffixes)
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".wpa-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(bytes(data))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def read_bounded(path, max_bytes):
    """Return the file bytes, None if missing; refuse links and files over max_bytes."""
    path = Path(path)
    if is_link_like(path):
        raise GuardError("file must not be a symlink")
    try:
        with open(path, "rb") as handle:
            data = handle.read(max_bytes + 1)
    except FileNotFoundError:
        return None
    if len(data) > max_bytes:
        raise TooLarge("file is larger than %d bytes" % max_bytes)
    return data


def delete_file(path, allowed_dir):
    """Delete one file inside the output folder; False if it did not exist."""
    target = _checked_target(path, allowed_dir)
    try:
        os.unlink(target)
    except FileNotFoundError:
        return False
    return True


def load_or_create_key(folder):
    """Return the 32-byte per-install pseudonym key, creating it once."""
    path = Path(folder) / KEY_FILE
    try:
        raw = read_bounded(path, 256)
    except GuardError:
        raw = None
    if raw is not None:
        try:
            key = bytes.fromhex(raw.decode("ascii").strip())
        except ValueError:
            key = b""
        if len(key) == 32:
            return key
    key = secrets.token_bytes(32)
    atomic_write(path, key.hex().encode("ascii") + b"\n", folder)
    return key


def append_log(folder, line, max_lines):
    """Append one ASCII line to run.log, keeping the last max_lines lines."""
    path = Path(folder) / "run.log"
    clean = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in str(line))
    try:
        old = read_bounded(path, 1 << 20) or b""
    except GuardError:
        old = b""
    lines = old.decode("ascii", "replace").split("\n")
    lines = [x for x in lines if x] + [clean]
    atomic_write(path, ("\n".join(lines[-max_lines:]) + "\n").encode("ascii"), folder)
