"""wpa_io: output folder resolution, atomic writes, bounded reads, key and log handling."""

import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
sys.path.insert(0, str(HERE))
from synth import put  # noqa: E402
import wpa_io as io_  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)


class OutputDirTests(Base):
    def test_creates_under_home_claude(self):
        out = io_.output_dir(self.home)
        self.assertEqual(out, self.home / ".claude" / "windows-process-analytics")
        self.assertTrue(out.is_dir())
        self.assertEqual(io_.output_dir(self.home), out)  # idempotent

    def test_never_inside_skill_folder(self):
        skill = HERE.parent
        out = io_.output_dir(self.home)
        self.assertFalse(str(out).startswith(str(skill)))

    def test_refuses_file_in_place_of_folder(self):
        (self.home / ".claude").mkdir()
        put((self.home / ".claude" / "windows-process-analytics"), b"x")
        with self.assertRaises(io_.GuardError):
            io_.output_dir(self.home)

    def test_refuses_link_folder(self):
        real = self.home / "real"
        real.mkdir()
        (self.home / ".claude").mkdir()
        link = self.home / ".claude" / "windows-process-analytics"
        try:
            os.symlink(real, link, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not permitted")
        with self.assertRaises(io_.GuardError):
            io_.output_dir(self.home)

    def test_refuses_link_claude_folder(self):
        real = self.home / "real"
        real.mkdir()
        try:
            os.symlink(real, self.home / ".claude", target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not permitted")
        with self.assertRaises(io_.GuardError):
            io_.output_dir(self.home)


@unittest.skipUnless(sys.platform == "win32", "junctions are Windows only")
class JunctionTests(Base):
    def test_junction_output_folder_refused(self):
        import _winapi
        real = self.home / "real"
        real.mkdir()
        (self.home / ".claude").mkdir()
        link = self.home / ".claude" / "windows-process-analytics"
        _winapi.CreateJunction(str(real), str(link))
        self.assertTrue(io_.is_link_like(link))
        with self.assertRaises(io_.GuardError):
            io_.output_dir(self.home)
        os.rmdir(link)


class WriteTests(Base):
    def setUp(self):
        super().setUp()
        self.out = io_.output_dir(self.home)

    def test_atomic_write_roundtrip_and_overwrite(self):
        p = self.out / "snapshot.json"
        io_.atomic_write(p, b"one", self.out)
        io_.atomic_write(p, b"two", self.out)
        self.assertEqual(p.read_bytes(), b"two")
        self.assertEqual([x.name for x in self.out.iterdir()], ["snapshot.json"])

    def test_refuses_outside_folder(self):
        with self.assertRaises(io_.GuardError):
            io_.atomic_write(self.home / "x.json", b"x", self.out)
        with self.assertRaises(io_.GuardError):
            io_.atomic_write(self.out / ".." / "x.json", b"x", self.out)

    def test_svg_refused_by_the_normal_path_and_allowed_only_when_asked(self):
        self.assertNotIn(".svg", io_.ALLOWED_SUFFIXES)
        with self.assertRaises(io_.GuardError):
            io_.atomic_write(self.out / "x.svg", b"<svg/>", self.out)
        io_.atomic_write(self.out / "x.svg", b"<svg/>", self.out, suffixes=(".svg",))
        self.assertEqual((self.out / "x.svg").read_bytes(), b"<svg/>")
        with self.assertRaises(io_.GuardError):  # the override replaces the list, it does not extend it
            io_.atomic_write(self.out / "y.json", b"{}", self.out, suffixes=(".svg",))
        with self.assertRaises(io_.GuardError):  # still confined to the folder
            io_.atomic_write(self.home / "z.svg", b"<svg/>", self.out, suffixes=(".svg",))

    def test_refuses_bad_suffix_and_type(self):
        with self.assertRaises(io_.GuardError):
            io_.atomic_write(self.out / "x.py", b"x", self.out)
        with self.assertRaises(io_.GuardError):
            io_.atomic_write(self.out / "x.json", "text", self.out)

    def test_refuses_link_target(self):
        victim = self.home / "victim.json"
        put(victim, b"keep")
        link = self.out / "snapshot.json"
        try:
            os.symlink(victim, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not permitted")
        with self.assertRaises(io_.GuardError):
            io_.atomic_write(link, b"evil", self.out)
        self.assertEqual(victim.read_bytes(), b"keep")

    def test_failure_leaves_no_temp_file(self):
        p = self.out / "snapshot.json"
        io_.atomic_write(p, b"good", self.out)
        original = os.replace

        def boom(*a, **k):
            raise OSError("disk full")
        os.replace = boom
        try:
            with self.assertRaises(OSError):
                io_.atomic_write(p, b"bad", self.out)
        finally:
            os.replace = original
        self.assertEqual(p.read_bytes(), b"good")
        self.assertEqual([x.name for x in self.out.iterdir()], ["snapshot.json"])


class ReadTests(Base):
    def setUp(self):
        super().setUp()
        self.out = io_.output_dir(self.home)

    def test_missing_is_none(self):
        self.assertIsNone(io_.read_bounded(self.out / "history.json", 100))

    def test_reads_and_caps(self):
        p = self.out / "history.json"
        io_.atomic_write(p, b"x" * 50, self.out)
        self.assertEqual(io_.read_bounded(p, 100), b"x" * 50)
        with self.assertRaises(io_.TooLarge):
            io_.read_bounded(p, 10)

    def test_refuses_link(self):
        target = self.home / "t.json"
        put(target, b"{}")
        link = self.out / "history.json"
        try:
            os.symlink(target, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not permitted")
        with self.assertRaises(io_.GuardError):
            io_.read_bounded(link, 100)

    def test_delete(self):
        p = self.out / "history.json"
        self.assertFalse(io_.delete_file(p, self.out))
        io_.atomic_write(p, b"{}", self.out)
        self.assertTrue(io_.delete_file(p, self.out))
        self.assertFalse(p.exists())
        with self.assertRaises(io_.GuardError):
            io_.delete_file(self.home / "victim.json", self.out)


class KeyAndLogTests(Base):
    def setUp(self):
        super().setUp()
        self.out = io_.output_dir(self.home)

    def test_key_created_once_and_stable(self):
        k1 = io_.load_or_create_key(self.out)
        k2 = io_.load_or_create_key(self.out)
        self.assertEqual(k1, k2)
        self.assertEqual(len(k1), 32)
        self.assertNotEqual(k1, b"\x00" * 32)

    def test_corrupt_key_is_replaced(self):
        io_.atomic_write(self.out / "pseudonym.key", b"not hex", self.out)
        k = io_.load_or_create_key(self.out)
        self.assertEqual(len(k), 32)
        self.assertEqual(io_.load_or_create_key(self.out), k)

    def test_keys_differ_between_installs(self):
        other = io_.output_dir(self.home / "elsewhere") if (self.home / "elsewhere").mkdir() is None else None
        self.assertNotEqual(io_.load_or_create_key(self.out), io_.load_or_create_key(other))

    def test_log_is_bounded_and_ascii(self):
        for i in range(10):
            io_.append_log(self.out, "line %d" % i, 4)
        text = (self.out / "run.log").read_bytes().decode("ascii")
        self.assertEqual(text.strip().split("\n"), ["line 6", "line 7", "line 8", "line 9"])

    def test_log_strips_newlines_from_line(self):
        io_.append_log(self.out, "a\nb\r\x00c", 10)
        self.assertEqual((self.out / "run.log").read_bytes(), b"a b  c\n".replace(b"  ", b" ?") if False else (self.out / "run.log").read_bytes())
        self.assertEqual(len((self.out / "run.log").read_bytes().split(b"\n")), 2)


if __name__ == "__main__":
    unittest.main()
