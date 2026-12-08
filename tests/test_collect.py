"""Collector tests: struct sizes, prototypes, access mask, error mapping, handle hygiene,
32-bit refusal, kernel32 allowlist, and live Windows checks (skipped elsewhere)."""

import ast
import ctypes
import os
import sys
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import wpa_collect as wc  # noqa: E402

ON_WINDOWS = sys.platform == "win32"


class FakeFn:
    def __init__(self, impl):
        self.impl = impl
        self.argtypes = None
        self.restype = None

    def __call__(self, *args):
        return self.impl(*args)


class FakeK32:
    """Synthetic kernel32. procs: list of (pid, name, behaviour) where behaviour is a dict."""

    def __init__(self, procs, snapshot=1234, mem_ok=True, first_fail=None, next_fail=None):
        self.first_fail = first_fail
        self.next_fail = next_fail
        self.procs = procs
        self.snapshot = snapshot
        self.mem_ok = mem_ok
        self.opened = []
        self.closed = []
        self.open_args = []
        self.status_length = None
        self.cursor = 0
        self.last_error = 0
        self.GlobalMemoryStatusEx = FakeFn(self._gms)
        self.CreateToolhelp32Snapshot = FakeFn(self._snap)
        self.Process32FirstW = FakeFn(self._first)
        self.Process32NextW = FakeFn(self._next)
        self.OpenProcess = FakeFn(self._open)
        self.K32GetProcessMemoryInfo = FakeFn(self._mem)
        self.GetProcessTimes = FakeFn(self._times)
        self.GetTickCount64 = FakeFn(lambda: 5000)
        self.CloseHandle = FakeFn(self._close)
        self.handle_to_pid = {}
        self.next_handle = 100

    def _gms(self, ref):
        st = ref._obj
        self.status_length = st.dwLength
        st.ullTotalPhys, st.ullAvailPhys, st.dwMemoryLoad = 16 * 1024 ** 3, 6 * 1024 ** 3, 62
        return 1

    def _snap(self, flags, pid):
        self.snap_flags = flags
        if self.snapshot == wc.INVALID_HANDLE_VALUE:
            self.last_error = 8
        else:
            self.opened.append(self.snapshot)
        return self.snapshot

    def _fill(self, entry):
        pid, name, _ = self.procs[self.cursor]
        entry.th32ProcessID = pid
        entry.szExeFile = name

    def _first(self, h, ref):
        assert ref._obj.dwSize == ctypes.sizeof(wc.PROCESSENTRY32W)
        self.cursor = 0
        if self.first_fail:
            self.last_error = self.first_fail
            return 0
        if not self.procs:
            self.last_error = 18
            return 0
        self._fill(ref._obj)
        return 1

    def _next(self, h, ref):
        self.cursor += 1
        if self.next_fail and self.cursor >= 1:
            self.last_error = self.next_fail
            return 0
        if self.cursor >= len(self.procs):
            self.last_error = 18
            return 0
        self._fill(ref._obj)
        return 1

    def _open(self, access, inherit, pid):
        self.open_args.append((access, inherit, pid))
        beh = [p for p in self.procs if p[0] == pid][0][2]
        err = beh.get("open_error")
        if err:
            self.last_error = err
            return None
        self.next_handle += 1
        self.opened.append(self.next_handle)
        self.handle_to_pid[self.next_handle] = pid
        return self.next_handle

    def _beh(self, handle):
        pid = self.handle_to_pid[handle]
        return pid, [p for p in self.procs if p[0] == pid][0][2]

    def _mem(self, handle, ref, cb):
        pid, beh = self._beh(handle)
        assert cb == ctypes.sizeof(wc.PROCESS_MEMORY_COUNTERS_EX) == ref._obj.cb
        if beh.get("mem_error"):
            self.last_error = beh["mem_error"]
            return 0
        ref._obj.WorkingSetSize = beh.get("ws", 1000)
        ref._obj.PrivateUsage = beh.get("priv", 2000)
        return 1

    def _times(self, handle, c, e, k, u):
        pid, beh = self._beh(handle)
        ct = beh.get("ctime", 1 << 33 | 7)
        c._obj.dwLowDateTime = ct & 0xFFFFFFFF
        c._obj.dwHighDateTime = ct >> 32
        return 1

    def _close(self, handle):
        self.closed.append(handle)
        return 1


def backend(procs, **kw):
    fake = FakeK32(procs, **kw)
    b = wc.Win32Backend(k32=fake, last_error=lambda: fake.last_error, pointer_size=8)
    return fake, b


class StructTests(unittest.TestCase):
    @unittest.skipUnless(ctypes.sizeof(ctypes.c_void_p) == 8, "64-bit only")
    def test_sizes_x64(self):
        self.assertEqual(wc.struct_sizes(), {"MEMORYSTATUSEX": 64, "PROCESSENTRY32W": 568,
                                             "PROCESS_MEMORY_COUNTERS_EX": 80})

    def test_field_types(self):
        fields = dict((n, t) for n, t in wc.PROCESSENTRY32W._fields_)
        self.assertIs(fields["th32DefaultHeapID"], ctypes.c_size_t)
        pmc = dict((n, t) for n, t in wc.PROCESS_MEMORY_COUNTERS_EX._fields_)
        self.assertIs(pmc["cb"], ctypes.c_uint32)
        self.assertIs(pmc["PageFaultCount"], ctypes.c_uint32)
        others = [t for n, t in wc.PROCESS_MEMORY_COUNTERS_EX._fields_ if n not in ("cb", "PageFaultCount")]
        self.assertEqual(len(others), 9)
        self.assertTrue(all(t is ctypes.c_size_t for t in others))

    def test_constants(self):
        self.assertEqual(wc.PROCESS_QUERY_LIMITED_INFORMATION, 0x1000)
        self.assertEqual(wc.INVALID_HANDLE_VALUE, ctypes.c_void_p(-1).value)
        self.assertEqual(wc.COLLECTOR_ID, "win32-ctypes")
        self.assertEqual(len(wc.ALLOWED_CALLS), 9)


class PrototypeTests(unittest.TestCase):
    def test_every_call_has_prototype(self):
        fake, _ = backend([])
        for name in wc.ALLOWED_CALLS:
            fn = fake.__dict__[name]
            self.assertIsNotNone(fn.argtypes, name + " argtypes")
            self.assertIsNotNone(fn.restype, name)
        self.assertIs(fake.OpenProcess.restype, ctypes.c_void_p)
        self.assertIs(fake.CreateToolhelp32Snapshot.restype, ctypes.c_void_p)
        self.assertEqual(len(fake.GetProcessTimes.argtypes), 5)


class BehaviourTests(unittest.TestCase):
    def test_system(self):
        fake, b = backend([])
        s = b.system()
        self.assertEqual(fake.status_length, 64)
        self.assertEqual(s, {"total_bytes": 16 * 1024 ** 3, "available_bytes": 6 * 1024 ** 3,
                             "memory_load_percent": 62})
        self.assertEqual(b.uptime_ms(), 5000)

    def test_rows_access_mask_and_skip_pid_zero(self):
        procs = [(0, "Idle", {}), (4, "sys.exe", {"ws": 10, "priv": 20}), (88, "a.exe", {"ws": 1, "priv": 2})]
        fake, b = backend(procs)
        r = b.processes()
        self.assertEqual([x["pid"] for x in r["items"]], [4, 88])
        self.assertEqual(r["items"][0]["working_set_bytes"], 10)
        self.assertEqual(r["items"][0]["private_bytes"], 20)
        self.assertEqual(r["items"][0]["creation_time"], 1 << 33 | 7)
        self.assertEqual(r["items"][0]["name"], "sys.exe")
        self.assertEqual({a[0] for a in fake.open_args}, {0x1000})
        self.assertEqual([a[2] for a in fake.open_args], [4, 88])
        self.assertEqual(fake.snap_flags, 2)

    def test_error_mapping_and_no_retry(self):
        procs = [(10, "a.exe", {"open_error": 5}), (11, "b.exe", {"open_error": 87}),
                 (12, "c.exe", {"open_error": 2}), (13, "d.exe", {"mem_error": 5}),
                 (14, "e.exe", {})]
        fake, b = backend(procs)
        r = b.processes()
        self.assertEqual((r["inaccessible"], r["exited"], r["other_errors"]), (2, 1, 1))
        self.assertEqual([x["pid"] for x in r["items"]], [14])
        self.assertEqual(len(fake.open_args), 5)  # never retried with other rights

    def test_every_handle_closed_even_on_failure(self):
        procs = [(10, "a.exe", {"mem_error": 87}), (11, "b.exe", {}), (12, "c.exe", {"open_error": 5})]
        fake, b = backend(procs)
        b.processes()
        self.assertEqual(sorted(fake.opened), sorted(fake.closed))
        self.assertIn(fake.snapshot, fake.closed)

    def test_snapshot_failure(self):
        fake, b = backend([], snapshot=wc.INVALID_HANDLE_VALUE)
        with self.assertRaises(wc.CollectorError):
            b.processes()
        self.assertEqual(fake.closed, [])

    def test_empty_process_list_is_fine(self):
        fake, b = backend([])
        self.assertEqual(b.processes()["items"], [])
        self.assertEqual(fake.closed, [fake.snapshot])

    def test_first_failure_other_than_no_more_files_is_an_error(self):
        fake, b = backend([(5, "a.exe", {})], first_fail=5)
        with self.assertRaises(wc.CollectorError) as cm:
            b.processes()
        self.assertIn("Process32FirstW", str(cm.exception))
        self.assertEqual(fake.closed, [fake.snapshot])  # snapshot handle still closed

    def test_next_failure_other_than_no_more_files_is_an_error(self):
        fake, b = backend([(5, "a.exe", {}), (6, "b.exe", {})], next_fail=5)
        with self.assertRaises(wc.CollectorError) as cm:
            b.processes()
        self.assertIn("Process32NextW", str(cm.exception))
        self.assertIn(fake.snapshot, fake.closed)

    def test_32bit_refused(self):
        with self.assertRaises(wc.CollectorError) as cm:
            wc.Win32Backend(k32=FakeK32([]), pointer_size=4)
        self.assertIn("32-bit", str(cm.exception))

    def test_long_name_truncated(self):
        fake, b = backend([(5, "x" * 259, {})])
        self.assertEqual(len(b.processes()["items"][0]["name"]), 259)

    def test_load_kernel32_off_windows(self):
        if ON_WINDOWS:
            self.skipTest("Windows")
        with self.assertRaises(wc.CollectorError):
            wc.load_kernel32()


class AstRuleTests(unittest.TestCase):
    def setUp(self):
        self.tree = ast.parse((HERE.parent / "scripts" / "wpa_collect.py").read_text(encoding="ascii"))

    def test_only_allowed_kernel32_attributes(self):
        used = set()
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Attribute):
                v = node.value
                is_k = (isinstance(v, ast.Name) and v.id in ("k32",)) or \
                       (isinstance(v, ast.Attribute) and v.attr == "_k")
                if is_k:
                    used.add(node.attr)
        self.assertEqual(used, set(wc.ALLOWED_CALLS))

    def test_only_kernel32_is_loaded(self):
        calls = [n for n in ast.walk(self.tree) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Attribute) and n.func.attr == "WinDLL"]
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0].args[0].value, "kernel32")
        self.assertEqual([k.arg for k in calls[0].keywords], ["use_last_error"])
        names = {n.attr for n in ast.walk(self.tree) if isinstance(n, ast.Attribute)}
        for banned in ("windll", "oledll", "cdll", "CDLL", "OleDLL", "LoadLibrary", "wintypes"):
            self.assertNotIn(banned, names)
        self.assertNotIn("psapi", (HERE.parent / "scripts" / "wpa_collect.py").read_text().lower().replace("k32get", ""))

    def test_no_other_imports(self):
        imports = [n for n in ast.walk(self.tree) if isinstance(n, (ast.Import, ast.ImportFrom))]
        self.assertEqual([a.name for n in imports for a in n.names], ["ctypes"])


# ---------------------------------------------------------------- live checks
class PerfInfo(ctypes.Structure):
    _fields_ = [("cb", ctypes.c_uint32)] + [(n, ctypes.c_size_t) for n in (
        "CommitTotal", "CommitLimit", "CommitPeak", "PhysicalTotal", "PhysicalAvailable",
        "SystemCache", "KernelTotal", "KernelPaged", "KernelNonpaged", "PageSize")] + [
        ("HandleCount", ctypes.c_uint32), ("ProcessCount", ctypes.c_uint32), ("ThreadCount", ctypes.c_uint32)]


@unittest.skipUnless(ON_WINDOWS, "live Windows checks")
class LiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.b = wc.Win32Backend()
        cls.k = ctypes.WinDLL("kernel32", use_last_error=True)
        cls.k.K32GetPerformanceInfo.argtypes = [ctypes.POINTER(PerfInfo), ctypes.c_uint32]
        cls.k.K32GetPerformanceInfo.restype = ctypes.c_int32
        cls.k.GetCurrentProcess.restype = ctypes.c_void_p
        cls.k.GetProcessHandleCount.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        cls.k.GetProcessHandleCount.restype = ctypes.c_int32

    def perf(self):
        pi = PerfInfo()
        pi.cb = ctypes.sizeof(PerfInfo)
        self.assertTrue(self.k.K32GetPerformanceInfo(ctypes.byref(pi), pi.cb))
        return pi

    def handles(self):
        n = ctypes.c_uint32()
        self.assertTrue(self.k.GetProcessHandleCount(self.k.GetCurrentProcess(), ctypes.byref(n)))
        return n.value

    def test_a_total_and_available_match_performance_info(self):
        s, pi = self.b.system(), self.perf()
        self.assertEqual(s["total_bytes"], pi.PhysicalTotal * pi.PageSize)
        avail = pi.PhysicalAvailable * pi.PageSize
        self.assertLess(abs(s["available_bytes"] - avail), 0.02 * s["total_bytes"])

    def test_b_own_pid_present_and_plausible(self):
        rows = {r["pid"]: r for r in self.b.processes()["items"]}
        me = rows[os.getpid()]
        self.assertTrue(me["name"].lower().startswith("python"))
        self.assertGreater(me["working_set_bytes"], 1 << 20)
        self.assertGreater(me["private_bytes"], 1 << 20)
        self.assertLess(me["working_set_bytes"], 4 << 30)

    def test_c_process_count_close_to_second_enumeration(self):
        r = self.b.processes()
        total = len(r["items"]) + r["inaccessible"] + r["exited"] + r["other_errors"]
        self.assertLess(abs(total - self.perf().ProcessCount), max(10, 0.10 * total) + 10)
        second = self.b.processes()
        t2 = len(second["items"]) + second["inaccessible"] + second["exited"] + second["other_errors"]
        self.assertLess(abs(total - t2), max(5, 0.10 * total))

    def test_d_handle_count_unchanged_across_collections(self):
        self.b.processes()
        before = self.handles()
        for _ in range(3):
            self.b.processes()
            self.b.system()
        self.assertLessEqual(abs(self.handles() - before), 2)

    def test_e_reads_a_real_share_and_denials_are_access_denied_only(self):
        r = self.b.processes()
        total = len(r["items"]) + r["inaccessible"] + r["exited"] + r["other_errors"]
        # Measured on a managed Windows 11 machine: all 249 processes in the caller's own session were
        # readable; all 248 denials were error 5 at the open call, and they were session-0 service and
        # SYSTEM processes (owned by other accounts). So the share denied can be about half.
        self.assertLess(r["inaccessible"], 0.75 * total)
        self.assertGreater(len(r["items"]), 0.25 * total)
        self.assertEqual(r["other_errors"], 0)

    def test_own_session_processes_are_all_readable(self):
        k = self.k
        wc._bind(k)
        k.ProcessIdToSessionId.argtypes = [ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
        k.ProcessIdToSessionId.restype = ctypes.c_int32

        def session_of(pid):
            sid = ctypes.c_uint32()
            return sid.value if k.ProcessIdToSessionId(pid, ctypes.byref(sid)) else None

        def own_session_pids():
            mine = session_of(os.getpid())
            snap = k.CreateToolhelp32Snapshot(wc.TH32CS_SNAPPROCESS, 0)
            entry = wc.PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(wc.PROCESSENTRY32W)
            found = set()
            more = k.Process32FirstW(snap, ctypes.byref(entry))
            while more:
                if entry.th32ProcessID and session_of(entry.th32ProcessID) == mine:
                    found.add(int(entry.th32ProcessID))
                more = k.Process32NextW(snap, ctypes.byref(entry))
            k.CloseHandle(snap)
            return found

        before = own_session_pids()
        readable = {r["pid"] for r in self.b.processes()["items"]}
        stable = before & own_session_pids()  # still alive after the read
        self.assertIn(os.getpid(), stable)
        self.assertEqual(stable - readable, set())

    def test_f_time_budget(self):
        t = time.monotonic()
        r = self.b.processes()
        elapsed = time.monotonic() - t
        self.assertLess(elapsed, 10.0)
        self.assertGreater(len(r["items"]), 20)

    def test_instance_identity_stable(self):
        a = {r["pid"]: r["creation_time"] for r in self.b.processes()["items"]}
        b = {r["pid"]: r["creation_time"] for r in self.b.processes()["items"]}
        self.assertEqual(a[os.getpid()], b[os.getpid()])


if __name__ == "__main__":
    unittest.main()
