"""Thin Windows collector: read-only process and memory queries through kernel32.

Only the Win32 calls listed in ALLOWED_CALLS are used. The kernel32 library is
passed in (or loaded by load_kernel32), so the rest of the skill and the tests
run with a synthetic backend on any operating system.
"""

import ctypes

ALLOWED_CALLS = (
    "GlobalMemoryStatusEx",
    "CreateToolhelp32Snapshot",
    "Process32FirstW",
    "Process32NextW",
    "OpenProcess",
    "K32GetProcessMemoryInfo",
    "GetProcessTimes",
    "GetTickCount64",
    "CloseHandle",
)

COLLECTOR_ID = "win32-ctypes"
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000  # the only access right ever requested
TH32CS_SNAPPROCESS = 0x2
ERROR_ACCESS_DENIED = 5
ERROR_INVALID_PARAMETER = 87
ERROR_NO_MORE_FILES = 18
MAX_NAME_CHARS = 260
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


class CollectorError(Exception):
    """The collector could not run; the message is safe to show."""


class MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_uint32),
        ("dwMemoryLoad", ctypes.c_uint32),
        ("ullTotalPhys", ctypes.c_uint64),
        ("ullAvailPhys", ctypes.c_uint64),
        ("ullTotalPageFile", ctypes.c_uint64),
        ("ullAvailPageFile", ctypes.c_uint64),
        ("ullTotalVirtual", ctypes.c_uint64),
        ("ullAvailVirtual", ctypes.c_uint64),
        ("ullAvailExtendedVirtual", ctypes.c_uint64),
    ]


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", ctypes.c_uint32),
        ("cntUsage", ctypes.c_uint32),
        ("th32ProcessID", ctypes.c_uint32),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", ctypes.c_uint32),
        ("cntThreads", ctypes.c_uint32),
        ("th32ParentProcessID", ctypes.c_uint32),
        ("pcPriClassBase", ctypes.c_int32),
        ("dwFlags", ctypes.c_uint32),
        ("szExeFile", ctypes.c_wchar * MAX_NAME_CHARS),
    ]


class PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("PageFaultCount", ctypes.c_uint32),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
        ("PrivateUsage", ctypes.c_size_t),
    ]


class FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]


def struct_sizes():
    return {
        "MEMORYSTATUSEX": ctypes.sizeof(MEMORYSTATUSEX),
        "PROCESSENTRY32W": ctypes.sizeof(PROCESSENTRY32W),
        "PROCESS_MEMORY_COUNTERS_EX": ctypes.sizeof(PROCESS_MEMORY_COUNTERS_EX),
    }


def _bind(k32):
    """Set restype and argtypes on every call that is used."""
    handle = ctypes.c_void_p
    u32 = ctypes.c_uint32
    i32 = ctypes.c_int32
    k32.GlobalMemoryStatusEx.argtypes = [ctypes.POINTER(MEMORYSTATUSEX)]
    k32.GlobalMemoryStatusEx.restype = i32
    k32.CreateToolhelp32Snapshot.argtypes = [u32, u32]
    k32.CreateToolhelp32Snapshot.restype = handle
    k32.Process32FirstW.argtypes = [handle, ctypes.POINTER(PROCESSENTRY32W)]
    k32.Process32FirstW.restype = i32
    k32.Process32NextW.argtypes = [handle, ctypes.POINTER(PROCESSENTRY32W)]
    k32.Process32NextW.restype = i32
    k32.OpenProcess.argtypes = [u32, i32, u32]
    k32.OpenProcess.restype = handle
    k32.K32GetProcessMemoryInfo.argtypes = [handle, ctypes.POINTER(PROCESS_MEMORY_COUNTERS_EX), u32]
    k32.K32GetProcessMemoryInfo.restype = i32
    k32.GetProcessTimes.argtypes = [handle] + [ctypes.POINTER(FILETIME)] * 4
    k32.GetProcessTimes.restype = i32
    k32.GetTickCount64.argtypes = []
    k32.GetTickCount64.restype = ctypes.c_uint64
    k32.CloseHandle.argtypes = [handle]
    k32.CloseHandle.restype = i32
    return k32


def load_kernel32():
    """Load kernel32 and set prototypes; raises CollectorError if unavailable."""
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    except (AttributeError, OSError):
        raise CollectorError("kernel32 is not available on this system")
    return _bind(k32)


def _filetime_int(ft):
    return (ft.dwHighDateTime << 32) | ft.dwLowDateTime


class Win32Backend:
    """Reads system and per-process memory. Pass k32 (a fake) to test."""

    def __init__(self, k32=None, last_error=None, pointer_size=None):
        size = ctypes.sizeof(ctypes.c_void_p) if pointer_size is None else pointer_size
        self.pointer_size = size
        if size != 8:
            raise CollectorError("32-bit Python is not supported; use 64-bit Python 3.10 or newer")
        self._k = load_kernel32() if k32 is None else _bind(k32)
        self._last_error = ctypes.get_last_error if last_error is None else last_error

    def uptime_ms(self):
        return int(self._k.GetTickCount64())

    def system(self):
        status = MEMORYSTATUSEX()
        status.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        if not self._k.GlobalMemoryStatusEx(ctypes.byref(status)):
            raise CollectorError("GlobalMemoryStatusEx failed (error %d)" % self._last_error())
        return {
            "total_bytes": int(status.ullTotalPhys),
            "available_bytes": int(status.ullAvailPhys),
            "memory_load_percent": int(status.dwMemoryLoad),
        }

    def _read_one(self, pid):
        """Return (row, None) or (None, 'inaccessible'|'exited'|'other')."""
        handle = self._k.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
        if not handle:
            return None, self._classify(self._last_error())
        try:
            counters = PROCESS_MEMORY_COUNTERS_EX()
            counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS_EX)
            if not self._k.K32GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
                return None, self._classify(self._last_error())
            created, ended, kernel, user = FILETIME(), FILETIME(), FILETIME(), FILETIME()
            if not self._k.GetProcessTimes(handle, ctypes.byref(created), ctypes.byref(ended),
                                           ctypes.byref(kernel), ctypes.byref(user)):
                return None, self._classify(self._last_error())
            return {
                "pid": pid,
                "creation_time": _filetime_int(created),
                "working_set_bytes": int(counters.WorkingSetSize),
                "private_bytes": int(counters.PrivateUsage),
            }, None
        finally:
            self._k.CloseHandle(handle)

    def _end_of_list(self, name):
        """A list walk that returns false must have ended with ERROR_NO_MORE_FILES."""
        code = self._last_error()
        if code != ERROR_NO_MORE_FILES:
            raise CollectorError("%s failed (error %d)" % (name, code))

    @staticmethod
    def _classify(code):
        if code == ERROR_ACCESS_DENIED:
            return "inaccessible"
        if code == ERROR_INVALID_PARAMETER:
            return "exited"
        return "other"

    def processes(self):
        snap = self._k.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if snap is None or snap == INVALID_HANDLE_VALUE:
            raise CollectorError("CreateToolhelp32Snapshot failed (error %d)" % self._last_error())
        items = []
        counts = {"inaccessible": 0, "exited": 0, "other": 0}
        try:
            entry = PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
            more = self._k.Process32FirstW(snap, ctypes.byref(entry))
            if not more:
                self._end_of_list("Process32FirstW")
            while more:
                pid = int(entry.th32ProcessID)
                if pid != 0:
                    name = str(entry.szExeFile)[:MAX_NAME_CHARS]
                    row, why = self._read_one(pid)
                    if row is None:
                        counts[why] += 1
                    else:
                        row["name"] = name
                        items.append(row)
                more = self._k.Process32NextW(snap, ctypes.byref(entry))
                if not more:
                    self._end_of_list("Process32NextW")
        finally:
            self._k.CloseHandle(snap)
        return {"items": items, "inaccessible": counts["inaccessible"],
                "exited": counts["exited"], "other_errors": counts["other"]}
