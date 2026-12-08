"""Synthetic backend and data with fictional process names. Works on any OS."""

MB = 1024 * 1024
GB = 1024 * MB
BASE_CTIME = 134000000000000000  # FILETIME ticks; fictional start times


def proc(name, pid, ws_mb, priv_mb, ctime=None):
    return {
        "name": name, "pid": pid,
        "creation_time": BASE_CTIME + pid if ctime is None else ctime,
        "working_set_bytes": int(ws_mb * MB), "private_bytes": int(priv_mb * MB),
    }


def sample_items():
    return [
        proc("browserx.exe", 4120, 1310, 980),
        proc("browserx.exe", 4188, 420, 310),
        proc("browserx.exe", 4230, 260, 190),
        proc("editorx.exe", 5388, 910, 720),
        proc("buildsvc.exe", 7712, 640, 610),
        proc("notesapp.exe", 9001, 150, 90),
        proc("tinyhelper.exe", 9100, 12, 5),
        proc("python.exe", 9200, 30, 25),
    ]


class FakeBackend:
    """Same surface as wpa_collect.Win32Backend. rounds: list of process dicts per call."""

    pointer_size = 8

    def __init__(self, items=None, total_gb=16, avail_gb=6.4, load=60, inaccessible=3,
                 exited=0, other=0, rounds=None, uptime_ms=3600_000):
        self.rounds = rounds if rounds is not None else [items if items is not None else sample_items()]
        self.total = int(total_gb * GB)
        self.avail = int(avail_gb * GB)
        self.load = load
        self.inaccessible, self.exited, self.other = inaccessible, exited, other
        self.uptime = uptime_ms
        self.calls = 0
        self.system_calls = 0

    def uptime_ms(self):
        return self.uptime

    def system(self):
        self.system_calls += 1
        return {"total_bytes": self.total, "available_bytes": self.avail,
                "memory_load_percent": self.load}

    def processes(self):
        items = self.rounds[min(self.calls, len(self.rounds) - 1)]
        self.calls += 1
        return {"items": [dict(i) for i in items], "inaccessible": self.inaccessible,
                "exited": self.exited, "other_errors": self.other}


def put(path, data):
    """Create a fixture file with the given bytes."""
    with open(path, "wb") as handle:
        handle.write(data)
