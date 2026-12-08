# The collector

There is exactly one collector, `scripts/wpa_collect.py`. Its identifier in every snapshot is the constant `win32-ctypes`. There is no probe, no ranking of alternatives and no silent fallback: if the collector cannot run, the helper exits with code 3 and a clear status.

## How it is built

- Standard library `ctypes` only, imported only in this module.
- `ctypes.WinDLL("kernel32", use_last_error=True)`; no other library is loaded (the process-memory call is the kernel32 export `K32GetProcessMemoryInfo`).
- Every call has `restype` and `argtypes` set. Handles use a pointer-sized type. The snapshot handle is compared with `INVALID_HANDLE_VALUE`.
- Struct sizes on 64-bit: `MEMORYSTATUSEX` 64, `PROCESSENTRY32W` 568, `PROCESS_MEMORY_COUNTERS_EX` 80. `--self-test` checks them.
- 32-bit Python is refused with a clear message (exit 3). The pointer size is recorded in the snapshot.
- The backend object is passed in, so aggregation, leak-watch, rendering and the CLI are tested with synthetic data on any operating system.

## Calls

| Call | Use |
|---|---|
| GlobalMemoryStatusEx | Total, available and memory load (`dwLength` set to the struct size first). |
| CreateToolhelp32Snapshot | Snapshot of the process list. |
| Process32FirstW, Process32NextW | Walk the list (`dwSize` set first); base names and pids. Pid 0 is skipped. |
| OpenProcess | Access mask exactly `0x1000` (`PROCESS_QUERY_LIMITED_INFORMATION`). Nothing else is ever requested and there is no retry with more rights. |
| K32GetProcessMemoryInfo | Working set and private usage. |
| GetProcessTimes | Creation time for instance identity. |
| GetTickCount64 | Uptime, to detect a restart between runs. |
| CloseHandle | Every handle is closed in a `finally` block. |

A test fails on any other kernel32 attribute.

## Error mapping

| Win32 error | Meaning | Handling |
|---|---|---|
| 5 (access denied) | Other-account or service process (mostly session-0 services and SYSTEM); protected processes generally still allow the limited open | Counted as inaccessible, omitted, never retried. |
| 87 (invalid parameter) | Process ended after the list was taken | Counted as exited. |
| 18 (no more files) | End of the process list | Normal end of the walk. Any other failure of the list calls raises a collector error (exit 3). |
| any other | Unexpected | Counted under other errors. |

## Why not other mechanisms

The original requirement listed shell commands and a command-line parse as collectors. They need a broad shell grant, cannot be tested offline and add a second code path that can disagree with the first. They were dropped in favour of one tested collector. See `privacy-and-limits.md` for all deviations.
