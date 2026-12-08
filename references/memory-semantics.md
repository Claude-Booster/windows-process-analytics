# Memory semantics

What each number means, how it is derived and why it can differ from other tools.

## System numbers

| Field | Source | Label | Meaning |
|---|---|---|---|
| `total_bytes` | `ullTotalPhys` | reported | Physical RAM visible to Windows. It can be below the installed DIMM capacity because firmware and hardware reserve some. |
| `available_bytes` | `ullAvailPhys` | reported | Standby plus free plus zero pages: memory that can be reused immediately. Equals the Windows performance counter `PhysicalAvailable` times the page size. |
| `used_bytes` | total minus available | derived | Not a single Windows counter. |
| `percent_used` | used divided by total times 100, one decimal | derived | |
| `memory_load_percent` | `dwMemoryLoad` | reported, approximate | Windows' own 0 to 100 estimate. It is not an independent check: it describes the same state and is read at a slightly different instant than the other fields. |

All sizes in the snapshot are bytes. Units are applied only when text or HTML is shown: `MB` means 1,048,576 bytes and `GB` means 1,073,741,824 bytes. Windows' CIM class `Win32_OperatingSystem` reports `TotalVisibleMemorySize` and `FreePhysicalMemory` in kilobytes (KB); this skill reads bytes directly and never converts from KB.

## Per-process numbers

| Field | Source | Meaning |
|---|---|---|
| `working_set_bytes` | `WorkingSetSize` | Pages of the process that are resident in RAM now, including pages shared with other processes (for example system libraries). |
| `private_bytes` | `PrivateUsage` | Private committed virtual memory: the "Commit size" column of Task Manager Details. It can be paged out, so it is not RAM. |

Consequences:

- Working sets of different processes overlap through shared pages. Tools that add them up double count, and the sum can exceed installed RAM. This skill never shows such a sum.
- Grouped totals by name use private bytes and are commit. They are never to be compared with Used.
- Task Manager's default Processes tab "Memory" column is the private working set (the private part of the working set that is in RAM). It is neither number here, so expect differences.
- Counters are read per process at slightly different instants while the system keeps running. Small differences between two runs, and between this skill and another tool, are normal.
- The helper's own python.exe appears in the list.
- Processes owned by other accounts, mostly session-0 services and SYSTEM, refuse even the limited query with access denied (protected processes generally still allow it). They are counted in `inaccessible_process_count` and left out; the skill never asks for more rights. On a managed machine this can be about half of all processes, so a top-N list means the top readable processes and a large service may be missing.

## Instance identity

A process id can be reused after a process ends. An instance is identified by the pair (pid, creation time), where the creation time comes from `GetProcessTimes` on the handle already held. Leak-watch never compares across runs by pid alone.

## Manual cross-check

For you to run yourself; this skill never runs them:

```
Get-CimInstance Win32_OperatingSystem | Select-Object TotalVisibleMemorySize, FreePhysicalMemory
Get-Process -Id 1234 | Select-Object WorkingSet64, PrivateMemorySize64
```

Replace 1234 with a process id from the snapshot. Multiply the first two values by 1024 (they are KB) before comparing with the snapshot bytes. Task Manager Details shows "Working set" and "Commit size" for the same process once the columns are added; those two columns match `working_set_bytes` and `private_bytes`.
