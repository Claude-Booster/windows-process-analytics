# Security and compliance

Design stance: the skill states what it does, does only that, and has tests that fail if the code drifts.

## Declared against exercised

| Capability | Declared | Exercised |
|---|---|---|
| Tools | `Read`, and `Bash` limited to two patterns for the helper: `python -B "*/.claude/skills/windows-process-analytics/scripts/wpa_snapshot.py"` (no flags) and the same followed by ` *` (with flags). The leading `*` is kept, as in the sibling skill, because the absolute skill folder differs per machine. Claude Code matches the command text with its quotes, so the patterns quote the path as the Commands section does; the older `:*` suffix is refused when a pattern starts with a wildcard | The helper only |
| Files read | Own `data/` and `schemas/` files; own history and key files | Binary, read-only, size capped |
| Files written | One output folder under the home `.claude` folder | Atomic, links and outside paths refused |
| Network | None | No network module imported (test) |
| Processes | Read-only queries | The nine calls below, access mask `0x1000` |
| Environment | Not read | Test fails on any environment access |
| Elevation | Never | Never requested |

## Allowed Win32 calls

All from kernel32, loaded with `ctypes.WinDLL("kernel32", use_last_error=True)`:

GlobalMemoryStatusEx, CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, OpenProcess (query-limited access only), K32GetProcessMemoryInfo, GetProcessTimes, GetTickCount64, CloseHandle.

A test walks the collector's syntax tree and fails if any kernel32 attribute outside this list is used, if any other library is loaded, or if an access mask other than `0x1000` is defined.

## Static rules (tests/test_security.py)

- Import allowlist: `argparse, base64, ctypes, datetime, hashlib, hmac, html, json, os, pathlib, secrets, stat, sys, tempfile, time, unicodedata` plus local modules.
- `ctypes` is imported only in `wpa_collect.py`; `os`, `tempfile`, `secrets` and `stat` only in `wpa_io.py`, the one module that changes the file system.
- No dynamic code, reflection, relative or in-function imports, environment reads, process-start calls, sockets, URL literals or pickling.
- Every `open` uses the literal mode `rb`, except the write inside `atomic_write`.
- All scripts are ASCII only.
- The runtime file-type allowlist is json, html, log and key. `atomic_write` takes an optional suffix override that only the graphics generator in `tests/` passes (for svg); the normal path refuses svg.

## Tree hygiene (tests/test_security.py)

- Every shipped text file is ASCII with no control, zero-width or bidirectional characters and no HTML comments.
- No absolute user paths, host or user identifiers, secrets or personal names in any file.
- Banned-word scan over every file, including tests (hostile test strings are built from fragments).
- The two manual cross-check lines live only in `memory-semantics.md`.
- SVG assets contain no script, event handlers, external references or embedded images.
- SKILL.md frontmatter: name, MIT license, description of at most 1024 characters with no angle brackets, exact scoped `allowed-tools`, metadata map of strings.

## Untrusted data

Process names are data. They are cleaned (control, format, bidirectional and separator characters become `?`; length capped at 128), escaped in HTML, never used in a command, path or format string, and never treated as instructions. History file contents are validated and never executed.

## HTML page

`default-src 'none'; style-src 'sha256-<hash of the one style block>'; base-uri 'none'; form-action 'none'`. No script, no event handlers, no external files, no meta refresh, no inline style attributes.

## Failure behaviour

| Condition | Result |
|---|---|
| Not Windows | Status `unsupported_platform`, exit 0, nothing written |
| 32-bit Python or kernel32 failure | Status `collector_failed`, exit 3 |
| Bad argument, invalid limits file, refused folder | Message on stderr, exit 2 |
| Write failure | Exit 3; the previous file is left intact because writes are atomic |

## Scan status

SkillSpector 2.13.9, static and LLM stages (claude_cli provider), run alone on a copy of the finished folder: 0 findings, risk 0 (SAFE), 4 of 4 LLM calls succeeded, analysis complete with 36 of 36 components scanned. Two non-fatal reference notes (SKILL.md lines 82 and 85 name files written at runtime). The scan ran before the scorecard image and this wording were added. No baseline. Self-run scan, not an NVIDIA review or certification.

A prediction from the `skillspector-reporter` skill (text rules only, not the scanner) was run on an early skeleton and on the finished tree; see `tests/TEST-REPORT.md`.
