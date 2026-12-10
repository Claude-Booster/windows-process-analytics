# Test report - windows-process-analytics

Facts below were measured on Windows 11 with 64-bit Python, standard library `unittest`, stdin closed, no network, no model calls. The machine was under load from other work. Interpreters used: Python 3.14.10 (default) and Python 3.10.21 (uv managed, 64-bit).

## How to run

```
python -B tests/run_tests.py          # whole suite (discovers tests/test_*.py)
python -B tests/test_security.py      # security and tree-hygiene checks only
python -B tests/make_examples.py      # regenerates the README graphics (not a test)
```

Always use `-B` so no bytecode folder is created; the tree-hygiene test fails if one exists.

## Result

| Interpreter | Run | Failures | Errors | Skipped |
|---|---|---|---|---|
| Python 3.14.10 | 226 | 0 | 0 | 5 |
| Python 3.10.21 | 226 | 0 | 0 | 1 |

Each took about 7 to 8 seconds of test time. No bytecode folder was left in the tree.

Skipped on Python 3.14 (5): 4 in `test_io.py` (symlink creation is not permitted for this account; the junction refusal test did run) and 1 in `test_collect.py` (the "kernel32 unavailable" test only applies off Windows). On the uv-managed Python 3.10 the 4 symlink tests ran and passed in the latest run, so only the `test_collect.py` skip remains. Runs are on an extracted release copy: in a git clone the "no git folder" hygiene test fails by design.

History: the first whole-suite run (215 tests) had one failure, the live "inaccessible is a small fraction" check; it was re-worded after review (see Live checks). A later review round added 10 tests (225 in total): the list-walk failure paths, empty process list, an own-session live test, svg refusal in the writer, abbreviated flags, both size caps, history keeps real names under `--redact-names`, and the SKILL.md guidance check. A later fix added 1 test (226 in total): the allowed-tools patterns quote the helper path and use no colon-star suffix.

## Counts per file

| File | Tests | Covers |
|---|---|---|
| test_agg.py | 33 | derived values and labels, sorting and ties, name and pid filters, top-N and clamp, group by name on private bytes, name cleaning (control, bidi, length), keyed pseudonyms and redaction, snapshot contract, schema validity, 600-process timing |
| test_cli.py | 41 | every flag, abbreviated flags rejected, output modes and files written, only expected files in the folder, bad arguments (exit 2), non-Windows status, collector failure and 32-bit refusal (exit 3), JSON and HTML size caps (exit 3, nothing written), write failure keeps old file, history (build, candidate across runs, no-history, clear, corrupt, oversized, reboot, 24 h expiry, 24-entry cap, real names kept under redaction), eval cases, self-test, live full run |
| test_collect.py | 26 | struct sizes (64, 568, 80), field types, prototypes on every call, access mask 0x1000, error mapping, no retry, all handles closed, snapshot failure, list-walk failures other than "no more files", empty list, 32-bit refusal, kernel32 allowlist and single library load, live checks |
| test_io.py | 21 | output folder, junction refusal, atomic write, outside paths, link targets, temp cleanup on failure, svg refused on the normal path and allowed only by the explicit override, bounded reads, delete, key creation and repair, bounded log |
| test_leak.py | 32 | the instance rule (4 increases, 10 minutes, max of 64 MB and 10%), dips, pid reuse, missing entries, churn, boot reset, 24 h expiry, future entries, corrupt history variants, hostile names in history, entry, byte and instance caps |
| test_render.py | 22 | text KPI and table, units, footer on every output, warnings, leak section, empty states, HTML: no script, handlers or external references, style hash in the policy, escaping of hostile names, accessibility structure, size cap |
| test_schema.py | 13 | fail-closed limits (missing, extra, mistyped, every bound, edges), schema checker |
| test_security.py | 38 | AST allowlist over every script and the checker's own self-tests, SKILL.md frontmatter and guidance, allowed calls named in docs, tree hygiene (ASCII, banned words, cross-check lines only in memory-semantics, generic user-path, email and drive-path patterns, inert SVG with title and description, no scorecard, no git folder) |
| Total | 226 | |

The model-free eval cases are in `tests/eval.json` (8 cases) and run inside `test_cli.py`.

## Live Windows checks (measured)

| Check | Result |
|---|---|
| (a) `ullTotalPhys` equals the performance-info physical total times page size; available within 2% of total | Passed. |
| (b) helper's own pid present with plausible working set and private bytes | Passed. |
| (c) process count within 10% of a second enumeration and of the performance-info count | Passed. |
| (d) handle count of the helper unchanged across 3 collections (tolerance 2) | Passed. |
| (e) the collector reads a real share and denials are access-denied only | Passed (renamed from "small fraction"). On this machine about half of all processes are denied (245 readable and 266 denied of 511 in one build-session measurement; 0 exited, 0 other errors). In a separate review measurement all 249 processes in the caller's own session were readable and all 248 denials were error 5 at the open call; they are session-0 service and SYSTEM processes owned by other accounts. The test bound is under 75% denied and at least 25% readable. |
| own session fully readable | Passed: every process alive before and after the read in the caller's own session was in the result (new live test). |
| (f) 400+ processes under the time budget | 511 processes on this machine; one enumeration finishes well under the 10 second bound (the whole live collector test class ran in about 0.5 seconds). 600 synthetic processes aggregate in under 1 second. |
| instance identity stable between runs | Passed. |

## Manual comparison (measured, build session)

Three processes (one explorer and two browser processes) were read by the helper's collector and, immediately after, by the built-in process listing of the shell (`WorkingSet64`, `PrivateMemorySize64`). All six values were identical to the byte. The system total from the CIM class `Win32_OperatingSystem` (`TotalVisibleMemorySize` times 1024) equalled the helper's `total_bytes` exactly. Available memory is a moving value: the helper read 829,906,944 bytes between two CIM readings of 937,275,392 and 850,583,552 bytes, which fits "read at different instants".

Not done: a side-by-side comparison with the Task Manager Details window (columns "Working set" and "Commit size"). It needs a graphical session. The shell comparison above is not a substitute for it.

## Not run

- A real 32-bit interpreter: the refusal is tested with a fake pointer size only.
- Symlink refusal: skipped (no permission); junction refusal ran.
- Non-Windows runs on a real macOS or Linux machine: tested by passing the platform name in.
- Browser rendering of the dashboard and the SVG graphics: files are well-formed XML and the HTML checks pass, but the pictures (including the reduced-motion layer of the animated graphic) were not viewed in a browser.
- SkillSpector scan: run after the build, version 2.13.9, static and LLM stages (claude_cli provider): 0 findings, risk 0 (SAFE), 4 of 4 LLM calls, analysis complete, 36 of 36 components. It ran before the scorecard and this wording were added. Self-run, not an NVIDIA certification.
- SkillSpector re-scan after the allowed-tools change: version 2.13.9, static and LLM stages (claude_cli provider), run alone on the release tree of the fix commit: 0 findings, risk 0 (SAFE), analysis complete with caveats, 38 of 38 components fully inspected. The three semantic LLM analyzers each completed 37 of 37 files with no failures; the meta analyzer was not applicable because there were no findings. The two caveats are non-fatal reference notes (SKILL.md lines 82 and 85 name files written at runtime). The README scorecard still shows the figures of the earlier scan (225 tests, 36 components). Self-run, not an NVIDIA certification.

## SkillSpector-reporter prediction (text rules only, not the scanner)

Rules built against SkillSpector 2.13.7; checks used `--latest 2.13.9` (the number comes from the requirement files, not from a fresh lookup).

| Tree state | Predicted score | Findings |
|---|---|---|
| Skeleton (SKILL.md and collector only) | 0, SAFE | none |
| Finished tree, first check | 40, CAUTION | file-write capability word in the graphics generator; child-process use in three test files; computed attribute lookup in a test |
| After first fixes | 17, SAFE | one file-write capability word in a test |
| After fixes and again after the review round (final tree) | 0, SAFE | none (two unscored path caveats for output file names mentioned in SKILL.md) |

Changes made from these predictions: the graphics generator writes through the guarded atomic writer; tests create the junction with the standard library instead of starting a child process; the real-script subprocess tests became in-process calls; computed attribute lookup became a dictionary lookup; fixture files go through one small helper.

This is a prediction, not a scan result. The real scan result is recorded above and in the README.
