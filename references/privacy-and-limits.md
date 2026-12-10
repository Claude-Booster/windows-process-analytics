# Privacy, limits and deviations

## What is stored, and where

All runtime output goes to one folder: `.claude/windows-process-analytics` inside the user's home folder (resolved with `Path.home()`; no environment variable is read). Skill files live in the skills folder and are never written to.

| File | Content | When written |
|---|---|---|
| `snapshot.json` | The snapshot (see the schema). | `--output json` or `all` |
| `dashboard.html` | Script-free dashboard. | `--output html` or `all` |
| `history.json` | Leak-watch history: per run a time and the top 50 instances by private bytes as (pid, start time, base name, private bytes). | Every run with process scope, unless `--no-history` |
| `pseudonym.key` | Random 32-byte key for `--redact-names`, created once. | First run with `--redact-names` |
| `run.log` | One line per run: time, status, scope, counts, duration. No names. | Every run |

Never stored: executable paths, command lines, user names, window titles, environment values, file contents.

Process base names can reveal installed software. Treat a snapshot as internal. Use `--redact-names` (applies to the output only, not to `history.json`, which keeps real base names; pseudonymised with HMAC-SHA256 and the per-install key; not anonymised, because the same name always maps to the same value on one machine) and the redacting-sensitive-data skill before sharing.

`--no-history` reads and writes no history. `--clear-history` deletes `history.json` before the run (add `--no-history` to clear without starting a new history). Deleting the output folder removes everything.

## Guards

- Writes are atomic (temp file, then rename), stay inside the folder, and refuse symlinks, junctions, parent references and unlisted file types.
- `data/limits.json` is validated on every run and fails closed: a missing, extra, mistyped or out-of-bounds value stops the run with exit code 2.
- Size caps: `--top` (default 15, limit 500), processes kept (5000), name length (128), history (24 runs, 24 hours, 50 instances per run, 256 KB), JSON (2 MB), HTML (1 MB), log (200 lines).
- History read from disk is validated as data; a corrupt, oversized or wrong-version file is ignored with a warning and rebuilt. It is reset after a restart (boot time from `GetTickCount64`) and entries older than 24 hours are dropped.

## Leak-watch rules

- Tracked per instance (pid and creation time), never by pid alone.
- A leak candidate needs the same instance to show at least 4 consecutive increases in private bytes, a window of at least 10 minutes, and total growth of at least the larger of 64 MB and 10% of the starting value. Thresholds are configurable inside the bounds in `data/limits.json`.
- Growth by name where the set of instances changed is reported as "growth with instance churn", never as a candidate.
- Only the top 50 instances by private bytes are tracked; an instance that drops out of the top 50 loses its run.
- Every output says: a candidate for investigation, not a diagnosis; confirm with VMMap or Performance Monitor.

## Limits

- One machine, one moment per run. No continuous monitoring.
- Windows only, 64-bit Python 3.10 or newer.
- Processes owned by other accounts (mostly session-0 services and SYSTEM) cannot be read without more rights; they are counted and omitted, and the skill never asks for elevation. A top-N list is therefore the top readable processes.
- Private bytes are commit and can be paged out; working sets overlap. Neither number is "the RAM this app uses".
- The HTML page has no script, so it cannot sort or filter. Ask Claude to run the helper again with other flags. There is no auto refresh.
- Not for heap, driver or kernel analysis.

## Non-Windows behaviour

The helper prints `windows-process-analytics works on Windows only (detected: <system>). Nothing was collected.` (text output) or a JSON line with `status: unsupported_platform` (other outputs), writes nothing and exits 0.

## Deviations from the original requirement

| Original item | What was built | Why |
|---|---|---|
| Default collector uses shell commands run through a broad shell grant | One `ctypes` collector behind a scoped `allowed-tools` entry | Narrow permission, testable offline, one code path |
| Collector priority A, B, C with fallbacks | One collector, no silent degradation; exit 3 on failure | A fallback hides a failure and doubles the code to review |
| Editor extension with an interactive panel, refresh button, auto-refresh | A script-free HTML dashboard; refresh is running the helper again | Avoids a JavaScript build, extra dependencies and a publisher trust problem |
| Sort and filter widgets | Flags `--sort`, `--order`, `--top`, `--name`, `--pid`; Claude re-runs the helper | The page has no script |
| `config.json` with `analytics_dir` and auto-refresh settings | Flags plus a shipped, validated `data/limits.json`; fixed output folder | No user-controlled paths, no config parsing risk |
| Output folder under local application data | Home `.claude/windows-process-analytics` | Same family of folders as the other skills; no environment read |
| `Write` tool in `allowed-tools` | `Read` and two scoped `Bash` patterns for the one helper (without and with flags) | The helper writes its own folder |
| Apache-2.0 license | MIT | Matches the other skills in the set |
| `dwMemoryLoad` as an authoritative cross-check | Shown as reported, approximate | It is not independent of the other fields |
| Leak-watch as "growth since the prior snapshot" | Instance-level rules with thresholds and churn handling | Fewer false alarms |
| Evaluation file under `schemas/` | `tests/eval.json`, run by the test suite without a model | Cases are executable |
| Session id and run-log fields | Not collected; the run log has no names | Less data |
