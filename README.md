# Windows Process Analytics - a Read-Only RAM Snapshot for Windows

![Windows Process Analytics banner: system memory gauge and top processes](assets/banner.svg)

**See how much RAM your Windows machine uses, which processes hold the most, and which one keeps growing, with correctly labelled numbers. Read-only, local, nothing leaves the machine.**

#windows #memory #ram #process-monitor #observability #developer-productivity #read-only #local-first #agent-skills #claude-code #leak-watch #troubleshooting

`license: MIT` `platform: windows` `python: 3.10+ (64-bit), standard library only` `deployment: local-first`

## Requirements

| Item | Needed |
|---|---|
| Operating system | Windows 10 or 11 (other systems get a short "Windows only" status) |
| Python | 64-bit Python 3.10 or newer, standard library only (32-bit is refused) |
| Network | Not used |
| Elevation | Not needed and never requested |
| Where the files live | Skill files in the skills folder; runtime output only in `.claude/windows-process-analytics` in your home folder |

## What it does and when to use it

A bundled helper makes a few read-only Windows queries and prints a ranked snapshot: total, used and available physical memory, and a table of working set and private bytes per process. It can also write a JSON snapshot, a script-free HTML dashboard, and keep a small bounded history so repeated runs can flag a process whose memory keeps climbing (leak-watch).

Use it when you want to know:

- how much RAM is used and free right now;
- which processes use the most memory, sorted and filtered by name or process id;
- the total commit per application name (every instance of one program);
- whether one process instance keeps growing across runs;
- a memory snapshot for a ticket or report (see Composition).

Do not use it to end, suspend or change a process (it never does), for macOS or Linux, for always-on monitoring, or for heap and driver analysis (use VMMap or Performance Monitor).

## Quick start

Ask Claude "what is eating my RAM?", or run the helper from the skill folder:

```
python -B scripts/wpa_snapshot.py
python -B scripts/wpa_snapshot.py --top 5 --sort private_bytes
python -B scripts/wpa_snapshot.py --name browser --output all
python -B scripts/wpa_snapshot.py --group-by-name --output json
```

| Flag | Effect |
|---|---|
| `--scope system\|process\|both` | What to collect (default both) |
| `--sort working_set\|private_bytes\|name\|pid`, `--order desc\|asc` | Ordering (default working set, descending) |
| `--top N` | Rows shown (default 15, limit 500) |
| `--name TEXT`, `--pid N` | Filters; both given means both must match |
| `--group-by-name` | Commit totals per process name (private bytes) |
| `--units auto\|MB\|GB` | Display units for text and HTML |
| `--output text\|json\|html\|all` | `json` writes `snapshot.json`, `html` writes `dashboard.html`, `all` writes both and prints text |
| `--redact-names` | Pseudonymise names (keyed HMAC-SHA256, per-install key) |
| `--no-history`, `--clear-history` | Leak-watch history off, or delete it first |
| `--self-test` | Check bundled data and struct sizes; writes nothing |

Exit codes: 0 ok (also `unsupported_platform` off Windows), 2 bad argument or refused folder or limits, 3 collector or file failure.

## Example output

Synthetic data and fictional process names, produced by the real helper:

![Text snapshot example in a terminal](assets/snapshot-text.svg)

The HTML dashboard, same data. It has no script, so sorting and filtering are done by asking Claude to run the helper again:

![Dashboard example](assets/dashboard-example.svg)

## Leak-watch

Each run adds a compact record to a bounded history (24 runs, 24 hours, top 50 instances). A process instance, identified by pid and start time, becomes a leak candidate only after 4 or more consecutive increases in private bytes over at least 10 minutes and growth of at least 64 MB and 10%. Name-level growth where instances changed is "growth with instance churn", never a candidate. It is a candidate for investigation, not a diagnosis; confirm with VMMap or Performance Monitor. History resets after a restart.

![Animated leak-watch example: a line climbs over six runs and a candidate note appears](assets/leak-watch.svg)

## How it works

![Architecture and flow of one run](assets/flow.svg)

One thin `ctypes` collector reads memory through nine kernel32 calls; everything else (aggregation, leak-watch, rendering, the CLI) runs against a backend object that is passed in, so it is tested with synthetic data on any operating system.

## Reading the numbers

- Total and Available are reported by Windows; Used is derived (total minus available).
- Working set includes pages shared with other processes. Never add working sets up as RAM use.
- Private bytes are commit (private virtual memory). They can be paged out and are not RAM; grouped totals are commit, not comparable with Used.
- Task Manager's default Memory column is the private working set, which is neither number.
- Memory load is Windows' own approximate figure, read at a slightly different instant.

Details and the two manual cross-check lines: `references/memory-semantics.md`.

## Composition

The skill never calls other skills. Others read `snapshot.json`.

| Skill | Hand-off |
|---|---|
| triaging-production-incidents | Attach host memory to a local-repro ticket (non-adjacent) |
| drafting-structured-reports | KPIs and tables for a status or capacity report (non-adjacent) |
| redacting-sensitive-data | Second pass over names before sharing |
| visual-output | Chart the per-process table |
| code-session-analytics | Compare Claude Code usage with host memory pressure |

Concrete hand-offs: `references/composition.md`.

## Privacy and guarantees

![Guarantees and privacy panel](assets/guarantees.svg)

- Read-only: query calls only; it never ends, suspends or changes processes; it never asks for elevation (query-limited access only).
- No network code. Output only in one folder under your home `.claude` folder; links and outside paths are refused; writes are atomic.
- Base names only: no paths, command lines, users or window titles. The run log has no names.
- `--no-history` and `--clear-history` give you control; `--redact-names` pseudonymises (it does not anonymise) and does not apply to `history.json`, which keeps real base names: use `--no-history` or `--clear-history`.
- Names can reveal installed software; share snapshots through redacting-sensitive-data.

## Limits

One machine, one moment per run; Windows only; 64-bit Python; processes owned by other accounts (mostly services and SYSTEM, often about half of all) are counted and left out, so "top" means top readable; no auto refresh and no in-page sorting; size and history caps from `data/limits.json`, which is validated and fails closed.

## If you run it on another system

```
windows-process-analytics works on Windows only (detected: linux). Nothing was collected.
```

It writes nothing and exits 0 (JSON outputs print `status: unsupported_platform`).

## Deviations from the original requirement

One collector instead of three; no editor extension, refresh button, auto-refresh or config file; flags plus a validated limits file; output folder under the home `.claude` folder; scoped `allowed-tools` without a write tool; MIT instead of Apache-2.0; `dwMemoryLoad` shown as approximate. Full table with reasons: `references/privacy-and-limits.md`.

## Tests and scan statement

- Suite: `python -B tests/run_tests.py`. Result, per-file counts, live Windows checks and what was not done: `tests/TEST-REPORT.md`.
- README graphics are regenerated from real helper output with `python -B tests/make_examples.py`.
- A text-rule prediction of scanner findings (not the scanner) is described in `tests/TEST-REPORT.md`.
- SkillSpector: version 2.13.9, static and LLM stages (claude_cli provider), run alone on a copy of the skill folder. Result: 0 findings, risk 0 (SAFE), 4 of 4 LLM calls succeeded, analysis complete (36 of 36 components). Two non-fatal notes: SKILL.md lines 82 and 85 name files the skill writes at runtime, which the scanner cannot resolve to bundled files. The scan ran before this scorecard and wording were added, so the scanned tree differs from the released one only in documentation text and the scorecard image. No baseline. Self-run scan, not an NVIDIA review or certification.

![Scorecard: 226 tests, SkillSpector 0 findings and SAFE, 3 of 3 LLM analyzers](assets/scorecard.svg)

## Layout

```
SKILL.md  README.md  LICENSE
scripts/   wpa_snapshot.py (entry) wpa_collect.py wpa_agg.py wpa_leak.py wpa_render.py wpa_io.py wpa_schema.py
data/      limits.json
schemas/   snapshot.schema.json
references/ memory-semantics.md collector-matrix.md composition.md privacy-and-limits.md security-and-compliance.md
assets/    banner, flow, snapshot-text, dashboard-example, leak-watch (animated), guarantees, scorecard (SVG)
tests/     synthetic backend, unit tests, eval.json, run_tests.py, make_examples.py, TEST-REPORT.md
```
