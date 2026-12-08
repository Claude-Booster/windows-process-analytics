# Composition

This skill never calls another skill. Other skills read its files: `snapshot.json` (written by `--output json` or `all`) and, for a leak review, the `leak_watch` block inside it. Run the helper first, then hand the file to the other skill.

Always check `redacted` and the names before a snapshot leaves the machine. Process names can reveal installed software. Use `--redact-names` and pass the file through `redacting-sensitive-data` before sharing it outside the team.

## Example 1 (non-adjacent): triaging-production-incidents

Situation: a local reproduction of an incident keeps stalling, and the ticket needs host evidence.

1. Run `python -B scripts/wpa_snapshot.py --output json --group-by-name --redact-names` while the stall is happening.
2. Give the incident skill these fields: `generated_at`, `system.percent_used`, `system.memory_load_percent`, the top three `processes` (name, working set) and `leak_watch.candidates`.
3. Hand-off sentence for the ticket timeline: "At 09:30:00Z the host was at 60.0% memory used (derived), memory load 60% (reported, approximate). Largest working sets: proc-1a2b3c4d5e, proc-5e4d3c2b1a, proc-9f8e7d6c5b (pseudonyms; the mapping stays on this machine). No leak candidates. Working sets include shared pages and are not additive."

The incident skill compares `generated_at` (UTC) with its own timeline. It never receives process paths, command lines or user names, because the snapshot has none.

## Example 2 (non-adjacent): drafting-structured-reports

Situation: a capacity note for a build machine.

1. Run the helper three times on different days with `--output json`, saving each snapshot under a new name outside the output folder (copy the file).
2. Give the report skill `system` from each file for a table (total, used, percent) and `grouped` (commit by name) for a second table, labelled commit.
3. Hand-off rules: quote labels (reported, derived), state that grouped values are commit and not RAM, and never add working sets.

## Example 3: redacting-sensitive-data

Before posting a snapshot to a shared channel: run with `--redact-names`, then give `snapshot.json` to the redaction skill for a second pass. Pseudonyms are keyed per install, so the same name maps to the same `proc-` value on one machine only.

## Others

| Skill | Use |
|---|---|
| visual-output | Chart `processes` (working set) or `grouped` (commit) as a bar chart. |
| code-session-analytics | Put Claude Code usage and host memory pressure side by side for the same time window. |
