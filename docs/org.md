# Scanning many repositories: `tromba org`

```
tromba org <repos-dir | repos-file> --output-dir <dir> [scan options] [--parallel <n>] [--keep-runs <n>] [--no-diff] [--json]
```

The repositories argument comes first.

## Input

| Input | Meaning |
| --- | --- |
| `repos-dir` | every immediate, non-hidden subfolder is a repository (e.g. a folder of git clones); `node_modules`, `bin`, `obj`, `packages` and the output folder are skipped |
| `repos-file` | one repository per line: `<path>` or `<name>=<path>`, relative to the file; `#` comments |

Tromba does not clone: check repositories out first (CI checkout steps, a `git clone` loop). No credentials pass through Tromba.

```
tromba org C:\src\repos --output-dir org-report --cache-dir .tromba-cache --enrich all --parallel 4
```

## Output (`--output-dir`)

| File | Content |
| --- | --- |
| `index.html` | self-contained dashboard: org totals with deltas vs the previous run, trend chart (findings, critical+high, KEV), repositories ordered by risk with sparklines, vulnerable package versions shared by 2+ repositories |
| `org-summary.json` | the same data, machine-readable (`--json` prints it to stdout) |
| `history.json` | one entry per run, last `--keep-runs` (default 52) |
| `repos/<name>/report.json` | full report per repository |
| `repos/<name>/report.html` | remediation plan per repository |

- Each repository is scanned with the shared scan options plus its own `.tromba.yaml`.
- The previous run's `repos/<name>/report.json` is that repository's baseline, so new / resolved come for free. `--no-diff` disables this. `--baseline` is not accepted.
- `--parallel` (1–16, default 2) bounds concurrent scans. A failing repository is reported and never stops the others. Repositories with no NuGet/npm inputs are listed as empty and do not fail the run.
- `--cache-dir` is recommended: repositories share most advisories.

**Trends in CI:** persist the output folder between scheduled runs (pipeline cache or artifact download). `history.json` and `repos/*/report.json` are all that is needed. An unreadable `history.json` aborts the run instead of being overwritten.

## Exit codes

| Exit | Meaning |
| --- | --- |
| `0` | every repository passed |
| `1` | at least one repository failed its policy |
| `2` | usage error, or at least one repository could not be scanned completely |
