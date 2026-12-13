# Output formats

```
tromba scan . --format <fmt> [--report-scope current|full] [--output <file>] [--emit <fmt>=<file> ...]
```

- Without `--output` the report goes to stdout; warnings and errors always go to stderr.
- `--output` writes atomically (temp file in the same directory, then replace). A failed write is exit 2.
- `--emit <fmt>=<file>` (repeatable) writes extra formats from the same scan. All files share one policy decision and one set of advisory queries.
- Reports use stable ordering and UTF-8 without a BOM. Timestamps, cache evidence and the assessment ID can change between scans.

| Format | Content |
| --- | --- |
| `table` | Terminal report. `--view summary\|compact\|detailed`, `--limit <n>`, `--show-coverage summary\|gaps\|all`, `--max-width <cols>` (default 140, `0` = unlimited), `--group-by finding\|package\|project`, `--no-color`. |
| `json` | Structured report with metadata, coverage, findings, metrics, policy reasons, baseline delta, licenses, health and reachability. The [schema](../schemas/report.v1.schema.json) keeps version 1.4.0 with additive metadata. Use a full assessment for `--baseline`. |
| `markdown` / `md` | Findings and coverage as Markdown for wikis and issues. |
| `action-md` | Remediation plan. One queue ordered by risk (KEV, severity, CVSS, EPSS, advisory count) with a global rank: **P0** = KEV or critical, **P1** high, **P2** medium, **P3** rest. Each item is tagged with the fix type (`patch`/`minor`/`major` upgrade for direct references, `pin` for transitive, or `no fix`), then per-package details, per-project checklists and fix commands, and a Definition of Done. |
| `pr-comment` | Compact PR comment: policy verdict, severity counts, new / resolved findings against `--baseline`, coverage, top 5 actions (rest folded). Sized for a PR thread. Not valid with `--split-by`. |
| `html` | The remediation plan as one self-contained page (inline CSS, no scripts). |
| `sarif` | SARIF 2.1.0. Rules carry `security-severity` from CVSS; results have stable fingerprints and point at the line to edit (see below). License violations are rules `tromba/license/*`, health signals `tromba/health/*`. |
| `csv` | One row per finding (locations joined), RFC 4180, CRLF. Cells starting with `= + - @` are prefixed with `'` (formula-injection guard). |
| `cyclonedx-json` / `cyclonedx` | CycloneDX 1.5 SBOM of every resolved component with dependency edges, scope, licenses, validated lockfile hashes (`SHA-512` / `SHA-384` / `SHA-256` / `SHA-1`), and embedded VEX `vulnerabilities` (active and suppressed findings, CVSS ratings, recommendations, and VEX `analysis` statements from `--reachability` and repository `suppressions` using `kind`: `risk-accepted`, `mitigated`, `not-affected`, or `false-positive`). Tromba-specific properties: `tromba:license-tier`, `tromba:license-policy`, `tromba:health`, `tromba:kev`, `tromba:epss`, `tromba:reachability`, `tromba:suppressed`, `tromba:suppression-kind`. |

## Report scope

The default `--report-scope current` exports the findings selected by scan filters. Use `--report-scope full` to export every active finding and its original locations. Both choices respect inventory exclusions, advisory exclusions and suppressions. The scope applies to the primary output and extra files by default. Split files always represent a subset.

Use `--emit full:json=base.json` to save a full report alongside filtered outputs. For example, `tromba scan . --severity critical --format html --output critical.html --emit full:json=base.json` keeps the HTML focused on critical findings. Only use the JSON as a baseline if `assessmentStatus` is `complete`.

```sh
tromba scan . --severity critical --format html --output critical.html
tromba scan . --report-scope full --format json --output baseline.json
```

In the TUI, press `i` for assessment details and `e` to export. Press `Tab` to change scope. The current view includes live search. If the destination already exists, press Enter again to replace it. Saving a suppression refreshes the policy decision, baseline counts and both export scopes.

The JSON `metadata` object records how to interpret the report.

- `assessmentId` links exports to one scan using its UTC timestamp and a digest of the target, source and assessed inventory hashes. `sourceRevision` is included when GitHub Actions, Azure Pipelines or GitLab CI supplies a commit hash and the target belongs to that checkout.
- `reportView` records `kind` (`full`, `filtered` or `split`), `total` active findings, `visible` findings, `filters` and any `splitKey`. `effectiveOptions` describes the original scan. Coverage, baseline counts, license and health data refer to that scan. A full view can still have a partial or failed `assessmentStatus`.
- `policyDecision` records the verdict, input count, distinct blocking findings, filters and rule counts. The finding scope is `all-active` unless `--filter-affects-policy` applies scan filters (`scan-filters`). Interactive filters and export choices leave this scope unchanged. One finding may trigger several rules. Coverage, license and health checks can independently fail policy with zero blocking vulnerability findings.
- `providers` lists advisory, enrichment and registry sources. `checkedAt` identifies the scan time. `cacheHits` counts cache entry reads, which may include both match lists and advisory records. `oldestCachedAt` is the oldest known cache write time and is omitted when unavailable. These timestamps cannot establish the publication age of an upstream feed or local file. `not-queried` means the scan had no applicable input.

SARIF run properties and CycloneDX metadata properties also identify the assessment and finding scope. CSV keeps its finding-only columns. For automation that needs the full policy record alongside CSV, add `--emit json=report.json`.

## Fix commands

`action-md`, `html` and `pr-comment` print commands for the files that actually declare a package:

- NuGet direct: `dotnet add <project> package <id> --version <v>` for projects whose `.csproj` declares the reference; under Central Package Management, version-less references are fixed in `Directory.Packages.props`. Projects that only inherit the package through a `ProjectReference` are listed, not edited.
- NuGet transitive: `dotnet nuget why` plus a central pin (with `CentralPackageTransitivePinningEnabled`) under CPM, or an explicit `PackageReference` otherwise.
- npm / pnpm / yarn: the package manager's add/update command, plus `overrides` / `pnpm.overrides` / `resolutions` for transitive packages. Workspace members get the command in the member directory.
- `packages.config`: `Update-Package`.

`tromba fix` applies these edits for you; see [fix.md](fix.md).

## SARIF locations

Results point at committed files, never at `obj/`:

| Case | Location |
| --- | --- |
| NuGet direct | the `PackageReference` line in the `.csproj` |
| NuGet direct, version-less under CPM | the `PackageVersion` line in `Directory.Packages.props` |
| npm direct | the dependency line in `package.json` |
| Transitive | the package's entry in the committed lockfile |

Paths are relative to the scan target: scan from the repository root so GitHub code scanning and Azure DevOps Advanced Security link to source.

## Split reports

```
tromba scan . --split-by service --output-dir reports
```

- `--split-by service`: one report per owning service. The service is the first path segment, or the first two when the first is a monorepo container folder (`services`, `apps`, `packages`, `nugetpackages`, `src`, `libs`, `modules`, `microservices`) and the path is deep enough.
- `--split-by package`: one report per `ecosystem/name@version`.
- Each report is scoped to its key (metrics recomputed); `index.md` (or `index.html` for `--format html`) lists all items by priority.
- Default format with `--split-by` is `action-md`. Not combinable with `--output`, `cyclonedx-json` or `pr-comment`.
- The output directory is created if missing. File names are filesystem-safe and unique case-insensitively.

## Security of rendered output

Advisory text is untrusted. Markdown output escapes inline-significant characters, links are emitted only for absolute `http(s)` URLs, HTML is fully escaped and script-free, and table output strips control characters.
