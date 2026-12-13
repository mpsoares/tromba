# Output formats

```
tromba scan . --format <fmt> [--output <file>] [--emit <fmt>=<file> ...]
```

- Without `--output` the report goes to stdout; warnings and errors always go to stderr.
- `--output` writes atomically (temp file in the same directory, then replace). A failed write is exit 2.
- `--emit <fmt>=<file>` (repeatable) writes extra formats from the same scan, so JSON, SARIF and the PR comment never disagree and advisory APIs are queried once.
- All formats are deterministic (stable ordering, UTF-8 without BOM): repeated runs on identical inputs differ only in the scan timestamp.

| Format | Content |
| --- | --- |
| `table` | Terminal report. `--view summary\|compact\|detailed`, `--limit <n>`, `--show-coverage summary\|gaps\|all`, `--max-width <cols>` (default 140, `0` = unlimited), `--group-by finding\|package\|project`, `--no-color`. |
| `json` | Full report: metadata, coverage, findings with locations and introduction chains, metrics, policy result, baseline delta, licenses, health, reachability. Schema: [`schemas/report.v1.schema.json`](../schemas/report.v1.schema.json) (`metadata.schemaVersion` 1.4.0). Use it as `--baseline` input and for automation. |
| `markdown` / `md` | Findings and coverage as Markdown for wikis and issues. |
| `action-md` | Remediation plan. One queue ordered by risk (KEV, severity, CVSS, EPSS, advisory count) with a global rank: **P0** = KEV or critical, **P1** high, **P2** medium, **P3** rest. Each item is tagged with the fix type (`patch`/`minor`/`major` upgrade for direct references, `pin` for transitive, or `no fix`), then per-package details, per-project checklists and fix commands, and a Definition of Done. |
| `pr-comment` | Compact PR comment: policy verdict, severity counts, new / resolved findings against `--baseline`, coverage, top 5 actions (rest folded). Sized for a PR thread. Not valid with `--split-by`. |
| `html` | The remediation plan as one self-contained page (inline CSS, no scripts). |
| `sarif` | SARIF 2.1.0. Rules carry `security-severity` from CVSS; results have stable fingerprints and point at the line to edit (see below). License violations are rules `tromba/license/*`, health signals `tromba/health/*`. |
| `csv` | One row per finding (locations joined), RFC 4180, CRLF. Cells starting with `= + - @` are prefixed with `'` (formula-injection guard). |
| `cyclonedx-json` / `cyclonedx` | CycloneDX 1.5 SBOM of every resolved component with dependency edges, scope, licenses, validated lockfile hashes (`SHA-512` / `SHA-384` / `SHA-256` / `SHA-1`), and embedded VEX `vulnerabilities` (active and suppressed findings, CVSS ratings, recommendations, and VEX `analysis` statements from `--reachability` and repository `suppressions` using `kind`: `risk-accepted`, `mitigated`, `not-affected`, or `false-positive`). Tromba-specific properties: `tromba:license-tier`, `tromba:license-policy`, `tromba:health`, `tromba:kev`, `tromba:epss`, `tromba:reachability`, `tromba:suppressed`, `tromba:suppression-kind`. |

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
