# Tromba

NuGet + npm dependency vulnerability assessment for .NET 10 (Windows/Linux). CLI for CI gates, TUI for triage (planned). Functional parity target: Vigil (Go).

> Status: **slice 3 – threat intel**. `scan` with `osv` (default), `ghsa` and `local:` OSV advisories, CISA KEV / FIRST EPSS enrichment with filters, `--sort epss` and policy gates, `table`/`json` output, full discovery/parsing/finding engine/policy. Cache, config, baselines, suppressions, licenses, other renderers and the TUI are tracked in [TODO.md](TODO.md).

## Quick start

```
dotnet run --project src/Tromba.Cli -- scan <repo> --source local:<osv-json-file-or-dir> --format json --output report.json
```

```
tromba scan . --source local:./advisories --min-severity high --view detailed --show-coverage gaps
```

Exit codes: `0` complete + pass, `1` complete + policy fail, `2` partial/failed assessment, usage/target error, zero assessable projects, or output write failure (`2` always wins over `1`). Reports go to stdout only; warnings/errors to stderr.

## Distribution

| Channel | Command |
| --- | --- |
| .NET global tool | `dotnet pack src/Tromba.Cli -c Release -o artifacts` then `dotnet tool install -g Tromba --add-source artifacts` |
| Self-contained single file | `dotnet publish src/Tromba.Cli -c Release -r <win-x64\|win-arm64\|linux-x64\|linux-arm64> --self-contained true -p:PublishSingleFile=true` |

Trimming/NativeAOT are not enabled yet (projects are `IsAotCompatible` and analyzer-clean; enable only after verifying published builds once YAML/TUI dependencies exist).

## Design decisions (slice 1)

- **JSON report = Vigil-compatible.** `schemas/report.v1.schema.json` is Vigil's report schema 1.4.0 (field names, ordering, omission rules); `metadata.schemaVersion` is `1.4.0`, `toolVersion` is Tromba's. Goal: Vigil and Tromba reports are interchangeable as `--baseline` inputs. Tests validate every JSON report against the schema.
- **Determinism.** Ordinal comparers everywhere (culture-sensitive string APIs are build errors), invariant number/date formatting, LF newlines, UTF-8 without BOM, stable sorts. Repeated runs on identical inputs are byte-identical except `scanTimestamp`; `advisory.retrievedAt` for `local:` sources equals the scan clock, so it moves with the timestamp and nothing else varies.
- **Zero dependencies at runtime.** BCL only (`System.Text.Json` source-generated, `System.Xml.Linq` with DTDs prohibited and no resolver). Hand-written strict CLI parser.
- **Zero execution / zero mutation.** Scans read files only; no MSBuild, `dotnet`, `npm` or `node`; nothing is written inside the target. `--output` writes via same-directory temp file + atomic replace.
- **CVSS.** v3.0/v3.1 base scores computed from vectors (FIRST Roundup semantics). CVSS v4.0 scoring is pending: v4-only vectors fall back to numeric/qualitative candidates.

## Layout

```
src/Tromba.Core      Model, Inventory (NuGet/npm parsers), Discovery, Advisory (OSV HTTP, GHSA, local OSV, composite), Enrichment (KEV, EPSS),
                     Engine (severity, CVSS, findings, filters, policy), Render (json, table), Scanning (pipeline)
src/Tromba.Cli       tromba executable: argument parsing, stream contract, exit codes
tests/Tromba.Tests   xunit.v3 on Microsoft.Testing.Platform; offline fixtures under Fixtures/
schemas/             report.v1.schema.json
```

## Tests

`dotnet test` (offline: no network, no subprocesses; HTTP providers run against an in-process `HttpMessageHandler`, and the default test transport throws on any request). Fixture repo `tests/Tromba.Tests/Fixtures/mixed` covers mixed NuGet/npm, multi-TFM, project references, cycles, CPM, lockfile fallback with BOM, test projects, npm workspaces/aliases/scopes/nesting/dev/optional/devOptional, git specs, legacy/yarn/v1/malformed inputs; `Fixtures/advisories` holds OSV records exercising alias merge, withdrawn filtering, CVSS v3.0/v3.1/numeric/label/v4 severity, multi-range fixes and `last_affected`.

## Privacy

`osv` and `ghsa` transmit only deduplicated `(ecosystem, package, exact version)` coordinates over HTTPS: no paths, project names or file contents. `GITHUB_TOKEN` (optional, raises GitHub rate limits) is sent only to the configured GitHub API origin (cross-origin `Link` targets are refused) and never logged; logged URLs drop userinfo and query strings. `--source local:<path>` is fully offline. `--enrich kev` downloads the public CISA catalog; `--enrich epss` sends only matched CVE IDs to FIRST.
