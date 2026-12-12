# Tromba

NuGet + npm dependency vulnerability assessment for .NET 10 (Windows/Linux). CLI for CI gates, TUI for triage (planned). Functional parity target: Vigil (Go).

> Status: **slice 5 – disk cache**. `scan` with `osv` (default), `ghsa` and `local:` OSV advisories, CISA KEV / FIRST EPSS enrichment, repository config (`tromba.yaml` / `.tromba.yaml`), time-bounded suppressions, baselines (`--baseline`, `--fail-on-new-only`), license inventory and gates (`--licenses`, `--fail-on-license`), `--group-by package|project`, `tromba init`, opt-in disk cache (`--cache-dir`, `tromba cache info|clean`), `table`/`json` output. Other renderers and the TUI are tracked in [TODO.md](TODO.md).

## Quick start

```
dotnet run --project src/Tromba.Cli -- scan <repo> --source local:<osv-json-file-or-dir> --format json --output report.json
```

```
tromba scan . --source local:./advisories --min-severity high --view detailed --show-coverage gaps
```

```
tromba init                      # writes a commented, validated .tromba.yaml (detects nuget/npm/all)
tromba scan . --format json --output base.json
tromba scan . --baseline base.json --fail-on-new-only --fail-on-license strong-copyleft,unknown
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

## Design decisions (slice 4)

- **Config format.** Vigil's keys with `tromba` names: `tromba.yaml` wins over `.tromba.yaml` (a warning names both), searched from the target upward and stopping at the directory containing `.git`; `--config` overrides discovery. Explicit CLI flags always win; list values (`exclude_*`) are merged config-first. Relative `baseline` and `local:` paths in a config resolve against the config file's directory (guess: Vigil resolves them against the CWD; config-relative is safer for CI). `schemas/config.v1.schema.json` is published for editor completion.
- **YAML subset, no dependency.** A strict in-house parser for the subset configs need (block/flow maps and sequences, quoted scalars, comments). Anchors, aliases, tags, block scalars, multi-document files and tabs are rejected with line numbers; booleans/numbers must be unquoted. The editor (used by the future TUI and `init`) rewrites single lines in place, so comments and layout survive, and re-validates before an atomic save. Chosen over YamlDotNet to keep zero runtime dependencies and get exact comment preservation.
- **Not yet consumed config keys.** `allow_restore` is validated and accepted with a stderr warning until slice 7 (`cache_dir`/`cache_ttl` are live since slice 5).
- **Suppressions** match advisory id or alias (case-insensitive), optionally scoped by package (`name` or `eco:name`); active through the `expires` date (UTC), then reported as expired with a warning while the finding reappears.
- **Baselines** accept any Tromba/Vigil JSON report; findings are keyed by advisory id + ecosystem + package (NuGet case-insensitive) + version + project. `newlyKev` flags existing findings that entered CISA KEV since the baseline.
- **Licenses** never touch the network: npm lockfile `license` fields and local NuGet `.nuspec` files from `project.assets.json` package folders (`<license>` expression/file or well-known `<licenseUrl>`). SPDX `OR` takes the most permissive branch, `AND` the most restrictive; config `licenses.tiers` overrides and `licenses.allow` exempts packages.

## Design decisions (slice 5)

- **Cache activation.** CLI caching is opt-in: `--cache-dir` > `TROMBA_NO_CACHE` / `TROMBA_CACHE_DIR` > config `cache_dir` (relative to the config file). `--no-cache` disables unconditionally. Per-user default (`%LOCALAPPDATA%\tromba\cache`, `$XDG_CACHE_HOME/tromba/cache`, `~/Library/Caches/tromba/cache`, `~/.cache/tromba/cache`) is used by `tromba cache` and, from slice 7, the TUI; it is refused when it would lie inside the scanned target.
- **What is cached.** Per-coordinate advisory match lists and individual advisory records, namespaced by provider identity (name + sanitized base URL) and a versioned key schema; the CISA KEV catalog as one feed; EPSS results per finding CVE set. Never `local:` sources, credentials/headers, or partial/failed upstream responses. Hits keep the record's original `retrievedAt`.
- **Layout and safety.** `<dir>/<hh>/<sha256(namespace NUL key)>.json` holding `{"version":1,"expiresAt",...,"payload"}`; same-directory temp + atomic replace (Windows retry, never delete-then-move); reads share `ReadWrite|Delete`; anything missing, expired, version-mismatched or corrupt is a miss. `cache clean` and GC touch only tromba-owned names in the root and 2-hex shard folders.
- **GC.** After a cached scan, at most once per 24 h (sentinel mtime): drop expired/corrupt entries and temp files older than 15 min, then evict oldest entries to 80% when over 100 MiB or 10,000 files.

## Layout

```
src/Tromba.Core      Cache (disk cache, cached provider/enricher), Model, Inventory (NuGet/npm parsers), Discovery, Advisory (OSV HTTP, GHSA, local OSV, composite), Enrichment (KEV, EPSS),
                     Config (YAML subset, config model/merge, editor, init template), Engine (severity, CVSS, findings, filters,
                     policy, suppressions, baseline, licenses), Render (json, table, grouping), Scanning (pipeline)
src/Tromba.Cli       tromba executable: argument parsing, init command, stream contract, exit codes
tests/Tromba.Tests   xunit.v3 on Microsoft.Testing.Platform; offline fixtures under Fixtures/
schemas/             report.v1.schema.json, config.v1.schema.json
```

## Tests

`dotnet test` (offline: no network, no subprocesses; HTTP providers run against an in-process `HttpMessageHandler`, and the default test transport throws on any request). Fixture repo `tests/Tromba.Tests/Fixtures/mixed` covers mixed NuGet/npm, multi-TFM, project references, cycles, CPM, lockfile fallback with BOM, test projects, npm workspaces/aliases/scopes/nesting/dev/optional/devOptional, git specs, legacy/yarn/v1/malformed inputs; `Fixtures/advisories` holds OSV records exercising alias merge, withdrawn filtering, CVSS v3.0/v3.1/numeric/label/v4 severity, multi-range fixes and `last_affected`.

## Privacy

`osv` and `ghsa` transmit only deduplicated `(ecosystem, package, exact version)` coordinates over HTTPS: no paths, project names or file contents. `GITHUB_TOKEN` (optional, raises GitHub rate limits) is sent only to the configured GitHub API origin (cross-origin `Link` targets are refused) and never logged; logged URLs drop userinfo and query strings. `--source local:<path>` is fully offline. `--enrich kev` downloads the public CISA catalog; `--enrich epss` sends only matched CVE IDs to FIRST. The disk cache stores only public advisory/threat-intel payloads, never tokens or request headers.
