# Tromba

NuGet + npm dependency vulnerability assessment for .NET 10 (Windows/Linux). CLI for CI gates, interactive terminal UI for triage. Functional parity target: Vigil (Go).

> Status: **slice 7 – interactive UI and opt-in restore** (all planned slices delivered). `scan` with `osv` (default), `ghsa` and `local:` OSV advisories, CISA KEV / FIRST EPSS enrichment, repository config (`tromba.yaml` / `.tromba.yaml`), time-bounded suppressions, baselines (`--baseline`, `--fail-on-new-only`), license inventory and gates (`--licenses`, `--fail-on-license`), `--group-by package|project`, `tromba init`, opt-in disk cache (`--cache-dir`, `tromba cache info|clean`), `table`, `json`, `markdown`, `action-md`, `pr-comment`, `html`, `sarif`, `csv`, `cyclonedx-json` output and split work-item reports (`--split-by service|package --output-dir`)., the interactive UI (`tromba [target]`, `tromba tui`, `scan` on a terminal) and opt-in `--allow-restore`. Remaining gaps are tracked in [TODO.md](TODO.md).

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

## CI: Azure DevOps

```
tromba scan . --format json --output tromba.json --emit sarif=tromba.sarif --emit pr-comment=comment.md
tromba ado pr-comment --body comment.md --report tromba.json --status
```

`--emit <format>=<file>` writes extra reports from the same scan. `tromba ado pr-comment` upserts one PR thread (edited in place, closed when the gate passes) and an optional `tromba/scan` PR status. The steps template [`ci/azure-pipelines/tromba-scan.yml`](ci/azure-pipelines/tromba-scan.yml) wires install, restore, cache, scan, SARIF (CodeAnalysisLogs or Advanced Security), PR feedback and the gate. See [docs/azure-devops.md](docs/azure-devops.md).

## Distribution

| Channel | Command |
| --- | --- |
| .NET global tool | `dotnet pack src/Tromba.Cli -c Release -o artifacts` then `dotnet tool install -g Tromba --add-source artifacts` |
| Self-contained single file | `dotnet publish src/Tromba.Cli -c Release -r <win-x64\|win-arm64\|linux-x64\|linux-arm64> --self-contained true -p:PublishSingleFile=true` |
| Container | `docker build -t tromba .` then `docker run --rm -v "%cd%:/src:ro" tromba scan /src` (chiseled, non-root, linux/amd64+arm64) |

Tagged releases (`vX.Y.Z`) build all of the above with provenance and SBOM attestations; NuGet.org and ghcr.io pushes are opt-in. See [docs/releasing.md](docs/releasing.md).

Trimming/NativeAOT are not enabled yet (projects are `IsAotCompatible` and analyzer-clean; enable only after verifying published builds once YAML/TUI dependencies exist).

## Design decisions (slice 1)

- **JSON report = Vigil-compatible.** `schemas/report.v1.schema.json` is Vigil's report schema 1.4.0 (field names, ordering, omission rules); `metadata.schemaVersion` is `1.4.0`, `toolVersion` is Tromba's. Goal: Vigil and Tromba reports are interchangeable as `--baseline` inputs. Tests validate every JSON report against the schema.
- **Determinism.** Ordinal comparers everywhere (culture-sensitive string APIs are build errors), invariant number/date formatting, LF newlines, UTF-8 without BOM, stable sorts. Repeated runs on identical inputs are byte-identical except `scanTimestamp`; `advisory.retrievedAt` for `local:` sources equals the scan clock, so it moves with the timestamp and nothing else varies.
- **Zero dependencies at runtime.** BCL only (`System.Text.Json` source-generated, `System.Xml.Linq` with DTDs prohibited and no resolver). Hand-written strict CLI parser.
- **Zero execution / zero mutation.** Scans read files only; no MSBuild, `dotnet`, `npm` or `node`; nothing is written inside the target. `--output` writes via same-directory temp file + atomic replace.
- **CVSS.** v3.0/v3.1 base scores computed from vectors (FIRST Roundup semantics). CVSS v4.0 scores computed from vectors by a port of the FIRST reference calculator (MacroVector lookup + interpolation; threat/environmental metrics honoured, supplemental metrics validated but score-neutral; malformed vectors contribute no candidate). See `LICENSES.md` for the BSD-2-Clause notice.

## Design decisions (slice 4)

- **Config format.** Vigil's keys with `tromba` names: `tromba.yaml` wins over `.tromba.yaml` (a warning names both), searched from the target upward and stopping at the directory containing `.git`; `--config` overrides discovery. Explicit CLI flags always win; list values (`exclude_*`) are merged config-first. Relative `baseline` and `local:` paths in a config resolve against the config file's directory (guess: Vigil resolves them against the CWD; config-relative is safer for CI). `schemas/config.v1.schema.json` is published for editor completion.
- **YAML subset, no dependency.** A strict in-house parser for the subset configs need (block/flow maps and sequences, quoted scalars, comments). Anchors, aliases, tags, block scalars, multi-document files and tabs are rejected with line numbers; booleans/numbers must be unquoted. The editor (used by the TUI and `init`) rewrites single lines in place, so comments and layout survive, and re-validates before an atomic save. Chosen over YamlDotNet to keep zero runtime dependencies and get exact comment preservation.
- **Not yet consumed config keys.** `allow_restore` is validated and accepted with a stderr warning until slice 7 (`cache_dir`/`cache_ttl` are live since slice 5).
- **Suppressions** match advisory id or alias (case-insensitive), optionally scoped by package (`name` or `eco:name`); active through the `expires` date (UTC), then reported as expired with a warning while the finding reappears.
- **Baselines** accept any Tromba/Vigil JSON report; findings are keyed by advisory id + ecosystem + package (NuGet case-insensitive) + version + project. `newlyKev` flags existing findings that entered CISA KEV since the baseline.
- **Licenses** never touch the network: npm lockfile `license` fields and local NuGet `.nuspec` files from `project.assets.json` package folders (`<license>` expression/file or well-known `<licenseUrl>`). SPDX `OR` takes the most permissive branch, `AND` the most restrictive; config `licenses.tiers` overrides and `licenses.allow` exempts packages.
- **License policy gate.** Exit 1 when any package violates the license policy. Each SPDX leaf is judged in order: `deny_licenses` / `--deny-license` (always violates) > `allow_licenses` / `--allow-license` (exempt from tiers) > `fail_on` / `--fail-on-license` tier. `OR` complies when any branch does, `AND` only when all do. Ids are case-insensitive and canonicalised (`X+` = `X-or-later`, deprecated bare `GPL-2.0` = `GPL-2.0-only`); an exact `id WITH exception` entry beats a base-id entry. Package exceptions (`licenses.allow`) take optional `author` and `expires` (YYYY-MM-DD); expired exceptions warn and exempt nothing, like suppressions. Allow-list-only mode: `fail_on: [permissive, weak-copyleft, strong-copyleft, unknown]` plus `allow_licenses`. Violations carry `rule` (`deny-license` | `fail-on-tier`), `matchedLicense` and `reason` in JSON/table/markdown/html/pr-comment; SARIF adds them as `error` results under rules `tromba/license/deny-license` and `tromba/license/fail-on-tier` (located at the project's declaration line when direct, else the project file; fingerprint `trombaLicense/v1`); CycloneDX components carry `tromba:license-tier` and, when a gate ran, `tromba:license-policy` (`compliant` | `violation` | `excepted`) and `tromba:license-policy-rule`.

  ```yaml
  licenses:
    fail_on: [strong-copyleft, unknown]
    deny_licenses: [AGPL-3.0-only, SSPL-1.0]
    allow_licenses: [LGPL-2.1-only, "GPL-2.0-only WITH Classpath-exception-2.0"]
    allow:
      - package: "npm:some-tool"
        reason: "build-time only, SEC-123"
        author: "team@example.com"
        expires: "2027-06-30"
  ```

## Design decisions (slice 5)

- **Cache activation.** CLI caching is opt-in: `--cache-dir` > `TROMBA_NO_CACHE` / `TROMBA_CACHE_DIR` > config `cache_dir` (relative to the config file). `--no-cache` disables unconditionally. Per-user default (`%LOCALAPPDATA%\tromba\cache`, `$XDG_CACHE_HOME/tromba/cache`, `~/Library/Caches/tromba/cache`, `~/.cache/tromba/cache`) is used by `tromba cache` and, from slice 7, the TUI; it is refused when it would lie inside the scanned target.
- **What is cached.** Per-coordinate advisory match lists and individual advisory records, namespaced by provider identity (name + sanitized base URL) and a versioned key schema; the CISA KEV catalog as one feed; EPSS results per finding CVE set. Never `local:` sources, credentials/headers, or partial/failed upstream responses. Hits keep the record's original `retrievedAt`.
- **Layout and safety.** `<dir>/<hh>/<sha256(namespace NUL key)>.json` holding `{"version":1,"expiresAt",...,"payload"}`; same-directory temp + atomic replace (Windows retry, never delete-then-move); reads share `ReadWrite|Delete`; anything missing, expired, version-mismatched or corrupt is a miss. `cache clean` and GC touch only tromba-owned names in the root and 2-hex shard folders.
- **GC.** After a cached scan, at most once per 24 h (sentinel mtime): drop expired/corrupt entries and temp files older than 15 min, then evict oldest entries to 80% when over 100 MiB or 10,000 files.

## Design decisions (slice 6)

- **Formats.** `markdown` (alias `md`, PR comment / wiki), `action-md` (remediation plan: one risk-ordered queue with a global rank — KEV, severity, CVSS, EPSS, advisory count — P0 = KEV or critical, P1 high, P2 medium, P3 rest; the fix is a tag on each item (`patch|minor|major` × `upgrade` for direct, `pin` for transitive, or `no fix`) rather than a section; queue table, then per-package details with per-project checklists, fix commands aimed at the declaring files (only projects whose csproj declares the reference get `dotnet add`; inheritors via `ProjectReference` are named, not edited; version-less references under CPM are fixed in `Directory.Packages.props`; NuGet transitives get `dotnet nuget why` plus a central pin with `CentralPackageTransitivePinningEnabled` under CPM, or an explicit reference otherwise), Definition of Done. Diverges from Vigil's three fix-type buckets on purpose: a transitive critical with a patch available no longer sits below a direct medium), `pr-comment` (compact PR comment: policy verdict, severity counts, baseline delta with new / resolved lists, coverage, top 5 actions with the rest folded into `<details>`; capped lists, ≤ 60 lines on typical repos; not valid with `--split-by`), `html` (self-contained, inline CSS, no script), `sarif` (2.1.0; rules sorted with `ruleIndex`, `security-severity` from CVSS, inventories as artifacts with SHA-256, stable `partialFingerprints`; result locations point at the line to edit — the csproj `PackageReference`, the `Directory.Packages.props` `PackageVersion` for version-less references under CPM, the package.json dependency — and at the committed lock-file entry for transitives, never at `obj/`; projects that only inherit a package through a `ProjectReference` are not reported as separate locations), `csv` (RFC 4180, CRLF), `cyclonedx-json` (alias `cyclonedx`; CycloneDX 1.5 of every resolved component with dependency edges, scope, and licenses from lockfile/.nuspec metadata). All are deterministic, UTF-8 without BOM.
- **Hardening beyond Vigil (guesses).** Markdown escapes every inline-significant character in untrusted text (Vigil escaped only `|`); links are emitted only for absolute `http(s)` URLs, so a `javascript:` reference in an advisory never becomes a link; CSV prefixes cells starting with `= + - @` tab/CR with `'` (numbers and npm `@scope/name` excepted); CycloneDX emits SPDX ids as `license.id`, other names as `license.name` and compound expressions as `expression`.
- **Split reports.** `--split-by service` groups findings by owning service: the first path segment, or two when it is a monorepo container (`services apps packages nugetpackages src libs modules microservices`) with at least 3 segments; findings are cloned per service with only that service's locations and a recomputed test-only flag. `--split-by package` keys on `ecosystem/name@version`. Each item gets a scoped report (target = key, metrics recomputed) plus `index.md` (`index.html` for html) ordered by priority, KEV, critical, high, key. Default format is `action-md`. Slugs are filesystem-safe (≤ 90 chars), unique case-insensitively, and never `index` (guess: Vigil could overwrite the index or collide on case-insensitive filesystems). Missing directories are created; an existing file at `--output-dir` fails before scanning. `cyclonedx-json` with `--split-by` is a usage error (guess: an SBOM describes the whole target; Vigil silently wrote a table).

## Design decisions (slice 7)

- **No TUI dependency.** A small VT/ANSI layer (alternate screen, hidden cursor, `TreatControlCAsInput`, Windows VT enabled via `SetConsoleMode` and restored) under a pure state machine (`TuiApp`: keys and scan completions in, frames out). Every interaction is unit-tested against a scripted terminal; the real terminal is restored in `finally` and on process exit, and the exit code is the last scan's (0 before any scan).
- **Launch rules.** `tromba [target]` opens the configuration screen; `tromba scan` on an interactive terminal (stdin and stdout not redirected) opens the explorer and runs immediately; `--no-tui` or explicit output flags give plain CLI output; `--tui` forces the UI (error when no terminal); `tromba tui` always opens it.
- **One validator.** The configuration screen turns modified or originally explicit fields into CLI arguments and runs them through the same parser as the command line (booleans are applied afterwards, because a flag can only switch them on), so the UI accepts exactly what the CLI accepts. Config values not touched in the UI are re-merged by the scan, as in the CLI.
- **Triage is client-side** over all active findings (severity threshold, fixable/unfixable/quick-wins/prod/no-tests/direct/KEV/no-optional, group, sort, live search); exports write the filtered view in any of the 9 formats. Policy status and exit code stay those of the scan.
- **Persistence.** Save-config (asks first) and suppressions use the comment-preserving YAML editor; target is `--config`, else the loaded config, else `<target>/.tromba.yaml`. The machine-specific cache directory is never written to the repository config.
- **`--allow-restore`.** `dotnet restore <abs csproj>` via `ProcessStartInfo.ArgumentList` (no shell), stdout/stderr drained concurrently, `--timeout` enforced, process tree killed on timeout/cancel, feed credentials and query strings redacted from captured output, `--verbose` telemetry (dotnet version, args, cwd, duration, exit code). Config `allow_restore: true` also enables it (Vigil parity). The default test suite injects a refusing runner, so it can never start a real restore.

## Design decisions (ecosystem breadth)

- **One graph builder for flat lockfiles.** pnpm and yarn resolve to a flat `name@version` graph; both feed `NpmGraphBuilder`, which derives direct occurrences per workspace context, shortest deterministic introduction chains, and dev/optional by reachability with npm semantics (dev = unreachable from prod roots; optional = reachable only through optional edges). On a ~430-package real project the pnpm and Yarn 1 inventories match npm's package set (bar npm-specific dedupe) and dev/optional split exactly.
- **pnpm.** Reuses the dependency-free YAML subset parser; lockfile 5.x (`/name/version_peer`, `specifiers`), 6.x (`/name@version(peer)`) and 9.x (`packages` + `snapshots`) keys are normalized by folding peer suffixes. `link:` = workspace (internal); git / directory / tarball packages become unresolved coverage items. A multi-document lockfile (pnpm ≥ 9 env document) uses the last document (guess). < 5 is unsupported.
- **Yarn.** One indentation parser covers classic (`key "value"`) and Berry (`key: value`, `__metadata`). Direct dependencies come from `package.json` (+ `workspaces` globs: literal, `*`, `**`); Berry `workspace:` entries mark workspaces; `patch:` entries map to the underlying npm release; `npm:` aliases keep the local alias. A `yarn.lock` without a sibling `package.json` is unassessed (direct set unknowable).
- **packages.config.** NuGet 2 stores a flat, graph-less list, so every package is a direct occurrence of the sibling `.csproj` (or the `packages.config` itself when there is none); `targetFramework` is the context, `developmentDependency="true"` marks dev, licenses come from `packages/<Id>.<Version>/<Id>.nuspec` in any ancestor up to the scan root. The non-SDK `.csproj` is no longer reported as unsupported when a `packages.config` sits beside it.
- **Precedence.** Per directory: `npm-shrinkwrap.json` > `package-lock.json` > `pnpm-lock.yaml` > `yarn.lock`. Parse errors: `PNPM_LOCK_PARSE_ERROR`, `YARN_LOCK_PARSE_ERROR`, `NUGET_PACKAGES_CONFIG_PARSE_ERROR`.
- **Not done.** Container base-image scanning (OSV Debian/Alpine) is deferred: it needs image layer extraction or a registry client, which breaks the zero-dependency/offline constraints without a clear scope. Fix commands follow the inventory: `pnpm add` / `pnpm update -r` + `pnpm.overrides`, `yarn add` / `yarn up -R` + `resolutions`, `Update-Package` / `nuget update` for packages.config; workspace members get the command in the member directory.

## Reachability (`--reachability`)

Opt-in, zero network, reads existing build output and sources only (never builds or runs anything). Each finding and each location gets `reachability: { status, level, symbols, evidence, reason }`:

| status | meaning |
|---|---|
| `reachable` | a published vulnerable symbol is statically reached from first-party code (evidence = call chain) |
| `package-reachable` | package code is reached, but there is no symbol data (or it cannot be evaluated) |
| `unreachable` | no static path to the package, or to any of its vulnerable symbols |
| `unknown` | not analyzable: project not built, build-only/analyzer package, package assemblies missing on disk, no JS sources, dev tool not imported |

- **NuGet**: IL walk with `System.Reflection.Metadata` (no new dependency). Roots = every method of the project's built assembly (newest `bin/`, else `obj/`, `artifacts/` layout supported, reference assemblies skipped, TFM folder preferred) and first-party siblings in its output folder. Edges: `call`/`callvirt`/`newobj`/`ldftn`/`ldvirtftn`/`jmp`, field and type tokens, custom-attribute constructors, static constructors; virtual/interface calls by rapid type analysis (overrides in instantiated subtypes); compiler-generated state machines/closures; constructors of types passed as generic arguments or via `ldtoken` (DI/`Activator`). Package assemblies come from `project.assets.json` runtime assets in the NuGet global packages folder. **Build before scanning.**
- **npm**: dependency-free lexer (comments, strings, templates, regex) extracting ESM `import`/`export … from`, dynamic `import()`, CommonJS `require()` and TS `import x = require()`; type-only imports ignored. Named imports, destructured requires and member accesses on namespace/default bindings give the used exports; a binding that escapes (passed around, called, `export *`, dynamic import) blocks an `unreachable` verdict. Packages referenced by string literal (plugin conventions) or invoked from `package.json` scripts count as used; the lockfile dependency closure of used packages is `package-reachable` (code inside `node_modules` is not analyzed).
- **Symbol data**: OSV `affected[].ecosystem_specific|database_specific` (`imports[].symbols`, `affected_functions`, `vulnerable_functions`) and GHSA `vulnerabilities[].vulnerable_functions`. These are rare for NuGet/npm today, so most verdicts are package-level; `--reachability-symbols <file>` adds your own (`{"GHSA-…": ["Ns.Type.Method"], "CVE-…": {"package": "lodash", "symbols": ["template"]}}`).
- **Use**: `--hide-unreachable` (display), `--ignore-unreachable-in-policy` (gate; `--fail-on-kev` still fails on unreachable KEV findings), `--sort reachability`; config `reachability: { enabled, symbols, hide_unreachable, ignore_unreachable_in_policy }`. Each implies `--reachability`.
- **Not modelled**: reflection by string, dynamic assembly loading, host/framework conventions that activate types without IL references, native interop, code inside npm packages. `unreachable` means "no static path found", not "not exploitable".

## Design decisions (package health)

- **`--health all|none|<checks>`** (config `health.checks`), off by default. Checks: `malicious`, `deprecated`, `unlisted`, `abandoned`, `typosquat`. `--fail-on-health <checks>` (config `health.fail_on`) gates the policy and enables the named checks; `--ignore-dev-in-policy` exempts dev-only packages. Signals are one per (kind, package version) with the projects that use it, rendered in table / md / action-md / pr-comment / html, as SARIF rules `tromba/health/<kind>` and as the CycloneDX property `tromba:health`.
- **Malicious.** OSV `MAL-` advisories (OpenSSF malicious-packages) already arrive through the advisory query; their findings are now always **critical** (`MALICIOUS_PACKAGE` severity source, no fake CVSS score), with or without `--health`. The health signal adds remediation wording (remove, rotate credentials).
- **Registry metadata** (`deprecated`, `unlisted`, `abandoned`): NuGet V3 registration `registration5-gz-semver2` (catalog `listed`, the 1900 publish-date marker, `deprecation` reasons/message/alternate package; out-of-line pages followed on the registration origin only, ≤ 64 pages) and the npm packument (`versions[v].deprecated`, `time`; versions present in `time` but missing from `versions` = unpublished). ≤ 8 requests in flight, cached per package (`registry-meta-v1`), 404 = unknown package (private feed) and silently skipped, other failures → `REGISTRY_METADATA_ERROR` (partial). `CriticalBugs` deprecations are high, others medium.
- **Abandoned** = no release of any listed version for `--abandoned-after` days (default 730), **direct dependencies only** (guess): on a real 430-package npm tree the unrestricted rule flagged 180 finished leaf packages, which is noise nobody can act on.
- **Typosquat** is offline: not itself in an embedded, hand-curated list of ~520 popular npm/NuGet names (guess: no ranking API reachable), and either equal to a popular name after folding case and `-_.`, or one Damerau-Levenshtein edit from one (both ≥ 5 chars; trailing-digit variants exempt). Scope imitation (`@x/react`) is not flagged (legitimate framework bindings). Precision over recall.
- **Not done.** GitHub-archived repositories, maintainer churn, install-script detection: they need extra APIs/tokens or tarball downloads.

## Applying fixes (`tromba fix`)

- **Dry run by default.** `tromba fix [target] [scan options]` scans, builds the action plan and prints every planned edit as a unified diff plus the commands `--verify` would run. Files change only with `--apply` (write edits) or `--verify` (write, verify, roll back on failure). Scan options select the findings exactly as for `scan`; report output flags are rejected.
- **Scope.** Only packages with a published fix, and only up to `--max-upgrade` (default `minor`, guess: majors are breaking changes a tool should not take silently). Versions are only ever raised. `--no-transitive` limits edits to direct references.
- **NuGet direct**: the `PackageReference` `Version`/`VersionOverride` (attribute or child element) in the csproj, or in `Directory.Build.props/targets` when declared there; a `$(Property)` version edits the single definition of that property (csproj, nearest `Directory.Build.props`, central props); a version-less reference under CPM edits the `PackageVersion` in `Directory.Packages.props`.
- **NuGet transitive** (root projects only, same rule as the action plan): under CPM, add/raise a `PackageVersion` and set `CentralPackageTransitivePinningEnabled=true` when unset; if it is explicitly `false`, add a version-less `PackageReference` instead. Without CPM, add `<PackageReference Include Version />`. New items are inserted in alphabetical position when the list is sorted.
- **npm / pnpm / yarn**: direct deps rewrite the package.json spec keeping its shape (`^`, `~`, exact, `>=`, `npm:` aliases, workspace member manifests). Transitive deps get `overrides["name@<vulnerable>"]` (npm), `pnpm.overrides["name@<vulnerable>"]` (pnpm; manual when `pnpm-workspace.yaml` declares overrides) or `resolutions["name"]` (yarn, only when a single version is installed). No override is added for a package the root also declares directly (npm rejects that conflict).
- **Manual items** instead of guesses: ranges / floating versions, multiply-defined (conditional) properties, non-registry specs, packages.config (`Update-Package`), UTF-16 files, inherited references with no declaration found.
- **Formatting**: edits splice only the version span or one inserted line; BOM, CRLF/LF, indentation, comments and key order are preserved (JSON edits use a span-recording parser validated by System.Text.Json; MSBuild edits ignore matches inside XML comments). A file that changed on disk after planning aborts the run before any write.
- **`--verify`**: `dotnet restore --force-evaluate` + `dotnet build --no-restore` per affected project, then per npm root `npm install --package-lock-only --ignore-scripts`, `pnpm install --lockfile-only --ignore-scripts`, `yarn install --mode=update-lockfile` (Berry) or `yarn install --ignore-scripts` (classic), then a re-scan that must no longer report any targeted (package, vulnerable version, project). Any failure, timeout (`--verify-timeout`, default 15m), missing tool or cancellation restores every edited file, every lockfile and every project's restore outputs (`obj/project.assets.json`, `*.nuget.*`, `packages.lock.json`) and exits 1. Not rolled back: build outputs and Yarn classic `node_modules`. Commands run without a shell (`ArgumentList`, fixed arguments); on Windows npm/pnpm/yarn resolve to their `.cmd` shims.
- **Not done**: creating a git branch/commit (left to the caller or CI), packages.config edits, `pnpm-workspace.yaml` overrides, Berry descriptor-scoped resolutions.

## Org-wide scanning (`tromba org`)

- **Input**: a folder of checkouts (every immediate non-hidden subfolder is a repository; `node_modules`/`bin`/`obj`/`packages` and the output folder are skipped) or a list file (`path` or `name=path` per line, relative to the file, `#` comments). Cloning is left to the caller (CI checkout steps, `git clone` loops): no credentials pass through Tromba.
- **Per repository**: a normal scan with the shared scan options plus the repository's own `.tromba.yaml`; `repos/<slug>/report.json` + `report.html`. The previous run's `report.json` is the repository's baseline, so `new` / `resolved` come from the existing baseline engine (`--no-diff` disables it). `--parallel` (default 2) bounds concurrent scans; a failing repository (bad config, unreadable target) is reported and never stops the others.
- **Aggregate**: `index.html` (self-contained: inline CSS + SVG, no script; org KPIs with deltas vs the previous run, trend chart of findings / critical+high / KEV, repositories ordered by risk with per-repo sparklines, vulnerable package versions shared by 2+ repositories), `org-summary.json` (`tromba-org-summary/1`), `history.json` (`tromba-org-history/1`, last `--keep-runs` runs, default 52). An unreadable history aborts the run instead of being overwritten.
- **Exit code**: 2 if any repository could not be scanned completely, else 1 if any failed its policy, else 0. Repositories with no NuGet/npm inputs are listed as `empty` and do not fail the run (guess).
- **Trend across CI runs**: persist the output folder (pipeline cache / artifact download) between scheduled runs; `history.json` and `repos/*/report.json` are all that is needed. `--cache-dir` is recommended: repositories share most advisories.
- **Not done**: cloning from an org/project listing (GitHub/Azure DevOps APIs), per-team grouping, cross-run trend per advisory.

## Layout

```
src/Tromba.Core      Cache (disk cache, cached provider/enricher), Model, Inventory (NuGet/npm parsers), Discovery, Advisory (OSV HTTP, GHSA, local OSV, composite), Enrichment (KEV, EPSS),
                     Config (YAML subset, config model/merge, editor, init template), Engine (severity, CVSS, findings, filters,
                     policy, suppressions, baseline, licenses), Render (json, table, markdown, action-md, pr-comment, html, sarif, csv, cyclonedx, split reports), Scanning (pipeline), Restore (opt-in dotnet restore),
                     Reachability (IL call graph, JS import scanner, vulnerable-symbol data)
src/Tromba.Cli       tromba executable: argument parsing, init/cache commands, interactive UI (Tui/), stream contract, exit codes
tests/Tromba.Tests   xunit.v3 on Microsoft.Testing.Platform; offline fixtures under Fixtures/
schemas/             report.v1.schema.json, config.v1.schema.json
```

## Tests

`dotnet test` (offline: no network, no subprocesses; HTTP providers run against an in-process `HttpMessageHandler`, and the default test transport throws on any request). Fixture repo `tests/Tromba.Tests/Fixtures/mixed` covers mixed NuGet/npm, multi-TFM, project references, cycles, CPM, lockfile fallback with BOM, test projects, npm workspaces/aliases/scopes/nesting/dev/optional/devOptional, git specs, legacy packages.config, yarn.lock, v1/malformed inputs; `Fixtures/lockfiles` holds one workspace locked by pnpm 7/8/10 (lockfile 5.4/6.0/9.0), Yarn 1 and Yarn 4 (generated by the real tools); `Fixtures/advisories` holds OSV records exercising alias merge, withdrawn filtering, CVSS v3.0/v3.1/numeric/label/v4 severity, multi-range fixes and `last_affected`.

## Privacy

`osv` and `ghsa` transmit only deduplicated `(ecosystem, package, exact version)` coordinates over HTTPS: no paths, project names or file contents. `GITHUB_TOKEN` (optional, raises GitHub rate limits) is sent only to the configured GitHub API origin (cross-origin `Link` targets are refused) and never logged; logged URLs drop userinfo and query strings. `--source local:<path>` is fully offline. `--enrich kev` downloads the public CISA catalog; `--enrich epss` sends only matched CVE IDs to FIRST. The disk cache stores only public advisory/threat-intel payloads, never tokens or request headers.
