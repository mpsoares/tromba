# Contributing

## Build and test

Requires the .NET 10 SDK (`global.json`).

```
dotnet build -c Release && dotnet test -c Release --no-build
```

Run the CLI from source:

```
dotnet run --project src/Tromba.Cli -- scan . --no-tui
```

Single-file binary (`win-x64`, `win-arm64`, `linux-x64`, `linux-arm64`):

```
dotnet publish src/Tromba.Cli -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o out
```

.NET tool package:

```
dotnet pack src/Tromba.Cli -c Release -o artifacts && dotnet tool install -g Tromba --add-source artifacts
```

Container image: `docker build -t tromba .` (chiseled, non-root).

## Layout

| Path | Content |
| --- | --- |
| `src/Tromba.Core` | discovery, inventory parsers (NuGet, npm, pnpm, Yarn, packages.config), advisory providers, enrichment, cache, config, finding engine and policy, renderers, reachability, health, fix planner, org scan |
| `src/Tromba.Cli` | `tromba` executable: argument parsing, commands, interactive UI (`Tui/`), exit codes |
| `tests/Tromba.Tests` | xUnit v3 on Microsoft.Testing.Platform; fixtures under `Fixtures/` |
| `schemas/` | published JSON schemas for the report and the config file |
| `ci/azure-pipelines/` | Azure Pipelines steps template and examples |

## Rules the code base relies on

- **No runtime package dependencies.** BCL only: source-generated `System.Text.Json`, `System.Xml.Linq` with DTDs prohibited, in-house YAML subset parser, hand-written CLI parser.
- **Tests are offline.** No network, no subprocesses: HTTP providers run against an in-process handler and the default test transport throws on any request; the restore runner used by tests refuses to start a process.
- **Deterministic output.** Ordinal comparisons (culture-sensitive string APIs are build errors), invariant formatting, LF newlines, UTF-8 without BOM, stable sorts.
- **Scans never mutate the target** and never execute build tools or package managers (except the opt-in `--allow-restore` and `tromba fix --verify`).
- **Warnings are errors** (`TreatWarningsAsErrors`, latest analyzers). CI builds and tests on Windows and Linux.
- Report JSON changes must keep `schemas/report.v1.schema.json` valid; tests validate every JSON report against it.

## Pull requests

One topic per PR against `main`. Include tests for behaviour changes and update the user docs (`README.md`, `docs/`) when flags, config keys or output change.

## Releasing

See [docs/releasing.md](docs/releasing.md).

## Known gaps

- Trimming / NativeAOT not enabled (projects are AOT-analyzer clean; published builds not yet verified).
- Azure DevOps integration not yet validated against a live organization.
- No GitHub Action wrapper.
- npm reachability does not follow imports into `node_modules`.
- `tromba fix`: no branch/commit creation, no `packages.config` edits.
- `tromba org`: no repository discovery from GitHub / Azure DevOps APIs.
- No container base-image scanning.
