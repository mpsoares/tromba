# Reachability analysis

```
dotnet build && tromba scan . --reachability
```

Opt-in, zero network. Reads existing build output and sources only; never builds or runs anything. **Build before scanning** so NuGet projects have assemblies to analyze.

Each finding and location gets a reachability status:

| Status | Meaning |
| --- | --- |
| `reachable` | a published vulnerable symbol is statically reached from first-party code (evidence = call chain) |
| `package-reachable` | package code is reached, but there is no symbol data to go further |
| `unreachable` | no static path to the package, or to any of its vulnerable symbols |
| `unknown` | not analyzable: project not built, build-only / analyzer package, package assemblies missing on disk, no JS sources, dev tool not imported |

`unreachable` means "no static path found", not "not exploitable".

## Options

| Flag | Config (`reachability:`) | Effect |
| --- | --- | --- |
| `--reachability` | `enabled: true` | run the analysis |
| `--reachability-symbols <file>` | `symbols: <file>` | add your own vulnerable-symbol data |
| `--hide-unreachable` | `hide_unreachable: true` | display filter: drop findings proven unreachable (`unknown` is kept) |
| `--ignore-unreachable-in-policy` | `ignore_unreachable_in_policy: true` | unreachable findings do not fail severity / EPSS gates; `--fail-on-kev` still fails on unreachable KEV findings |
| `--sort reachability` | `filters.sort: reachability` | reachable first |

Each of the last four implies `--reachability`. In the interactive UI, `n` hides unreachable findings.

## How it works

- **NuGet:** IL call graph of the project's built assembly (newest under `bin/`, else `obj/`; `artifacts/` layout supported) and first-party assemblies in its output folder, into package assemblies resolved from `project.assets.json` in the NuGet global packages folder. Covers direct calls, virtual / interface dispatch (rapid type analysis), compiler-generated state machines and closures, attribute constructors, static constructors, and types passed as generic arguments or via `typeof` (DI / `Activator`).
- **npm:** import graph of your sources: ESM `import` / `export … from`, dynamic `import()`, CommonJS `require()`, TypeScript `import x = require()`; type-only imports ignored. Named imports and member accesses give the used exports. Packages referenced from `package.json` scripts or by string literal (plugin conventions) count as used. The lockfile closure of used packages is `package-reachable`; code inside `node_modules` is not analyzed.
- **Symbol data:** OSV and GHSA vulnerable-function data where published, your own symbol file, and for NuGet the built-in .NET symbol map (below). Advisories without any symbol data get package-level verdicts.

## Built-in .NET symbol map

OSV and GHSA almost never list affected .NET methods, so Tromba ships a curated map from common NuGet advisories (System.\*, Microsoft.\*, Newtonsoft.Json and others) to the vulnerable types and methods named in each advisory. Each entry records its source advisory and the advisory text the symbols come from: [`src/Tromba.Core/Reachability/dotnet-vulnerable-symbols.json`](../src/Tromba.Core/Reachability/dotnet-vulnerable-symbols.json). The map's version appears in the verdict reason.

The map can only raise a verdict:

- a mapped symbol reached from your code makes the finding `reachable` (symbol level), with the call chain as evidence;
- a mapped symbol that is not reached leaves the finding `package-reachable`, with a note in the reason. It never makes a finding `unreachable`.

A type in the map matches any of its members; a method matches its overloads. Symbol data from the advisory record or your own file takes precedence; the built-in map is consulted only when they produce no hit.

## Custom symbol file

```json
{
  "GHSA-xxxx-xxxx-xxxx": ["Example.Namespace.Type.Method"],
  "CVE-2026-0000": { "package": "lodash", "symbols": ["template"] }
}
```

## Not modelled

Reflection by string, dynamic assembly loading, framework conventions that activate types without IL references, native interop, code inside npm packages.
