# License management & compliance: `tromba licenses`

Generate third-party license compliance audits, full all-package spreadsheets, and shipping `THIRD-PARTY-NOTICES` attribution files without running a vulnerability scan.

```
tromba licenses [target] [--format table|html|markdown|csv|json|notices] [--output <file>] [--emit <fmt>=<file> ...] [--html-interactive]
```

## Common workflows

| Goal | Command |
| --- | --- |
| Full HTML compliance report for auditors | `tromba licenses . --format html --output licenses.html` |
| Generate HTML + CSV spreadsheet + `THIRD-PARTY-NOTICES.txt` in one run | `tromba licenses . --prod-only --exclude-test-projects --format html --output licenses.html --emit csv=licenses.csv --emit notices=THIRD-PARTY-NOTICES.txt` |
| Resolve missing pnpm/Yarn or unrestored NuGet licenses via cached registries | `tromba licenses . --fetch-metadata --cache-dir .tromba-cache --format html --output licenses.html` |
| CI license compliance gate | `tromba licenses . --fail-on-license strong-copyleft,unknown --deny-license AGPL-3.0-only,SSPL-1.0` |

## Interactive HTML

Use `tromba licenses . --format html --output licenses.html --html-interactive` to search packages and filter by project, ecosystem, dependency relationship, environment, license, risk tier and policy status. Selecting a summary card applies its filter. Select a table heading to change sort order. Clear filters to restore the full exported inventory.

The package list, violations and approved exceptions follow the filters. Headline totals, obligations, distribution, expired exceptions, assessed files and the policy verdict still refer to the original audit. The report works offline and retains expandable sections with JavaScript disabled. The flag also applies to `--emit html=licenses.html`.

## Metadata sources

Tromba collects license expressions, authors, copyright notices, project/repository URLs, license URLs, and upstream `LICENSE` / `NOTICE` texts in priority order:

1. **Lockfile metadata** (`package-lock.json` `license` fields).
2. **Local package caches (zero network)**:
   - **NuGet**: `.nuspec` (`<license>`, `<licenseUrl>`, `<authors>`, `<owners>`, `<copyright>`, `<projectUrl>`, `<repository>`) plus packaged `LICENSE*` and `NOTICE*` files from `project.assets.json` package folders or the local NuGet global packages folder (`NUGET_PACKAGES` / `~/.nuget/packages`) for `packages.lock.json`.
   - **npm / pnpm / Yarn**: `node_modules/<pkg>/package.json` (version-verified against the lockfile, including `pnpm`'s `node_modules/.pnpm/` virtual store and nested Yarn/npm `node_modules`), Yarn Berry PnP archives (`.yarn/cache/*.zip`), plus packaged `LICENSE*` and `NOTICE*` files when present locally. Falls back to `contributors` / `maintainers` when `author` is omitted and normalizes common legacy npm strings (`Apache 2.0`, `MIT/X11`, `BSD 3-Clause`, `GPLv3`, etc.).
   - **License file classification**: When a package uses `<license type="file">` or omits an SPDX ID, Tromba conservatively matches unambiguous standard license texts (MIT, Apache-2.0, BSD-2/3-Clause, ISC, MPL-2.0, Unlicense, CC0-1.0, LGPL/GPL/AGPL) while leaving custom/proprietary texts flagged for manual review.
3. **Opt-in registry metadata (`--fetch-metadata`)**: Queries `api.nuget.org` (V3 registration) and `registry.npmjs.org/<pkg>/<version>` (lightweight per-version endpoint, cached with `--cache-dir`) only to fill gaps not resolved locally.

## Output formats

| Format | Audience / Use |
| --- | --- |
| `table` (default) | Terminal summary, policy violations, expired exceptions, license distribution, and full package inventory |
| `html` | Self-contained auditor dashboard (script-free by default) with KPI cards, violations, compliance obligations, license distribution bars, approved exceptions sign-off table, complete package inventory, and assessed lockfile SHA-256 digests |
| `markdown` (`md`) | Compliance audit document for wikis, release notes, or PR reviews |
| `csv` | Full all-packages RFC 4180 spreadsheet with formula-injection protection (23 columns: license, tier, policy verdict, obligations, scope, authors, copyright, URLs, source, exceptions, projects) |
| `notices` | `THIRD-PARTY-NOTICES` attribution file listing every component with author/copyright/URL, verbatim upstream `NOTICE` excerpts, a SHA-256-deduplicated Appendix of local license texts, and a Standard License References appendix for packages without local license files on disk |
| `json` | Machine-readable `tromba-licenses/1` report (add `--include-license-texts` to embed raw license/notice text) |

## Compliance obligations

Every package is annotated with canonical audit obligations derived from its SPDX expression (`OR` takes the lightest compliant branch; `AND` unions all branches):

- `attribution` — reproduce copyright notice and license text in distributions / third-party notices
- `include-notice` — preserve upstream `NOTICE` file attributions (e.g. `Apache-2.0`)
- `disclose-source` — make source code or modifications available (copyleft licenses)
- `dynamic-linking` — allow relinking / replacing the library (`LGPL-*`)
- `network-copyleft` — provide source to users interacting over a network (`AGPL-*`, `SSPL-1.0`)
- `commercial-review` — source-available, non-OSI, or vendor-specific license (`BUSL-1.1`, `Elastic-2.0`, `MS-NET-LIBRARY`, `UNLICENSED`, `SEE LICENSE IN ...`)
- `manual-review` — unrecognized or missing license metadata

## Exit codes

| Exit | Meaning |
| --- | --- |
| `0` | assessment complete and license policy passed (or no gate active) |
| `1` | assessment complete and license policy failed |
| `2` | partial/failed assessment, usage error, invalid config, no assessable projects, or output write failure |
