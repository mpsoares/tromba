# Tutorial: from first scan to a gated pipeline

This walkthrough takes one repository from a first scan to a CI gate that fails only on new problems, with a fix applied on the way. It uses the demo workspace in this repository so every output below is what you will see; swap in your own repository at any step.

Time: about fifteen minutes. You need the [.NET 10 SDK](https://dotnet.microsoft.com/download) (to restore the demo projects), `git`, and Tromba on `PATH` (see [Install](../README.md#install)).

## 0. Get the demo workspace

```
git clone https://github.com/mpsoares/tromba && cd tromba/site/demo/shop && dotnet restore src/Shop.Api && dotnet restore src/Shop.Worker && dotnet restore tests/Shop.Api.Tests
```

The workspace is a small shop: an ASP.NET API and a worker under Central Package Management (`Directory.Packages.props`), a test project, and an npm front end (`web/`, with a committed `package-lock.json`). Its dependencies are deliberately old.

Tromba never builds or runs your package manager: it reads what restore produced (`obj/project.assets.json`) and the committed lockfiles. That is why the restore comes first.

The commands below use `--source local:../advisories`, a snapshot of real [OSV](https://osv.dev) records for these packages, so the results match this page and no network is needed. On your own repository, drop that flag: the default source is the live OSV API.

## 1. First scan

```
tromba scan . --no-tui --source local:../advisories --view compact
```

![CLI table output](../site/assets/screens/cli-table.png)

Read it top to bottom:

- **Status**: `assessment=complete` means every project was read and every package checked. `policy=fail` because the default gate is `--fail-on high`.
- **Coverage**: projects discovered vs assessed. A restore that never ran shows up here as unassessed, never as "clean".
- **Findings**: one row per package version and advisory. `FIX` is the lowest version that clears the advisory, with the size of the jump. Transitive rows show the chain that pulled the package in.

The exit code is the contract for scripts and CI:

| Exit | Meaning |
| --- | --- |
| `0` | assessment complete, policy passed |
| `1` | assessment complete, policy failed |
| `2` | partial or failed assessment, or a usage error. Never treat it as a pass. |

Try a few views:

| Command | Shows |
| --- | --- |
| `tromba scan . --no-tui --source local:../advisories --group-by package` | one row per package with all its advisories |
| `tromba scan . --no-tui --source local:../advisories --prod-only --exclude-test-projects` | what ships to production |
| `tromba scan . --no-tui --source local:../advisories --fixable-only --min-severity high` | the quick wins |
| `tromba scan . --no-tui --source local:../advisories --view detailed --limit 3` | full advisory text for the top three |

## 2. Triage in the terminal UI

Run Tromba without `--no-tui` on a terminal:

```
tromba scan . --source local:../advisories --licenses
```

`tromba scan` opens the UI and runs immediately. Plain `tromba` starts with a compact setup screen. The quick inventory check samples up to 512 directory entries without parsing or restoring packages. The scan performs full discovery.

Use `Tab` to move from Target to Profile, then `←` and `→` to cycle profiles. Review the network, restore and filter settings before pressing `Enter`.

| Profile | Effect |
| --- | --- |
| Quick scan | Uses the current CLI and repository settings. A local advisory source can still involve network access if enrichment, registry checks or restore are enabled. |
| Production triage | Adds `--prod-only` and `--exclude-test-projects`. These affect policy only when `--filter-affects-policy` is enabled. |
| CI policy | Adds `--fail-on-unassessed` to the configured gates. |
| Custom | Press `Enter` on the profile to edit the full form. |

`F3` switches between compact and advanced configuration. Options marked `(profile)` apply to scans only. Editing a checkbox overrides that profile default for the rest of the session. `Ctrl+S` or `F2` asks before saving form settings to the repository. In text fields use the arrow keys, Home, End, Delete or `Ctrl+U` to clear the field.

When you change targets, Tromba reloads the new repository's settings, including restore and cache location. Explicit form edits and CLI flags persist. Environment cache settings take precedence over the repository default.

During a scan, watch the current phase, progress counts, cache hits, retries and time since the last update. A lookup counts one package coordinate per source. The assessment status tells you whether the providers succeeded. Press `Esc` to request cancellation. For a linear workflow use `tromba scan . --no-tui --verbose` to send progress to stderr.

![Results explorer](../site/assets/screens/tui-results.png)

The explorer defaults to package groups sorted by CVSS. To investigate a failed gate, press `b` and select a row marked **BLOCK**. Press `Space`, choose **Dependency paths**, then return with `Esc`. Open **Preview fix** from the same menu to see the proposed manifest diff, manual steps or a reason the planner skipped the package.

The preview includes every active advisory and project for that package version, including findings hidden by display filters. It uses the fix planner's default minor-upgrade limit and runs no commands. Use [the fix workflow](#5-fix) to apply and verify a change.

| Key | Action |
| --- | --- |
| `↑` `↓` `PgUp` `PgDn` | move |
| `Enter` | open the detail view |
| `Space` | open actions for the selected row |
| `b` | clear display filters and toggle the scan's blocking findings. Coverage, license and health rules can also fail policy with zero blocking findings |
| `1` `2` `3` `4` `5` | Findings, Coverage, Licenses, Health and Diagnostics. Licenses and Health appear when enabled |
| `5` then `Enter` | inspect warnings, errors, coverage gaps, suppressed findings or provider evidence after dismissing a notification |
| `v` | cycle the minimum severity |
| `f` `d` `p` `t` `k` | fixable only, direct only, production only, hide test projects, KEV only |
| `g` / `s` | cycle grouping / sort order |
| `/` | search |
| `x` | reset all filters |
| `i` | inspect the policy verdict, blocking rules, exclusions and provider status |
| `e` or `Ctrl+S` | open export, then use `Tab` to choose current view or full assessment and `↑` or `↓` to select a format |
| `c` / `r` | back to configuration / re-run the scan |
| `?` or `F1` | all keys |

`Enter` opens the detail: CVSS vector, every location with its target framework and scope, remediation candidates per advisory, references and the limitations of what Tromba could conclude.

![Detail view](../site/assets/screens/tui-detail.png)

`/` filters as you type across package names, advisory ids and aliases:

![Search](../site/assets/screens/tui-search.png)

With `--licenses`, tab `3` lists every package's license, classified into permissive, weak-copyleft, strong-copyleft, proprietary and unknown tiers (`l` cycles the tier filter):

![Licenses tab](../site/assets/screens/tui-licenses.png)

### Suppress what you have accepted

Press `Space` and choose **Suppress advisory** or press `s` in the detail view. For groups with several advisories, choose the advisory first. Check how many findings and projects the rule affects across the entire assessment. Enter a reason, an optional author and an expiry date. Saving writes to the scanned repository's configuration and preserves its comments. Expired rules stop applying.

## 3. Commit a configuration

```
tromba init
```

This writes a commented `.tromba.yaml` at the target. Repository config is searched from the scan target upward to the repository root, and CLI flags override it, so the same file drives developers' machines, the UI and CI. A typical policy:

```yaml
sources: [osv]
enrich: [kev, epss]
exclude_paths: ["**/samples/**"]
policy:
  fail_on: high
  fail_on_kev: true
licenses:
  fail_on: [strong-copyleft, unknown]
suppressions:
  - id: CVE-2023-28155
    package: request
    reason: "No fixed version; replacement tracked in SHOP-142"
    author: "platform-team@example.com"
    expires: "2027-03-31"
```

Every key, suppressions, baselines, licenses, cache and environment variables: [configuration](configuration.md).

## 4. Gate CI

A repository with a backlog cannot turn on a strict gate on day one. Baselines make that possible: record today's findings on the main branch, then fail pull requests only on what they introduce.

On the main branch (scheduled or on every merge), save the report as the baseline:

```
tromba scan . --no-tui --report-scope full --format json --output tromba-baseline.json
```

On pull requests, compare against it, gate only on new findings, and produce the PR comment and SARIF from the same scan:

```
tromba scan . --no-tui --baseline tromba-baseline.json --fail-on-new-only --format json --output tromba.json --emit sarif=tromba.sarif --emit pr-comment=comment.md
```

Here is the [PR comment](../site/samples/pr-comment.md) for a branch of the demo that upgrades `lodash` and `express`: it lists what the branch resolves and the findings its new `express` version brings in, which would fail `--fail-on-new-only`. Rendered: [sample PR comment](https://mpsoares.github.io/tromba/docs/pr-comment.html).

Wire it into your pipeline:

- **GitHub Actions**: workflow with SARIF upload and job summary in the [README](../README.md#github-actions).
- **Azure DevOps**: the [steps template](azure-devops.md) installs, restores, caches, scans, publishes SARIF, keeps one PR comment thread up to date and optionally sets a PR status.

Add exploit intelligence to the gate when you are ready: `--enrich all --fail-on-kev` fails on anything in the CISA Known Exploited Vulnerabilities catalog regardless of severity, and `--sort epss` orders the backlog by exploit likelihood.

## 5. Fix

`tromba fix` turns fixable findings into manifest edits and shows them as a diff. Nothing is written without `--apply` or `--verify`.

```
tromba fix . --source local:../advisories
```

![tromba fix dry run](../site/assets/screens/fix-dry-run.png)

In the demo it edits `Directory.Packages.props` (the projects use Central Package Management), adds central pins for vulnerable transitive NuGet packages, bumps direct npm dependencies and adds `overrides` for transitive ones. Major upgrades are skipped by default (`--max-upgrade minor`), and packages with no published fix are listed for manual follow-up. The `note:` lines explain why the test project gets no pins of its own: it reaches those packages only through its `ProjectReference` to `Shop.Api`, which the plan fixes, so the pin flows to it (it is still restored and re-scanned by `--verify`).

When the plan looks right:

```
tromba fix . --verify
```

`--verify` applies the edits, restores and builds (or refreshes the npm lockfile), re-scans, and rolls everything back if any step fails or if any fixed package version is still resolved anywhere in the repository. Details: [tromba fix](fix.md).

## 6. Go further

| Want | Use | Guide |
| --- | --- | --- |
| Know whether vulnerable code is actually called | `dotnet build` then `--reachability --sort reachability` | [reachability](reachability.md) |
| Catch malicious, deprecated or abandoned packages | `--health all --fail-on-health malicious,deprecated` | [package health](package-health.md) |
| Fail on copyleft or unknown licenses | `--fail-on-license strong-copyleft,unknown` | [configuration](configuration.md#licenses) |
| A remediation plan to hand to a team | `--format html --output plan.html`, or `--split-by service --output-dir reports` | [output formats](output-formats.md) |
| Every repository on one dashboard, with trends | `tromba org <folder-of-checkouts> --output-dir org-report` | [org](org.md) |
| An SBOM | `--format cyclonedx-json --output sbom.cdx.json` | [output formats](output-formats.md) |

Real outputs of all of these for the demo workspace are on the [samples page](https://mpsoares.github.io/tromba/docs/samples.html).
