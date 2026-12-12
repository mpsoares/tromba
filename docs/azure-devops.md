# Azure DevOps integration

Tromba runs in Azure Pipelines through a **YAML steps template** ([`ci/azure-pipelines/tromba-scan.yml`](../ci/azure-pipelines/tromba-scan.yml)) plus two CLI features built for CI:

- `--emit <format>=<file>` (repeatable): every report comes from **one** scan, so the JSON gate, SARIF, PR comment and HTML never disagree and the advisory APIs are queried once.
- `tromba ado pr-comment`: upserts one PR comment thread and, optionally, a PR status via the Azure DevOps Git REST API (7.1).

## Why a template, not a Marketplace extension

| | YAML template (chosen) | Marketplace task extension |
| --- | --- | --- |
| Distribution | Repository resource pinned to a tag | Publisher account, VSIX, per-org install, Marketplace review |
| Logic | In the tool (`tromba ado`, unit-tested, same on any CI) | Node task handler wrapping the same CLI |
| Upgrades | Bump `ref` + `toolVersion` | Extension version + task major version, node runtime deprecations |
| Classic pipelines | Not supported | Supported |

An extension adds a second artifact to version and secure without adding capability. Revisit only if classic (non-YAML) pipelines must use Tromba.

## Quick start

```yaml
resources:
  repositories:
    - repository: tromba
      type: github
      endpoint: <GitHub service connection>
      name: mpsoares/tromba
      ref: refs/tags/v0.2.0
steps:
  - checkout: self
  - template: ci/azure-pipelines/tromba-scan.yml@tromba
    parameters:
      toolVersion: 0.2.0
      restoreProjects: ['**/*.sln']
```

Full example with baseline-on-main, license gate, KEV gate and PR status: [`ci/azure-pipelines/azure-pipelines.example.yml`](../ci/azure-pipelines/azure-pipelines.example.yml).

One-time setup:

1. **Permission for PR feedback**: Project Settings > Repositories > *repo* > Security > `<Project> Build Service (<org>)` > *Contribute to pull requests* = Allow. The scan itself needs none.
2. **Merge gate**: Repos > Branches > main > Branch policies > *Build validation* = this pipeline.
3. Optional **named status**: with `prStatus: true`, add *Status checks* > `tromba/scan` (genre/name configurable).

## What the template does

| Step | Notes |
| --- | --- |
| `UseDotNet@2` (10.0.x) | `installDotnet: false` to skip (self-hosted agents) |
| Install | `dotnet tool install Tromba --version <toolVersion> --tool-path $(Agent.TempDirectory)` from NuGet.org or `toolFeed` (Azure Artifacts, authenticated by `NuGetAuthenticate@1`); or `toolPath` for a single-file binary |
| Restore | `DotNetCoreCLI@2 restore` per `restoreProjects` item. NuGet inventories need `obj/project.assets.json` or `packages.lock.json`; npm needs a committed lockfile (no `npm ci` required) |
| `preScanSteps` | Anything else: download a baseline, generate lockfiles, etc. |
| `Cache@2` | Advisory/KEV/EPSS disk cache under `$(Pipeline.Workspace)/.tromba-cache`; key rotates per build, restores the newest; entries still expire after `--cache-ttl` (6 h) |
| Scan | `--format json --output tromba.json --emit sarif=… --emit <commentFormat>=comment.md --emit html=…`; exit code stored in `TROMBA_EXIT_CODE`; the step itself succeeds unless no report was written (usage/target error) |
| Build summary | `comment.md` on the run's *Extensions* tab |
| Reports artifact | `tromba` pipeline artifact (`tromba.json`, `sarif/`, `tromba.html`, `comment.md`); the JSON doubles as the next baseline |
| SARIF | `artifact` → `CodeAnalysisLogs` build artifact (SARIF SAST Scans Tab extension); `advancedSecurity` → `AdvancedSecurity-Publish@1` |
| PR comment | PR builds on Azure Repos only, `continueOnError: true` so a missing permission never hides the gate |
| Gate | Last step: `fail` (exit 1/2 fail the job), `warn` (`SucceededWithIssues`), `none` |

Parameters reach scripts only through environment variables (`extraArgs` as JSON), never by template expansion inside script bodies, so parameter values cannot inject commands.

## PR comment and status

`tromba ado pr-comment --body comment.md --report tromba.json [--status] [--key k]`

- **One thread per key.** The comment starts with `<!-- tromba:pr-comment key=<key> -->`. Later runs find the thread by that marker, **only in comments authored by the calling identity** (`_apis/connectionData`), and edit it in place; identical content and status → no write (no notification spam). Use distinct `--key`/`commentKey` values when one pipeline scans several targets.
- **Thread status** follows the gate: `closed` when policy passes and the assessment is complete, `active` otherwise.
- **PR status** (`--status`): `succeeded` (pass), `failed` (policy), `error` (partial/failed assessment, mirroring exit 2 winning over 1); target URL = the build.
- **Skips, not errors**: non-PR builds and non-Azure-Repos repositories (`BUILD_REPOSITORY_PROVIDER` ≠ `TfsGit`) exit 0 with a notice and send nothing.
- **Auth**: `SYSTEM_ACCESSTOKEN` (Bearer; must be mapped into the step env, the template does it) or `TROMBA_ADO_TOKEN` (PAT, Basic, wins). Environment only; sent only to the collection URI origin (https required, redirects not followed). 401/403/404 errors name the missing mapping or permission.
- Creating requests (new thread, status) are not retried, so a 503 after a server-side commit cannot duplicate them; reads and edits retry 429/503 with backoff.
- Bodies above ~140,000 characters are truncated at a line boundary (guess at Azure DevOps' comment limit, kept with a margin).
- Local check without sending: `tromba ado pr-comment --body comment.md --report tromba.json --org-url https://dev.azure.com/<org> --project <p> --repository <r> --pull-request <n> --dry-run`

`commentFormat: pr-comment` (default) needs a Tromba version with the compact `pr-comment` format; use `markdown` with older versions.

## SARIF

| Target | Requirement | Notes |
| --- | --- | --- |
| `CodeAnalysisLogs` artifact | [SARIF SAST Scans Tab](https://marketplace.visualstudio.com/items?itemName=sariftools.scans) extension | Results tab on the run |
| Advanced Security | GitHub Advanced Security for Azure DevOps enabled on the repo | `AdvancedSecurity-Publish@1`, category `tromba`; 5,000 results per run (top by `security-severity`, which Tromba sets from CVSS) |

SARIF paths are relative to the scan target, so keep `target` at the repository root. NuGet results currently point at `obj/project.assets.json`, which is not committed, so Advanced Security may show those alerts without a source link until results carry manifest (`.csproj` / `Directory.Packages.props`) locations (tracked separately). npm results point at the committed lockfile.

## Gating patterns

| Goal | Parameters |
| --- | --- |
| Block high+ findings | `failOn: high` (default) |
| Block only what the PR introduces | `baseline: <main build's tromba.json>`, `failOnNewOnly: true` |
| Block exploited vulnerabilities regardless of severity | `extraArgs: [--fail-on-kev]` |
| Block strong copyleft | `extraArgs: [--licenses, --fail-on-license, strong-copyleft]` |
| Report only on a legacy repo | `gate: warn` or `gate: none` |
| Fail on incomplete coverage | `extraArgs: [--fail-on-unassessed, --min-coverage, '90']` |

Exit 2 (partial/failed assessment: advisory API down, unreadable inventory) fails the gate under `fail`: an incomplete scan is not a pass.

## Container image alternative

Azure Pipelines container jobs need a shell inside the container, and the chiseled image has none, so run the image (published when `CONTAINER_PUBLISH` is enabled) with `docker run`:

```yaml
- script: docker run --rm -v "$(Build.SourcesDirectory):/src:ro" -v "$(Agent.TempDirectory):/out" ghcr.io/mpsoares/tromba:0.2.0 scan /src --no-tui --format json --output /out/tromba.json --emit sarif=/out/tromba.sarif
```

The image runs as UID 1654: `/out` must be writable by it.
