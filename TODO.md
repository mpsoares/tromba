# Tromba implementation tracker

Spec: `functional_requirements.md` (project files). Reference implementation: Vigil (Go). Phases advance only with `dotnet build` and `dotnet test` green.

- [x] **Slice 1 – Offline vertical** (this branch)
  - [x] Solution skeleton: net10.0, nullable, `AnalysisLevel=latest`, warnings-as-errors, invariant globalization, ordinal-comparison analyzers as errors, UTF-8 no BOM everywhere, `.slnx`.
  - [x] `scan` CLI: strict parser, stdout/stderr separation, exit codes 0/1/2 (2 wins), atomic `--output` (temp + `File.Move(overwrite)`, Windows retry), fail-fast before any write.
  - [x] Discovery: recursive walk (skips `.git node_modules bin obj .vs .idea`, never follows reparse points), single-manifest targets, `--ecosystem`, `--exclude-path` (ancestor matching, separator-normalized), SHA-256 per inventory, BOM stripping, per-project fault isolation.
  - [x] NuGet: XXE-safe namespace-agnostic `.csproj`/props inspection, CPM detection, `BaseIntermediateOutputPath` + MSBuild variable expansion, `project.assets.json` (multi-TFM, verbose→alias mapping, project-reference edges) with `packages.lock.json` fallback, 4-part version normalization, test-project detection.
  - [x] npm: lockfile v2/v3 + shrinkwrap preference, workspaces + hoisting attribution, scoped/nested/aliased packages, link edges (bounded hops), dev/optional/devOptional semantics, unresolved git/file/http/missing-version items, v1 → unsupported.
  - [x] Shortest deterministic cycle-safe introduction chains; per-occurrence resolved child edges (for SBOM).
  - [x] `local:` OSV provider (file/dir, single/array/wrapper payloads, versions + ranges, withdrawn filtering) and multi-source composite merge.
  - [x] Finding engine: union-find alias merge, CVSS v3.0/v3.1 calculator + numeric + qualitative severity, tie-breakers, remediation candidates, recommended fix + patch/minor/major, limitations, location aggregation, test-only.
  - [x] Exclusions (`--exclude-package`, `--exclude-advisory`), display filters, sort modes (cvss/severity/package/count), metrics, policy gates (`--fail-on`, unknown, fixable-only, ignore-dev, unassessed, min-coverage, filter-affects-policy).
  - [x] `json` (report.v1, Vigil 1.4.0 field-compatible, schema-validated in tests) and `table` (finding view, compact/detailed/summary, coverage gaps, sanitized, width-bounded).
  - [x] Distribution: `dotnet tool` package (`PackAsTool`) and self-contained single-file publish verified.
- [x] **Slice 2 – Network advisory providers**: OSV HTTP (querybatch ≤500, `next_page_token` with loop detection, hydration ≤8, withdrawn filtering), GHSA (`affects[]` batches ≤4 concurrent, `Link rel=next`, `GITHUB_TOKEN`, `vulnerable_version_range` verification, `first_patched_version` → fix range, CVSS v3/v4), shared HTTP layer (per-request `--timeout`, 3 retries on 429/503/transient with Retry-After seconds/date, 32 MiB cap, URL/credential redaction, same-origin pagination guard). `--source` default is now `osv`.
- [x] **Slice 3 – KEV/EPSS enrichment & policy surface**: `--enrich none|kev|epss|all` (CISA KEV catalog matched on CVE id/alias; FIRST EPSS batches ≤100, highest alias score kept), auto-enable from `--kev-only`, `--min-epss`, `--fail-on-kev`, `--fail-on-epss`, `--sort epss`; enrichment failures → `KEV_ENRICH_ERROR`/`EPSS_ENRICH_ERROR` (partial); table INTEL column + KEV count, detailed KEV/EPSS lines. KEV feed caching lands with slice 5.
- [x] **Slice 4 – Config & triage completeness**: `.tromba.yaml`/`tromba.yaml` discovery + strict validation + `config.v1.schema.json`, suppressions with expiry, baselines (`--baseline`, `--fail-on-new-only`, newlyKev), `init`, comment-preserving YAML edits (dependency-free YAML subset), licenses (`--licenses`, SPDX tiers, `--fail-on-license`, tier overrides, allow rules), `--group-by package|project`. Config `allow_restore` accepted with a warning until slice 7.
- [x] **Slice 5 – Disk cache**: provider-namespaced, schema-versioned sharded cache (advisory match lists + records, whole KEV feed, EPSS per CVE set), TTL (`--cache-ttl`, default 6h), atomic share-tolerant I/O, opportunistic GC (24h, 100 MiB / 10k files, 80% hysteresis), `cache info|clean [--expired-only]`, `--cache-dir`, `--no-cache`, `TROMBA_CACHE_DIR` / `TROMBA_NO_CACHE`, config `cache_dir` / `cache_ttl`. TUI default-on caching lands with slice 7.
- [ ] **Slice 6 – Renderers**: markdown, action-md, html, sarif, csv, cyclonedx-json, split reports (`--split-by`, `--output-dir`).
- [ ] **Slice 7 – TUI** (config screen, async scan, explorer, detail, suppression form, export) and `--allow-restore`.
- [ ] **Known gaps in slice 1**
  - CVSS v4.0 scoring: v4-only vectors currently contribute no candidate (falls back to v3/numeric/labels). Implement macrovector lookup + official test vectors.
  - NativeAOT/trimming not enabled (analyzers clean; needs published-build verification once YAML/TUI deps land).
