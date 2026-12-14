# Milestone 3.6 | License curation and governance

Branch `codex/milestone-3-6-license-curation` from `6a1348e`. Check off each task after its regression checks pass.

- [x] **3.6.1** Introduce the proprietary tier, update schemas and preserve existing four-tier allow-list gates.
- [x] **3.6.2** Apply versioned package overrides after metadata collection. Preserve declarations, detect conflicts and keep exemptions exact.
- [x] **3.6.3** Resolve local catalogs, precedence, review dates and diagnostics.
- [x] **3.6.4** Carry detected and effective licenses through inventory, policy, reports and notices. Align excluded statuses.
- [x] **3.6.5** Add HTML audit details, counts, filters and offline interaction checks.
- [x] **3.6.6** Generate inactive suggestions and support previewing and saving a reviewed override in the TUI.

## Review follow-up

- [x] M36-01 Align CycloneDX identity, license and policy with the consolidated inventory.
- [x] M36-02 Keep conflicting declarations paired with their source texts.
- [x] M36-03 Evaluate proprietary obligations per expression branch.
- [x] M36-04 Refresh policy before TUI preview and confirmation while respecting explicit flags.

The follow-up added 11 regression cases. They cover NuGet name casing, conflicting declarations in both project orders and within one npm installation, compound expressions and TUI policy edits with explicit CLI flags.

## Verification

Verified on Windows on 2026-12-14.

- [x] Release build with zero warnings and all 837 tests passing, including TUI preview, cancellation of preview, concurrent edits, persistence and rescan.
- [x] Compared the framework-dependent and fully trimmed win-x64 builds. All 33 scenarios matched, including catalog JSON, HTML and suggestions.
- [x] Validated the sample config, catalog keys and generated scan JSON against the v1 schemas. Ran the documented config with a synthetic NuGet package using the trimmed executable.
- [x] Opened an offline npm audit in Chrome. Checked cards, filters, reset, expandable evidence, collapsed sections, desktop and phone widths, and reading details with JavaScript disabled.

The fixtures use synthetic terms. No production catalog or vendor entitlement was verified. NativeAOT and other operating systems remain for CI.

See [license curation](licenses.md#curating-missing-licenses) for examples and precedence rules.
