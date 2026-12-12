# Releasing

[`release.yml`](../.github/workflows/release.yml) runs on a `vX.Y.Z[-pre]` tag. `workflow_dispatch` is a dry run (build + artifacts only).

| Stage | Output | Publishes? |
| --- | --- | --- |
| build | tests, `Tromba.<v>.nupkg`, NativeAOT `tromba-<v>-{linux,win}-{x64,arm64}` archives (Windows ones from the `windows-binaries` job; Linux ones against a glibc 2.27 sysroot), `SHA256SUMS` | no |
| self-scan | Tromba scans its own `src/` inventory with OSV + KEV, fails on high/critical/KEV, writes `tromba-<v>.self-scan.json` and the CycloneDX SBOM `tromba-<v>.cdx.json` | no |
| attest | GitHub build-provenance attestation (SLSA v1, Sigstore) for the nupkg and archives; SBOM attestation for the nupkg | attestations only (public transparency log) |
| github-release | **draft** release with all assets; publish manually after review | draft only |
| nuget | `dotnet nuget push` via NuGet.org trusted publishing (OIDC, 1 h key, no stored API key) | only if `vars.NUGET_PUBLISH == 'true'` |
| container | `ghcr.io/mpsoares/tromba:<v>` and `:<major>.<minor>`, linux/amd64+arm64, BuildKit provenance (`mode=max`) and SBOM, plus a GitHub attestation pushed to the registry | only if `vars.CONTAINER_PUBLISH == 'true'` |

The version comes from the tag (`-p:Version`); `tromba --version`, report `toolVersion` and the package version all follow it.

## One-time setup (owner)

1. NuGet.org: reserve/own the `Tromba` package id; *Trusted Publishing* > add policy: owner `mpsoares`, repository `tromba`, workflow `release.yml`, environment `nuget-org`.
2. GitHub > Settings > Environments > `nuget-org`: required reviewer (every push becomes an approval), deployment tag rule `v*`.
3. Secret `NUGET_USER` (NuGet.org profile name, not email) in that environment.
4. Variables: `NUGET_PUBLISH=true`, `CONTAINER_PUBLISH=true` when each channel should go live.
5. After the first container push: ghcr package visibility (user-owned packages start private).

## Cut a release (Windows terminal)

```
git switch main && git pull --ff-only && git tag -a v0.2.0 -m "Tromba 0.2.0" && git push origin v0.2.0
```

## Verify artifacts

```
gh attestation verify tromba-0.2.0-win-x64.zip --repo mpsoares/tromba
```

```
gh attestation verify oci://ghcr.io/mpsoares/tromba:0.2.0 --repo mpsoares/tromba
```

```
docker buildx imagetools inspect ghcr.io/mpsoares/tromba:0.2.0 --format "{{ json .SBOM }}"
```

## SBOM scope

- `tromba-<v>.cdx.json` describes Tromba's NuGet inventory (zero runtime package dependencies today). It does not enumerate the .NET runtime embedded in self-contained binaries.
- The image SBOM (BuildKit/Syft) covers the chiseled base image packages and the binary.

## Internal feed (Azure Artifacts)

Until NuGet.org is enabled, [`ci/azure-pipelines/publish-to-azure-artifacts.yml`](../ci/azure-pipelines/publish-to-azure-artifacts.yml) builds, tests and pushes the tool package to an internal feed; consumers set `toolFeed` in the scan template.
