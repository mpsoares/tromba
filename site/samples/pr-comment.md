### tromba: policy **FAIL** (fail-on `high`) · assessment `complete`

**80 findings** in 25 packages: 3 critical · 33 high · 38 medium · 6 low  
Coverage: 4/4 projects assessed (100.0%)
  
Licenses: 171 packages · no policy violations

#### Top actions

| # | Priority | Package | Version | Fix | Change | Advisories |
| ---: | --- | --- | --- | --- | --- | --- |
| 1 | **P0** CRITICAL 9.8 | `System.Drawing.Common` (NuGet) | `4.7.0` | `>= 4.7.2` | patch upgrade | `CVE-2021-24112` |
| 2 | **P0** CRITICAL 9.8 | `minimist` (npm, dev) | `1.2.5` | `>= 1.2.6` | patch upgrade | `CVE-2021-44906` |
| 3 | **P0** CRITICAL 9.4 | `form-data` (npm) | `2.3.3` | `>= 2.5.6` | minor pin | `CVE-2025-7783`, `CVE-2026-12143` |
| 4 | **P1** HIGH 8.8 | `Azure.Identity` (NuGet) | `1.10.0` | `>= 1.11.4` | minor upgrade | `CVE-2023-36414`, `CVE-2024-35255` +1 |
| 5 | **P1** HIGH 8.8 | `node-fetch` (npm) | `2.6.0` | `>= 2.6.7` | patch upgrade | `CVE-2022-0235`, `CVE-2020-15168` |

<details><summary>Remaining 20 actions</summary>

| # | Priority | Package | Version | Fix | Change | Advisories |
| ---: | --- | --- | --- | --- | --- | --- |
| 6 | **P1** HIGH 8.7 | `SixLabors.ImageSharp` (NuGet) | `3.1.0` | `>= 3.2.0` | minor upgrade | `CVE-2024-41131`, `CVE-2025-27598` +11 |
| 7 | **P1** HIGH 8.7 | `body-parser` (npm) | `1.19.0` | `>= 1.20.9` | minor pin | `CVE-2024-45590`, `CVE-2026-111181` +1 |
| 8 | **P1** HIGH 8.7 | `Microsoft.Data.SqlClient` (NuGet) | `5.1.0` | `>= 5.1.3` | patch upgrade | `CVE-2024-0056` |
| 9 | **P1** HIGH 8.6 | `axios` (npm) | `0.27.2` | `>= 0.34.0` | minor upgrade | `CVE-2026-44492`, `CVE-2026-44487` +22 |
| 10 | **P1** HIGH 8.1 | `lodash` (npm) | `4.17.15` | `>= 4.18.0` | minor upgrade | `CVE-2026-4800`, `CVE-2020-8203` +3 |
| 11 | **P1** HIGH 8.1 | `jsonwebtoken` (npm) | `8.5.1` | `>= 9.0.0` | major upgrade | `CVE-2022-23539`, `CVE-2022-23540` +1 |
| 12 | **P1** HIGH 7.7 | `path-to-regexp` (npm) | `0.1.7` | `>= 0.1.13` | patch pin | `CVE-2024-52798`, `CVE-2024-45296` |
| 13 | **P1** HIGH 7.5 | `qs` (npm) | `6.7.0` | `>= 6.16.1` | minor pin | `CVE-2022-24999`, `CVE-2026-82417` +3 |
| 14 | **P1** HIGH 7.5 | `Newtonsoft.Json` (NuGet) | `12.0.1` | `>= 13.0.1` | major upgrade | `CVE-2024-21907` |
| 15 | **P1** HIGH 7.5 | `uuid` (npm) | `3.4.0` | `>= 11.1.1` | major pin | `CVE-2026-41907` |
| 16 | **P2** MEDIUM 6.8 | `Microsoft.Identity.Client` (NuGet) | `4.54.1` | `>= 4.60.4` | minor pin | `CVE-2024-35255`, `CVE-2024-27086` |
| 17 | **P2** MEDIUM 6.8 | `Microsoft.IdentityModel.JsonWebTokens` (NuGet) | `6.24.0` | `>= 6.34.0` | minor pin | `CVE-2024-21319` |
| 18 | **P2** MEDIUM 6.8 | `System.IdentityModel.Tokens.Jwt` (NuGet) | `6.24.0` | `>= 6.34.0` | minor upgrade | `CVE-2024-21319` |
| 19 | **P2** MEDIUM 6.5 | `tough-cookie` (npm) | `2.5.0` | `>= 4.1.3` | major pin | `CVE-2023-26136` |
| 20 | **P2** MEDIUM 6.3 | `qs` (npm) | `6.5.6` | `>= 6.16.0` | minor pin | `CVE-2026-82417`, `CVE-2025-15284` |
| 21 | **P2** MEDIUM 6.1 | `express` (npm) | `4.17.1` | `>= 4.20.0` | minor upgrade | `CVE-2024-29041`, `CVE-2024-43796` |
| 22 | **P2** MEDIUM 6.1 | `request` (npm) | `2.88.2` | — | no fix | `CVE-2023-28155` |
| 23 | **P2** MEDIUM 5.0 | `send` (npm) | `0.17.1` | `>= 0.19.0` | minor pin | `CVE-2024-43799` |
| 24 | **P2** MEDIUM 5.0 | `serve-static` (npm) | `1.14.1` | `>= 1.16.0` | minor pin | `CVE-2024-43800` |
| 25 | **P3** LOW | `cookie` (npm) | `0.4.0` | `>= 0.7.0` | minor pin | `CVE-2024-47764` |

</details>

<sub>Change: <code>upgrade</code> bumps the direct reference; <code>pin</code> is a transitive dependency (upgrade the parent, or pin/override it); patch / minor / major is the size of the version jump.</sub>

<sub>tromba 0.1.0 · 2026-12-13T00:35:18Z · Local (/src/advisories) · exact-version advisory matches; reachability not evaluated</sub>
