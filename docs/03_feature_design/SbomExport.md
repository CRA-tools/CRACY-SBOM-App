---
entity: SbomExport
module: Data
status: built
requirements: [R-205, R-209, R-210, R-211]
sources:
  - pagesrc/repos/page.tsx
  - app/lib/recordPages.ts
  - datum/tags/CRACY SBOM/sbom exports.json
depends_on: [ScanSource, VulnerabilityFinding, ThreatIntelFeed, AnalyserResult]
decisions: []
updated: 2026-12-17
---

# SbomExport

Downloads a scanned source's packages, relationships and vulnerabilities as a
CycloneDX or SPDX JSON document, built in the browser. The only thing stored is each
repository's export count and serial number (R-210).

## Fields

| Output | Builder | File name |
|---|---|---|
| CycloneDX 1.6 JSON, with a `vulnerabilities` section; contents SBOM / SBOM + AI BOM / AI BOM (R-209) | `buildCycloneDX16`, on the document `buildCycloneDX` builds | `<repo>-cyclonedx-1.6.json`, `<repo>-sbom-aibom.json`, `<repo>-aibom.json` |
| SPDX 2.3 JSON | `buildSPDX` | `<repo>-spdx.json` |

## Rules

- The Export SBOM page lists scanned repos only (`scanNames`, `:1651`); uploads and
  manual-only sources are not offered.
- A repo is COMPLETE when its loaded package and vulnerability counts reach the
  meta row's `total_packages` / `total_vulns`; otherwise it shows SCANNING with a
  percentage (`:1656-1660`).
- Package references use `pkg_id`, else a purl built by `purlOf` (`:1620`).
- CycloneDX vulnerabilities carry the CVSS rating and, as properties, EPSS and the
  KEV/ENISA flags from the feed lookups (`:1634`).
- SPDX licences that are not a simple expression become `NOASSERTION` (`:1640`);
  vulnerabilities are attached as package annotations (`:1642`).
- CSV exports of findings also exist on the Vulnerabilities page, a source's
  vulnerabilities tab (see [VulnerabilityFinding](VulnerabilityFinding.md)); an uploaded
  SBOM's findings are among them ([UploadedSbom](UploadedSbom.md)).

- **One CycloneDX button** (2026-11-23). The page offers CycloneDX 1.6 only. A separate
  *CycloneDX* button used to download `buildCycloneDX`'s document as 1.5; it held exactly
  what *SBOM* holds, with an older version number, so it was removed. `buildCycloneDX`
  stays as the builder `buildCycloneDX16` starts from.
- **CycloneDX 1.6** (R-209). *SBOM* is `buildCycloneDX`'s document with `specVersion` 1.6. *SBOM + AI
  BOM* adds, for each of the repository's latest AI models ([AnalyserResult](AnalyserResult.md)),
  the `metadata.component` of its `ai_bom` (type `machine-learning-model`) and that BOM's
  `components` (its datasets) to `components`, and its `dependencies` to `dependencies`,
  skipping a `bom-ref` already present. *AI BOM* is the same without the packages and
  vulnerabilities. A model whose `ai_bom` is missing (over 256 KB, or not read) is added from
  its row's name, revision and licence. With no models the two AI choices are disabled and
  say "No AI models found in this repository".

- **CISA 2026 fields** (R-210; the CISA 2026 Minimum Elements for an SBOM). Every export writes:
  - *SBOM Tool Name and Version*: CycloneDX `metadata.tools` `{vendor: "LSEC", name:
    "VulnMgt", version: TOOL_VERSION}`; SPDX creator `Tool: VulnMgt-<TOOL_VERSION>`.
    No export names otdots (product owner, 2026-11-20): the SPDX `documentNamespace` is
    `https://spdx.org/spdxdocs/vulnmgt-<repo>-<uuid>`, the address form the SPDX 2.3
    specification uses for a document with no web site of its own.
    `TOOL_VERSION` is a constant in `pagesrc/repos/page.tsx`, raised by hand when the app
    is released (product owner, 2026-11-19); it starts at `1.0.0`.
  - *SBOM Author*: LSEC (product owner, 2026-11-19) — CycloneDX `metadata.authors`
    `[{name: "LSEC"}]`; SPDX creator `Organization: LSEC`. The tool's vendor is LSEC too (2026-11-20).
  - *SBOM Generation Context*: from the meta row's `url_type` — `github` (written by Syft and by the SBOM connector, `otdots.sbom` 1.2.0 `METADATA_URL_TYPE`; `repository` is read too) is scanned from source, *before build* (CycloneDX `metadata.lifecycles` `[{phase: "pre-build"}]`);
    `docker` (`image` read too) is an image, *after build* (`post-build`). Any other type writes no phase.
    SPDX 2.3 has no field for it, so `creationInfo.comment` says "Generation context:
    before build (scanned from source code)" or "after build (scanned from a container
    image)".
  - *SBOM Version*: each click of CycloneDX, SPDX or CycloneDX 1.6 for a repository
    first records the next number in the `sbom exports` TableSpace below, then builds the
    file with it: CycloneDX `version` and a `serialNumber` that stays the same for that
    repository; SPDX `creationInfo.comment` "SBOM version: N" (SPDX 2.3 has no version
    field; its `documentNamespace` stays unique per file). The row is read fresh before
    each export, and only that row: the read asks for the repository's `source_url` (the
    primary key, an exact match) and one row (`readRowByKey`, `app/lib/recordPages.ts`; T1945; it used to read the first 20,000 rows of
    every repository and look for its own, so past that an export restarted at 1 with a new serial), so two people exporting the same repository at the same moment can get
    the same number; that is accepted. When the row cannot be read or written, the row's
    buttons show "Could not record the SBOM version: <reason>" and nothing downloads.

- **CI workflow components** (R-211). A component whose `ciContext` ([VulnerabilityFinding](VulnerabilityFinding.md),
  R-112) is `ci` or `ci-nested`:
  - *CycloneDX* (written by `buildCycloneDX`, so in every 1.6 file): a `ci-nested` action gets `"scope": "excluded"`
    — CycloneDX 1.5 defines it for components used "for test and other non-runtime
    purposes", and this one does not even run here. A `ci` action gets no `scope`:
    readers and tools often skip excluded components, and an action in the repository's
    own workflow runs with its secrets and can change a release (product owner,
    2026-11-19). Both get three properties beside `syft:package:type` / `syft:location`:
    `vulnmgt:context` = `ci-workflow`, `vulnmgt:workflow` = the location,
    `vulnmgt:runs-in-repo` = `true` (`ci`) or `false` (`ci-nested`). Each entry of
    `vulnerabilities` whose package is such a component carries the same three properties,
    so a reader of one vulnerability sees it without looking the component up. Other
    components get no `scope` (the default, required) and no `vulnmgt:` property.
    No VEX `analysis`: "not affected" is a person's triage decision ([RemediationStatus](RemediationStatus.md)),
    not something the path proves.
  - *SPDX 2.3*: a root package `SPDXRef-Root` named after the repository
    (`versionInfo` NOASSERTION, `downloadLocation` the repository URL or NOASSERTION,
    `filesAnalyzed` false), and `DESCRIBES` names it — it used to name whichever package
    was first in the list. Each action gets the relationship `<action> BUILD_TOOL_OF
    SPDXRef-Root` (SPDX 2.3's relationship for "a build tool of"), a `comment` "Used in CI
    workflow <location>" plus "; does not run in this repository" for `ci-nested`, and
    each of its vulnerability annotations reads "vulnerability: <id> (in CI workflow
    <location>)". Dependency relationships between packages stay `DEPENDS_ON`. An exported file comes
    back in only through Add SBOM on Sources (R-009, [UploadedSbom](UploadedSbom.md)): it is
    saved as an `sbom` stream target of SBOM scans and the connector reads and matches it like
    a scanned repository. The app no longer parses it, so whether
    `SPDXRef-Root` is listed as a package is the connector's reading, not this page's rule.

## Stored: `sbom exports` (Records TableSpace, `/apps/CRACY SBOM/sbom exports`)

| Column | Type | Meaning |
|---|---|---|
| `source_url` | String, primary key, required | the repository, as the Export page lists it (the scan's `source_url`) |
| `serial` | String | `urn:uuid:<uuid>` made at the repository's first export; kept after |
| `version` | Int64 | the number the last export carried |
| `exported_at` | String | UTC time of that export (`YYYY-MM-DDTHH:MM:SSZ`) |

Deleting a repository leaves its row; a repository added again with the same URL goes on
counting from it.

## Relationships

- Reads the same in-memory rows as the Sources page; writes only its own `sbom exports`
  row per repository.
