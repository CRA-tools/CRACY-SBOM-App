---
app: CRACY SBOM
xuid: app-1779375449192679936
updated: 2026-09-30
---

# CRACY SBOM — system map

One-line: a software-bill-of-materials and vulnerability-management app. It inventories
the packages in GitHub repositories, Docker images, uploaded SBOMs and hand-entered
packages, matches them to known vulnerabilities, and ranks the findings with three
public threat-intel feeds (CISA KEV, ENISA EUVD, FIRST EPSS).

Read `data-flow.md` beside this file for how the parts connect, the TableSpace
inventory and how the page reads and writes. Requirements: `../01_requirements/`
(REQ-001 to REQ-003).

## Shape

- **One app page does almost everything.** `pagesrc/repos/page.tsx` (the home page,
  route `repos`) holds every section and switches between them with `?nav=<section>`
  (`pagesrc/repos/page.tsx:1220-1233`, `:1791-1797`). The app menu
  (`pagesrc/app-menu-layout/page.tsx:49-63`) deep-links into those sections, plus two
  separate platform pages, Data Model and Connections.
- **Data arrives by connection, not by the page.** Five connections on the core edge
  fill the scan and feed TableSpaces on their own schedules. The page writes only the
  records a person creates (products, assignments, manual packages,
  remediation status); since decision 2 it calls no connection: scans start on the app's
  Connections page (SBOM scans → Streams → Run scan; `"create_in": "customers"` in
  `datum/connections.json`: customer organisations get this connection, the first and the reference
  organisation do not, platform REQ-002 APP-155); since decision 4 Add Repo adds a target and
  Sources runs a scan per target, both through the app (`app_connection_forward`).
- **No scripts in the data model.** The app has no tag or TableSpace scripts
  (`datum.mjs validate`: 0 scripts, per the plan doc). The only Python is in the
  connections' pre-, post- and inbound scripts, stored in `datum/connections.json`.
- Data model: format 3, every TableSpace owned by the app under `/apps/CRACY SBOM`,
  no `references.json` (`datum/_manifest.json`).

## Modules

Status is what the code shows on branch `migrate/datum-v3`, 2026-09-30. "Design"
lives in `../03_feature_design/`, which is being written separately; its file names
were not known when this map was written, so they are not linked here.

| Module (page section) | Code (`pagesrc/repos/page.tsx`) | Requirements | Status |
|---|---|---|---|
| Dashboard | `:683` `DashboardPage` | R-204 | BUILT — DV-04 |
| Products | `:1127` `ProductsPage` | R-201 – R-203 | BUILT _(no test)_ |
| Sources (repo list, repo detail, manual packages) | `RepoList`, `SourceCard` (one card for a repository and a scanned uploaded SBOM), `RepoDetail` | R-005 – R-008, R-010, R-014, R-016 | BUILT — DV-05, DV-06; analyser chip and tabs _(no test)_ |
| AI Models | `:1259` `AiModelsPage`; analyser rows read by `loadAnalysers` | R-013, R-015 | BUILT _(no test)_ |
| Add Repo | back (decision 4): adds a target to SBOM scans through the app; Run Scan and Remove per target on Sources | R-001, R-002, R-017 | BUILT |
| Add SBOM | `app/lib/sbomTargets.ts`; `AddSbom`, `SbomTargets`, `AddSbomPage` in `pagesrc/repos/page.tsx`: an `sbom` stream target of SBOM scans | R-009, R-010 | BUILT —; the page SBP1 |
| Vulnerabilities | `:1415` `VulnsPage` | R-101 – R-103, R-107 | BUILT — DV-06 |
| Threat Intel | `:1257` `ThreatIntelPage` | R-108 | BUILT _(no test)_ |
| Remediation | `:1663` `RemediationPage` | R-110, R-111 | BUILT _(no test)_ |
| Feeds | `:1537` `FeedsPage` | R-104 – R-106, R-109 | BUILT — DV-03 |
| Export SBOM | `:1951` `ExportPage` | R-205, R-209 | BUILT _(no test)_ |
| Settings | `:1905` `PlaceholderPage` | — | PLACEHOLDER — no function, not in the menu |
| Data Model, Connections (platform pages) | `pagesrc/data-model/page.tsx`, `pagesrc/connections/page.tsx` | R-206 – R-208 | BUILT — DV-01, DV-02, DV-07 |
| Scanning and feeds (connections) | `datum/connections.json` | R-003, R-004, R-104 – R-106 | BUILT — plan doc evidence |

"DV-nn" are the data-model migration checks, run against the OtDots platform
(DV-01 to DV-06 passed on 2026-09-30).

## Known gaps

Open items:

1. The first Syft scan after a connection start writes no vulnerability counts or
   matches, because the post-script loses a startup race on the platform. Recovers at
   the next poll (about 2 h).
2. The page's `ENISA_*_TAG` column XUIDs (`pagesrc/repos/page.tsx:44-49`) are not in
   `datum/`. Rows load by column name, but ENISA base score, EPSS and "exploited since"
   are always empty.

Seen in the code:

3. Settings is a placeholder.
4. Uploaded SBOMs over 20 MB are refused by the SBOM connector (REQ-001 Gaps); Export
   SBOM offers scanned repos only.

## Key decisions → ../03_feature_design/decisions/
- 0000 App scaffolded
- 0002 Show the analyser boxes and the edge's refusal (analysers, 2026-11-18)
- Datum format 3 migration (all TableSpaces typed, `manual packages` moved into the
  app) — recorded in `../04_implementation_plan/PLAN-platform-datum-v3-migration.md`,
  not as a decision file.

## Generated inventories (never edit)
- `_pages.md` — pages and their files
- `_datamodel.md` — TableSpaces and tags (not present in this checkout; the edge
  writes it when the model is written to the repo)
