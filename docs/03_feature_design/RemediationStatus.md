---
entity: RemediationStatus
module: Findings
status: built
requirements: [R-110, R-111]
sources:
  - pagesrc/repos/page.tsx
  - app/lib/recordPages.ts
  - datum/tags/CRACY SBOM/remediation status.json
depends_on: [VulnerabilityFinding, ThreatIntelFeed, AnalyserResult]
decisions: []
updated: 2026-12-17
---

# RemediationStatus

The triage state a person gives one finding, so the Remediation worklist can show
what is still open.

## Fields

`remediation status` (Records, XUID `taa4f359fc01540d4b177eb32393b4f94`):

| Field | Type | Req | Validation |
|-------|------|-----|-----------|
| finding_key | String | yes | a vulnerability: `<source_url>|<pkg_id>|<CVE or id>`; an analyser finding (R-111): `<kind>:<id>:<source name>:<location>` |
| status | String | yes | one of Open, In progress, Fixed, Accepted risk, False positive |
| note | String | no | always written as "" — the UI has no note field |
| updated_at | String | yes | ISO-8601 UTC |

## Rules

- A finding with no row is "Open" (`statusOf`, `pagesrc/repos/page.tsx:1397`).
- Findings are de-duplicated by `finding_key` (`:1396`) and ranked: KEV/ENISA first,
  then severity, then EPSS (`:1400`).
- Filters: Open work (Open + In progress), All, Accepted, Fixed, False positive
  (`:1401`, `:1408`). Tiles: Open, KEV-exploited, Fix available, Accepted risk (`:1402`).
- Changing the select writes `editRecord` when a row exists, else `createRecord`
  (`:1403`).
- **Every status row is read on open, however many** (T1945; it used to be the first
  20,000, so past that a status silently showed as Open). `readAllByKey`
  (`app/lib/recordPages.ts`, called at `pagesrc/repos/page.tsx:1733`) reads 1,000 rows a page, ordered by the primary key
  `finding_key`; the next page is the rows after the last key read, not an offset (the pattern
  T1940 gives the hand-added reads), so a row written or deleted meanwhile moves none past a
  page's edge. It stops at a short page. A failed page leaves the statuses as they were.
- The list is virtualised (38 px rows) to cope with thousands of findings (`:1411`).

- **Analyser findings** (R-111, [AnalyserResult](AnalyserResult.md)): the latest AI model
  findings and Ansible findings of each repository join the list with their own severity
  and a kind label (AI model, Ansible weakness, Ansible dependency); they have no KEV or
  EPSS data, so they rank by severity after the exploited vulnerabilities. Statuses are
  written to the same table with the same select.

## Relationships

- One status → one finding, by `finding_key`. The key includes `source_url`, so the
  same CVE in two sources has two statuses.

## Known gaps

- A status is not cleared when a finding disappears from a later scan; the row stays
  but is no longer shown (inferred).
