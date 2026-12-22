---
entity: ManualPackage
module: Inventory
status: built
requirements: [R-007, R-008]
sources:
  - pagesrc/repos/page.tsx
  - datum/tags/CRACY SBOM/manual packages.json
  - datum/tags/CRACY SBOM/manual_package nodes.json
  - datum/tags/CRACY SBOM/manual_packages_vuln.json
depends_on: [ScanSource, VulnerabilityFinding]
decisions: [2]
updated: 2026-12-16
---

# ManualPackage

> **Since decision 2 (2026-12-16)** a hand-added package is stored and projected as below but not matched: the
> page calls no `grype_match`, and the Packages tab says
> so beside + Add package ("Packages you add here are not checked for vulnerabilities until
> package matching returns."). Matching them again by handing them to the SBOM connector as a
> generated SBOM target is planned, not built ([backlog](../04_implementation_plan/backlog.md)).


A package a person adds by hand to a scanned source, for something the scanner
missed. It is stored as a record, projected into a graph TableSpace, and matched
against grype so its vulnerabilities appear next to the scanned ones.

## Fields

`manual packages` (Records, `/apps/CRACY SBOM/manual packages`, XUID
`tdb8f8fed29314fc0ab634674c79c1b92`):

| Field | Type | Req | Validation |
|-------|------|-----|-----------|
| pkg_id | String | yes | generated: `manual:` + base-36 time + 5 random chars |
| name | String | yes | "Name is required" when blank |
| version | String | no | trimmed |
| type | String | no | defaults to `manual` |
| language | String | no | |
| location | String | no | |
| source_url | String | yes | the source the package is added to |

`manual_package nodes` (Graph): the same fields plus `origin` (always `manual`) and
the edge `affected_by` → `manual_packages_vuln` nodes.

## Rules

- **Where.** Sources → a source → packages tab → "+ Add package"
  (`pagesrc/repos/page.tsx:1102`). Existing manual rows get Edit and Delete; scanned
  rows show "scanned" (`:1115`).
- **Add / edit** (`:1112`, `:1115`). `createRecord` (add) or `editRecord` (edit) on
  `manual packages`. On success the page (1) projects the row into the graph
  (`graphProject`, `:1023`: finds the node by `pkg_id`, edits it or creates it),
  (2) reloads the list, and (3) runs `matchVulns` on the one package (`:1035`).
  The graph write is best effort and never fails the record write (`:1018`).
- **Matching** (`matchVulns`, `:1035`). Calls `grype_match`; for each finding it
  upserts a `manual_packages_vuln` node keyed by `cve_id` (`vulnUpsert`, `:1032`),
  then sets the package node's `affected_by` to those node XUIDs (`:1033`), then
  enriches the CVEs from the three feeds (`:1034`).
- **Reading back.** The packages tab reads `manual packages` filtered by
  `source_url` (`:1017`, `:1038`); manual rows are listed first and replace a
  scanned row with the same `pkg_id` (`:1040`). Findings come from the graph
  (`loadGraphFindings`, `:1036`), and the app shell loads all manual packages and
  their findings from the graph for the app-wide views (`:1784`).
- **Delete** (`:1113`). Confirm dialog, `deleteRecord` by `pkg_id`, then
  `graphDelete` removes the package node (`:1024`).

## Relationships

- Many manual packages → one source (`source_url`).
- Manual package node → many `manual_packages_vuln` nodes (`affected_by`); a
  vulnerability node is shared by every package with that CVE (keyed by `cve_id`).

## Known gaps

- Deleting a manual package leaves its `manual_packages_vuln` nodes in place
  (inferred from `graphDelete`, `:1024`, which removes only the package node).
- Graph lookups read up to 2,000 package nodes and 5,000 vulnerability nodes and
  search them in the browser (`:1021`, `:1031`); beyond that a package or CVE is
  not found and a duplicate node would be created (inferred).
- `manual_packages_vuln.cvss_score` is a String while the other finding tables use
  Float64.
