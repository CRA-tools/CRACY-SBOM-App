# Data flow, TableSpaces and connections

> **Since decision 2 (2026-12-16)** the Syft connection `shru26` and the Grype connection `grype app` are
> replaced by one connection, **SBOM scans**, of the imported connector `otdots.sbom`, at the version `datum/connectors.json` names. Its
> outputs feed the four `Repo_*_scanned` tables and the six analyser tables; the page calls no
> connection (no `callNode`), Add Repo is back since decision 4 (through the app's one client of the connection, `app/lib/sbomTargets.ts`), Add SBOM saves an `sbom` stream target of SBOM scans through the app
>, and the feeds keep
> their public Base URLs. The app's older upload and its two TableSpaces are gone (platform T1909,
> 2026-12-17), so they are not listed below. The parts, flows and tables below describe the app as it was before,
> except "How the page reads and writes" and the home page's sections (under "Pages"), which are today's.


_An architecture note beside the map (`README.md`): how data gets into the app's
TableSpaces, what each TableSpace holds, and how the page reads and writes them._

All line numbers are `pagesrc/repos/page.tsx` unless another file is named. Those in
"How the page reads and writes" and in the home page's sections are of today's files
(`sbom-on-connector-pr` at `dc36ac5`, each named by its function or component as well, so a
reference can be found again after the lines move); those in an italic _Today_ note say "today's" and
are of `sbom-on-connector-pr` at `9b7e6a4`; every other one is of the page before decision 2
(`e3e4989`), which `git show e3e4989:pagesrc/repos/page.tsx` prints. Row counts
are from the local edge on 2026-09-30 (plan doc "Evidence") and are test data.

## Parts
- **Syft connection `shru26`** — scans repos and images; writes packages, relationships,
  vulnerability matches and a per-scan summary.
- **Grype connection `grype app`** — matched a package list sent by the page
  (`grype_match`); since decision 2 the app has no Grype connection.
- **Three REST connections** — `KEV Cisa`, `ENISA KEV`, `EPSS`; each pulls one public
  feed daily into its table under `feeds/`.
- **The page** `pagesrc/repos/page.tsx` — reads everything, writes the records a person
  creates, and calls the two scanner connections.
- **Platform pages** `pagesrc/data-model/page.tsx` (the platform `TagSpacePage`) and
  `pagesrc/connections/page.tsx`, reached from the menu.

## How they connect

```
 GitHub repo / Docker image
        │ (13 scan targets, poll 7,193–8,000 s; Add Repo adds more)
        ▼
 Syft connection "shru26" ──post-script──► sbom/Repo_packages_scanned (addr …)
        │ sbom/Repo_Rel_scanned (addr …-rels)
        │ sbom/Repo_grype_scanned (addr …-vulns)
        │ sbom/Repo_meta_scanned (addr …-meta)
        │
 manual package form (today: stored and projected, not matched — see step 2) ──createRecord──► manual packages ──page projects──► manual_package nodes (graph)
        │ │ affected_by
        └── page: callNode(grype app, "grype_match", {packages}) ──findings──► manual_packages_vuln (graph, page upserts)

 raw.githubusercontent.com (cisagov KEV CSV) ── KEV Cisa ──► feeds/CISA first
 euvdservices.enisa.europa.eu /api/kev/dump ── ENISA KEV ──► feeds/ENISA KEV
 epss.empiricalsecurity.com (gzip CSV) ── EPSS ──► feeds/epss snapshot
                                                                  │
 page: findings ──CVE ids (cvesFrom, lib)───► per-CVE lookups ◄───┘ → exploited / likely / KEV due date
```

1. **Scan.** The Syft connection scans each target on its poll interval (or when
   `syft_run_scan` is called) and writes four row sets, one per connection address, into
   the `sbom/` tables. Vulnerability matching of scanned repos happens inside that
   scan (the `-vulns` address), not through the Grype connection. Each row carries
   `source_url`, which is how the page groups rows by source.
2. **Upload / manual.** _Today (decision 2, see the note above) an uploaded SBOM is not parsed
   in the browser: Add SBOM saves the file as an `sbom` stream target of SBOM scans
   (R-009; the `saveTarget` call at :263 of today's `app/lib/sbomTargets.ts`, `saveTarget`
   defined at its :77; platform CUSTOM-21, CC-122), which
   the connector matches like a scanned repository into the four `Repo_*_scanned` tables,
   `source_url` `sbom:<target id>/<file>` (`sbomSource`, defined at :517 of today's
   `app/lib/sbomTargets.ts`)._
   _Today a hand-added package (R-007, R-008; [ManualPackage](../03_feature_design/ManualPackage.md))
   is stored and projected but not matched: + Add package on a source's Packages tab writes
   it to `manual packages` (`createRecord`, `pkg_id` `manual:…`; Edit uses `editRecord`;
   today's `pagesrc/repos/page.tsx` :1445 and :1442), then projects it into the
   `manual_package nodes` graph (`graphProject`, defined at :1353 of today's
   `pagesrc/repos/page.tsx`). The page calls no `grype_match`, since the platform dropped the
   match of a given package list (CC-64, answered by CUSTOM-21 and CC-122; the comment at
   :1364 of today's `pagesrc/repos/page.tsx`), so no new `manual_packages_vuln` node and no
   new `affected_by` edge is written; the tab says so beside + Add package (:1432 of today's
   file). The findings linked before decision 2 are still read from the graph and shown
   (`loadGraphFindings`, defined at :1452, and the app-wide load at :2302, both of today's
   `pagesrc/repos/page.tsx`). Removing an uploaded SBOM deletes the packages added to it by hand
   with their graph nodes once the target's remove succeeded, reading only the hand-added rows
   under its own `sbom:<id>/` (`removeHandAdded`, defined at :95 of today's
   `app/lib/sbomTargets.ts`). Matching them again as a generated SBOM target is planned, not
   built (backlog). Before decision 2:_ manual
   packages go to `manual packages`, are projected into the `manual_package nodes`
   graph, matched by Grype, and linked to `manual_packages_vuln` nodes by the
   `affected_by` edge (:1019-1036).
3. **Feeds.** Each REST connection runs once a day (`poll_interval_sec` 86400). A
   pre-script sets the request headers; an inbound Python script parses the CSV/JSON
   payload into rows.
4. **Enrichment (in the page, not stored).** The page collects CVE ids from every
   finding — including those in `cve_urls` for GHSA-keyed findings (`cvesFrom`, `app/lib/feedStatus.ts`) —
   and queries the three feed tables with `in` filters on those ids only (EPSS :373-396,
   CISA :431-441, ENISA :473-480). A finding is **exploited** if its CVE is in CISA KEV
   or ENISA, and **likely exploited** if not but EPSS ≥ 0.5 (:173-179). Nothing is
   written back; the joins exist only in the browser.

## TableSpace inventory

All under `/apps/CRACY SBOM`, owned by the app (`datum/tags/CRACY SBOM/**.json`).

| TableSpace | Type | XUID | Filled by | Columns | Purpose |
|---|---|---|---|---|---|
| `sbom/Repo_packages_scanned` | events | `t0c330608745a40df983170261ef471ae` | Syft `shru26` | pkg_id, name, version, type, language, licenses, location, source_url | packages per scanned source (2,281 across 11 sources) |
| `sbom/Repo_Rel_scanned` | events | `t24473218a0704d3ab963d38676d27b77` | Syft (`-rels`) | from_pkg_id, to_pkg_id, rel_type, source_url | dependency tree |
| `sbom/Repo_grype_scanned` | events | `t3c03a3c951b94ab3b042a1b57a419893` | Syft (`-vulns`) | pkg_id, vulnerability_id, severity, score, fixed_version, description, cve_urls, source_url | vulnerability matches of scanned repos (2,456 rows) |
| `sbom/Repo_meta_scanned` | events | `t58a27b30db714e1da614fd3a2e53e373` | Syft (`-meta`) | source_url, url_type, scan_at, total_packages, total_rels, total_vulns (only when matched), vuln_status (otdots.sbom 1.2.2) | one row per scan; the page's list of sources and its reload trigger |
| `manual packages` | records | `tdb8f8fed29314fc0ab634674c79c1b92` | page (repo detail) | pkg_id, name, version, type, language, location, source_url | hand-added packages on a source |
| `manual_package nodes` | graph | `tab3a99cf4b2b4be3849fa7ad87d09ae4` | page | pkg_id, name, version, type, language, location, origin, source_url, `affected_by` (edge) | graph copy of manual packages, linked to vulnerabilities |
| `manual_packages_vuln` | graph | `tc63e94fe91e54ec0a1d47e67e0a32705` | page (from Grype findings) | cve_id, severity, cvss_score, fixed_version, description, cve_urls, source_url | vulnerability nodes for manual packages |
| `products` | records | `te6488fec47834a3182a2d3510abf8ebb` | page (Products) | product_id, name, version, description, created_at | products |
| `components` | records | `te7421225324f404db0ef276f302772e6` | page (Products) | component_id, product_id, name, type, created_at | components of a product |
| `source_assignment` | records | `tf38ef22539a64d7eadff1483100b9c21` | page (Products) | source_url, component_id, product_id | which source belongs to which component |
| `remediation status` | records | `taa4f359fc01540d4b177eb32393b4f94` | page (Remediation) | finding_key, status, note, updated_at | triage status per finding; key is `source_url\|pkg_id\|CVE` (:1396) |
| `feeds/CISA first` | events | `t4a05d3e32af64685b5c8fb2415dd6bfe` | REST `KEV Cisa` | cveID, vendorProject, product, vulnerabilityName, dateAdded, dueDate, shortDescription, requiredAction, knownRansomwareCampaignUse, notes, cwes | CISA KEV catalogue (1,729) |
| `feeds/ENISA KEV` | events | `td9916c6ae3b844bf9c5142c792399a3b` | REST `ENISA KEV` | cve_id, euvd_id, date_added, in_cisa, in_enisa, sources | ENISA EUVD exploited list (1,741) |
| `feeds/epss snapshot` | events | `t86a65839c58c4a5192dfb52eba20c0e3` | REST `EPSS` | cve, epss, percentile | full daily EPSS dump (380,526); queried per CVE only |
| `sbom/Grype database` | events | `t83dea4c86b8d456186b83bad2240e02b` | `SBOM scans` (`otdots.sbom`, value address `vulnerability-database`) | status (JSON text: built, rows, reason) | the vulnerability database's build date and size, for the Feeds page (REQ-002 R-116) |

`feeds` and `sbom` are plain folders. Column XUIDs are in the JSON files; the page maps
them to names in `PKG_TAG`, `REL_TAG`, `META_TAG`, `VULN_TAG`, `KEV7_TAG`, `EPSS_TAG` and
`ENISA_TAG` (:15-114), and also accepts the plain column names.

## Connections

From `datum/connections.json`, all on the core edge (`coreedge-xuid`). Configuration
only; no credential values are reproduced here.

| Name | Type | XUID | Target | Schedule | Writes to |
|---|---|---|---|---|---|
| `shru26` | syft | `t5f71355023194aeca5614261f2d7492e` | 13 scan targets over 11 distinct GitHub repos (microservices-demo ×5, virattt ×3, OWASP NodeGoat, sonatype intentionally-vulnerable Go, insighioNode — three targets on the same repo) | 7,193–8,000 s per target; post-script on each | the four `sbom/` tables |
| `grype app` | grype | `t8d191c85d902471e8e542bd0d0f52fd9` | on request (`grype_match`); one `docker` scan entry with an empty URL | timeout 180 s | the page (removed with decision 2) |
| `KEV Cisa` | restapi | `tc9bfb2211e82468fa69d986c6df14cbe` | `raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.csv` | 86,400 s | `feeds/CISA first` |
| `ENISA KEV` | restapi | `t450ab0d61c3d41de9ab00225a2b49159` | `euvdservices.enisa.europa.eu/api/kev/dump` | 86,400 s | `feeds/ENISA KEV` |
| `EPSS` | restapi | `t1c891dc3375949baaf2b7707b54ccb20` | `epss.empiricalsecurity.com/epss_scores-current.csv.gz` | 86,400 s | `feeds/epss snapshot` |

The Syft post-scripts come in two forms (`only_publish_on_change` and `process`); what
each transforms was not studied for this note. The Add Repo form can put a GitHub PAT
on a scan target (:800), so `datum/connections.json` could carry a token for a target added
that way. The current file has none; check before committing a new target.

## Pages

| Page | Route | File | Role |
|---|---|---|---|
| Repos (home) | `repos` | `pagesrc/repos/page.tsx` | the whole app; sections by `?nav=` |
| App Menu Layout | `app-menu-layout` (layout, left menu) | `pagesrc/app-menu-layout/page.tsx` | menu groups Overview, Inventory, Findings, Data, Platform |
| Data Model | `data-model` | `pagesrc/data-model/page.tsx` | platform TagSpace browser |
| Connections | `connections` | `pagesrc/connections/page.tsx` | platform connection list |
| Login Page | — (login layout, hidden) | `pagesrc/login-page/page.tsx` | sign-in |
| Welcome | `welcome` | `pagesrc/welcome/page.tsx` | scaffold page |

Sections of the home page (`NAV_ITEMS` in `app/lib/homeSections.ts`, read by `homeSection`): dashboard, products, repos
("Sources", which also holds Add SBOM and the uploaded SBOMs since decision 2), ai-models, addrepo, addsbom
,
vulns, threat, remediation, feeds, export, settings. The app menu
(`pagesrc/app-menu-layout/page.tsx` `NAV_ITEMS`) lists all but `settings`, and adds the platform's Data Model and Connections pages. `_pages.md` is the generated file list.

## How the page reads and writes

The page receives `natsClient` from the platform and addresses every TableSpace by its
XUID (`tablespaceXUID`). Calls used:

| Call | Used for | Where |
|---|---|---|
| `queryData({queryType:"ast_rows", query:{filter, order_by, limit}})` | reading events tables and the feeds: analyser status rows (limit 5,000) and scan rows (4,000, also read alone on a change of the status table, `loadScans`) and meta rows, newest first, then per-source analyser results and packages/rels/vulns filtered by `source_url`; the newest row of each live table (the live signal's fallback, a feed's freshness); per-CVE `in` lookups on the feeds | `useSbomData`, its seed effect: `loadAnalysers` :347, :348, its `qx` :371; `loadSbom` :399, its `qy` :408; the fallback's `newest` :494; its EPSS, CISA and ENISA `runQuery` :566, :612, :657; `RepoDetail` `enrichCves` :1450; `ThreatIntelPage` :1686; `FeedsPage` :1999; `App`'s app-wide load, its per-CVE `q` :2302 |
| `queryData({queryType:"ast_count"})` | feed row counts | `FeedsPage` :1998 |
| `queryRecords({tablespaceXUID, query:{table, filter, limit}})` | records tables: manual packages, products, components, assignments, remediation, SBOM exports; remediation read whole a page at a time by `finding_key`, an export's own row by `source_url` | `RepoDetail` `loadManual` :1434 and its first load :1454; `ProductsPage` `load` :1553; `RemediationPage` `load` :1819 and `ExportPage` :2233 through `app/lib/recordPages.ts` (`readAllByKey` :21, `readRowByKey` :40); `app/lib/sbomTargets.ts` `manualRows` :142 (under a source_url prefix: `removeHandAdded`, `removeRepo`, `handAddedSbomSources`; the whole table: `handAddedSources`) |
| `queryGraphRecords` | the two graph TableSpaces (find a node's XUID, read `affected_by`) | `RepoDetail` `graphFindXuid` :1438, `vulnFindXuid` :1447, `loadGraphFindings` :1452; `App`'s app-wide load :2302; `app/lib/sbomTargets.ts` `removeHandAddedWhere` :111 |
| `createRecord` / `editRecord` / `deleteRecord` | every record and graph-node write (`editRecord` also sets the `affected_by` edge): manual packages and their graph and vulnerability nodes, products, components and assignments, remediation status, SBOM exports; Remove of an uploaded SBOM deletes its hand-added packages and their nodes | `RepoDetail` `graphProject`, `graphDelete` :1440-1441, `vulnUpsert`, `linkAffectedBy` :1448-1449, the package form :1529-1532; `ProductsPage` `createProduct` … `delComponent` :1566-1571; `RemediationPage` `setStatus` :1838; `ExportPage` :2236; `app/lib/sbomTargets.ts` `removeHandAddedWhere` :124-125 |
| `subscribe([...5 TableSpaces])` | live refresh: a meta- or status-table change reloads the scan data | `useSbomData`, its seed effect :509-533 (fallback poll, `newest` and `poll`, :493-504) |
| `callAppVerb("edit", "app_connection_forward", {op: "node", verb: "edit", conn_xuid: SBOM_CONN, request: {msg_type, data}})` | the SBOM scans connection: `custom_upload_file` (a file in parts, and giving an upload back), `custom_save_stream` (Add Repo, Add SBOM), `custom_action` `run_scan` (Run scan; the re-match of an uploaded SBOM), `custom_remove_stream` (Remove) | `app/lib/sbomTargets.ts` `edit` :26-28, called by `uploadFile` :53, `giveBack` :71, `saveTarget` :78, `runScan` :83, `removeTarget` :174, `saveSbom` :270, `removeRepo` :419; the page's callers `useScanTargets`, `TargetRow`, `ScanTargets`, `AddRepoPage` :1009-1136 and `SbomTargets`, `AddSbom` :1170-1249 |
| `callAppVerb("view", "app_read_forward", {target: "node", node_xuid: SBOM_CONN, request: {msg_type: "custom_view_node_info"}})` | list the connection's targets, 100 a page; one row before an uploaded SBOM's remove, so a refusal comes before anything is deleted | `app/lib/sbomTargets.ts` `read` :30-32, called by `readTargets` :364 and `removeTarget` :173 |
| `callNode` | none since decision 2; at `e3e4989` the Syft verbs `syft_get_stepinfo` / `syft_save_scans` / `syft_run_scan` (:800-801) and `grype_match` (:1035, :1734, the re-match :877) | — |

What each method sends is in `app/lib/sourceClient.ts` (`makeSourceClient`, the app's own
port of the platform client; `app/lib/nats.ts` adds the `org.<code>.` prefix):

| Method | Subject | `msg_type` | Where |
|---|---|---|---|
| `queryData` | `edge.<edge>.node.<app>.view` | `page_query_data` (chunked reply) | :238-248 |
| `queryRecords` | `edge.<edge>.node.<app>.tablespace.<ts>.view` | `ts_record_view` | :262-264 |
| `createRecord` / `editRecord` / `deleteRecord` | `edge.<edge>.node.<app>.tablespace.<ts>.<create\|edit\|delete>` | `ts_record_create` / `ts_record_edit` / `ts_record_delete` | :219-233, :275-277 |
| `queryGraphRecords` | `edge.<edge>.node.<app>.tablespace.<ts>.view` | `graph_record_view` | :362-366 |
| `subscribe` | listens on `live.edge.<edge>.node.<ts>`; starts and renews the watch on the app's view subject | `app_live_watch` | :302-358, :153-157 |
| `callAppVerb` | `edge.<edge>.node.<app>.<verb>` | the one given | :406-416 |
