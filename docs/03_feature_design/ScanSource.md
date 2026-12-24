---
entity: ScanSource
module: Scanning
status: built
requirements: [R-001, R-002, R-003, R-004, R-005, R-006, R-011]
sources:
  - pagesrc/repos/page.tsx
  - app/lib/sbomTargets.ts
  - datum/connections.json
  - datum/tags/CRACY SBOM/sbom/Repo_meta_scanned.json
  - datum/tags/CRACY SBOM/sbom/Repo_packages_scanned.json
  - datum/tags/CRACY SBOM/sbom/Repo_Rel_scanned.json
  - datum/tags/CRACY SBOM/sbom/Repo_grype_scanned.json
depends_on: [VulnerabilityFinding, AnalyserResult]
decisions: [2, 4, 5, 6]
updated: 2026-12-24
---

# ScanSource

> **Since decision 2 (2026-12-16)** a scan target is a stream target of the **SBOM scans** connection (the imported connector
> `otdots.sbom` 1.2.0) in place of `shru26`, added, changed and scanned on the app's own
> Connections page (SBOM scans → Streams → Run scan). The four `Repo_*_scanned` tables are
> bound to its outputs `packages`, `relationships`, `metadata` (with `commit` and `scan_type`)
> and `vulnerabilities`; the target's address `url_type` is `repository` or `image`, while the `metadata` row's `url_type` is `github` or `docker` as Syft wrote it (`otdots.sbom` 1.2.0, `src/sbom/connector.py` `METADATA_URL_TYPE`). Add Repo, `syft_get_stepinfo`,
> `syft_save_scans`, `syft_run_scan` and the post-script below are gone, and every row names its
> source by `source_url`. **Since decision 4** Add Repo is back (URL, optional token, schedule;
> `custom_save_stream` through the app), Sources lists every target with its last scan and a Run Scan
> of its own, and every target is bound, so several repositories scan side by side. **Since decision 5** Add Repo
> also takes a container image (Repository or Container image: the image reference, an optional
> `registry_username` and secret `registry_password`, the address's `url_type` `image`, no analyser boxes; the connector stamps its rows' `source_url` with the reference as typed and their metadata `url_type` `docker`, which Products labels `(image)`), and
> Sources' list is headed "Added repositories and images" with each target's kind. The rest of this
> page describes the Syft connection as it was, except the rules *Registering a target*, *Run now*,
> *`source_url` is the target's address*, *Latest snapshot per source*, *Live refresh*, *CVE of a
> finding*, *Sources page and detail* and *No seeded target*, and the Known gaps, which describe
> today's app.


A repository or Docker image registered as a scan target on the Syft connection
`shru26`; each scan produces its package list, dependency relationships, matched
vulnerabilities and one summary row. It is what the Sources page, the Dashboard and
every findings view are built on.

## Fields

A scan source has no TableSpace of its own. Its results land in four Events TableSpaces
under `/apps/CRACY SBOM/sbom/`. In the Syft era the target lived in the Syft connection's
configuration (`syft_scans[]` in `datum/connections.json`) and `shru26` filled the four
tables (connection tags); today `datum/connections.json` holds one scan connection,
SBOM scans (`otdots.sbom`, `custom_streams_json` `[]`), beside the EPSS and KEV feeds; the targets are the organisation's
own stream targets and its outputs fill the tables (see the banner). A source is identified everywhere by `source_url`; in the Syft era the
post-script set it to the scan's name, today it is the target's address (see Rules).

Scan target (Syft connection configuration, as the Syft-era page sent it; today's form is
`AddRepoPage`, which saves through `saveTarget`, see Rules):

| Field | Type | Req | Validation |
|-------|------|-----|-----------|
| name | string | no | defaults to the URL when blank |
| url | string | yes | the Add Repository button is disabled while it is empty |
| url_type | `github` \| `docker` | yes | picked from a select; default `github` |
| poll_interval_sec | int | no | digits only; form default `60`; `0` = manual scans only |
| github_token | string | no | sent only when filled in (for private repos); never stored in the app's tables |
| pre_script_config / post_script_config | {enabled, code, timeout_ms: 5000} | no | sent only when the textarea is non-empty |
| analysers | list of ids | no | GitHub targets only; the new target only — see [AnalyserResult](AnalyserResult.md) (R-012) |

`Repo_meta_scanned` (one row per finished scan): `source_url`, `url_type`,
`scan_at` (Int64), `total_packages`, `total_rels`, `total_vulns` (Int64, only when matched),
`vuln_status` (`matched`, `waiting`, `predates`, `off`; otdots.sbom 1.2.2, decision 2 amended 2026-12-17).

`Repo_packages_scanned`: `pkg_id`, `name`, `version`, `type`, `language`,
`licenses`, `location`, `source_url`.

`Repo_Rel_scanned`: `from_pkg_id`, `to_pkg_id`, `rel_type`, `source_url`.

`Repo_grype_scanned`: `pkg_id`, `vulnerability_id`, `severity`, `score` (Float64),
`fixed_version`, `description`, `cve_urls`, `source_url` — see
[VulnerabilityFinding](VulnerabilityFinding.md).

## Rules

- **Registering a target** (`AddRepoPage` in `pagesrc/repos/page.tsx`; decision 4). The
  page reads the targets again (`saveIfNew` in `app/lib/sbomTargets.ts`): a failed read
  saves nothing, and an address already added is refused. Otherwise `addRepoSave` (the same
  file) has `saveTarget` send the new target alone, `custom_save_stream` with no id and `own` set, its token (or an image's
  registry password) as `secrets`; the stored row that comes back names its id. No other
  target is sent again, so none loses its token (the Syft-era save re-sent the whole list
  without them; R-001). The unit case "Add Repo's save sends the new target alone, its token
  or password a secret and never in its address"
  checks that request; platform NATS `TestNATS_StreamTargetFile` sends a hand-built one.
- **Run now.** The added target's row offers Run Scan (`runScan`, `custom_action`
  `run_scan`), which scans it in full again at once. While that target's scan runs (the add's
  first scan included) the row reads "Scanning…" and Run Scan is disabled; a request that still
  reaches the connector is refused in words (decision 6, connector 1.2.14; before, it cancelled the
  scan and started it again). Without it the first scan still happens
  at once: the connection scans a target with no good scan yet as soon as it is added, whatever
  its schedule;
  the schedule (**Daily**, **Weekly**, or none for **Run Scan only**) counts from its last good
  scan. A failed scan keeps nothing: the row reads `Scan failed:`, and a target with no good scan
  yet is scanned again at the connection's next restart (CC-108 promises it only for such a
  target: one that failed after a good scan keeps its schedule from that scan), by the
  connector's hourly retry of a failed target while it runs (`RETRY_AFTER_FAILURE`,
  `src/sbom/connector.py`), or by Run Scan. Sources' no-scans line (below) stays while no
  repository or image has a good scan, so it stays after a failed first scan. So a
  row just added may already read `Last scan` before anyone presses Run Scan (,
  SB11, SB13; T2232).
- **`source_url` is the target's address** (decisions 2, 4 and 5). The connector stamps every
  row of a scan with the target's address as typed: a repository's URL, an image's reference.
  There is no post-script (the Syft era's set it to the scan's name). Two targets added on the
  Streams list with one address share a `source_url`, and so one card (decision 4, a known limit).
- **Latest snapshot per source** (`useSbomData`). On open the page reads
  up to 5,000 `Repo_meta_scanned` rows newest first and keeps the first row per
  `source_url`. For each source it then reads exactly `total_packages`,
  `total_rels` and `total_vulns` rows from the other three tables, newest first,
  filtered by `source_url`. A source whose meta row says
  `total_vulns = 0`, or no `total_vulns` (`vuln_status` other than `matched`), therefore loads no vulnerabilities even if older rows exist.
  The platform stores the four tables independently, so a read just after a scan can miss rows: such a
  read is not shown and is read again (decision 6, point 6: what a whole read is and its bounds).
- **Live refresh.** The page subscribes to the four scan tables plus the
  analyser status table. Package, relationship and vulnerability updates
  are ignored mid-scan; only a `Repo_meta_scanned` or analyser status update triggers `loadAll()`,
  debounced 600 ms and at least 15 s apart. Rows are never reassembled
  from the tag stream because the stream has no row boundary. Because an app session may
  never receive the live frames, the page also polls every 10 s for the newest row of
  `Repo_meta_scanned` and of the analyser status table, and a changed one schedules the same
  reload; a changed status table also reads the `scan` rows alone at once, so "Scanning…" does not wait for
  the 15 s gap (decision 6).
- **CVE of a finding.** When a vulnerability row has no CVE, the page takes the
  first `CVE-YYYY-N` in `cve_urls`, else the `vulnerability_id` if it is a CVE.
- **Sources page and detail.** `RepoList` shows a card per source with
  package, relationship and severity counts and an exploited banner. **One empty state:** the targets are read once, in `RepoList`
  (`useScanTargets`, only when `useCanManageConnections` says yes), and handed to `ScanTargets`; with no target the list's own empty row
  (`scan-targets-empty`, with Add Repo) is the only empty state. `RepoList` adds the line
  `sources-no-scans` only when it is connected, has no scanned repository or image (`scanNames`,
  the scans that are not `sbom:`), is not filtered to Uploaded SBOMs and the targets have been
  read: "No repository or image scanned yet. Each one is scanned as it is added; its row shows the
  result." when there are targets (it asks for nothing: each added target's first scan has already
  started, rule B above; it stays after a failed first scan, T2234, words T2235), "No
  repository or image scanned yet." when there is no list (`addRepoNotice` says `roles`: the host
  says the member may not change the app's connections, so nothing is read; or `error`: the read
  failed and its error shows with Retry; treated alike on purpose, no list is shown either way). It
  has no button. The rule is `sourcesNoScansLine` in `app/lib/sbomTargets.ts`. `RepoDetail`
  has three tabs: tree (packages grouped by type, children from
  `Repo_Rel_scanned`, capped at 8,000 nodes), packages (filter box,
  manual packages — see [ManualPackage](ManualPackage.md)) and vulnerabilities
  (filters all / kev / critical / high / medium / low, and an
  Export CSV).
- **No seeded target** (decision 4, R-001). The app ships no target; the targets are the
  organisation's own (never in `datum/`, never exported), so a fresh install scans nothing until
  someone adds a repository or image. (The Syft connection held 13 seeded targets.)

## Relationships

- One Syft connection (`shru26`, XUID `t5f71355023194aeca5614261f2d7492e`) → many
  scan targets.
- One scan → one `Repo_meta_scanned` row and N rows in each of the other three
  tables, joined by `source_url`; packages ↔ relationships and vulnerabilities by
  `pkg_id`.
- A source may be assigned to a product component through `source_assignment`
  ([Product](Product.md)).

## Known gaps

- **A scan before the edge has its vulnerability database** (Syft's start-up race is gone
  with Syft, decision 2): 1.2.0 read 0 vulnerabilities until the next schedule. Since 1.2.2
  the scan's row says `vuln_status: waiting` with no `total_vulns`, the pages say "Not
  matched yet" with the reason (R-113), and the connector matches it again as soon as the
  copy arrives.
- **A private image** (decision 5): adding and scanning a public image is 
  SB11; an image with registry credentials has no Playwright case (no private registry on the QA
  stack). Platform NATS `TestNATS_StreamTargetFile` proves only that the save keeps the password a
  secret, not that the scan signs in with it.
- **The 10 s poll fallback** (*Live refresh*) has no case of its own: no checks
  that a finished scan reaches an open Sources page without live frames.
