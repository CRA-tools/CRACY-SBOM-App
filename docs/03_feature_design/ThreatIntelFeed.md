---
entity: ThreatIntelFeed
module: Enrichment
status: built
requirements: [R-103, R-104, R-105, R-106, R-107, R-108, R-109, R-114, R-115, R-116]
platform_requirements: [REQ-005 D318, REQ-002 APP-155]
sources:
  - pagesrc/repos/page.tsx
  - datum/connections.json
  - datum/tags/CRACY SBOM/feeds/CISA first.json
  - datum/tags/CRACY SBOM/feeds/ENISA KEV.json
  - datum/tags/CRACY SBOM/feeds/epss snapshot.json
  - datum/tags/CRACY SBOM/sbom/Grype database.json
depends_on: [VulnerabilityFinding]
decisions: []
updated: 2026-12-24
---

# ThreatIntelFeed

Three public threat-intelligence catalogues, each pulled daily by a REST connection
into its own Events TableSpace under `/apps/CRACY SBOM/feeds/`, and joined to the
app's findings by CVE id to say which vulnerabilities are known to be exploited
(CISA KEV, ENISA EUVD) or likely to be (EPSS).

## Fields

| Feed (UI name) | TableSpace | Connection | Endpoint | Poll |
|---|---|---|---|---|
| CISA KEV | `feeds/CISA first` | `KEV Cisa` | GET raw.githubusercontent.com `/cisagov/kev-data/develop/known_exploited_vulnerabilities.csv` | 86,400 s |
| ENISA EUVD | `feeds/ENISA KEV` | `ENISA KEV` | GET euvdservices.enisa.europa.eu `/api/kev/dump` | 86,400 s |
| EPSS | `feeds/epss snapshot` | `EPSS` | GET epss.empiricalsecurity.com `/epss_scores-current.csv.gz` | 86,400 s |

Columns (all connection tags):

- `CISA first`: `cveID`, `vendorProject`, `product`, `vulnerabilityName`,
  `dateAdded`, `dueDate`, `requiredAction`, `shortDescription`,
  `knownRansomwareCampaignUse`, `notes`, `cwes`.
- `ENISA KEV`: `cve_id`, `euvd_id`, `date_added`, `sources`, `in_cisa`, `in_enisa`.
- `epss snapshot`: `cve`, `epss` (Float64), `percentile` (Float64).

## Rules

- **Every feed replaces its table on each poll.** Each inbound script sets
  `meta["snapshot"] = True` (`datum/connections.json`). The CISA script parses
  RFC-4180 CSV itself and, when the header has no `cveID` (for example a 404),
  returns `[]` without the snapshot flag so a failed fetch does not empty the table.
  The ENISA script upper-cases `cveId`, joins `sources` with commas and derives
  `in_cisa` (`cisa_kev` in sources) and `in_enisa` (`eukev_kev`). The EPSS script
  skips `#` comment lines and casts `epss` and `percentile` to float.
- **Reference data**. The three feed
  TableSpaces carry `"reference_data": true` at the end of their `datum/tags` file. While
  the install's *Share reference data with every organisation* setting is on, the
  reference organisation alone fetches them and every other organisation's reads of them
  are answered from its rows; with the setting off each organisation fetches its own, as
  before. The feed connections ask for TLS verification (`tls_verify` true): an organisation
  that installs the app from now on gets it; one that already has the connections keeps its
  stored setting (an app update does not overwrite a connection's settings); and the
  reference organisation always verifies, whatever is stored (the platform holds it,
  D318). Sources, for attribution:
  CISA's Known Exploited Vulnerabilities catalog, ENISA's EUVD exploited-vulnerabilities
  list and FIRST's EPSS (served by Empirical Security).
  A customer organisation learns the results only (D318 (10)): the rows come without
  the time the reference organisation wrote them (`_system_ts` empty). So the Feeds page
  shows a feed's source, cadence, last update and fresh/stale only when its newest row
  carries `_system_ts`; a feed whose rows come without one shows its row count and its
  coverage, and Threat Intel's *FEEDS … updated* line leaves it out. Both pages read the
  time from `_system_ts` only, never from a feed column such as `dateAdded`. The choice is
  made from the write time: a feed with rows and no write time shows none. An empty feed
  (a count of 0 that was read; a new install before its first fetch) shows
  as before (D318 (14)); the Grype row describes the vulnerability database (R-116, "Feeds page"
  below); a count that could not be
  read is not 0, it is *unavailable* (below).
  **A feed that does not answer is unavailable, never empty** (D318 (7)). With the setting
  on, a customer's feed rows come from the reference edge; while it is stopped or
  unreachable a read is refused or times out. The page then names the feed as
  *unavailable* with the reason, in a band above every page (Dashboard, Threat Intel,
  Feeds and the rest), and on the Feeds page in the feed's last-update cell. The CVEs of a
  failed read are not marked asked, so no finding reads "not in KEV" or "no EPSS score"
  because the feed did not answer; they are asked again every minute until it answers,
  and the band goes away then. KEV's and ENISA's "checked" state stays false meanwhile,
  so the Dashboard's exploited tile does not claim 0.
  The pass over the chunks is one function for the three feeds, `runFeedPass`
 : it marks a chunk's CVEs asked only once the feed
  answered, stops at the first refused or timed-out chunk and reports the reason, and
  says whether it was interrupted. An interrupted pass (newer scan data, or a retry
  overtaken by it) runs again for the CVEs not yet asked, EPSS's as KEV's and ENISA's
  (`epssPass`, as `kev7Pass` and `enisaPass`). The rows it did get are shown at once: their
  CVEs count as asked, so no later pass would bring them (before 2026-12-24 they were kept and
  never shown, and EPSS read 0 in scope after a reload in the middle of its lookup). A finding
  that comes in with that reload finds the row by its CVE, as every view does.
  **An EPSS answer without a row is not final** (2026-12-24, REQ-002 R-106). The platform's fetch
  empties the table and fills it again in batches, daily and at each start of the edge: about
  2.5 seconds for 433,425 rows in one measured fetch. A page
  that asks in that time gets no rows, or some of them, as a good answer. EPSS scores nearly
  every published CVE, so a missing row is worth asking again (`epssNoRow`): a CVE answered without
  one is due again a minute after that answer, never sooner, whatever runs the pass (a reload
  of the findings, another feed's retry). While EPSS has given this page no row at all it is due every
  minute, however long the fill takes; after that once more, then it stays without a score (a fill
  slower than a minute can still lose a CVE until the page is opened again). EPSS is not "checked"
  until every CVE answered without a row was asked its second time, so the to-do list gives
  no all-clear on the first answer (R-108); the repeats after that leave "checked" as it is. No
  *unavailable* band shows: the feed did answer. Threat Intel's *no rows yet* follows: its newest-row
  read runs again each minute while a feed is empty, and a feed that gave a finding a row is not
  called empty. CISA KEV, ENISA and the hand-added findings' reads have no such repeat (Known gaps).
  The minute's retry timer is `feedRetry`:
  one timer at a time, cleared when the page unmounts, and none started after that, so
  a read that fails after the app closed schedules nothing.
- **Query by CVE, never bulk-fetch** (`useSbomData`, `pagesrc/repos/page.tsx:371-505`).
  Three effects, one per feed, run whenever the finding list changes. Each collects
  every CVE from the findings (`cvesOf`: every `CVE-…` in `cve_urls` plus the id
  itself if it is a CVE), skips CVEs already queried, and queries the feed with an
  `in` filter in chunks of 200:
  - EPSS: field `cve` (`:394-398`);
  - CISA: field `KEV7_CVE_TAG`, the XUID of `cveID` (`:441`);
  - ENISA: field `cve_id` (`:480`).
  The filter must put the list under `value` (singular); a `values` key is silently
  dropped and turns the query into `IS NULL` (comment at `:385-393`).
- **Alias indexing.** Each hit is stored under the CVE **and** under every GHSA id
  that produced it (`:415`, `:457`, `:496`), so views that look findings up by
  `vulnerability_id` resolve without further work.
- **The same join for manual packages.** `RepoDetail.enrichCves` (`:1034`) queries the
  three tables the same way for its own findings.
- **Exploited** = present in CISA KEV **or** ENISA (`scopeMetrics`, `:192`).
  **High EPSS** = EPSS score ≥ 0.5 (`:173`, `:192`). **Likely to be exploited**
  (`likelyExploitedCount`, `:170-178`) = EPSS ≥ 0.5 and not already in KEV/ENISA.
- **Threat Intel page** (`ThreatIntelPage`). Aggregates findings by
  CVE with max CVSS, EPSS, KEV flag, CISA due date and vendor (its `aggs`) and
  splits them into three tiers: exploited (KEV, soonest CISA due date first), likely
  (not KEV, EPSS ≥ 0.5, highest EPSS first) and defer (the rest, highest CVSS first)
  (`kev`, `high`, `defer`). A scatter plot places each CVE by CVSS (x) and EPSS (y). Each feed's
  freshness comes from its newest `_system_ts`. The newest-row read
  runs when the page opens, again whenever the set of unavailable feeds changes (a feed
  that went down or came back, D318 (7)), and again a minute after any of its own reads
  was refused (`ThreatIntelPage`'s own `feedRetry` timer, made when the page mounts and
  cleared when it unmounts; the hook's timer and its CVE passes are not touched, the page
  receives only `feedDown`, `kev7Checked`, `epssChecked` and `enisaChecked`); it has four outcomes
 : a write time (the *FEEDS* line
  shows "updated …"); rows without one (read through the reference organisation: left
  out); no rows (a plain "<feed> no rows yet", in the line's muted colour, no error);
  refused or timed out ("<feed> unavailable" on the FEEDS line, in the same muted colour,
  `data-testid="feed-read-unavailable-<key>"`, since the band above the page shows only the
  CVE passes' failures; the feed counts as unavailable for the to-do list below).
  **No all-clear while any of the three feeds is unavailable, unchecked or empty** (`allClearHold`,
  `app/lib/feedStatus.ts`, T2124, T2161, T2189). The to-do list's "Nothing exploited or
  high-probability right now" line shows only when CISA KEV, EPSS and ENISA EUVD have each
  answered for every finding's CVE and hold rows. Otherwise it is
  replaced by one muted line (`data-testid="feeds-unranked"`) naming each such feed once,
  under the first reason that applies, one sentence per reason, in this order, joined by
  a space (CISA KEV unavailable and EPSS empty: "CISA KEV is unavailable, so nothing is
  ranked by it until it answers. EPSS has no rows yet, so nothing is ranked by it."): unavailable (the hook's `feedDown`, or its newest-row read
  refused) — "<feeds> is/are unavailable, so nothing is ranked by it/them until it/they
  answer(s)"; not yet asked about every CVE (`epssChecked`, `kev7Checked`, `enisaChecked`,
  each false while its pass runs, is interrupted or failed) —
  "<feeds> is/are still being checked, so nothing is ranked by it/them yet"; no rows —
  "<feed> has / <feeds> have no rows yet, so nothing is ranked by it/them". Feeds are named
  in the order EPSS, CISA KEV, ENISA EUVD. ENISA EUVD counts as the other two, since a CVE can
  be on ENISA's list alone (R-107): the product owner's answer A, 2026-12-19, which replaced
  the maintainers's answer B (ENISA only while unavailable; REQ-002 R-108).
  The Dashboard shows no exploited count or all-clear while CISA KEV or ENISA EUVD is
  unavailable or not yet checked: its CISA KEV and
  ENISA (header tiles and loading marks) show "…" until checked or some of its rows arrived. Its *Exploited (KEV)* tile
  is loading until both CISA KEV and ENISA EUVD are
  checked (was: until either), also while either is unavailable or its rows partly arrived, so it never shows a CISA-only
  "0".
  Answer A covers the whole Dashboard, so the Threat Intelligence Coverage header's "{n}
  actively exploited" reads "… actively exploited", and `ThreatIntelPanel`'s exploited box
  shows "loading…" instead of "✓ none known-exploited" (its `exploitedLoading` prop), on the
  same condition: no CISA-only count or all-clear anywhere on the Dashboard (answer A's reach,
  maintainers 2026-12-19; no new decision).
  `dashboardFeedLoading` (`app/lib/feedStatus.ts`) decides them: a feed is loading while
  it is unchecked and none of its rows arrived, `exploited` (the tile, the header count and the
  box) while either feed is unchecked or empty, whatever rows arrived.
  **Outside the Dashboard**: the top bar's "{n} exploited
  across all sources" badge, each Sources page card (`RepoList`) and a source's own page
  (`RepoDetail`) wait the same way. `exploitedWait` (`app/lib/feedStatus.ts`) gives "" once
  CISA KEV and ENISA EUVD are both checked and neither is in `feedDown`; else the feeds it
  waits for, unavailable first, one clause per reason joined by "; " ("CISA KEV is
  unavailable; ENISA EUVD is still being checked"). While it is not "": the badge shows
  "… exploited · <words>" (`data-testid="exploited-wait"`), whatever the count — the reason
  is said there once, beside the band above the page; a card whose count or "none
  known-exploited" would show today (scanned, and matched or with an exploited CVE) and whose
  source has a CVE shows "… actively exploited" (`data-testid="card-exploited-wait"`, the
  words as its tooltip) in place of both; a source's page shows "… actively exploited" in
  place of its "{n} actively exploited" line (same rule) and "…" as its *KEV/ENISA* figure. A
  source with no CVE keeps "none known-exploited". Once the wait ends, everything reads as
  before: the badge only when the count is above 0.
  **An empty feed**: CISA KEV or ENISA EUVD
  read with no rows (a new install before its first fetch) holds all of the above too. The
  app component reads each feed's newest row (`newestRowState`, as Threat Intel's FEEDS line)
  into `feedRows` ("pending", "rows" or "empty"): a feed is read while it is not "rows" and not
  in `feedDown` — when the app opens, when it comes back after it was unavailable (going down
  makes it "pending" again; its CVE passes ask again then too), and, while it is "pending"
  after a refused read or "empty", every minute (its own `makeFeedRetry` timer). A feed that
  turns from "empty" to "rows" (its first fetch landed) has its CVEs asked again: the scan
  side's pass (`reask`, which forgets the CVEs it asked and runs the pass again, so the feed is
  unchecked until it ends) and the hand-added findings' read (`_manualRefresh`). It holds only
  where a finding has a CVE to check (the rule the cards and the other counts follow): with no
  CVE in scope nothing waits on a read, so a new install with nothing scanned shows no badge.
  A feed that never fills (its connection switched off, or an install that never fetches) holds
  them for as long as it stays empty, and its minute re-read goes on meanwhile: answer A, not a fault.
  A "pending" feed counts as
  not yet checked, an "empty" one passes `kevEmpty`/`enisaEmpty` to `exploitedWait`, which adds
  a third clause after the other two, the to-do list's words ("CISA KEV has no rows yet",
  "CISA KEV and ENISA EUVD have no rows yet"; a feed is named once, under its first reason), and
  to `dashboardFeedLoading`, whose `exploited` then holds the *Exploited (KEV)* tile, the
  Coverage header and the exploited box. Every count that reads `exWait` waits with
  them (REQ-002 R-108 names them).
  **The other exploited counts** (T2214, with T2215 folded in; answer A's reach, no new
  decision) take the same `exploitedWait` words from the app component (`exWait`, the one
  wait every page reads), and each waits only where a scanned or hand-added finding has a CVE
  to check, as a card does (an AI model or Ansible finding is never on either list, so it alone
  never makes a count wait; built 2026-12-19, recorded run tvz87n): the Vulnerabilities page's *Exploited*
  tile shows "…" (its tooltip the words) in place of its count, 0 included
  (`data-testid="vulns-exploited-wait"`); the Remediation page's *KEV-exploited* tile, which
  counts the worklist's findings (a CVE in three sources is three), not distinct CVEs, shows
  "…" the same way for the source picked (`data-testid="remediation-exploited-wait"`); the
  Dashboard's "N exploited" badge on *Top 5 Vulnerable Sources* is hidden while the Dashboard
  waits (its Coverage header already reads "… actively exploited"); the side panel's LIVE STATS *Exploited* row shows "…" the same way; Threat Intel's "actively
  exploited (KEV)" figure shows "…" while CVEs are in scope (`data-testid="ti-exploited-wait"`),
  and its "fix these first" banner, which lists the CVEs already known exploited, says "…
  actively exploited CVEs are in your repos — fix these first" without a number; the Products
  page's exploited count beside a product, a component or a source (`ExpBadge`) shows "…" in
  place of its number, or of nothing for 0, where that rollup holds a CVE
  (`data-testid="products-exploited-wait"`). The Products count now reads CISA KEV or ENISA
  EUVD per distinct CVE, as every other page does (R-107; it read CISA KEV only), so the
  `ProductsPage` takes `enisaLookup`. A count with no CVE behind it keeps "—" or nothing, there
  being nothing to check. The "on a CISA deadline" figure is CISA KEV's alone and does not wait
  for ENISA EUVD.
  **The Remediation worklist** (T2224; REQ-002 R-108: the maintainers's request, 2026-12-19,
  asked the builder to decide; the product owner answered **B**, 2026-12-19 07:35, on where a
  listed row sits: KEV and P1, in its severity group ordered by EPSS, re-ranked once when both
  feeds have answered, and left in that order where ENISA EUVD never fills; REQ-002 Open
  questions, closed). The worklist ranked by `kevOf` (CISA KEV or
  ENISA EUVD) from the moment CISA KEV answered, so when ENISA EUVD answered later rows changed
  priority and moved under the reader, and a row's KEV column read "—" before ENISA had been
  asked. Each row now goes through `worklistRow` (`app/lib/feedStatus.ts`), given whether it is an
  analyser finding, its severity, whether its CVE is on either list and whether `exWait` is set:
  while it is, a row whose CVE either feed already lists reads KEV and P1 as before (a
  known-exploited CVE is a fact, not a CISA-only count: the Threat Intel banner lists them during
  the same wait, and the Vulnerabilities page keeps its CISA/ENISA badges); a row with a CVE that
  neither lists yet reads "…" in its *KEV* column (`data-testid="remediation-row-kev-wait"`, its
  tooltip the `exWait` words) in place of "—", and "…" for its priority
  (`data-testid="remediation-row-prio-wait"`) in place of P2 or P3, a critical row staying P1.
  The order is `worklistOrder`: while waiting it has no exploited term (severity, then EPSS), so a
  listed row sits in its severity band and nothing moves as one exploited feed answers and then
  the other; once `exWait` is empty the list is ranked once more, exploited first, and the rows read
  KEV, —, P1, P2 or P3 as before. The ranking memo now follows the lookups and `exWait` (it
  followed only the findings, so a feed answering changed the marks and not the order until the
  findings next changed); so EPSS scores, which arrive in batches and are not part of the wait,
  order rows within a severity band as they arrive. While some row in the source picked
  has a CVE, the subtitle reads "Ranked by severity then EPSS until the exploited check ends; AI
  model and Ansible findings by severity." and a line above the list (`data-testid="remediation-rank-wait"`) reads "… exploited ranking
  waits · " and the `exWait` words; else both read as before. AI
  model and Ansible findings are on neither list and keep their severity priority and "—"
  throughout. Alternatives weighed: hiding a listed row's KEV/P1 too (answer A forbids a
  CISA-only count or all-clear, not a known fact, and it would keep a known-exploited CVE off P1
  wherever ENISA EUVD never fills); holding the whole list until the wait ends (hides open work);
  moving a listed row to the top as each feed confirms it (rows move twice). Proof: unit
  `worklistRow` and `worklistOrder` reads the worklist in SB21's world
  (sharing on, the app not enabled for the reference organisation: CISA KEV and ENISA EUVD
  unavailable, and once the app is enabled there, empty, which still waits, T2223), so the re-rank
  once the wait ends, and a listed row during the wait, are the unit test's.
  **A worklist row through the CVEs behind it** (T2301, built 2026-12-19, sbom merge ccae478; REQ-002 R-108, R-103: two
  OUTSIDE findings of T2224's code review, folded by the maintainers, 2026-12-19). `kevOf` and
  `epssOf` looked a row up by its id as given (`v.cve`, else `vulnerability_id`). A scanned row's
  `cve` is the first CVE in its `cve_urls`, but a hand-added finding's is its stored id, so a
  hand-added GHSA finding, and any CVE past the first, never read KEV, P1 or EPSS, and the row
  ranked below where it should. Each finding now keeps `cves`, `cvesFrom(v)` (its own id when that
  is a CVE, and every CVE in `cve_urls`), and is read through `worklistLookup(cves, kev, enisa,
  epss)` (`app/lib/feedStatus.ts`): `listed` when CISA KEV or ENISA EUVD lists any of them, and
  `epss` the highest of their scores, or none; the ranking, the row's *KEV* column and priority,
  and its *EPSS* column all read that, as `likelyExploitedCount` and the feeds' reads already read a
  row through `cvesFrom`; the other pages read it so since T2302 (below). The row
  still shows and is keyed by its id as given (the status key is unchanged, so no stored status
  is lost). The feeds must have been asked about those CVEs: the hand-added findings' read (the
  app component, T2178) asked CISA KEV, ENISA EUVD and EPSS about each finding's stored id, a GHSA
  id for a hand-added GHSA finding, which matches nothing, and then counted the feed as checked
  for it. It now asks about `manualCves(rows)` (`app/lib/feedStatus.ts`): the distinct
  `cvesFrom` of every hand-added finding, so `feedChecked` holds only once the CVEs behind a GHSA
  id were asked; a hand-added finding with no CVE behind it asks nothing, as one with no id did.
  `cvesFrom` moves from the page to `app/lib/feedStatus.ts`, unchanged, so the unit test
  reads the GHSA row as the page does; the page imports it. The *KEV-exploited* tile
  counted every non-analyser row as having a CVE, so a source whose rows are all GHSA ids with no
  CVE behind them read "…" while the line above the list said nothing waited.
  The tiles are now `remediationCounts(rows, wait)` (`app/lib/feedStatus.ts`), given each row's
  status, whether it is an analyser finding, has a CVE (`hasCve`, the same test), is listed and has
  a fixed version: Open, *KEV-exploited* (null, so "…", while `wait` is set and a row with a CVE is
  in scope), Fix available and Accepted risk, counted as before. Alternatives weighed: the first
  CVE alone, as a scanned row's `cve` (misses a listed CVE past the first); EPSS as the first
  CVE's score (an order that depends on the order of the links). Proof: unit `cvesFrom`,
  `manualCves`, `worklistLookup` and `remediationCounts` adds an SBOM whose one
  package Grype matches to a GHSA id with no CVE (`event-stream` 3.3.6, GHSA-mh6f-8j2x-4483) and
  reads its tile 0 on Remediation in the QA world, where CISA KEV and ENISA EUVD have no rows.
  Whether Grype finds a CVE behind that GHSA id is the QA world's database's, so the case reads
  it from the rows themselves: it is Blocked unless the source has rows, each a GHSA id whose
  *KEV* column reads "—" (`hasCve` false; a row with a CVE reads "…" during that wait). The tile
  then must read 0, never "…". A listed or scored GHSA row needs feed rows no QA world holds;
  it is the unit test's.
  **Every other count through the CVEs behind a finding** (T2302, built 2026-12-19; REQ-002 R-107, R-108:
  an OUTSIDE finding of T2301's design review 1). The Products page's `exploitedBySrc`, a Sources
  card's `kevCount2` and `cardWait`, a source's page's `kevVulns` (its "{n} actively exploited"
  line, *KEV/ENISA* figure and KEV filter) and its table, `scopeMetrics` (the Dashboard,
  its `ThreatIntelPanel`, the Vulnerabilities page's tiles and the side panel's LIVE STATS), the
  Vulnerabilities page's entries, the Feeds page's `cids` and the Threat
  Intel aggregation read a row by `v.cve` or `vulnerability_id`: a scanned row's first CVE in
  `cve_urls`, a hand-added finding's stored id. A scanned row whose listed CVE is not the first,
  or a hand-added GHSA finding, counted on Remediation and not there, and a source of GHSA rows
  with no CVE behind them read "…" on Products while Remediation read 0. Each now reads
  `cvesFrom(v)`, through helpers in `app/lib/feedStatus.ts`: `exploitedCves(rows, kev, enisa)`
  gives the distinct CVEs behind the rows and those CISA KEV or ENISA EUVD lists; `listedRow(cves,
  lookup)` the first of a row's CVEs a feed lists, or none (a row's KEV and ENISA marks and the KEV
  filters); `topEpssRow(cves, epss)`
  the EPSS row of its highest-scored CVE (as `worklistLookup`, T2301; the row's EPSS and
  percentile); and `rowsByCve(rows)` the rows under each CVE behind them, a row under two CVEs in
  both and one with none in neither (the Threat Intel aggregation, one entry per CVE as before).
  The Products page's `rollup` takes `exploitedCves` of all its sources' rows at once, so a CVE in
  two of a product's sources counts once, as R-107's "per distinct CVE" says (it added each
  source's count; T2302 design review 1), and it waits where that set of CVEs is not empty.
  `scopeMetrics` keeps `ids` (the distinct ids as given, for the *Vulnerabilities*, *Distinct
  vulns* and *Vulns* counts) and adds `cves`, the distinct CVEs behind the rows, over which it
  counts exploited, CISA KEV, ENISA, EPSS-scored and EPSS ≥ 50%; the Dashboard gives `cves` to
  `ThreatIntelPanel` and to its "{n} unique CVEs in your scans", whose top exploited list walks the
  same CVEs, and the Vulnerabilities page's *Exploited* tile and LIVE STATS' *Exploited* wait on
  `cves.size > 0`, the same test as `hasCve`. The Dashboard's waits stay on the feeds alone
 : an org whose findings are all GHSA ids with no CVE is no QA
  world, and the Dashboard shows no per-source count. A Sources card waits where a row in it has a
  CVE behind it (`cvesFrom`; for a scanned row as before, since `v.cve` is set from `cve_urls`; a
  hand-added GHSA finding's stored id made it wait with nothing to check). The Feeds page's
  `cids`, its *In scope* and coverage, become the distinct CVEs behind the findings, so its CISA
  KEV, ENISA and EPSS match counts are the Dashboard's. The Vulnerabilities page and a source's
  page still group and show each finding by its id as given (a scanned GHSA row under its first
  CVE, a hand-added one under its GHSA id, as today); a Vulnerabilities entry reads its marks through
  the CVEs behind all of its rows (their union, gathered as the rows are grouped, so the order of the
  rows changes nothing), a source page's row through its own. The two CSV downloads (the
  Vulnerabilities page's `exportCsv`, a source page's) write what the screen shows, read through the
  CVEs, and add a `cves` column, the CVEs behind the finding joined by spaces, so a file names the
  CVEs its feed columns came from and agrees with the screen and its KEV filter (T2302 design
  reviews 2 and 3: a `cve` column `CVE-1` beside CVE-2's KEV mark would state, machine-read and
  handed on, that CVE-1 is on CISA KEV). The CycloneDX export keeps each entry's feed properties
  on the id the entry names (`buildCycloneDX` unchanged): its entry is that one vulnerability, and
  a property has no field to name another CVE. Alternatives weighed: the first CVE alone, as
  `v.cve` (misses a listed CVE past the first, the defect); counting findings rather than CVEs
  (R-107 counts distinct CVEs); a CVE test in `dashboardFeedLoading` (no world reaches it, and the
  Dashboard's figures are org-wide). Proof: unit `exploitedCves`, `listedRow`, `topEpssRow` and
  `rowsByCve` assigns its GHSA-only SBOM to a product's
  component and reads no "…" beside the component or the source while CISA KEV and ENISA EUVD have
  no rows (it read "…" before). A listed CVE past the first in `cve_urls` needs KEV rows no QA
  world holds; it is the unit test's.
  **No CVE behind any finding, the test ids SB25 reads, the Vulnerabilities CSV line** (T2311,
  built 2026-12-19; REQ-002 R-108, R-107: T2301's and T2302's review follow-ups). Threat Intel
  lists one entry per CVE behind the findings (`rowsByCve`), so an org whose findings are all GHSA
  ids with no CVE behind them has findings and no entry; its empty state read "No CVEs in scope
  yet. Add a repository from Add Repo, then Run Scan on Sources.", which tells a person with
  findings to add a repository. Which words show is `threatIntelEmpty({findings, notMatched})`
  in `app/lib/feedStatus.ts`: the not-matched words (`vulnCoverage`, as before) when the scanner
  could not match a source's packages; else, with findings in scope, "No CVEs behind the findings
  in scope: each is an advisory id (GHSA or other) that names no CVE, so no feed can match it.
  They are listed on Vulnerabilities and Remediation." (`data-testid="ti-no-cves"`); else the old
  words. It shows only where the page shows that box today (`connected` and no entry). Its
  findings are Threat Intel's `vulns`, the scanned and hand-added package findings; AI model and
  Ansible findings are not among them, so R-111 (planned), which would add them, must revisit
  these words. No QA world
  reaches it (organisation A's scanned repository has CVEs, and SB25's GHSA-only SBOM sits beside
  it): it is the unit test's. No world is made for it: one would need an organisation
  whose only source is a GHSA-only SBOM, a second org setup or the scanned repository's removal
  for one line of words the unit test pins exactly; otdots-qa's 005-org-apps plan says so in SB25's
  text. The Remediation page's source list gets `aria-label="Source"` and
  `data-testid="remediation-source"`, and the *KEV-exploited* tile's value
  `data-testid="remediation-kev-exploited"` whatever it reads (a number, "…" or "Not matched"); its
  "…" while the exploited check waits is a span inside it that keeps `remediation-exploited-wait`
  and its tooltip, so SB23 reads it as before. A Products component's name gets
  `data-testid="product-component-name"`. SB25 steps 2 and 3 find the list and the tile by them
  (they read the list by its "All sources (n)" option and the tile by its label and an xpath), and
  SB25 and SB23 pick component `c` by its name's test id (a one-letter text match anywhere on the
  page). Assigning a source closes the picker on success (`assignSource` clears `assignFor`), so
  the cases no longer click *Done* with a swallowed failure: they assert the picker's *Done* shows
  while it is open, then that the picker is gone (*Done* counts 0, T2318: a missing *Done* fails
  the first check, not passes the second), which a refused assignment (the picker stays, with its
  message) fails.
  The Vulnerabilities page's `exportCsv` builds each line with `vulnsCsvLine(entry, occurrence,
  ci)` and `VULNS_CSV_HEADER` (`app/lib/feedStatus.ts`), as a source page's does with
  `sourceCsvLine`: the same columns and cells as before, byte for byte, `cves` last; the
  page keeps the filter, the CI words and the download. Nothing else changes: no count, wait or
  word on any other page. Proof: unit `threatIntelEmpty` and `vulnsCsvLine`
  005-org-apps SB25 (covers platform REQ-005 D318, R-107, R-108; SB25 passed in the
  filmed run uq9646, the trailer on sbom 0302f00, as the qa spec and plan cite it) and SB23,
  in the worker's filmed run. The status
  words ("built") are written with this design, before the code on the same task branch, so the
  design is not changed once reviewed; the code review checks that every name they cite exists,
  and the sbom merge carries the design and the code together.
  **Every finding's CVE, the hand-added ones too**. The hook's checked flags cover the
  scanned findings only, and with none they stay false, so the page decides with `feedChecked`
  (`app/lib/feedStatus.ts`): a feed is checked once the scan pass asked about every scanned CVE
  (or the hook's seed finished with no scanned finding: `seeded`, set only where the seed ends,
  never by the subscription; a failed seed leaves it false) and the hand-added findings' read
  answered for their CVEs (or that read found none); their CVEs are `manualCves`, the CVEs behind each id. Until the hand-added findings themselves
  are read, and while that read is refused, the feeds stay unchecked (never "none"). The app
  component, which runs that read, keeps each feed's answer through `manualFeedState` (asked,
  or pending with the reason it is unavailable) and computes the flags: Threat Intel gets all
  three (answer A), the Dashboard and its header tile CISA KEV's and ENISA's, for their "…". The feed reads go through `manualFeedRead`: a refused or timed-out read is
  the feed *unavailable* with its reason, never an empty answer. The app component merges
  that reason into the `feedDown` it gives the band above every page and Threat Intel, and
  reads again a minute later on its own `feedRetry` (cleared when the app closes), as it does
  after a refused read of the hand-added findings. An empty, unavailable or unchecked feed is not a reason to call a
  CVE safe.
- **Nothing to score is ready, not loading** (Dashboard; R-115, 2026-12-24). The EPSS badge and the
  *EPSS ≥ 50%* tile asked only whether an EPSS row had arrived, which with no finding never
  happens; CISA KEV's and ENISA's ask whether the check is done. `dashboardFeedLoading`
  (`app/lib/feedStatus.ts`) now also takes `epssChecked`, `epssRows` and `epssWait`, and answers
  `epss` = no row, and (not checked or `epssWait`). `epssChecked` is `feedChecked`'s, as for the
  other two: true with no scanned and no hand-added finding once the stored findings were read.
  `epssWait` = a finding has a CVE to check (`hasCve`) and EPSS is in `feedDown` or its table is not
  known to hold rows. That comes from `feedRows`, which now reads EPSS's newest row as it reads
  CISA KEV's and ENISA's; a table that turns from empty to filled is asked again
  as those two are, before "rows" lands: `reask("epss")` marks EPSS unchecked and forgets the CVEs it
  asked and their no-row counts (`epssQueried`, `epssNoRow`), so R-106's two asks run against the
  filled table, and the hand-added findings are read again. So "asked twice, table
  empty", "asked twice, then refused" and "table filled since, not asked since" wait, and "asked twice, table filled, no score" reads 0.
  The second ask itself (`firstRepeatDone`) is unchanged. LIVE STATS' *EPSS ≥50%*, in the side
  panel that is not shown today, takes the same mark.
- **The Grype row of the Feeds page** (R-116, 2026-12-24). The page cannot see the database: it is a
  file on the edge (one read-only copy per edge, `shared_data` of `otdots.sbom`). So the
  connector reports it, through the platform's normal path for a value:
  - `otdots.sbom` 1.2.14 offers one `value` address, `{"name":"vulnerability-database"}`; its
    value is one JSON text, `{"built":"<RFC 3339>","rows":<n>,"reason":"<words>"}`
    (connector `docs/DEVELOPING.md`, "The vulnerability database"). One text, so a date, its count and a
    reason always belong together.
  - The connector pushes it (`subscribe`) at each start and at each change. The edge also polls every
    bound value address, and reads it at once when the tag is bound; the connector answers that `read`
    (capability `poll`) with the value it last told, so a tag bound after the push has it too
    (before the first value it answers an empty list, which stores nothing; the push follows). Before the edge's first
    copy the value is `{"built":"","rows":null,"reason":"the edge is still waiting for its first copy of the
    vulnerability database"}` (one line; no line break in the words). The
    tag's interval is a day (`poll_interval_ms` 86400000) and the connector allows no shorter one than
    an hour, so the table gains one row a day beside those of a start or a change. It is reported with *Match vulnerabilities* off too: the
    copy belongs to the edge, not to a scan.
  - The TableSpace `sbom/Grype database` (events, one String column `status`) is bound to that
    address on `SBOM scans`. It is the organisation's own table, not `reference_data`,
    so it is not in the folder `feeds`: one unmarked table there would show that folder again in every customer's
    Data Model while reference data is shared (platform REQ-005 D318 (6)).
  - `FeedsPage` reads its newest row (`ast_rows`, newest `_system_ts` first, limit 1) as the
    signed-in person, like every other feed, and `grypeDbStatus` (`app/lib/feedStatus.ts`)
    turns it into the cells: age = now − `built`; at most 120 h is fresh; no row is "not
    reported: the SBOM scans connection reports it, and it has not in this organisation"; a
    text that is not the JSON above is "not readable"; a refused read is "unavailable: <reason>"
    as for the other feeds. `rows` is shown only when reported, never a stand-in.
  - The age is measured from when the database was built, not from the report: a connection that
    stopped, or an edge that no longer updates, turns amber by itself.
  - Not an action (it would need the right to start the connection), and not columns on
    `Repo_meta_scanned` (they would come only with a scan; a new install has none).
  - **An installed app that is updated**: an Apply that moves the connection to 1.2.14 leaves it
    stopped (platform, custom-connectors.md "The Apply's carry-over"), as every connector
    version does. Until someone starts SBOM scans the row reads "not reported".
- **Feeds page** (`FeedsPage`, `:1537-1619`). One row per feed: last update (newest
  `_system_ts`), row count (`ast_count`), how many of the app's CVEs it covers, and
  a fresh/stale state against a per-feed threshold (EPSS 36 h, CISA 720 h, ENISA
  192 h; the Grype database 120 h from its build, above) (`:1538-1569`). A "planned" list names OSV.dev, NVD, GHSA and VulnCheck KEV;
  none of these is connected.

## Relationships

- Feed row → finding by CVE (many findings can share one CVE).
- The three feeds are independent; a CVE can appear in any combination.

## Known gaps

- **A feed read while it is being filled** (2026-12-24). A scanned CVE's EPSS read is asked again
  (above); two others are not. CISA KEV and ENISA EUVD: most CVEs are rightly not on them, so a missing
  row says nothing; an empty table is noticed only when the newest-row read falls in the
  same gap, otherwise a CVE reads as not listed until the app is opened again. A
  hand-added finding's EPSS score stays missing until its findings reload. The cure for all of them is
  the platform's: fill a new table and swap it in, so no reader sees the gap.
- **ENISA column drift** (plan doc, Open 2). The page's `ENISA_*_TAG` constants
  (`:43-55`) name XUIDs that are not columns of `ENISA KEV`, and the ENISA query
  reads `base_score`, `epss`, `exploited_since` and `date_updated` (`:494`), which
  the table does not have. Rows still match because `cve_id` and `euvd_id` are read
  by name, so the ENISA "Yes" flag works; the ENISA score, ENISA EPSS fallback and
  "exploited since" are always empty.
- **Feeds page labels disagree with the connections.** EPSS is labelled
  "FIRST.org · epss.cyentia.com" while the connection calls
  epss.empiricalsecurity.com, and ENISA's cadence says "weekly" while it polls daily
  (`:1539-1541`).
- **Pages still on a row's first CVE**:
  built in T2302 (above, "Every other count through the CVEs behind a finding").
