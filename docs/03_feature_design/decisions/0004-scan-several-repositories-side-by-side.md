---
id: 4
title: Scan several repositories side by side, added from Add Repo
status: accepted (Add Repo's image choice, its duplicate rule and Sources' heading amended by decision 5)
date: 2026-12-16
---

## Context
Owning requirement: the platform's REQ-004 CUSTOM-13 (amended by the product owner on
2026-12-16, T1860), designed in its CC-108 and CC-126
.

Decision 2 left the app scanning one repository at a time: a TableSpace column was bound
to one target of the SBOM scans connection, so a second target scanned but reached none of
the app's tables, and Add Repo was taken out of the menu. The platform's CC-126 now lets a
column bind an output of every target of its connection (`"target":"*"`). The product owner
asked on 2026-12-16 for Add Repo back and several repositories scanned side by side.

Considered: keep adding and scanning targets only on the Connections page (Streams list) —
rejected by the product owner's request; an app-side list of repositories of its own —
rejected: the connection's targets already are that list, and a second copy would drift.

## Decision
- Every column of the four `sbom/Repo_*_scanned` TableSpaces and the six `analysers`
  TableSpaces is bound to its output of **every** target of SBOM scans
  (`{"output":X,"target":"*"}`); each row names its repository by `source_url`.
- **Add Repo** is back in the Inventory group, right after Sources, as the old app had it
  (product owner, 2026-12-16: "between Sources and Add SBOM"; Add SBOM is a button on
  Sources, not a menu item, T1871; superseded in part by T2020, 2026-12-17: Add SBOM is also an
  Inventory menu page, right after Add Repo, R-009, and the button on Sources stays; T1902 moved it from after AI Models): repository URL, optional access token, schedule (Run
  Scan only, daily, weekly) and the three analyser boxes, AIBoMGen, SBOM-Augmentor and
  InfraMapper (the target's `ai_models`, `python_usage`, `ansible`; off by default; R-012). It sends the request the
  connection's Streams list sends (`custom_save_stream`), with `own:true` (the platform's
  stream-target `own`, built in otdots-ent by the same task, T1860, platform CC-108), through the app
  (`app_connection_forward`), as the signed-in member. Every request to the connection goes
  through the app's one client of it, `app/lib/sbomTargets.ts`: Add Repo's save is its
  `saveTarget` (with `own` and the token as `secrets`), Sources' target list its `listTargets`
  (which also reads an address sent as a JSON string) and Run Scan its `runScan`. An address that is already a target is
  refused on the page ("That repository is already added").
- **Sources** lists every repository and image target of SBOM scans with its schedule, its
  last scan and a **Run Scan** of its own (`custom_action` `run_scan` with the target's id),
  above the cards of the repositories scanned so far. The target list is read with
  `custom_view_node_info` through the app, page by page (100 a page) up to the reply's
  `streams_total`, leaving out Kind `sbom` (`address.url_type` `sbom`, Add SBOM's).
- **One rule for what the pages offer**: the host's answer whether the member may change
  the app's connections (`useCanManageConnections`, which Uploaded SBOMs already asks) decides
  whether Sources shows the target list and Run Scan and whether Add Repo shows its form; the
  edge's gate decides every request either way, and its words are shown as
  they come. Anyone the host says no to sees the scanned cards alone, and Add Repo, still in the
  menu, says in plain words which roles may add a repository or image. Until the host answers,
  neither page offers or refuses: Add Repo says it is checking, Sources shows the cards alone.
  Once the host has said yes, Add Repo shows the roles sentence also when its target read is
  refused with exactly the edge's change refusal ("forbidden: changing this organisation's
  connections and values needs …", `appaccess.OrgDataChangeRefusal`); any other read error is
  shown above the form with a **Retry**, and Sources shows it in place of the list with a Retry
  too. The form stays visible but Add is refused until a Retry reads the list: **Add
  Repository** is disabled while the error shows, and Add reads the targets again before it
  saves; when that read fails it saves nothing and says the list could not be read, to press
  Retry first (an address already added is refused, and the edge does not check).
- **A scan with no result** (amended by decision 6: a running scan is known to every page, and a cancelled scan writes a `cancelled` row): connector 1.2.1 reports a failed scan as a `scan` row and
  Sources shows "Scan failed: <reason>"; a scan that writes no row at
  all (a cancelled one, or a connection still on 1.2.0, where the connector only logs "scan of
  <url> failed" in the connection's log) would leave the row waiting, so after Run Scan a row
  reads *Scanning…* only for
  the connection's scan time limit plus a minute, then "No result within the scan time limit
  (<n> min): the scan failed or is still waiting; the connection's log says why (Connections →
  SBOM scans)" (the limit in seconds when under a minute) and offers Run Scan again. The limit is
  the connection's `timeout_sec`, "Scan time limit (seconds)", default 600 in
  `otdots/sbom-connector`'s `connector.json` (eb459c8), read from the `settings` of the same
  `custom_view_node_info` reply as the targets. A result that comes later still shows as the
  last scan. When the wait ends the row shows only those words, not an earlier scan's failure.
  Known limits, for scans that write no row only: the wait follows only a Run Scan pressed on
  that page (a cancelled daily or weekly scan, or a reload, still shows the last scan), and a
  scan still queued behind other targets can outlast it, so Run Scan offered again may queue it
  once more.
- **No seeded target** (product owner, 2026-12-16): `datum/connections.json` gives SBOM scans no
  stream target (the SMTP example is removed); a fresh install's Sources says to add a repository
  from Add Repo.
- Editing a target stays on the Connections page (SBOM scans → Streams). Remove on a
  repository row of Sources removes the
  target and its scanned rows through the platform's address form of `rows_of` (:
  `{id, rows_of:{key:"source_url", field:"url", value:<url>}}`, refused when another target holds
  the same url or one beneath it), then, only after it succeeded, the packages added to it by hand
  (answer A, product owner's standing instruction, recommended, 2026-12-17: the hand-added packages go with their source, as an uploaded SBOM's do; R-017). Only that scope is shared with decision 2's SBOM Remove, not the order: an uploaded SBOM deletes its hand-added packages first, so a refused remove has already deleted them, while a repository deletes them only after the platform accepted the remove, so a refusal deletes nothing typed (aligning the SBOM's order is decision 2's, outside this change). A repository whose
  rows outlive its target (an address with rows and no target of exactly that address, as the edge compares; one beneath a live target is listed too, and that target's Remove names it, since it takes those rows) (removed on the Streams list, or a failed delete) is listed under Added
  repositories and images as "no longer scanned — its rows remain", with a Remove that sends the
  form without an id (its rows alone, and so those of any such entry beneath its address, which its
  question names; both questions take that list from `beneath` and word it through `alsoGoes`,
  in `sbomTargets.ts`, T1966). Both Removes go through `removeRepoRow` and answer as an uploaded SBOM's does
 : `rows_pending` says "<address> removed; its findings are still being
  removed", keeps the address, trimmed as `goneSources` lists it, in the tab's `sessionStorage` (`REMOVING_KEY`, ten minutes, where its
  entry reads "still being removed") and reloads after `REMOVE_RELOAD_MS`; no answer says to reload
  and Remove again, its hand-added packages left for that second Remove. A hand-added delete (or a
  rows-only remove of another stored form) refused after a `rows_pending` answer says the rows are
  still being removed and keeps the address the same way.
- Both Removes are offered only to someone who may change the SBOM scans connection and whose app
  grants read and delete `manual packages` and its graph nodes (`mayRemove` in `sbomTargets.ts`,
  one function Uploaded SBOMs' Remove shares, T1946; answer A, 2026-12-17). Without the grant, a remove
  would take the target and its rows and then be refused on the first hand-added package, leaving
  an entry nobody can clear; so the rows and "no longer scanned" entries show with no Remove,
  and, when the list holds at least one row or entry, one line under it (`REMOVE_ROLES` in
  `sbomTargets.ts`, T1956, PLANNED) says what Remove needs instead of leaving an empty space where
  Remove would be: Add SBOM's role names for the connection right, then Read and Delete on the
  tables `mayRemove` checks, both taken from the one list `REMOVE_TABLES`, so a table a later phase
  adds to the check reaches the line too. Uploaded SBOMs, under the same check, shows the same line.
  The one case left is a page opened before the grant was taken away, which CC-122 accepts.

## Consequences
- Supersedes, of decision 2: "one repository at a time" (Decided 1 and its Consequences); the
  removal of Add Repo; "the page sends none" (connection requests) and "Decision 1's `viaApp`
  goes with its last caller" — decision 1's route through the app returns, as
  `app/lib/sbomTargets.ts`, for every request to the connection (Add Repo's, Sources', Run Scan's
  T1871's Add SBOM and Remove, and T1901's Remove on a repository row); and OP-01's "no Add Repo in the menu". The rest of decision 2 stands.
- A repository added from Add Repo is the organisation's own data (product owner,
  2026-12-16), as an uploaded SBOM file is: the platform stores the target as `own`, never
  writes it into `datum/` and never exports it, and an Apply of the app keeps it (platform
  CC-108, §2 "Export and import"). The platform plans an `own` save with no write-back and no
  APP-50 refusal, so Add Repo works with unapplied changes too. The app needs a
  platform that keeps `own`; it
  offers no fallback for an older one, which the app was never released on.
- No migration: the app was never released on the connector. On a development or QA stack that
  applied the older `datum/`, an Apply of this one removes the SMTP target and any target added on
  the Streams list before; their scanned rows stay on Sources as cards with no target until Remove
  on their "no longer scanned" row of Added repositories and images or a restore from a snapshot taken without them.
- A fresh install scans nothing until someone adds a repository; the app's export carries no
  repository of the organisation that maintains it.
- The analysers run for every target whose boxes are ticked, on Add Repo or on the Streams list.
- The duplicate check is Add Repo's alone: two targets added on the Streams list with one
  address share a `source_url`, and their rows one card (a known limit).

## Proof
- SB1–SB9 add their repository from Add Repo first (SB4, SB8 and SB9
  used the seeded target and are rewritten by ); **SB10** (Tier A, filmed): two public repositories added from Add Repo,
  the duplicate refused, each scanned with its own Run Scan on Sources, both with their last
  scan, their cards and packages on Sources and in Products; the targets removed afterwards;
  its first step reads Add Repo right after Sources in the menu. **SB12** (Tier A,
  filmed, T1906): a repository that does not exist reads "Scan failed:" with its reason. The
  no-result wait has no case: with connector 1.2.1 every failed scan, a time limit included,
  writes its `scan` row, so it is reached only by a cancelled scan or a 1.2.0 connection; its
  unit tests prove it.
- Unit: the one rule (`addRepoNotice`: roles
  sentence for a no from the host or the edge's exact change refusal, any other read error with
  a Retry), Add Repo's save (`saveIfNew`: never sent after a failed read, refused for an address
  already added), the wait (`noResultAfterMs`, `limitLabel`) and `readTargets`' `timeout_sec`.
- Remove on a repository row (R-017): **SBR1** (Tier A): two repositories
  added and scanned, a package added by hand to each, one Removed on its row of Added repositories and images: its row,
  card and hand-added package gone, with no "no longer scanned" entry, the other's kept; then the
  other removed on Connections → SBOM scans → Streams reads "no longer scanned — its rows remain"
  on Sources, and that entry's Remove takes its card. **SBR2**: a repository
  scanned and given a package by hand by the app's Admin, then removed on the Streams list, and a second target added at the address above it
  (its owner's, never scanned: the question needs no scan); a person of the organisation with the connection right and an app role that deletes nothing
  sees the second's row and the first's "no longer scanned" entry, neither with Remove; given
  Delete as well and signed in again, Delete is taken away from them and their page, not reloaded,
  presses the entry's Remove: its rows go, the hand-added delete is refused, and the page says so
  in the `gone` words, never "Remove refused: …", the entry still listed by that package; then the
  app's Admin's Remove on the second asks a question that names the entry beneath its address,
  and the row, the entry (its hand-added package with it) and its card all go. Platform
  NATS `TestNATS_RemoveRepositoryDeletesItsRows` (, two organisations through the
  app): a shared and a prefixed address refused with nothing removed, removal by address, a Streams
  list remove then the rows-only form (the "no longer scanned" entry's request), the other
  organisation untouched. Unit `scripts/unit/sbomTargets.test.mjs` (the order: the remove first, a
  refusal deletes no hand-added package; a hand-added delete failing after the remove marks the
  error `targetGone`; `removeGoneSaid`, T1952). The page's answer to `targetGone` on a
  "no longer scanned" entry (its words, not a refusal, and the targets read again) is SBR2's step 3
 ; on a repository's row it is still proved by no case; that entry's own Remove is SBR1's step 7.
- Platform NATS `TestNATS_ImportedConnectorWizardRequests`: "custom_save_stream adds a target;
  the page lists it running" (the request Add Repo sends, `own` included, through the app; extended by
  ); `TestNATS_AStreamTargetsFileStaysOnTheEdge` (extended by T1860: an `own` target
  left out of the export and kept by an Apply), the CC-126
  every-target subtest (two targets' rows in one TableSpace, another organisation refused) and
  the refusal of a User with no app role, whose page films (not that
  User's Sources or Add Repo). What a
  member who may only read the app sees on Sources and Add Repo, and the read-error Retry on both
  pages, are proved by unit tests only, no Playwright case yet (open, a queued follow-up).
- This repository's `e2e/migration/org-platform.spec.ts` OP-01: the menu offers Add Repo (right
  after Sources) and, since T2020 (2026-12-17, superseding "no Add SBOM item"), Add SBOM right after
  Add Repo (the button on Sources stays).
