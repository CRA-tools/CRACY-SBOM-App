---
entity: UploadedSbom
module: Inventory
status: built
requirements: [R-009, R-010]
sources:
  - pagesrc/repos/page.tsx
  - app/lib/sbomTargets.ts
depends_on: [VulnerabilityFinding, ThreatIntelFeed]
decisions: [2]
updated: 2026-12-17
---

# UploadedSbom

> **An uploaded SBOM is an `sbom` stream target of SBOM scans, and nothing else** (decision 2;
> platform T1909, built 2026-12-17; the product owner's standing instruction of 2026-12-16: no existing customers, no
> legacy support, an empty platform). The app has no other upload path: no section for SBOMs uploaded as the app did before, no `upload:` sources in its
> counts or pages, no detail view of its own for them, and neither TableSpace only that path
> wrote (`Audit-uploaded sboms`, `grype_manual + sbom upload`), both removed from `datum/`. No
> migration: no install holds them. An SBOM target is matched again with its Run scan.
>
> **Add SBOM is a stream target.** An SBOM file is
> a target of the SBOM scans connection with the address `{url_type: "sbom", document: <file>}`,
> saved through the app's connection forward (`app/lib/sbomTargets.ts`). The connector scans the
> file into the same tables as a repository; its rows' `source_url` is `sbom:<target id>/<file>`.
> Every scan table is bound to the connection's every-target output (`custom_address: "*"`), so
> any target's rows land there. Sources shows these under **Uploaded SBOMs**, one card per target
> id: a member the app lets change its connections (`useCanManageConnections()`) sees every SBOM target, with **Run scan**,
> **Remove** when it may also delete hand-added packages, and **Add SBOM**; any other member sees the SBOMs the metadata rows name, without buttons.
>
> **Add SBOM's own page**. The Inventory menu has **Add SBOM** right
> after Add Repo: the menu entry `nav-addsbom` (`pagesrc/app-menu-layout/page.tsx`) opens the home page's
> section `nav=addsbom`, `AddSbomPage` in `pagesrc/repos/page.tsx`, built as `AddRepoPage` is. It renders the
> same `AddSbom` form, open from the start (`standing`), so the upload and the Save are `AddSbomFlow` and
> `saveSbom`'s, with every rule below; there is no second upload path. Who sees the form is
> `useCanManageConnections()`, through `addSbomNotice` (`app/lib/sbomTargets.ts`): `wait` while the host has not
> answered ("Checking whether you may add an SBOM…", `addsbom-access-wait`), `roles` when it says no (the plain
> sentence `ADD_SBOM_ROLES`: the three roles that may, and that the SBOMs uploaded so far are on Sources), else
> the form. The page reads no target list of its own, so it has no read error to show (Add Repo's `error` is
> for its duplicate check, which an upload does not have: two files of one name stay two SBOMs). After a Save
> the page calls its `onSources`, the home page switches to Sources (the filter back at All), and Uploaded
> SBOMs reads the targets on mounting, so the new card is there. A refused Save leaves the page with the
> error, as the button's form does; the page's Cancel gives the upload back and opens the form empty again
> (a new file input). `AddSbomFlow`'s `onSaved(late)` says whether a Cancel or a new file came after the
> Save was sent: Sources reloads its list either way, the page leaves only when `late` is false,
> and a late Save keeps the page and its new form, so a second file started there is not stopped by a page switch.
> The notice is the flow's own state: a late Save sets "The SBOM saved
> before Cancel is listed on Sources." only while the form holds no file, so a Save that lands after a new file was
> chosen says nothing above that upload; the next file or Cancel clears it. The form shows it (`addsbom-late`) only
> on the page (`standing`); on Sources the reloaded list is the answer. Leaving the page is unmounting the form, `AddSbomFlow.dispose()`, as leaving Sources
> is; Sources opened from the menu while a page's Save is still going reads its targets before that save
> lands, so the new SBOM may read "its target was removed; its findings are still here" until Sources is
> opened again or reloaded (accepted, R-009). The button under Uploaded SBOMs is unchanged (the product
> owner's request: "Keep the button on Sources").
> **A failed scan says why.** Connector 1.2.1 writes one `scan` row on
> Analyser status when an SBOM target's scan fails (a file Syft cannot read as an SBOM, Grype failing
> on it, the time limit), stamped `sbom:<id>/<file>`, and an `ok` one when it ends well. The card reads
> the newest `scan` row whose `source_url` names its id (`newestSbomScans`, `app/lib/sbomTargets.ts`;
> any file name, newest by `_system_ts`, within the page's newest 4,000 `scan` rows as for a repository —
> the query is `analyserRowsQuery`, and the card's words `sbomScanFailure`, both in that file since T2036, so a
> unit test checks the order and the words instead of the page's source text; no behaviour changes;
> accepted in T1937 on 2026-12-17, as for repositories: past them an old failure drops out): while it is `failed` the card reads "Scan failed: <words>"
> beside its last match ("scanned <time>") or "not matched yet"; the next `ok` clears it. A save starts
> a scan: it restarts the connection, whose connector scans at once a target with no good scan yet (connector
> 1.2.6; platform CC-108 "A save starts a scan" and "After a restart"), so a file that is not an SBOM fails with no Run scan pressed. **Run scan**
> notes that row's `scan_xuid` and the card's last match time, reads "Scanning…" in place of the
> failure (Run scan disabled)
> and ends at an `ok` or `failed` `scan` row with another `scan_xuid` or a newer metadata row; a scan
> started any other way reads the same while it runs (decision 6); a forwarded request that
> times out counts as started. A cancelled scan writes only `cancelled`: a pressed Run scan's "Scanning…" stays
> until the scan that replaced it ends, or the time limit (decision 6). The list is unchanged, so a member who may not change
> SBOM scans does not see an upload that never matched.
> The words are the connector's; an
> SBOM target has no secret field, and the words name no path of the edge (connector 1.2.4 and later,
> platform CC-108 and CC-122, T1965/T1998 checks it, T1993).
> **Remove** deletes the target, its stored file and its rows (`rows_of {key: "source_url", value:
> "sbom:<id>"}`), then, only once that succeeded (T1935, 2026-12-17: packages a person typed are
> never lost to a refused remove; an answer that the rows are still being removed, `rows_pending`,
> is a success), the packages added to that SBOM by hand (every
> `manual packages` row whose `source_url` names `sbom:<id>/`, and its `manual_package nodes` graph
> node; answer A, 2026-12-17: an SBOM's page offers Add package like any source's, R-007, so Remove
> leaves none of it behind; each package's graph node goes before its row). A hand-added delete the
> edge refuses after the remove is named in words ("<file> and its findings were removed, but its
> packages added by hand could not be (<words>): press Remove again"; after a `rows_pending` answer
> "<file> was removed and its findings are still being removed, but its packages added by hand could
> not be (<words>): press Remove again", the id kept as still being removed, below) and the SBOM
> stays listed: to a member who may change connections the list also holds each id a hand-added
> package's `source_url` names (`sbomSource`: only `sbom:t<32 hex>/…`, the platform's target-id form,
> so its rows-only remove is never refused for its form; read from the `manual packages` rows under
> `sbom:`, below, once per load of the list, beside the targets: each list is kept from its own
> answer, and a read that fails is named in words under a refused hand-added delete's, never hiding
> it, T1941; a member whose app role does not read `manual packages` — no `R` in `entityVerbs` on
> it — is not asked to: the list skips that read and shows no error for it, so no lasting red line
> stands for a right they were never given, and they see the targets and scanned rows only, as for
> any package they may not read, T2029; proved by the unit test of `handAddedSbomSourcesFor` and by
>, a person whose own exception takes `manual packages` away,
> T2033), counted in that member's header and chip as a target
> not matched yet is. An id with neither target nor rows reads "its target was removed; its packages
> added by hand are still here", with Remove (the rows-only remove, then the hand-added delete); while
> its rows are still going it reads "still being removed" for its ten minutes, as below. To a member who may change connections, an id with rows but no target reads "its
> target was removed; its findings are still here" (removed on the connection's Streams list, or by a Remove whose rows are still going,
> which reads "still being removed" in its own tab for ten minutes, below), and Remove there deletes its rows and its hand-added packages. If hand-added packages are matched
> again (planned, not built: a generated SBOM target, R-008), Remove also deletes the `manual_packages_vuln` nodes and `affected_by` edges of
> those packages. The Dashboard and every page count and name these sources
> by their file name.
>
> **T2287.** A card's words come from two reads: the targets and the hand-added sources
> (`SbomTargets`' own `load`) and the scanned rows (the page's `loadSbom`, `metaByScan`), which the page
> reads again only when the newest Metadata or analyser-status row changes (the live signal or the minute's
> poll). Rows that go leave no newer row, so when the removed SBOM was not the newest source the card kept
> reading "its target was removed; its findings are still here" until another scan. So a Remove that does
> not reload the page, a refused hand-added delete (`gone`) or rows still going (`note`), reads both again:
> the list's own and the page's rows (`onRemoved`: the page's `loadSbom` at once, outside `scheduleReload`
> and its 15-second gap, even beside a read already running; of two reads only the one asked last is shown,
> `newestRead`, so an older read ending later never brings the removed rows back). Which reads
> follow each answer is `removeThenRead` in `sbomTargets.ts` (units `afterRemove` and `removeThenRead`); a refusal reads nothing.
> With its rows gone the card then reads "its target was removed; its packages added by hand are still
> here"; while they are still going, "still being removed" in that tab, as above. A read answered with no
> Metadata rows (the last source gone) now clears the page's sources (it kept the last ones shown); a read
> that failed or brought no row list keeps them (R-011). Proof: unit `afterRemove` and `newestRead` (the
> removed SBOM not the newest source); SBU1 step 4b reads the card in the browser. The refused delete's bracket is
> the edge's own words ("not authorized for this entity" when the Delete was taken away), as before.
>
> **T2300 (being built 2026-12-19 on its task branch; SBU1 by id waits for the worker's filmed run).** The edge's
> delete may not yet be visible to the forced read, which then still holds the removed SBOM's rows and the card its
> old words. So after a refused hand-added delete (`gone`: the rows should be gone) the forced read reads again until
> no Metadata row under the removed SBOM's source (`sbom:<id>/`) is left, at most 5 reads 3 seconds apart
> (`readUntilGone`, `REMOVE_REREADS`); after `note` (rows still going, the card "still being removed" in that tab) it
> reads once, as before. The re-reads are one request of `newestRead`: they stop as soon as any later read is asked
> (the live signal, the poll or another Remove), whose answer is then the one shown; otherwise the last answer is
> shown even when the rows are still there. A re-read that fails reads again the same way; when the last fails too,
> the page's reload reads later (`scheduleReload`), as before. Whether an answer clears, keeps or shows the sources
> is `sourcesShown` in `sbomTargets.ts`. Proof (written with the code): units `readUntilGone` and `sourcesShown` (an
> answered read with no Metadata rows clears the sources); SBU1 step 4b waits at most 30 seconds for the card's new words.
>
> **No cap on the hand-added reads.** Both `manual packages` reads ask the edge
> only for the rows they need and page through them, so no number of hand-added packages makes
> Remove miss one or the list drop an SBOM left only by them (before, each read the whole table
> capped at 20000 rows): Remove reads the rows whose `source_url` begins with `sbom:<id>/`, the list
> those beginning with `sbom:`, and a repository's or image's Remove (R-017) those beginning with its
> address (the record query's `starts_with` filter on `source_url`, which the
> edge escapes and matches without case), 1000 rows a page in `pkg_id` order, the next page asked
> until one comes back short. The next page is the rows after the last `pkg_id` read (the table's
> key: `pkg_id >` it, beside the prefix), not an offset, so a package another person deletes between
> two pages moves no other past a page's edge. The `sbomSource` match (a repository's: its address itself or beneath it and `/`, `underUrl`)
> still decides every row read, so a row the case-blind prefix lets through (`SBOM:…`, or
> `<address>-other`) is not taken. The "no longer scanned" list (R-017) still reads the whole table,
> a page at a time: a repository's address shares no prefix to ask for. Remove's read of the `manual_package
> nodes` graph, to find each package's node, pages the same way (`first`/`offset`, 1000 a page,
> until a page comes back short; before, one read capped at 20000 nodes, so a package whose node lay
> past it lost its row and kept its node). Every page is read before the first delete.
>
> **T1898 (2026-12-17).** A Remove whose rows take longer than the edge's answer (`rows_pending`)
> says "<file> removed; its findings are still being removed" and reloads in a minute; in the tab
> that removed it, an SBOM left without its target reads "still being removed" for ten minutes,
> elsewhere or afterwards "its target was removed; its findings are still here". A Remove with no
> answer says to reload and Remove again if it is still listed. Sources' header and chips count
> uploaded SBOMs, one per target id, not rows. A Save refused because the upload is used up sends
> the file again on the next Save; a Save with no answer gives its upload back and looks for a new
> SBOM of the same name and size, else says to reload Sources before saving again (R-009).
>
> **T1914 (2026-12-17).** A refused upload that would come back for the same file lets the file go:
> the edge's first-part refusals that name the file itself (otdots-ent
> `datumedge/internal/connection/custom/node/files.go`, `openUpload`: its name, an empty file, its
> size over `max_mb`, a suffix not in `accept` — "the file's name is at most 200 characters, without /",
> "<file> is empty", "<file> is 40 MB; Document takes at most 20 MB", "Document takes .json, .xml or
> .spdx files"). `AddSbomFlow` matches them with `FILE_REFUSED` (the "takes … files" part also
> covers the harness's "takes … files, not …"), from a pick's upload or a Save's re-send, and then
> drops the file (`file` null, so Save is disabled) and counts `refused`, on which the page gives its
> file box a new key: it reads empty, and choosing a file again, the same one included (fixed on
> disk), uploads it afresh. Any other refused upload (two uploads open, the connection's 256 MB, a
> part that broke off) keeps the file and leaves Save on: Save sends the file again, which may then
> go through. The unit tests pin each of the edge's words to the pattern, and the ones that must not
> match (R-009).
>
> **T2046 (2026-12-17).** The file box's `accept` is `SBOM_ACCEPT` (`app/lib/sbomTargets.ts`),
> `.json.xml.spdx`: the suffixes the SBOM scans connection's Document stream takes (the
> connector's `accept`, read by the edge's `openUpload`). It offered `.cdx` too, which the edge
> refuses on the first part, so a `.cdx` pick only ever ended in T1914's "takes … files" refusal.
> The connector is not changed to take `.cdx`: CycloneDX tools write `.cdx.json` / `.cdx.xml`
> (or plain `.json`/`.xml`), which the box offers already. `accept` is only the browser's offer;
> the edge's refusal stays the rule. A unit test pins `SBOM_ACCEPT` to the edge's "takes … files"
> words as the tests record them for connector 1.2.x (`.json`, `.xml`, `.spdx`), and the box to
> `SBOM_ACCEPT`; it does not read the connector, so a connector that changes its `accept` changes
> that recorded copy and `SBOM_ACCEPT` with it (R-009).
>
> **T1916 (2026-12-17).** Cancel while a Save sends the file again stops that upload; the Save
> gives it back; a Save refused after Cancel gives back the upload it kept. Cancel does not undo a save
> already sent: that SBOM then appears in the list. The Repositories filter hides the Uploaded
> SBOMs list without dropping it, so the header and chips keep the one count above (R-009).
>
> **T1917 (2026-12-17).** An upload belongs to one owner at a time. The form owns it while no Save
> runs; from the moment Save starts until it ends, the Save (`saveSbom`) owns it, so Cancel or
> leaving Sources during a Save gives nothing back and only stops the Save from going on. The Save
> ends in one of four ways: saved (the upload is used); cancelled before the save was sent (a
> re-send stops at its next part, and a Cancel while the last part or the target list was in flight
> is seen before the save is sent: the Save gives the upload back and sends nothing); no answer (it
> gives the upload back, T1898); refused (the upload it kept goes back to the form, or, after
> Cancel, is given back). A save already sent is never undone: that SBOM appears in the list. The
> form's upload rules live in `AddSbomFlow` (`app/lib/sbomTargets.ts`), which `AddSbom` only
> renders, so the unit tests drive the page's own Cancel and Save.
>
> **T1919 (2026-12-17).** A part-way upload has one owner too: the sending (`uploadFile`) that
> holds it, until it ends. Cancel, a new file or leaving Sources while a file is going up only
> stops that sending, which gives the part-way upload back at its next part (or, when the last
> part was already in flight, the pick or the Save that called it gives the finished upload back),
> so it goes back once. The form owns only a finished upload. `AddSbom` builds its `AddSbomFlow`
> once, with the first client it is given; that client is the page's for its whole life: the app
> shell renders no page without a client, and a new connection, or a reconnect, mounts the page
> afresh (`app/app/layout.tsx`, `NatsClientContext` under `key={connEpoch}`), with a new flow; the other shell, `app/components/AppShell.tsx`, is
> mounted by no route.
>
> **T1913.** A Remove
> needs both rights: changing the SBOM scans connection and deleting the hand-added packages
> (`R` and `D` in `entityVerbs` on every TableSpace Remove reads and deletes from: `manual packages` and
> `manual_package nodes` today, and any a later phase adds, such as R-008's matched nodes). **Remove** is offered
> only to a person who holds both (`mayRemove`); Run scan and Add SBOM still need the connection
> right alone. `removeTarget`'s first request is a read of the connection's targets
> (`custom_view_node_info`, one row, which the edge gates as a change): a refusal there stops the
> Remove with the edge's words and nothing deleted, so a page opened before the connection right
> was taken away no longer deletes the hand-added packages and keeps the target. Since T1935 the
> hand-added packages go only after the remove succeeded, so a right taken away between that read
> and the remove has the remove refused with nothing deleted either.

## Fields

| Field | Where | Meaning |
|---|---|---|
| target id | the SBOM scans connection's stream target | one uploaded SBOM; the card's key |
| address | `{url_type: "sbom", document: <file>}` | the stored file the connector scans |
| `source_url` | every scan-table row of the target | `sbom:<target id>/<file>`; the page names the source by `<file>` |

## Rules

- An uploaded SBOM exists only as such a target; the app writes no table of its own for it
 .
- Add SBOM, Run scan and Remove go through `app/lib/sbomTargets.ts`. Add SBOM (the button and its page,
  T2020) and Run scan are shown only to a member the app lets change its connections; Remove only to one who also holds
  `R` and `D` on `manual packages` and `manual_package nodes`. A member with
  the connection right alone reads, under the cards when there is at least one, the line
  `REMOVE_ROLES` naming both rights and those tables (from `REMOVE_TABLES`, the list `mayRemove`
  checks), as Added repositories and images does.
- A finding's source type is `upload` when its `source_url` starts with `sbom:` (`srcOf`).
- **A scanned SBOM's card is a repository's card** (R-005, 2026-12-22; before, the card held
  only a name and a date). Once the target has scan rows, its card under Uploaded SBOMs is drawn by
  the same `SourceCard` as a repository's: the exploited line, packages · rels · vulns, the
  VULNERABILITIES and PACKAGE TYPES boxes and View SBOM tree, with a document icon and `SBOM` in place
  of the GitHub mark and the URL type. Under it come the SBOM's own lines: "scanned <local time>"
  (`scan_at` read as seconds or milliseconds, as the Add Repo list reads it; it was printed raw), the
  Scanning… or Scan failed words, the removed-target words, and Run scan and Remove, whose clicks do
  not open the detail view. A target with no scan rows yet keeps the short card ("not matched yet").

## Relationships

- One SBOM target → its packages, relationships and findings in the four scan tables, by
  `source_url` `sbom:<target id>/<file>` ([VulnerabilityFinding](VulnerabilityFinding.md)).
- An SBOM opens the same detail view as a repository (`RepoDetail`) and can be assigned to a
  product component like any source ([Product](Product.md)).
