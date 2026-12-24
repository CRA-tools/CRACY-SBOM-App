---
id: 6
title: A running scan is known to every page, and counts are never partial
status: accepted
date: 2026-12-24
---

## Context
Owning requirement: R-002, R-005, R-009 and R-011 (REQ-001). Seen on a fresh
public install (0.87.0, 2026-12-24): right after Add Repo the app said the
repository was being scanned while Sources said "Not scanned yet" for it, so a person may press Run Scan
again; and a card read "0 packages · 21 rels · 144 vulns" while the results arrived.

Causes, read in the code:
- "Scanning…" was the state of the one row whose Run Scan was pressed, on the one page. Nothing
  the connector writes said that a scan runs, so a scan started by the add, by the schedule or by another
  person was not known.
- The connector sends packages, relationships, vulnerabilities, then the Metadata row. The platform
  stores each TableSpace on a timer of its own (one second), so the four tables fill in any order within about a second of each other. The page read
  all four as soon as it saw the Metadata row and never read them again: vulnerabilities could be there and
  packages not yet.

## Decision
1. **The connector says that a scan runs** (connector 1.2.14). When a scan of a
   target really starts, it writes a `scan` row with status `scanning`; `ok` or `failed` follows as
   before. A scan that is cancelled before its result (Stop, a restart, a changed or removed target) writes
   `cancelled`: it ran no longer, and says nothing about the source, so the page shows the result before it (a failure stays shown).
   The `scanning` row's `words` are the connection's scan time limit in seconds.
2. **A scan is running for a source** when its newest `scan` row is `scanning` and younger than
   the scan time limit in its `words` and a minute (`noResultAfterMs`). Every member reads that row, so the
   rule needs no right on the connection. The time limit ends "Scanning…" after a crash, or after a stop that the
   scan outlasted, where no end row comes.
3. **What this browser tab started counts at once.** An add, an Add SBOM or a Run Scan is remembered in
   the tab for its source until a newer `ok` or `failed` row, a newer Metadata row, or the same time limit. `cancelled` does not end it: a
   restart runs a cut scan again at once. After a plain Stop, which nothing follows, that one tab reads
   "Scanning…" until the time limit (accepted). So
   Sources reads "Scanning…" straight after the add, before the connector's row is stored. A target that
   waits its turn behind another scan reads "Scanning…" only in the tab that started it; in another tab it still
   reads "Not scanned yet", and Run Scan there moves it to the front of the queue, never twice in it
   (accepted).
4. **Sources and Uploaded SBOMs**: while a scan runs the row or card reads "Scanning…" and its Run Scan is
   disabled; it changes by itself, in one step, to the last scan or to "Scan failed: <reason>". A card that already has a whole scan keeps its numbers, with
   "Scanning…" beside them: they are complete, and every other page goes on counting them.
   An `ok` row is stored apart from the rows it announces, so when one appears the page reads the sources about a
   second later, without the 15 second gap, and keeps "Scanning…" until that read has ended; for a source with
   no Metadata row yet, until one is read, within point 6's bound. The row never falls back to "Not scanned
   yet" in between.
5. **A second Run Scan is refused** by the connector while that target's scan runs: "a scan of <address>
   is already running: its result shows when it ends". The page shows the words. Before, it cancelled the
   scan and started it again. While only the analysers still run (the scan's own result is out), Run Scan
   replaces them, as before.
6. **Counts are shown only from a whole scan.** A source's read is whole when the three tables hold the
   Metadata row's totals, each with a `_system_ts` (the time the connection sent it, not the time it was
   stored) later than the source's Metadata row before that one, so rows of the scan before are never
   counted as this one's. While the newest Metadata row is under a minute old, or appeared while this tab was open,
   and its read is not whole, every page keeps the source's last whole scan. A source with none in this tab
   (its first scan, or a page opened in that moment) is left out of the other pages' counts, and its card reads
   "Scanning…" in place of the counts. The page reads that source again every three seconds, five times at
   most (about 15 seconds), then shows what there is. **A scan with rows still missing then is never an all-clear on
   the source's own card and page**: with no exploited vulnerability among the rows it does not say "none
   known-exploited", and with no vulnerability row at all the card shows a dash, not "clean", and the page no badges. The
   page says "Some rows of this scan did not arrive. Run the scan again." above its tabs, whatever tab or filter is
   chosen, and in an empty Vulnerabilities tab; its Packages, Relationships and Vulns numbers are the scan's own
   totals, as on the card; and none of its four numbers is a plain 0, but a dash (`cardExploited`, `cardNoClean`,
   `ROWS_MISSING`, `noVulnsWords`, `sourceTotal`, `exploitedTile`, unit test `scripts/unit/sbomTargets.test.mjs`). The Dashboard and the
   other pages do not know of missing rows and can still read "clean" or "none known-exploited" then, as before
   this decision: an accepted limit, with a follow-up in the backlog. The card's three counts come
   from the Metadata row, one row written once, so they never disagree with each other.
7. **Sooner on screen.** The fallback poll of the newest Metadata and status row runs every 10 seconds
   instead of 60, and a change of the status table reads the `scan` rows alone at once; the full reload
   stays at most every 15 seconds.

## Proof
The poll itself (point 7) has no case of its own, as before (accepted): the rules it feeds are unit-tested.
- Connector unit tests (`tests/test_scan_row.py`): `scanning` first, then `ok`, `failed` or `cancelled`; no
  `scanning` for a refused address; a second Run Scan refused while the scan runs and taken once only the
  analysers run.
- App unit tests (`scripts/unit/sbomTargets.test.mjs`): an `ok` row before its Metadata row still reads
  "Scanning…", within the bound; the running rule and its time limit, the wait that no
  `scanning` or `cancelled` row ends, the tab's memory, the whole-read rule and which scan a page shows.

## Considered
- Writing the four tables in one transaction, or a platform-wide flush order: every app would pay for it,
  and a reader could still read between two tables. The app knows the totals, so it can tell a whole read.
- A `scan_xuid` column on the four tables, to match rows to their scan exactly: a data model change with an
  upgrade step in every install, for a window of about a second. Not taken.
- A delay before reading: hides the cause on a fast stack and fails on a slow one.
- A `queued` row for waiting targets: a state more, for a wait that a Run Scan already shortens.

## Consequences
- The app names connector 1.2.14. With an older connector no `scanning` row comes: only point 3 applies.
  An organisation imports 1.2.14 before it takes the app
  version that names it. The app before this one, on 1.2.14, ends its own Run Scan wait at the `scanning` row and shows the last scan until
  the new one is in: harmless, gone with the app's update.
- Each scan writes two `scan` rows, so the page reads up to 4,000 of them instead of 2,000: the same history.
- A browser clock ahead of the edge's by more than the time limit shows no "Scanning…" from the row, and one
  ahead by more than a minute can show a page opened in the second after a scan its partial rows; the card's
  counts stay right (accepted).
