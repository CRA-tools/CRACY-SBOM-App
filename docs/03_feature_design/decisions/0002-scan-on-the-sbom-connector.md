---
id: 2
title: Scan on one connection of the imported SBOM connector, not on Syft and Grype
status: accepted (its one-repository limit and the removal of Add Repo superseded by decision 4)
date: 2026-12-16
---

## Context
Owning requirement: the platform's REQ-004 CUSTOM-12 and CUSTOM-13, designed in its CC-108
; this app has no row of its own.
Add SBOM as a stream target (the last section) is owned by the platform's CUSTOM-21, designed in
its CC-122 (the file field and Remove's `rows_of`) and CC-126 (the every-target output `"*"`).

The platform removed its built-in Syft and Grype connections (platform REQ-004 CUSTOM-13,
CUSTOM-14): the SBOM scans are now the imported connector type `otdots.sbom`, built in
`otdots/sbom-connector`. This app still named a Syft connection (`shru26`) and a Grype
connection (`grype app`) in `datum/connections.json`, and its four scanned TableSpaces were
bound to Syft's outputs, so an organisation could not import it from git. The repos page
saved and ran Syft scan targets and asked Grype to match uploaded or hand-added packages
(decision 1).

The connector's contract 1 has a stream target per repository or image with the outputs
`packages`, `relationships`, `metadata` and `vulnerabilities` (and the analysers' own), a
Run scan action on each target, and no way to match a given package list: that waits for its
contract 2.

## Decision
The platform's design CC-108 states this app's shape; here is what it means in this repository.

**Amended 2026-12-21 (platform plan step 12f-1, task sbom-b12f1; platform REQ-004 CUSTOM-D21 to
CUSTOM-D36, design `custom-connectors.md` §5a "One catalog per install"):** no organisation imports
`otdots.sbom` any more. The install's operator — a holder of *Manage connector types* in the
install's **first** organisation — imports a connector type once for the whole install on Settings →
Connector types, and ticks the organisations that may use it (the first organisation has every type;
on a one-organisation licence there is nothing to tick). Each edge that runs SBOM scans gets the
connector installed on it by hand by the operator. When an organisation imports or enables this app
and the install lacks `otdots.sbom` at the version `datum/connectors.json` names, the import is not
refused: it reports the missing type ("this app needs the connector type otdots.sbom <version> from
<repository> — an administrator of this install imports it on Connector types") and goes on, with
SBOM scans created stopped until the type is imported, turned on for that organisation and installed
on the edge. Where the text below says "each organisation imports" a version, read "the operator
imports it once for the install"; the order of the update itself (the building organisation updates
the app, an organisation that uses it moves SBOM scans with Use version) is unchanged. The rule that
a multi-organisation install needs the package signed with one of the install's own publisher keys is
gone (CUSTOM-D24); the install's import policy decides which packages may be imported at all.

- `datum/connections.json` holds one connection of type `otdots.sbom`, at the version `datum/connectors.json` names, **SBOM scans**,
  in place of `shru26` and `grype app`. It carried one stream target with a fixed id, the
  public repository `https://github.com/opensource-socialnetwork/SMTP`, until decision 4
  removed it (product owner, 2026-12-16: no seeded target). The settings are the connector's defaults.
- `datum/connectors.json` names `otdots.sbom` at one version (the pin; the amendments below say why it moved) and its repository
  `https://github.com/otdots/sbom-connector`, with no package digests (written by hand, it
  matches on id and version; the first export from an organisation writes them).
  Amended 2026-12-16: the app named 1.1.0, which no release of
  `otdots/sbom-connector` publishes; it names 1.2.0, the release `v1.2.0` publishes
  (`otdots.sbom-1.2.0-linux-amd64.otconn` and `-arm64.otconn`), whose manifest is 1.1.0's plus
  a `published_date` column in `vulnerabilities` (otdots/sbom-connector commit `a105f5c`,
  tag `v1.2.0` at `cc6e08e`; no binding names that column). No 1.1.0 is published.
  Amended 2026-12-16: checked in the 1.2.0 `connector.json`: it declares `contract: 2` and, beside the
  repository kinds, the target kind `url_type: "sbom"` with the `x-file` field `document` (the
  platform's CC-122 contract 2). Below, "contract 2" is the platform's numbering; the match of
  a given package list, which Re-match needs, is named by its decision, CC-64.
  Amended 2026-12-17: the app names 1.2.7, released by the tag `v1.2.7`
  of `otdots/sbom-connector` (`8671e2a` on `release/1.2.1`; assets
  `otdots.sbom-1.2.7-linux-amd64.otconn` and `-arm64.otconn`). It carries 1.2.6 below plus
  platform T2008: a stop marks every target waiting its turn and the running one only when its
  scan ended cancelled, and the store records for each target the database copy Grype
  rejected (`waiting_on`), so a restart does not match against that copy again. No output,
  column or binding changes (`connector.json` from `v1.2.6` to `v1.2.7` changes only its
  version): only `datum/connectors.json` and the SBOM scans connection's
  `custom_connector_version` change, with 1.2.1's upgrade order (below). Proof: the
  connector's unit tests at `v1.2.7` (platform T2008: `tests/test_restart.py`'s stop cases and
  the stored `waiting_on` in `tests/test_vulndb.py`; no QA case sees these two, as neither
  changes what a page shows), and SB1–SB4 and SB13 and the journey's
  J1–J2 with the worlds on 1.2.7.
  Amended 2026-12-17: the app names 1.2.12, released by the tag `v1.2.12`
  (`2720927` on `release/1.2.1`; assets `otdots.sbom-1.2.12-linux-amd64.otconn` and `-arm64.otconn`).
  It carries 1.2.7 plus 1.2.8's `huggingface:revision` in place of AIBoMGen's SHA-1 hash (platform
  T2022, CC-131), 1.2.10's SHA-256 digests of a model's weight files and 1.2.11's
  pyproject.toml-only repositories resolved with uv, their packages located *resolved from
  pyproject.toml, not locked by the repo*, and 1.2.12's resolver follow-ups. No output, column or binding changes
  (`git diff v1.2.6 v1.2.12 -- connector.json` in `otdots/sbom-connector` changes only its version line): only `datum/connectors.json`
  and the SBOM scans connection's `custom_connector_version` change, with 1.2.1's upgrade order
  (below). Proof: SB1–SB4, SB9 (its AI BOM file), SB12, SB13 and SB15 and
  the journey's J1–J2 on 1.2.12.
  Amended 2026-12-17: the pin moves to 1.2.13, the tag `v1.2.13` (`e4341f5` on
  `release/1.2.1`, platform T2029): 1.2.12 plus the resolver's tomllib check kept under uv's limits, its
  direct-URL test reaching bare `://` and `file:`, and certificate-only inputs. No output, column or binding
  changes (`git diff v1.2.12 v1.2.13 -- connector.json` changes only its version line): only
  `datum/connectors.json` and the SBOM scans connection's `custom_connector_version` change, with 1.2.1's
  upgrade order (below). Proof: SB1–SB4, SB9, SB12, SB13 and SB15 and the journey's J2,
  filmed on 1.2.13.
  Amended 2026-12-24 (decision 6; R-116): the pin moves to 1.2.14, to be released by the tag `v1.2.14`
  before the app that names it. It is 1.2.13 plus two changes. (1) A running scan: a `scanning` row when a scan
  starts, and a second Run Scan refused while one runs. On 1.2.13 "Scanning…" would show only in the tab that
  started the scan. (2) The vulnerability database's
  date and record count: `connector.json` adds one `value` address, and for it the capability `poll` with
  `limits.min_poll_ms` 3600000. `git diff v1.2.13 v1.2.14 -- connector.json` shows only these and the version line:
  no output, column or binding of the scans changes. In the app, `datum/connectors.json` and the SBOM scans connection's
  `custom_connector_version` change, with 1.2.1's upgrade order (below), and `datum/` gains the TableSpace
  `sbom/Grype database` bound to the new address. Design: decision 6, and ThreatIntelFeed.md, "The Grype row of the
  Feeds page".
  Amended 2026-12-17: the app names 1.2.6, released by the tag `v1.2.6`
  of `otdots/sbom-connector` (`99afb17` on `release/1.2.1`; assets
  `otdots.sbom-1.2.6-linux-amd64.otconn` and `-arm64.otconn`). It carries 1.2.5 below plus platform
  T2005: at a restart of the connector (every target save, Add Repo and Remove included) each
  target keeps its schedule from its last good scan, so an Add Repo scans only the added
  repository and the others keep their Last scan; and T1984's review LOWs. No output, column or
  binding changes: only `datum/connectors.json` and the SBOM scans connection's
  `custom_connector_version` change, with 1.2.1's upgrade order (below). Proof: the connector's
  unit tests at `v1.2.6` (`tests/test_restart.py`), and SB1–SB4 and SB13
  (Add Repo scans only the added repository) with the world on 1.2.6 (its
  `CONNECTOR_VERSION` moved and SB13 added on otdots-qa's branch
  `task/T2010-sbom-app-and-qa-pin-connector-1-`). Decision 4's own targets, each with its
  schedule (R-001), now keep that schedule across the restart a save of another target makes.
  Amended 2026-12-17: the app names 1.2.5, released by the tag
  `v1.2.5` of `otdots/sbom-connector` (`e0ac1b8` on `release/1.2.1`; assets
  `otdots.sbom-1.2.5-linux-amd64.otconn` and `-arm64.otconn`). The task was queued for 1.2.4; the
  maintainers moved it to 1.2.5 on 2026-12-17. It carries
  1.2.3 below; 1.2.4 makes a failed scan's words name no path of the edge — such a
  path becomes the file's name, the path within the source or the source's address — and 1.2.5
  adds a test fix and also hides a resolved path there. No output, column or binding changes: nothing in the app changes
  but `datum/connectors.json` and the SBOM scans connection's `custom_connector_version`. The
  upgrade order is 1.2.1's (below): each organisation imports 1.2.5 first, the building
  organisation then updates the app, and an organisation that uses it keeps its older release,
  which goes on working, until it moves SBOM scans with Use version. Proof: the connector's unit
  tests at `v1.2.5`, and SB1–SB4 and SBU2 with the world on 1.2.5 (its
  `CONNECTOR_VERSION` moved on otdots-qa's branch `task/T1994-sbom-app-move-to-connector-otdot`); the failed-scan words themselves are SB12's check
  and, for an uploaded SBOM, SBU3's (platform T1937, which built SBU3: its `Scan failed:`
  reason names no path of the edge).
  Amended 2026-12-17: the app names 1.2.3, released by the tag
  `v1.2.3` of `otdots/sbom-connector` (`c9f08c5` on `release/1.2.1`, platform T1930; assets
  `otdots.sbom-1.2.3-linux-amd64.otconn` and `-arm64.otconn`). It carries 1.2.2 below and leaves out
  of an uploaded SPDX document's packages the one element it describes when that element has no
  version (a versioned one, or several described, are kept), so an SPDX file the app exported and
  added back lists no package named after the repository. Nothing in the app changes
  but `datum/connectors.json` and the SBOM scans connection's `custom_connector_version`. The
  upgrade order is 1.2.1's (below): each organisation imports 1.2.3 first, the building
  organisation then updates the app, and an organisation that uses it keeps 1.2.2, which goes on
  working, until it moves SBOM scans with Use version. Proof: the connector's unit tests at
  `v1.2.3` (`tests/test_sbom.py`) and (`e2e/005-org/apps/
  sbom-app-round-trip.destructive.spec.ts`, on otdots-qa's integration branch since T1930).
  Amended 2026-12-17: the app names 1.2.2. On an empty edge 1.2.0's first
  scans ran before the edge had its first vulnerability database and read 0 vulnerabilities for a
  day. 1.2.2 matches them again as soon as the copy arrives, and its `metadata` rows carry
  `vuln_status` (`matched`, `waiting`, `predates`, `off`; `total_vulns` only when `matched`),
  bound to the new `Repo_meta_scanned.vuln_status` column (fixed XUID, mapped by XUID and by
  name). The rule: wherever a count or "clean" is derived from vulnerabilities, a source not
  matched never reads as clean or as 0; REQ-002 R-113 lists each place and its words (the
  pages, the Dashboard tiles, Remediation, Export SBOM, the readings with no source at all and
  with hand-added findings). Export SBOM still exports a source not matched, labelled so, with no
  vulnerabilities in the file (the standing instruction of the T1904 amendment below: take the recommended action; a
  source with matching off still gets its SBOM). A row without `vuln_status` (1.2.0) reads as
  matched. A tile whose count is 0 shows 0 (the tiles waited for a scanned repository and stayed a
  skeleton). 1.2.2 is
  released by the tag `v1.2.2` of `otdots/sbom-connector` (the T1921 branch, merged and tagged by the
  maintainers; assets `otdots.sbom-1.2.2-linux-amd64.otconn` and `-arm64.otconn`), whose manifest is
  1.2.1's plus `vuln_status` on `metadata`.
  Amended 2026-12-17 (T1904, maintainers, on the product owner's standing instructions: take the
  recommended action; no existing customers, no legacy support, an empty platform): the platform
  answered CC-64 on 2026-12-16 with the `sbom` stream target and no list
  match, so no connector release brings that match. No organisation holds an upload of the app as
  it was, so an uploaded SBOM is only an `sbom` stream target (last section), matched again with
  its Run scan; the page dropped what was left of the older upload. Hand-added packages are to be matched
  by handing them to the connector as a generated SBOM target, planned, not built (answer A;
  backlog).
  Amended 2026-12-17: the app names `otdots.sbom` 1.2.1 in
  `datum/connectors.json` and in SBOM scans' `custom_connector_version`; the 1.2.0 above is
  history. 1.2.1 adds the `scan` row on the `analysers` output (a failed scan says why, a good
  one says ok; AnalyserResult.md) and no column. The order depends on the organisation:
  the operator imports 1.2.1 on Connector types (once per install since 2026-12-21; each
  organisation imported it before), the organisation that builds the app then updates the app,
  whose Apply moves SBOM scans to 1.2.1; an organisation that uses the app takes
  the update, and then moves its own SBOM scans with Use version to 1.2.1 (an Apply never
  overwrites its connections, D195 (9)), never before the update, whose page would list `scan`
  as an analyser. Until it moves, its connection stays on 1.2.0, which writes no `scan` row, so
  no "Scan failed:" line shows. The package comes from the connector's tag `v1.2.1`
  (tagged 2026-12-17).
- The scanned TableSpaces keep their columns, each bound to the target's output by
  `custom_address` `{output, target}` and `json_key` the output's column:
  `Repo_packages_scanned` ← `packages`, `Repo_Rel_scanned` ← `relationships`,
  `Repo_meta_scanned` ← `metadata`, `Repo_grype_scanned` ← `vulnerabilities`.
  Amended 2026-12-16: each is bound to the every-target output, `custom_address` `{output, "*"}`, so every
  target's rows land.
- `grype_manual + sbom upload` keeps its columns, unbound.
  Amended 2026-12-17: removed from `datum/`, with `Audit-uploaded sboms`; only the older upload wrote them.
- Amended 2026-12-16: Add SBOM returns as a stream target (last section); the rest of this item stands.
- The repos page loses **Add Repo** (Syft scan targets) and **Add SBOM**, the uploaded SBOM's
  **Re-match vulnerabilities**, and the Grype match of hand-added packages (they are kept,
  unmatched; + Add package stays, and the Packages tab says beside it: "Packages you add here
  are not checked for vulnerabilities until package matching returns." — so an added package
  with no findings is not read as clean. Keeping + Add package with that sentence was decided
  by the maintainers on the product owner's standing instruction, 2026-12-16: Option A, as the
  design reviewer recommended). A scan target is added, changed and scanned on the app's own Connections page
  (the bundled editor): SBOM scans → Streams → Run scan on the target's row. Who may do so is
  whoever may change the app's connections there: the app's Admin, a Developer for the app, or a
  person whose app role gives Connections and values · Change (platform REQ-005 D275, which
  replaced the Development grant decision 1 named); the page refuses anyone else in its own
  words. The Sources list (in place of its "Waiting for scan
  data"), the Threat Intel page and the Export page say where a scan starts when there is none
  yet: "Scan a repository on the app's Connections
  page: SBOM scans → Streams → Run scan." While the install has not imported
  `otdots.sbom`, has not turned it on for the organisation, or has not installed it on the edge,
  the connection is listed stopped, with the platform's words naming the type
  it needs. Decision 1's `viaApp` goes with its last caller (superseded by decision 4: the route
  through the app returns as `app/lib/sbomTargets.ts`, for every request to the connection).

## What `main` added, and how it is kept
`main` went on with the Syft connection while this decision was written on another branch.
Every feature it added is kept, on the connector; nothing in the app runs Syft or Grype.
"Unchanged" below says what the code does; no run has yet shown it on connector rows (see Proof).

| Feature on `main` | Kept how |
|---|---|
| Scan analysers: AIBoMGen, SBOM-Augmentor, InfraMapper; the six `CRACY SBOM/analysers` TableSpaces, the Sources AI chip and "Scanning…", the repository tabs, the **AI Models** page, analyser findings in Remediation (R-012–R-016, R-111) | The six TableSpaces are bound to the connector's outputs `analysers`, `ai-models`, `ai-findings`, `python-usage`, `ansible`, `ansible-findings` (same columns). The three analysers are the target's boxes on the Connections page (`ai_models`, `python_usage`, `ansible`), not an Add Repo form. Rows are matched to a source by `source_url`; the page reads no Syft target list. Decision 3 (main's "decision 2", the Add Repository boxes) is superseded. |
| `Repo_meta_scanned` `commit` and `scan_type` | Bound to the connector's `metadata` output, which writes both. |
| CISA 2026 fields, CycloneDX 1.6, one CycloneDX button, exports named LSEC, the `sbom exports` TableSpace (R-209–R-210) | In the app, unchanged. The generation context reads `url_type`, which the connector writes as `github`/`docker`, as Syft did (`otdots.sbom` 1.2.0 `METADATA_URL_TYPE`; the target's address says `repository`/`image`); both spellings are read. |
| Suppliers in CycloneDX and SPDX (npm, PyPI, Rust, Go, GitHub Actions) | In the app, from the package rows and the registries; unchanged. |
| CI workflow labels and counts on the Sources cards, CI components in exports (R-112, R-211) | In the app, from the package types `github-action` and `github-action-workflow`, which the connector writes (it runs Syft). |
| Git submodules and copied library folders | The connector writes them as package types `git-submodule` and `copied-library` (`src/sbom/repo.py`); the app shows and exports them unchanged. |
| Consistent source names, the clearer Remediation | Kept. Its Add Repo part goes with Add Repo. |
| The platform template refresh (session sign-in, app access pages, sign-up, `scripts/otdots`) | Kept as `main` has it. |
| The live datum export | Kept in the v3 split layout; the feeds keep their public Base URLs (the export had blanked them). |
| Sixteen more Syft scan targets with their analyser lists (shru1, ai-financial-agent, fitos, hi, shrucheck, an-nanogpt, an-hedgefund, an-ansible, an-keybert, an-hedgefund2, an-whisper, an-nanochat, ai git, ai shtu git2, newrun, aibom3) | **Not carried.** A column binds one target (Consequences), so a second target would scan and reach no page. They return when the platform can bind a TableSpace to every target of a connection, each row carrying its `source_url`. Until then one repository is scanned at a time, chosen on the Connections page. Amended 2026-12-16: the platform now binds every target (`"*"`), so a repository target added on the Connections page reaches Sources; adding one from the app is platform task T1860's. |
| Add SBOM, Re-match and the match of hand-added packages (their improvements on `main`) | Re-match and the match of hand-added packages: gone. Add SBOM: Amended 2026-12-16, back as a stream target (last section). |

Connector work this needs: none (the match of a given package list, platform CC-64, was
dropped on 2026-12-16). Version 1.2.0's manifest (and so 1.2.5's) declares every output and column the rebound TableSpaces read
(same names; `datum-validate` checks each binding names a declared output), and its analyser
ids are the boxes `ai_models`, `python_usage` and `ansible`.

**Not yet proven on the connector: the analysers.** No run so far ticked an analyser box.
The case that proves them (Tier A, queued with the platform as L64, a follow-up of T1813; plan step
6 names it): on the app's Connections page tick **Analyse AI models (Hugging Face)** on SBOM
scans' target and Run scan; on Sources the repository's card shows the AI chip, or, where the
edge has no analyser installed, names the skipped analyser with the connector's words, and the
repository's **AIBoMGen** tab says the same. Until it passes, R-012–R-016 and R-111 are built on
the connector but not proven there.

## Decided with the product owner
1. **One repository at a time.** The app scans one target, when someone presses Run scan;
   the scheduled re-scans of the Syft version's 13–16 repositories are not carried. Taken
   2026-12-16 by the maintainers under the product owner's standing
   instruction, as CC-108 recommends, and confirmed by the product owner on 2026-12-16. More
   than one repository comes back when the platform binds every target of a connection.
   Amended 2026-12-16: the platform binds every target (`"*"`), so more than one repository now lands on
   Sources; the screen that adds one from the app is platform task T1860's.
2. **No migration from the Syft version's scan names** (option B; the product owner,
   2026-12-16: there are no existing customers and no legacy support, platform CUSTOM-D18). A
   repository is named by its URL from its first connector scan on; nothing maps an old scan
   name (`fitos`) to a URL, and no upgrade path is built or documented.

## Consequences
- Amended 2026-12-16: no longer so; every column takes every target (`"*"`), and each row's `source_url`
  names its source. As first written: the app scans one repository at a time: a column is bound to one target, so a second
  target on the connection scans but reaches none of these TableSpaces. Changing the target's
  repository keeps the earlier rows; each row carries its `source_url`, and the page files every
  row, analyser results included, under that URL. `scan_xuid` is one scan's id (a new one per
  scan, written by the connector), not the target's: an analyser that did not run again (same
  commit) keeps the rows of the scan that wrote them, so the page reads a source's analyser rows
  by `source_url` and keeps the newest scan's. A repository scanned earlier keeps its AI chip,
  tabs, AI Models entries and Remediation findings after the target moves on.
- Each organisation that installs the app gets its own SBOM scans connection, created
  stopped until the install's operator has imported `otdots.sbom` at the version `datum/connectors.json` names on Connector types (once per install, amended 2026-12-21; each organisation imported it before),
  turned it on for that organisation and installed it on the organisation's edge. The rule that a
  multi-organisation licence needs the packages signed with one of the install's own publisher
  keys (they carry Grype's shared database) is gone with the per-organisation keys (platform
  CUSTOM-D24, 2026-12-21).
- Add SBOM and the re-match come back with the connector's contract 2. Their removal until
  then is the platform's decision CC-64 (otdots-ent `docs/03_feature_design/connections/custom-connectors.md`,
  2026-12-15: "Until then Add SBOM and re-match are unavailable in the SBOM app"), which this
  task's request repeats. Decided 2026-12-16 by the maintainers under the
  product owner's standing instruction (take the recommended action, note it): option A, Add
  SBOM and the re-match are dropped until contract 2. Option B, keeping Add SBOM to store an
  uploaded SBOM unmatched (design review r3), was considered and not taken: an upload with no
  findings reads as "no vulnerabilities", and it adds a screen that contract 2 replaces. The
  choice stays open to the product owner.
  Amended 2026-12-16: Add SBOM returns, now with findings, so the
  reason for option A no longer holds; Re-match still waits for CC-64.
  Amended 2026-12-17: CC-64 brings no list match; see the amendment under the Decision's
  second item.
- Decision 1 is superseded for connection requests: the page sends none (superseded by
  decision 4 and T1871: Add Repo, Sources and Add SBOM send theirs through the app).
- No Syft-version data is migrated (decided above): an organisation that still held the old
  `shru26` and `grype app` connections would see them stopped, shown as *Stopped (no longer in
  the app)* (platform REQ-002 APP-122), and remove them with Delete under Retired data on the
  Status tab. There are no such organisations (CUSTOM-D18).
- An organisation that imports the app (rather than made it) finds EPSS, ENISA KEV and KEV
  Cisa with an empty Base URL: the platform carries an install's addresses only for the
  organisation that made the app. Whoever may change the app's connections there types each
  feed's address once on the Connections page and restarts the feed.

## Add SBOM returns as a stream target

Owned by the platform's CUSTOM-21. Connector 1.2.0, a contract 2 release in the
platform's numbering, scans an SBOM file given as a target's address (`url_type: "sbom"`,
`document`), so Add SBOM returns with findings: the file is uploaded in parts through the
app's connection forward and saved as a target (`app/lib/sbomTargets.ts`, the console's Streams
form protocol). The scan tables move from the seeded target's address to the every-target output
(`custom_address: "*"`, the routing key recomputed), so every target's rows land in them. Remove
first deletes the packages added to that SBOM by hand (R-007 rows and their R-008 graph nodes;
answer A, 2026-12-17), then asks the platform to delete the target's rows with it (CC-122
`rows_of`, keyed on `source_url` `sbom:<id>`). An SBOM target is matched again with its Run scan (amendment 2026-12-17 above).

Who sees what: the buttons are offered to a member the app lets change its connections
(`useCanManageConnections()`: the app's Admin, Developer, or Change on connections, D275); the
edge's gate decides every request. Sources has one **Uploaded SBOMs** section, a card per
target; the header counts them as "uploaded SBOMs".

Proof (Tier A): platform NATS `TestNATS_RemoveTargetDeletesItsRows`
(`datumedge/internal/connection/custom/test/integration`; refusals, Remove with `rows_of`,
rows-only Remove, a second organisation untouched) and (`sbom-app-round-trip`), filmed
(Add SBOM beside a repository, both shown and the Dashboard counting it, then Remove and its rows
gone): SBU1 passed in run `ro074a`; its `.txt` file step, written after that run, has not run yet. OP-01 below was amended to check only that Add Repo is gone; superseded by decision 4:
OP-01 expects Add Repo in the menu and, since T2020 (2026-12-17; it superseded "no Add SBOM entry"),
Add SBOM right after it.

## Proof
- The runs below used `otdots.sbom` 1.1.0, a local build of `otdots/sbom-connector` that
  no release publishes. With 1.2.0 named, the round trip SB1–SB9 is run again
  on 1.2.0 packages by platform QA; until then these runs prove the bindings, not the 1.2.0
  pairing.
- Platform QA (Tier A) `e2e/005-org/apps/sbom-app-round-trip.destructive.spec.ts`
  SB1–SB7, as rewritten for this branch on `task/T1704-sbom-app-on-the-imported-sbom-co`
 .
  Run `pn3hx3`, 2026-12-16, filmed: 9 passed (setup, SB1–SB7, teardown) from an empty platform,
  importing this branch at `ac37f4e` with the spec at. The commits after
  `ac37f4e` do change app code: the merge of `main` (`6475e04`, every feature in the table
  "What `main` added"), the analyser reads by `source_url` (`77e73e6`, `ca8c2c4`) and the
  queued-skip line (`995a6f5`). `pn3hx3` proves none of them; the runs at this branch's head
  that do are the last item of this section. The
  rewrite: `CONNECTIONS` lists SBOM scans in place of `shru26` and `grype app`;
  SB4 becomes "each organisation's SBOM connection is its own: a scan in one shows only there"
  (Run scan on the seeded target of `otdots.sbom`, the row read in `Repo_meta_scanned`);
  SB5/SB6 the round trip keeping the target and its bindings.
- This repository's own specs: `e2e/migration/org-platform.spec.ts` OP-01 (no Add SBOM, no
  Add Repo in the menu; since decision 4: Add Repo in the menu; Add SBOM is back on Sources since T1871;
  since T2020, 2026-12-17: Add SBOM is also in the menu, right after Add Repo), OP-02 (the Sources list counts and shows the organisation's scans, or,
  with `E2E_NO_SCAN=1` for an organisation with no scan yet, the sentence above) and OP-03 (on
  a scanned repository's Packages tab, the scan's packages are listed, and + Add package shows
  its not-checked sentence) replace the upload and Add Repo cases;
  `e2e/migration/datum-v3.spec.ts` DV-02 checks the four connections (SBOM scans listed, the
  three feeds running and connected) and changes nothing. An organisation that imported the app
  finds each feed's Base URL empty (an install's address travels only for the organisation that
  made the app), so the set-up step before it, DV-00, types the feed's public address when it is
  empty and restarts a feed that has not reached it (T1780: a case no longer sets up what it
  checks).
- Run 2026-12-16 on the platform's dev stack: `poae4n`, filmed: 5 passed
  (setup, SB1–SB4; the orgs and the app kept) imported this branch into two organisations and
  scanned one repository in organisation A. This repository's OP-01, OP-02, OP-03 and DV-02
  then ran against the app's live address (`/apps/sbom-exp/`) as a person of organisation A
  who holds the app as Admin (SB setup gives it so, for SB4's scan connection), filmed
  (`E2E_FILM`): 4 passed. Not the dev server's preview: `/dev/<key>/` answers only a
  developer's preview session (platform REQ-005 D150), not a member. The run also brought the
  sign-in up to the platform's (the Organisation field, the Login button, the return to the
  app through the console's `/callback`). Runs `pn3hx3` and `poae4n` both predate the merge of
  `main` (`6475e04`): they were the proof of record for the scan path before it; the OP and DV cases for what a person holding the app as Admin sees. That
  run used DV-02 as it was then, which typed and restarted the feeds; since T1780 that set-up is
  DV-00 and DV-02 only reads, and the split has not been run here yet.
- A person holding the app as User, with no app role (platform CC-113, T1780; on the task
  branches `task/T1780-sbom-app-a-user-of-the-app-is-re` of otdots-ent and they
  merge, after T1704): the platform's NATS test `TestNATS_ImportedConnectorWizardRequests`
  sends Run scan, the target's and the settings' Save and the connection's page as such a
  member and reads the change refusal for each, nothing changed — passed 2026-12-16 on the
  test stack. (organisation A's admin, a User of the app since
  SB3, with no app role, is given no page — "Nothing in CRACY SBOM is given to you yet", no
  Connections, no SBOM scans, no Run scan — and the target and `Repo_meta_scanned` are as before;
  platform CC-115, REQ-005 ORG-41): proven by run `q6t2rx` below. Plan step 7 checks it by
  hand.
- At this branch's head, after the merge of `main` (T1813, 2026-12-16, platform dev stack restored
  from its snapshot, this branch imported at `17fb73c` from a local copy, the connector
  `otdots.sbom` 1.1.0 at `5b963b29` with its 23 TableSpaces and the `analysers`
  folder), all filmed:
  - `q6t2rx`: 7 passed — setup, SB1, SB2, SB3, SB4, SB8, teardown. SB8 shows
    organisation A's admin "Nothing in CRACY SBOM is given to you yet", and the target and the
    scan's row in `Repo_meta_scanned` read the same before and after.
  - `q79gts`: 7 passed — setup, SB1–SB6 (the orgs and the app kept). SB5 lists
    `analysers.json`, `sbom exports.json` and the `analysers` folder's six files.
  - This repository's OP-01, OP-02, OP-03, DV-00, DV-01 and DV-02 against `/apps/sbom-exp/` as
    organisation A's person holding the app as Admin (`E2E_FILM`): 6 passed. DV-01's folder
    click now matches the name exactly: `sbom exports`, from `main`, made `Expand sbom`
    ambiguous.
  - `q7w0bw` (the same world reused): 3 passed — setup, SB7, teardown.

  These prove `main`'s features as far as the SB, OP and DV cases reach them on the connector:
  the analysers' tables and folder are present, owned and exported. No analyser box was ticked,
  so the analysers themselves stay "Not yet proven on the connector" (L64).
