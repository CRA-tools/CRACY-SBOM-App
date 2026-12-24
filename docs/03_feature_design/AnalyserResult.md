---
entity: AnalyserResult
module: Scanning
status: built; the rest planned
requirements: [R-002, R-012, R-013, R-014, R-015, R-016, R-111, R-209]
sources:
  - pagesrc/repos/page.tsx
  - datum/connections.json
depends_on: [ScanSource, RemediationStatus, SbomExport]
decisions: [2, 3]
updated: 2026-12-17
---

# AnalyserResult

What the SBOM scans connection's three repository analysers (the imported connector
`otdots.sbom`, decision 2) found in a scanned repository —
the AI models it uses (`ai-models`), which of its Python packages are imported
(`python-usage`) and the Ansible modules it depends on (`ansible`) — kept in six
app-owned tables and shown on the Sources cards, a repository's tabs, an AI Models
page, Remediation and Export.

## Fields

The analysers are a property of a scan target: since decision 2 the target's boxes on the
SBOM scans connection (the imported connector `otdots.sbom`). Their results are six outputs of
the connector, each bound to one Events TableSpace under `/apps/CRACY SBOM/analysers/`, one
column per output column (`custom_address` `{output, target}`, `json_key` the column's name;
the table below names the output). Before decision 2 they were six streams of the Syft
connection `shru26`, named by suffix.

List fields and the AI BOM arrive as compact JSON text (the edge writes them so a
String column keeps them whole); the page parses them with `JSON.parse` and treats a
parse failure as empty. Every column is String unless the table says otherwise.

| TableSpace | Output | Columns |
|---|---|---|
| Analyser status | `analysers` | `scan_xuid`, `source_url`, `analyser`, `status` (queued \| ok \| skipped \| failed \| off), `words`, `commit`, `rows_commit`, `rows_at` (Int64, Unix ms), `models` (Int64), `findings` (Int64), `packages` (Int64) |
| AI models | `ai-models` | `scan_xuid`, `source_url`, `model_id`, `name`, `revision`, `licence`, `task`, `datasets` (JSON list), `completeness` (Float64, 0–1), `missing` (JSON list), `found_in` (JSON list of files), `ai_bom` (JSON: a CycloneDX 1.6 document, the model in `metadata.component`, its datasets in `components`) |
| AI model findings | `ai-findings` | `scan_xuid`, `source_url`, `kind`, `id`, `severity`, `subject`, `location`, `title`, `detail`, `scanner`, `link` |
| Python usage | `python-usage` | `scan_xuid`, `source_url`, `package_id`, `name`, `version`, `usage` (used \| unused \| not-checked \| stdlib), `words` |
| Ansible dependencies | `ansible` | `scan_xuid`, `source_url`, `module`, `depends_on`, `kind`, `where` (JSON list) |
| Ansible findings | `ansible-findings` | as AI model findings; `kind` is `iac-weakness` or `iac-dependency-vuln` |

The add form's `analysers` field (`ai-models`, `python-usage`, `ansible`, sent with a new
GitHub target) is gone with the form since decision 2: the analysers are the target's boxes
on the Connections page (below).

## Rules

- **Choosing** (since decision 2). The page has no Add Repository form. The three
  analysers are the boxes **Analyse AI models (Hugging Face)** (`ai_models`), **Analyse Python usage**
  (`python_usage`) and **Analyse Ansible** (`ansible`) of a target on the app's Connections page, SBOM scans → Streams,
  all unticked by default (since decision 4 also on Add Repo; the app seeds no target). An analyser the connector
  cannot run (its tool missing, a timeout, not a repository) writes a `failed` or `skipped`
  Analyser status row with its words, which the page shows. Decision 3 (the Add Repository
  boxes and the edge's refusal of `syft_save_scans`) is superseded.
- **Which source a row belongs to.** Every row the connector writes carries its target's
  `source_url`, and since decision 2 the rest of the app knows a source by that URL too
  (there is no post-script renaming packages). The page files analyser data under its
  `source_url`; it reads no target list. `scan_xuid` is one scan's id, new for every scan; an
  analyser that did not run again (same commit) keeps the rows of the scan that wrote them. So
  the page keeps the newest Analyser status row per `source_url` and analyser, reads that
  source's result rows by `source_url` (newest first, as many as the status row counts) and
  keeps those of the newest `scan_xuid`. A repository scanned before the target moved to
  another keeps its results. The connector writes a run as: status `queued`, then its result
  rows, then the closing `ok` / `failed` / `skipped` status. A `queued` row carries the
  `rows_commit`, `rows_at` and counts of the run before (empty when there is none), so the
  counts come from it. While the newest status row is `queued`, the rows of that row's
  `scan_xuid` are skipped (the skip is taken from the newest status row, whatever row gave the
  counts), so the run before is shown.
- **The latest run per source and analyser.** On open the page reads up to 5,000
  Analyser status rows newest first and keeps the first per `source_url` + `analyser`.
  That row decides what is shown:
  - `queued` — the card says "Scanning…"; the rows of the run before are still shown.
  - `ok` — `rows_commit`/`rows_at` name this run.
  - `failed`, `skipped` — `words` are shown; `rows_commit`/`rows_at` name the earlier run
    whose rows are still shown, or are empty when there is none.
  - `off` — the analyser was turned off; its tab says it was not chosen.
  For each source the page then reads, newest first and filtered by `source_url`, up to
  `models` rows of AI models, `findings` rows of AI model findings (for `ai-models`) or of
  Ansible findings (for `ansible`), and `packages` rows of Python usage (`python-usage`)
  or of Ansible dependencies (`ansible`; its `packages` counts dependencies), from the
  latest status row with a `rows_commit`, and keeps those of the newest `scan_xuid` (above).
  This is the pattern ScanSource already uses for the meta row's counts.
- **Live refresh.** The status table joins the page's subscription; a status update
  schedules the same debounced reload as a meta update, and the 10 s poll fallback also
  reads its newest row.
- **The AI chip.** A card shows a teal **AI · N** chip (N = the `models` count) when its
  latest `ai-models` status has rows (`ok`, or `failed`/`skipped` with a `rows_commit`) and
  N > 0. "Scanning…" wins over the chip while any analyser is `queued`.
- **Names.** The analysers are shown by the name of the tool that runs each (product owner,
  2026-11-19): **AIBoMGen** (`ai-models`), **SBOM-Augmentor** (`python-usage`) and
  **InfraMapper** (`ansible`) — the RepoDetail tabs and every message that names an analyser. One list,
  `ANALYSERS` in `pagesrc/repos/page.tsx`, holds the names; the ids on the wire do not change.
- **Tabs in RepoDetail.** AIBoMGen (models with completeness as a percentage and the `missing`
  fields, then the AI model findings with severity), SBOM-Augmentor (a filter by `usage`;
  counts of each), InfraMapper (modules with `where`, then the Ansible findings). A tab whose
  analyser has no status row says "not chosen for this repository"; a `failed`/`skipped`
  one shows `words` above whatever rows remain.
- **AI Models page** (`?nav=ai-models`): every model of every repository, with its
  repository (by name), revision, licence, task, datasets, completeness and files; the AI
  model findings below; a repository filter.
- **Remediation** (R-111) lists AI model findings and Ansible findings beside the
  vulnerabilities, with `finding_key` `<kind>:<id>:<source name>:<location>` — see
  [RemediationStatus](RemediationStatus.md).
- **Export** (R-209) builds CycloneDX 1.6 from the same rows — see
  [SbomExport](SbomExport.md).
- **Colours** come from the page's palette `C`; the AI chip uses a new `C.teal`.
- **The scan's own row**. Beside the analysers'
  rows the connector writes rows with `analyser` `scan` for every scan of a target: `scanning` when it
  starts (connector 1.2.14, decision 6; its `words` are the scan time limit in seconds), then `failed`
  with `words` the reason (secrets replaced by `***`) as soon as the scan fails, or `ok` once the
  scan's rows are out, before the analysers run. Each has a fresh `scan_xuid`; a cancelled scan
  writes `cancelled`. It is not an analyser: an analyser's failure, its source fetch included, stays on
  that analyser's row and never makes the scan row `failed`. The page reads the `scan` rows in
  their own query (`analyser = scan`, newest `_system_ts` first, up to 4,000 (two per scan since decision 6); the analysers' query
  of 5,000 takes `analyser != scan`, so the scan rows written every scan never push older analyser
  rows out) and keeps the newest per source, matched as Add Repo compares addresses: an address with a
  scheme (`https://`, `http://`, `git@`, `ssh://`) loosely (`normTarget`), anything else (an
  image's reference, a tag being case-sensitive) as written; the connector stamps `source_url`
  as the target's address was typed, so both sides match. The 4,000-row window is an accepted
  limit: a Run-Scan-only target whose one failed scan falls out of it behind newer rows of other
  targets loses its "Scan failed:" line until its next scan, as the analysers' 5,000-row window
  can drop an old analyser line. They never
  reach the analyser line, the tabs or AI Models. When it is `failed`, the target's row
  on Sources and Add Repo and its card read "Scan failed: <words>" ("no reason given" when empty);
  a later `ok` clears it. A waiting Run Scan notes the newest `scan_xuid` when pressed and ends at
  the first ended `scan` row (failed or ok, never `scanning`) with another one, or at a newer metadata row. A cancelled
  scan writes only `cancelled`, so that wait ends at the scan that replaces it, at a newer metadata row,
  or after the connection's scan time limit and a minute with the no-result
  words (decision 4).

## Relationships

- One source (`source_url`) → at most one latest status row per analyser → N rows in that
  analyser's tables, those of the newest `scan_xuid` for that source.
- A target's URL (`source_url`) joins these rows
  to the source the Sources page, Products and Remediation already know.

## Known gaps

- The page cannot turn an analyser on or off; that is done on the target's row on the
  Connections page (decision 2).
- The analysers write for every target of SBOM scans: their columns bind every target
 .
