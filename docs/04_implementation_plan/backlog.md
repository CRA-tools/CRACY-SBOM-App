---
updated: 2026-12-17
---

# Backlog & open items

## Built
- Datum format 3 — `PLAN-platform-datum-v3-migration.md` (2026-09-30).
- Org-aware platform, phase 1 (code): platform files refreshed; the repos page reaches the
  Syft and Grype connections through the app (decision 0001); a 10 s poll (decision 0006) backs up the live
  signal — `PLAN-org-platform-migration.md` (2026-10-04).
- Scan analysers (AI models, Python usage, Ansible) on a GitHub source (main, before decision 2; since T1813 the
  target's boxes on the SBOM scans connection) — the Add Repo boxes,
  six TableSpaces under `CRACY SBOM/analysers`, the AI chip and Scanning…, the AI / Python usage /
  ansible tabs, the AI Models page, analyser findings in Remediation and the CycloneDX 1.6
  export — R-012 to R-016, R-111, R-209; design `03_feature_design/AnalyserResult.md`
  (2026-11-18). Checked by hand in the dev preview; no e2e test yet.
- CI workflow labels on GitHub Action findings ("CI workflow" / "CI workflow · not run in this
  repo"), the `ci_context` CSV column, the Dashboard's "N in CI workflows", and CI components in
  the exports (CycloneDX `scope: excluded` + `vulnmgt:` properties; SPDX root package and
  `BUILD_TOOL_OF`) — R-112, R-211; designs `VulnerabilityFinding.md`, `SbomExport.md`
  (2026-11-19). The rule and the export builders were run on the insighioNode scan output;
  not yet looked at in a browser.
- Export SBOM: the separate CycloneDX (1.5) button removed — it downloaded the same file as
  CycloneDX 1.6 → SBOM — R-205, R-209, R-211, `SbomExport.md` (2026-11-23).
- Sources page: each repository card says in brackets after its vulns count how many are in
  CI workflows ("6 vulns (6 in CI workflows · 6 not run in this repo)"), the same count as the
  repository header (`ciCounts`) — R-112, `VulnerabilityFinding.md` (2026-11-23). Type-checked;
  not yet seen in a browser.

- Chrome rebrand (snapshot bbac0fb1, 2026-09-02): sidebar title "SBOM Tool"; the header's VulnMgt /
  "Powered by datumcore" brand removed (shield icon, centred title and badges kept); the Feeds
  heading "Threat-intel feeds" became "Threat Intel Feeds". Moved here from the removed `.arch/`
  backlog (2026-12-17).
- Remove on a repository or image row of Sources (decision 4; platform CC-122's address form of
  `rows_of`): the target, its scanned rows, then its hand-added packages (answer A), for someone
  holding both the connection right and the delete grant; a "no longer scanned"
  entry's Remove clears its rows and its hand-added packages — R-017.
- Uploaded SBOMs on Sources: a scanned SBOM's card is a repository's card again (`SourceCard`: the
  exploited line, packages · rels · vulns, VULNERABILITIES, PACKAGE TYPES, View SBOM tree), with its
  own "scanned <local time>" (was a raw epoch), Run scan and Remove under it — R-005,
  `UploadedSbom.md` (2026-12-22). Type-checked; not yet seen in a browser.
- A running scan is known to every page: Sources reads "Scanning…" with Run Scan disabled however the scan
  started, and changes to the result by itself; a scan's counts show only once all its rows are in
  — R-002, decision 0006, connector 1.2.14 (2026-12-24).

## Planned
- The Dashboard and the other pages say "some rows of a scan are missing" too, in place of "clean" or "none
  known-exploited", as a source's own card and page do (R-005, decision 0006 point 6).
- Look at the CI workflow labels in the browser on insighioNode (R-112's acceptance) and add an
  e2e case for them.
- An e2e test for the analyser chip, tabs, AI Models page and CycloneDX 1.6 export.
- Org-aware platform, phase 2: import into an org and verify on the stack — the checklist in
  `PLAN-org-platform-migration.md`.

- Match hand-added packages again (R-008; maintainers 2026-12-17, answer A on the product owner's standing instruction): hand the packages
  added to a source to the SBOM connector as a generated SBOM target, so Run
  scan writes their findings. Planned, not built; until then the Packages tab says they are not
  checked. Its design must say where those findings land (a target writes `Repo_grype_scanned`,
  not the `manual_packages_vuln` nodes R-008 names, so R-008's wording follows) and how the
  generated target stays off Uploaded SBOMs, and that a repository's Remove (R-017) takes its
  generated target and that target's `sbom:<id>` rows too, which the address form does not reach.

- Feeds "Enriched" column (deferred 2026-09-02, moved here from the removed `.arch/` backlog):
  rename Coverage to Enriched; show `n of total` with a `(n%)` suffix only for EPSS and Grype, the
  count alone for KEV and EUVD; drop the then-redundant "In scope" column (the PLANNED row's
  colSpan 5 to 4); rewrite the coverage note to define "Enriched" and the breadth-versus-curated
  distinction (`pagesrc/repos/page.tsx`, the feeds table).

## Open questions
- Add SBOM and its re-match (Run scan) are back since T1871 as an `sbom` stream target (platform
  CUSTOM-21); the match of hand-added packages is gone with Grype's list match (platform CC-64, answered
  2026-12-16 by CC-122; its return is under Planned); Grype's `grype_match` allow-list (P1) and who may add repos
  (Open 2) are closed by decision 2.
