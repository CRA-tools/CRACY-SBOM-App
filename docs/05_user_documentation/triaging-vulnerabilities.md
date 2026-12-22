# Triaging vulnerabilities

Who: operator / security analyst · Page: Vulnerabilities, Threat Intel, Remediation

## Steps
1. Open **Vulnerabilities**. The tiles give **Findings**, **Distinct vulns**,
   **Exploited** and **EPSS ≥ 50%**.
2. Narrow the list:
   - search box — a CVE/GHSA id, a package name, or a repo;
   - severity chips — All, Critical, High, Medium, Low;
   - **KEV only** — only vulnerabilities on CISA KEV or ENISA's exploited list;
   - **Fix available** — only ones with a fixed version;
   - **EPSS** — any, ≥ 0.1, ≥ 0.5, ≥ 0.9;
   - **All repos** — one source;
   - **All sources** — Repo, Manual (packages you added) or Upload (uploaded SBOMs).
3. Click a column header to sort (EPSS, highest first, is the default). Click a row
   to see every package and repo it affects. The id links to its advisory (GitHub
   for GHSA, NVD for CVE, pkg.go.dev for Go).
4. Click **Export CSV** to download what the filters show, one line per affected
   package.
5. Open **Threat Intel** for the order to work in: **exploited** (on KEV, soonest
   CISA due date first), **likely** (EPSS ≥ 0.5, not yet exploited) and **defer**
   (everything else, highest CVSS first). The chart plots each CVE by CVSS score
   and EPSS. Where every finding is a GHSA or other advisory id with no CVE behind it,
   Threat Intel has nothing to rank and says so: "No CVEs behind the findings in scope
   …"; the findings are still on Vulnerabilities and Remediation.
6. Open **Remediation** to record decisions. The list is ranked exploited first,
   then severity, then EPSS. While CISA KEV or ENISA EUVD is still being checked,
   unavailable or has no rows yet, a line above the list reads "… exploited ranking
   waits ·" and why: the list is ranked by severity then EPSS, a CVE already on either
   list reads KEV and P1 in its severity group, and a CVE on neither yet reads "…" for
   KEV and priority (a critical one stays P1). Once both feeds have answered the list is
   ranked once more, exploited first. Set each finding's status: *Open*, *In progress*,
   *Fixed*, *Accepted risk* or *False positive*. It is saved as soon as you pick it.
   Use the filters (Open work, All, Accepted, Fixed, False positive) to see what is left.
   Findings of the AI models and Ansible analysers are in the same list, labelled
   *AI model*, *Ansible dependency* or *Ansible weakness* in place of a package, and
   ranked by severity alone (they carry no EPSS or KEV).

## What you see
- **KEV / CISA KEV** means CISA lists the CVE as exploited in the wild; **ENISA**
  means the EU vulnerability database does. **EPSS** is a 0–1 probability, with its
  percentile in brackets.
- Scanners often report a GitHub (GHSA) id; the app finds the CVE behind it so the
  feeds still match. A finding is read through every CVE behind it, on every page: it is
  exploited when CISA KEV or ENISA lists any of them, its EPSS is the highest of their
  scores, and the exploited counts (Dashboard, Sources, Products, a source's page, Threat
  Intel, Feeds) count each distinct CVE once. A finding with no CVE behind it has nothing to
  check, so its source and product show their count rather than "…".
- ENISA currently only gives a Yes/No; its score and "exploited since" date are not
  filled in (a known mismatch between the page and the ENISA table).
- A finding on a GitHub Action is labelled **CI workflow**: the action runs in the
  repository's build pipeline on GitHub, with its secrets, but does not ship with the
  product. **CI workflow · not run in this repo** means the workflow file is outside the
  repository's own `.github/workflows/` folder (usually in a git submodule), so GitHub does
  not run it here; fix it in the project it came from. The label never changes the severity
  or any count. A repository's header, and its card on the Sources page (in brackets after
  the vulns count), say how many findings are in CI workflows, and both
  CSV exports have a `ci_context` column (`ci-workflow`, `ci-workflow-not-run` or empty),
  then, last, a `cves` column: the CVEs behind the finding, separated by spaces, which its
  KEV, ENISA and EPSS columns were read through.
  Threat Intel lists CVEs across packages and shows no label.
- A status belongs to one finding in one source: the same CVE in two repos is triaged
  twice. There is no note field.
