# Reading the dashboard

Who: operator · Page: Dashboard

## Steps
1. Open **Dashboard**.
2. Wait until the four badges under the title — **SBOM**, **CISA KEV**,
   **ENISA KEV**, **EPSS** — show a tick. Until then the numbers for that part are
   still loading. Before you add a source there is nothing to check, so all four are
   ticked and the tiles read 0.

## What you see
Six tiles:

| Tile | Meaning |
|---|---|
| Sources | scanned repositories plus uploaded SBOMs |
| Total Packages | packages across all sources, including manual and uploaded ones |
| Vulnerabilities | distinct vulnerability ids (one CVE counts once); the line below gives the number of findings, how many are critical and, when there are any, how many are on GitHub Actions in CI workflows (build tooling, not shipped code) |
| Exploited (KEV) | distinct vulnerabilities listed by CISA KEV or ENISA as exploited |
| EPSS ≥ 50% | vulnerabilities with at least a 50% predicted chance of exploitation in the next 30 days |
| Fix Available | findings for which a fixed version is known |

Below them: the five sources with the most findings, a severity breakdown, the
package ecosystems, and **Threat Intelligence Coverage**, which shows how many of
your CVEs each feed knows about.

Severity is taken from the CVSS score when there is one (9+ critical, 7+ high, 4+
medium, above 0 low), so a badge always matches its score. The same counting is
used on the Vulnerabilities and Feeds pages, so the numbers agree across pages.
