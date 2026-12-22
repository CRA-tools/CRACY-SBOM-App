# Checking the threat-intel feeds

Who: operator · Page: Feeds

## Steps
1. Open **Feeds**.

## What you see
One row per feed: **EPSS**, **CISA KEV**, **ENISA EUVD** and **Grype findings**,
with when it last updated, how many rows it holds, how many of your CVEs it covers,
its coverage in percent, its cadence and its source. A feed turns stale when it has
not updated for longer than its limit (EPSS 36 h, CISA KEV 30 days, ENISA 8 days).

Each feed is a connection that downloads the whole catalogue once a day and replaces
the table. Expect roughly 380,000 EPSS rows and about 1,700 each for CISA KEV and
ENISA. If a feed is empty or stale, open **Connections** and check that `EPSS`,
`KEV Cisa` or `ENISA KEV` is Running and Connected.

**When the install shares reference data** (an install setting, Settings → Reference
data), your organisation does not fetch these feeds: it reads the rows the reference
organisation fetched. You see each feed's row count and how many of your CVEs it covers,
but no last update, cadence, source or stale flag: those belong to the reference
organisation. Its connections `EPSS`, `KEV Cisa` and `ENISA KEV` are stopped and hidden
in your organisation meanwhile. If the reference organisation's edge is stopped or
cannot be reached, a band above every page says which feed is **unavailable** and why;
until it answers, its exploited and EPSS marks are missing (not "not exploited"), and the
page asks again every minute. Ask your administrator to check the reference
organisation's edge.

Sources: CISA's Known Exploited Vulnerabilities catalog, ENISA's EUVD exploited-vulnerabilities
list, and FIRST's Exploit Prediction Scoring System (EPSS).

The row count shown for Grype findings is a fixed number, not a live count. The
"Planned" list (OSV.dev, NVD, GHSA, VulnCheck KEV) names feeds that are not connected.
