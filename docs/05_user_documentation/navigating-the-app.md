# Finding your way around CRACY SBOM

Who: operator · Page: every page (left menu)

## Steps
1. Sign in on the app's sign-in page with the account you were given as a member of this app.
2. Use the menu on the left. It has five groups:
   - **Overview** — **Dashboard**: totals and charts for everything the app knows.
   - **Inventory** — **Products** (group sources into products and components),
     **Sources** (every scanned repository, image and uploaded SBOM), **Add Repo** (add a repository
     or a container image to scan, for whoever may change the app's connections), **AI Models** (the
     AI models the AI models analyser found, and their findings). Sources runs a scan per repository or image and removes one
     on its row; editing one is on **Connections** (Platform group): SBOM scans → Streams.
   - **Findings** — **Vulnerabilities** (every finding), **Threat Intel** (what is
     exploited or likely to be), **Remediation** (the worklist with a status per
     finding).
   - **Data** — **Feeds** (health of the threat-intel feeds), **Export SBOM**.
   - **Platform** — **Data Model** and **Connections**, the platform's own editors
     for this app's tables and connections.
3. Each section has its own address (`…/app/repos?nav=vulns` and so on), so you can
   bookmark or share a link straight to it.

## What you see
The dark sidebar on the left and the selected section on the right. While data is
still loading, numbers show as grey placeholders. If a section stays on
"Connecting to live data…", reload the page; if that does not help, check
**Connections** (all five should say Running and Connected).
