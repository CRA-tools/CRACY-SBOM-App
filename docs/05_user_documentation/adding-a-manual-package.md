# Adding a package by hand

Who: operator · Page: Sources → a source → packages

Use this when a source contains a component the scanner did not find.

## Steps
1. Open **Sources** and click the source.
2. Open the **packages** tab.
3. Click **+ Add package**.
4. Enter **name** (required) and **version**; type, language and location are
   optional. Type defaults to `manual`.
5. Click **Add**.
6. To change one, click **Edit** on its row and **Save**. To remove one, click
   **Delete** and confirm.

## What you see
The package appears at the top of the list, with Edit and Delete buttons (scanned
packages show "scanned" instead and cannot be edited). The app then checks it for
vulnerabilities with grype; any it finds show up on the Vulnerabilities page under
the source type *Manual*, enriched with KEV and EPSS like any other finding. The
package is still there after a reload. "Name is required" means the name was empty;
"Write failed" means the edge refused the write — reload and try again.
