# Adding a repository or an image and scanning it

Who: whoever may change the app's connections (the app's Admin, a Developer for the app, or an
app role with Connections and values · Change) · Page: Add Repo, Sources

The app scans its repositories and container images side by side, on its **SBOM scans** connection (the connector type
`otdots.sbom`). If you installed CRACY yourself, the connector came in together with the app and
there is nothing more to do. In an OTdots shared by several organisations, the install's operator
imports it once for the whole install, turns it on for your organisation and installs it on your
edge. While any of that is missing, SBOM scans is listed stopped with the reason — ask your operator. Each repository is a target of
that connection; its packages, vulnerabilities and analyser results land in the app's tables named
by the repository's URL.

## Steps
1. Open **Add Repo** (Inventory group in the menu).
2. Choose **Repository** or **Container image**, then fill in:
   - **Repository URL** — e.g. `https://github.com/org/repo`.
   - **Access token** (optional) — for a private repository. The connection keeps it; it is
     never shown again and never written to the app's files.
   - for an image instead: **Image reference** — e.g. `alpine:3.20` (Docker Hub) or
     `ghcr.io/owner/image:tag`; **Registry user name** and **Registry password or token**
     (both optional, for a private image; the password is kept like a token). Write a private Docker Hub
     image without `docker.io/` in front, or its sign-in is not used.
   - **Schedule** — **Run Scan only**, **Daily** or **Weekly**.
   - **Analyses** (optional, repositories only — they read the source code): **AIBoMGen** (which AI models the code uses, looked up on Hugging
     Face, and their findings), **SBOM-Augmentor** (which Python packages the code really
     imports, looked up on PyPI) and **InfraMapper** (which Ansible modules the playbooks use,
     looked up on ecosyste.ms, and their weaknesses).
3. Click **Add Repository** (**Add Image** for an image). One that is already added is refused ("That
   repository is already added" / "That image is already added"). When the app's checkout has changes not yet applied, the platform refuses
   the save in its own words: apply or discard them first.
4. The connection starts the first scan as soon as the repository or image is added, whatever its
   schedule: there is nothing to press. On **Sources**, **Added repositories and images**, its row
   reads "Scanning…" until that scan ends (**Run Scan** is off meanwhile), then "Last scan" with its time (or "Scan failed:"
   with its reason, step 5; a failed scan is tried again about every hour while the connection
   runs, and one with no good scan yet also when the connection next restarts). The
   schedule (**Daily** or **Weekly**) counts from the last scan that succeeded; **Run Scan only**
   scans it again only when you click **Run Scan**. Sources' line "No repository or image scanned
   yet. Each one is scanned as it is added; its row shows the result." shows
   while that first scan runs (and stays when it failed): you need not press anything. To scan it again after that, click **Run Scan** on the panel that follows the
   add (or on its row on **Sources**) and confirm.
5. When the scan finishes the row shows its last scan, and the repository gets a card on
   **Sources** with its package count, relationships and vulnerabilities by severity. Click the
   card to open it; **Products** can assign it to a component.
   A scan that fails reads "Scan failed:" with its reason on the row (a repository that does not
   exist, or a token that is wrong, for example). If no result at all comes within the
   connection's scan time limit (10 minutes unless changed on **Connections** → **SBOM scans** →
   Setup) and a minute more, the row says so and offers Run Scan again: the scan was cancelled or
   is still queued behind other targets, and the connection's log says which.

Add as many repositories and images as you like; each keeps its own schedule and Run Scan.

## Removing a repository or image
**Who:** whoever may change the SBOM scans connection **and** whose app role lets them read and
delete `manual packages` and its graph nodes (the packages added by hand). Someone with only the
connection right sees the rows and the "no longer scanned" entries without **Remove**, and under
them a line naming what Remove needs (ask an Admin of the app for it); someone
without it sees no **Added repositories and images** list.

On **Sources**, **Added repositories and images**, click **Remove** on its row and confirm. It
removes the repository or image, the packages and findings its scans wrote, and then the packages
you added to it by hand: they go with their source, as an uploaded SBOM's do. The others keep
theirs. When another target of the connection has the same address, or one beneath it, the edge
refuses (its rows cannot be told apart) and nothing is removed, hand-added packages included.

A repository or image whose rows outlive its target (removed on the connection's Streams list, or
a remove that failed part-way) stays under **Added repositories and images** as "no longer scanned
— its rows remain", with a **Remove** that clears its rows and its hand-added packages. Either
Remove, on a row or on such an entry, also takes the rows beneath its address, so a "no longer
scanned" entry nested under it goes too; its question names those entries.

When the rows take longer than the edge's answer, the page says "<address> removed; its findings
are still being removed" and reloads in a minute; in that tab the address reads "still being
removed" for ten minutes. With no answer at all it says to reload Sources in a minute and Remove it
again if it is still listed. When the rows went but the packages added by hand could not be
deleted, it says so ("… scanned rows were removed, but its packages added by hand could not be
(…): press Remove again") and the address stays as its "no longer scanned" entry: press Remove
there again once the reason is fixed.

An address typed on the Streams list with spaces around it is listed without them, and either
Remove still finds its rows: the page asks for them in the form they were written in as well. Two
targets whose addresses differ only by such spaces cannot be told apart by their hand-added
packages, so Remove on either is refused, with the same words as above, until one is removed on
the Streams list.

## Changing a repository or image, and the analysers
Open **Connections** (Platform group), then **SBOM scans** → **Streams**. There you change a
target's address, schedule or analysers (**Analyse AI models (Hugging Face)** is AIBoMGen,
**Analyse Python usage** SBOM-Augmentor, **Analyse Ansible** InfraMapper), or remove it (its rows
stay, as above). A
repository added there with the same address as another shares its card (Add Repo refuses it).

A member who only reads the app sees the scanned repositories' cards on Sources, without the Added
repositories and images list or Run Scan; Add Repo tells them which roles may add a repository or image.
Any other error reading the targets is shown with a **Retry**; on Add Repo, **Add Repository** stays unavailable until a Retry has read them, so an address already added cannot be added twice.

## What you see
Inside a source there are three tabs:
- **tree** — packages grouped by ecosystem, with the packages each one depends on
  underneath and their vulnerabilities.
- **packages** — a filterable list; this is also where you add manual packages. A repository with
  only a `pyproject.toml` (no lock file) still lists its Python packages, resolved from it; their
  location reads *resolved from pyproject.toml, not locked by the repo*.
- **vulnerabilities** — the findings for this source, with filters all / kev /
  critical / high / medium / low and **Export CSV**.
- **AIBoMGen**, **SBOM-Augmentor**, **InfraMapper** — what each analyser found, when it is on for
  this source. A tab says when its analyser is off, still running ("Scanning…"),
  failed or was skipped, with the connector's reason.

On the **Sources** page a source with AIBoMGen on shows a teal
**AI · N** chip (N models found), and **Scanning…** while an analyser runs. A failed or
skipped analyser is named under the card with its reason, and a failed scan reads
**Scan failed: <reason>** on its row and card (below). All AI models across sources
are on the **AI Models** page.

Things to know:
- The page shows "Scanning…" while a scan runs, whoever started it, and shows its numbers only
  when all of them are in; until then a source scanned before keeps its last numbers. A second Run Scan
  during a scan is refused.
- When not all rows of a scan arrived, its card shows what there is, its page says so, and neither says
  "none known-exploited" or "clean". Run the scan again. The Dashboard does not show this yet: check the
  source's card.
- **A scan that runs before the edge has its vulnerability database** reads "not matched",
  never 0 vulnerabilities, and is matched again when the database arrives (connector 1.2.2).
- **A scan that fails says why**: its row under
  **Added repositories and images** and its card read **Scan failed: <reason>** in red,
  for example a repository that does not exist or a host that cannot be reached. A waiting
  **Run Scan** stops at the failure instead of saying **Scanning…**. The next scan that
  ends well clears the line. The reason never carries a token or password: the connector
  replaces them with `***`. A failed analyser is not a failed scan: it is named under the
  card, as above.
