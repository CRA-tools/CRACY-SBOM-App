# Uploading an SBOM

Who: operator · Page: Sources, or Inventory → Add SBOM

**Add an SBOM** (you need to be the app's Admin or Developer, or have Change on its connections): on **Sources**, under **Uploaded
SBOMs**, press **Add SBOM** (or open **Add SBOM** in the Inventory menu, right after Add Repo: the same form; after
**Save** it opens Sources with the new SBOM under Uploaded SBOMs; without the right it says which roles may), choose a CycloneDX or SPDX file, wait until it has uploaded and press
**Save**. Cancel, or choosing another file, discards the upload. When Save is refused because the
upload was used up, press **Save** again: the file is sent again. When Save gets no answer, the page
looks for the saved SBOM; when it cannot find it, it asks you to reload Sources before saving again. Cancel during Save stops
it before the save is sent, if it can; a save already sent still goes through, and the SBOM then appears. The SBOM scans connection then
scans the file like a repository: its card reads "not matched yet" until the first scan's rows
arrive, then "scanned" with the date and time, and the card shows the same counts as a repository's (exploited,
packages · rels · vulns, vulnerabilities by severity, package types; click it for the SBOM tree), and the Dashboard and Vulnerabilities count it as a source
under its file name. **Run scan** scans it again: the card reads "Scanning…" until that scan ends.
Saving it starts a scan of it (the save restarts the connection, which scans at once a target that has not yet scanned well).
When a scan of it fails (a file that is not an SBOM, for instance), the card reads "Scan failed:" and
the reason, beside its last match or "not matched yet", within a few minutes of the save; while a Run
scan runs the card reads "Scanning…" in its place, and the next scan that ends well clears it. Fix the file, then Remove the SBOM and add the fixed one.

**Remove** deletes the SBOM, its stored file, every finding from it and the packages you added to
it by hand (on its Packages tab). When the findings take longer, the page says "<file> removed; its
findings are still being removed" and reloads within a minute; meanwhile that tab shows the card as
"still being removed". A card that reads "its target was removed; its findings are still here" lost
its target (on the connection's Streams list, or a Remove whose findings did not all go); Remove
deletes its findings and its hand-added packages. The hand-added packages go only once the SBOM
itself was removed, so a refused Remove leaves everything you typed; if they could not be deleted
after it, the page says so and the card stays, reading within seconds "its target was removed; its
packages added by hand are still here": press Remove again. The header and the **Uploaded SBOMs** chip count
SBOMs, one per SBOM (not one per row).
Remove is shown only to someone who may both change the SBOM scans connection and delete
hand-added packages; Run scan and Add SBOM need the first alone. Someone with only the first
reads, under the SBOMs, a line naming what Remove needs: ask an Admin of the app for it.
Other members see the uploaded SBOMs and their findings, without buttons.
