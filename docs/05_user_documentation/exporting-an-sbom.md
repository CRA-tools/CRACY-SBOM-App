# Exporting an SBOM

Who: operator · Page: Export SBOM

## Steps
1. Open **Export SBOM**.
2. Find the repository. Wait until it says **COMPLETE**; while it says **SCANNING**
   with a percentage, not all of its rows have loaded yet.
3. For SPDX, click **SPDX**. For CycloneDX, choose what the file holds in the list
   beside **CycloneDX 1.6** — **SBOM**, **SBOM + AI BOM** or **AI BOM** — then click
   **CycloneDX 1.6**. The two AI choices are greyed when AIBoMGen found
   no models in this repository (or is off for it).

## What you see
Your browser downloads `<repo>-spdx.json`, or the CycloneDX 1.6 file
`<repo>-cyclonedx-1.6.json` (SBOM), `<repo>-sbom-aibom.json` or `<repo>-aibom.json`.
The CycloneDX file includes the vulnerabilities with CVSS, EPSS and KEV/ENISA flags
(not in AI BOM, which holds the models only); its AI BOM part lists each AI model
AIBoMGen found as a `machine-learning-model` component, its Hugging Face commit as the property
`huggingface:revision` (never as a SHA-1 hash) and the SHA-256 digests Hugging Face gives for its weight files
(each digest once, so identical files share one; at most 100). `huggingface:weight-files` is the number of
weight files in the file list Hugging Face gave, counted before identical digests are joined and before the cap of
100 (so it can be larger than the number of digests); it reads `N+` when the list was longer than AIBoMGen reads, and
it is absent when the list was not read. The SPDX file (2.3) lists
packages, licences and relationships, with vulnerabilities as annotations. There is no
CycloneDX 1.5 export any more: it held the same as **SBOM**.

Every file also records who made it and how: the tool and its version (VulnMgt, by LSEC), the
author (LSEC), whether it was made from source code (*before build*, a GitHub
repository) or from an image (*after build*, a Docker image), and its **SBOM version**.
Each download of a repository counts up — 1, 2, 3 — whichever format you pick, and its
CycloneDX files keep the same serial number, so a later file is a newer version of the
same SBOM. If the app cannot record the version, the row says "Could not record the SBOM
version" and nothing downloads; try again.

GitHub Actions used in CI workflows are marked as build tooling. In CycloneDX the ones
from a workflow that does not run in this repository (e.g. in a submodule) have
`"scope": "excluded"`; the ones from the repository's own workflow have no scope, so
your tools still count them. Both have the properties `vulnmgt:context` = `ci-workflow`,
`vulnmgt:workflow` (the workflow file) and `vulnmgt:runs-in-repo` (`false` when the file
is outside the repository's own `.github/workflows/`, e.g. in a submodule); their
vulnerabilities carry the same properties. In SPDX the repository is a root package that
the document describes, each action is `BUILD_TOOL_OF` it, and the action's comment and
vulnerability annotations name the workflow file. Nothing is marked "not affected": that
stays your decision on the Remediation page.

Only scanned repositories are listed. For uploaded SBOMs or a filtered
list of findings, use **Export CSV** on the Vulnerabilities page or on the source's
own page.
