---
id: 5
title: Add Repo takes a container image too
status: accepted
date: 2026-12-16
---

## Context
Owning requirement: the platform's REQ-004 CUSTOM-13 (amended by the product owner on
2026-12-16, T1895), designed in its CC-108 (`docs/03_feature_design/connections/custom-connectors.md`
in otdots-ent). Decision 4 brought Add Repo back for repositories only; an image could be added
only on the Connections page (SBOM scans → Streams, Kind image). The product owner asked on
2026-12-16 for many repositories AND images, Add Repo offering Repository or Container image,
Sources' list headed "Added repositories and images", and the empty start kept.

Considered: a second menu item "Add Image" — rejected: one page with a choice is simpler and the
request names Add Repo; keeping images on the Streams list only — rejected by the request.

## Decision
- **Add Repo** asks first "What to scan": **Repository** (decision 4's form, unchanged) or
  **Container image**: the image reference (`alpine:3.20`, `ghcr.io/owner/image:tag`), an optional
  registry user name and an optional registry password or token, and the schedule. No analyser
  boxes for an image: AIBoMGen, SBOM-Augmentor and InfraMapper read a repository's source tree,
  and the connector runs them only for a repository (`otdots.sbom` 1.2.0 `src/sbom/connector.py`).
- The image is saved as decision 4's repository is: `custom_save_stream` with `own:true`, through
  the app, the address `{url:<reference>, url_type:"image", poll_interval_sec, registry_username?}`
  and the password in `secrets.registry_password` — the field names of the connector's manifest
  (`otdots.sbom` 1.2.0 `connector.json`: `registry_username` plain, `registry_password` `x-secret`).
  The page answers "Image added".
- **Duplicates, per kind:** a repository is compared as decision 4 says (loosely, `normTarget`); an
  image reference as written, spaces trimmed — a tag is case-sensitive, and Docker Hub's
  `docker.io/library/` prefix is not normalised (a known limit). An image already added is refused
  "That image is already added: see Sources." A target with no `url_type` (added before) counts as
  a repository.
- **Sources** heads its list "Added repositories and images" and names each target's kind
  (Repository or Image); an image has its last scan and Run Scan like a repository.
- **Products** names an image source `<reference> (image)`. The connector stamps an image's rows'
  `source_url` with the reference as typed and writes its metadata row's `url_type` as `docker`
  (a repository's `github`, as Syft did: `METADATA_URL_TYPE`); the address keeps `image`. Both
  spellings are read.
- The page heading reads "Add a repository or image"; the refusal for a member who may not change
  connections says "Adding a repository or image needs …". The menu name stays "Add Repo".

## Consequences
- Amends decision 4: its Add Repo form, its single duplicate rule and its "That repository is
  already added" now have an image counterpart; the rest of decision 4 stands.
- An image's registry password is the organisation's own data with the target (`own`, never in
  `datum/`, never exported; platform CC-108).
- No migration: images added on the Streams list before already carry `url_type` `image` and now
  show "Image" on Sources.

## Proof
- **SB11** (Tier A, filmed): Add Repo → Container image shows the image
  fields and no analyser boxes; `alpine:3.20` added ("Image added"); the same reference again is
  refused "That image is already added"; Sources lists it as Image under "Added repositories and
  images", Run Scan scans it, its last scan and card show with packages; Products assigns
  `alpine:3.20 (image)` to a component and lists its packages; the target removed afterwards.
- A private image with registry credentials has no Playwright case (no private registry on the QA
  stack): platform NATS `TestNATS_StreamTargetFile` "custom_save_stream adds an image target" saves
  the request Add Repo sends with `registry_username` and the secret `registry_password`, and
  asserts the password is kept as a secret, never in the address.
