# CRACY SBOM — documentation map

This folder is the app's own documentation, laid out the way the platform documents
itself. It travels with the app in git. Read the relevant part before changing the
app; update it as part of the change. It belongs to this app: the platform writes it
once, at creation, and never rewrites it — except the two generated inventories in
`02_system_architecture/`.

The older `.arch/` tree (architecture memory from the first scaffold) was removed on
2026-12-17: the edge no longer writes it, and this folder holds everything it held.

| Folder | Holds | Written |
|---|---|---|
| `01_requirements/` | what the app must do — `REQ-NNN-<feature>.md`, each requirement an `R-NNN` table row | **before** code |
| `02_system_architecture/` | the app map (`README.md`), plus the generated `_pages.md` and `_datamodel.md` | after code |
| `03_feature_design/` | one `<entity-or-module>.md` per entity/module (with `sources:`), and `decisions/` | **before** code |
| `04_implementation_plan/` | `backlog.md` — built vs planned, open items | after code |
| `05_user_documentation/` | how a person uses the app | after code |

[DEVELOPING.md](DEVELOPING.md) says how to build, test and import the app by hand.

Each folder has a `README.md` saying what belongs there and a `_TEMPLATE.md` to copy.
Never fill a `_TEMPLATE.md` in place.

## Current documents, per feature

| Feature | Requirement | Design | Guide |
|---|---|---|---|
| Org-aware platform migration | — | `03_feature_design/decisions/0001-reach-connections-through-the-app.md` (superseded by 0002) | — |
| Scans on the SBOM connector | platform REQ-004 CUSTOM-12, CUSTOM-13, CUSTOM-21 (Add SBOM) | `03_feature_design/decisions/0002-scan-on-the-sbom-connector.md`; `decisions/0004-scan-several-repositories-side-by-side.md`; `decisions/0005-add-repo-takes-a-container-image.md` | — |
| CI workflow labels and CI components in exports | `01_requirements/REQ-002` R-112, `REQ-003` R-211 | `03_feature_design/VulnerabilityFinding.md` (CI workflow context), `SbomExport.md` (CI workflow components) | `05_user_documentation/triaging-vulnerabilities.md`, `exporting-an-sbom.md`, `reading-the-dashboard.md` |
| Scan analysers (AI models, Python usage, Ansible) | `01_requirements/REQ-001` R-012 – R-016, `REQ-002` R-111, `REQ-003` R-209 | `03_feature_design/AnalyserResult.md`, `decisions/0003-show-analyser-boxes-and-the-edges-refusal.md` (superseded by 0002: the analysers run on the SBOM connector) | `05_user_documentation/scanning-a-repository.md`, `exporting-an-sbom.md`, `triaging-vulnerabilities.md` |

## The order

**requirement → design → code → architecture/plan/guide.** A change to app code
(`pagesrc/`, the page routes under `app/app/<slug>/`, `datum/` or `scripts/`) starts
with a change to `01_requirements/` or `03_feature_design/`, and is finished when
`02_system_architecture/`, `04_implementation_plan/` or `05_user_documentation/`
describes it.

## READ (before building)
1. `02_system_architecture/README.md` — modules, statuses, key decisions.
2. The requirement and the `03_feature_design/<entity>.md` for what you are building.
3. `03_feature_design/decisions/` if the change touches a settled choice — do not
   re-litigate it.

## WRITE (with each meaningful change)
- **Requirement** — add or change an `R-NNN` row in `01_requirements/`. A `[R-NNN]`
  cited anywhere must be defined there.
- **Design** — `03_feature_design/<entity>.md`: set `status`, fill the sections, set
  `sources:` to the real repo paths. Copy `_TEMPLATE.md` for a new one.
- **Decision** — a non-obvious choice gets `03_feature_design/decisions/NNNN-*.md`.
  Append-only: supersede, never edit.
- **Map** — `02_system_architecture/README.md`: add or flip the module's row.
- **Backlog** — `04_implementation_plan/backlog.md`: move done items, note gaps.

## GENERATED — never edit
The edge regenerates these; they are the guaranteed floor of what exists.
- `02_system_architecture/_pages.md` — pages and their files (on every page save/remove).
- `02_system_architecture/_datamodel.md` — TableSpaces and tags (whenever the model is
  written to the repo).

## Committing
Documentation goes in the same commit as the code it describes.
