---
entity: Product
module: Inventory
status: built
requirements: [R-201, R-202, R-203]
sources:
  - pagesrc/repos/page.tsx
  - datum/tags/CRACY SBOM/products.json
  - datum/tags/CRACY SBOM/components.json
  - datum/tags/CRACY SBOM/source_assignment.json
depends_on: [ScanSource, UploadedSbom]
decisions: []
updated: 2026-09-30
---

# Product

A product the organisation ships, split into components, each of which is built
from one or more sources (scanned repos or uploaded SBOMs). It rolls findings up
from sources to components to products.

## Fields

`products` (Records): `product_id` (`prod:` + base-36 time + 4 random chars),
`name` (required), `version`, `description`, `created_at` (ISO).

`components` (Records): `component_id` (`comp:` + …), `name` (required),
`product_id`, `type` (free text, e.g. service, library), `created_at`.

`source_assignment` (Records): `source_url`, `component_id`, `product_id`.

## Rules

- Loaded together on open: up to 1,000 products, 2,000 components, 5,000
  assignments (`ProductsPage.load`, `pagesrc/repos/page.tsx:1133`).
- Create product / component and assign a source with `createRecord`
  (`:1146-1148`). Unassign deletes the assignment **by `source_url`** (`:1149`).
- Delete product removes its assignments, its components, then the product, after
  a confirm (`:1150`). Delete component removes its assignments then the component
  (`:1151`).
- Roll-up (`:1138-1141`): severity counts and exploited counts per source, summed
  per component and per product. A product card's left border takes the worst
  severity present.
- "Unassigned" lists sources that appear in no assignment (`:1145`).

## Relationships

- Product 1 → N components; component 1 → N sources via `source_assignment`.
- Because unassign and delete work by `source_url`, a source effectively belongs to
  at most one component (inferred; nothing prevents a second assignment row, but
  removing one removes every row for that source).

## Known gaps

- Exploited counts per repo use CISA KEV only (`:1140`), unlike the rest of the app.
