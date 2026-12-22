# Feature design

What the app IS, one file per entity or module — written **before** the code.

Copy `_TEMPLATE.md` to `<entity>.md`. Every `## ` section in the template is required,
and `sources:` must name repo paths that exist: the guard checks both, and every page
under `pagesrc/` must be in some design's `sources:`.

`decisions/` holds append-only decision records (`NNNN-<title>.md`, from
`decisions/_TEMPLATE.md`). Supersede a decision with a new one; never edit an old one.
