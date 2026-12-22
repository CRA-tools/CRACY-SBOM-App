---
entity: # PascalCase name, e.g. Equipment
module: # which module this belongs to
status: planned # planned | building | built
requirements: [] # R-NNN ids this implements
sources: [] # repo paths this doc describes — the verifier diffs against these
depends_on: [] # other entities/designs this relies on
decisions: [] # decision ids that shaped this (e.g. [1, 4])
updated: # date of last change
---

# <Entity>

_One line: what this entity is and why it exists._

## Fields
| Field | Type | Req | Validation |
|-------|------|-----|-----------|
| | | | |

## Rules
- _(invariants, cross-field constraints, lifecycle rules)_

## Relationships
- _(FKs in / out, cardinality)_
