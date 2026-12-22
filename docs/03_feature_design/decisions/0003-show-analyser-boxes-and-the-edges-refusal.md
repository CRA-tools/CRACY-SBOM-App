---
id: 3
title: Always show the three analyser boxes and let the edge refuse
status: superseded
date: 2026-11-18
---

> Superseded by decision 2 (2026-12-16): the app has no Add Repository form; the analysers
> are the boxes of a target on the SBOM scans connection (the app's Connections page), and
> the connector writes a refused analyser as its Analyser status row. Numbered 2 on `main`,
> where it was written beside decision 2 on another branch; renumbered 3 when they met.

## Context
The edge says which analysers it can run on the step-2 reply of `syft_get_stepinfo`, in
`meta.analysers_available`. The console's wizard reads it to grey out a box. The app reaches
the Syft connection through `viaApp` → `callNodeVerb` (decision 1), and `callNodeVerb`
returns only the reply's `data`, so the page cannot see `meta`. Options were: change the
platform helper first, guess from the edge's version, or always show the boxes and rely on
the save's refusal.

## Decision
The Add Repository form always shows the three boxes for a GitHub target. When the edge
cannot run a ticked analyser (not installed, not licensed, no scan sandbox), its refusal of
`syft_save_scans` is shown in its own words and the target is not added. Taken under the
product owner's standing instruction of 2026-11-17 to take the recommended actions.

## Consequences
- A person may tick a box the edge then refuses; the sentence says why and what to do.
- When the platform passes `meta` on through `callNodeVerb`, a new decision can grey the
  boxes instead.
