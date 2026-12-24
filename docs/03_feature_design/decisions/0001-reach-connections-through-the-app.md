---
id: 1
title: Reach the Syft and Grype connections through the app, never on their own subjects
status: superseded-by-0002
date: 2026-10-04
---

## Context
The repos page talks to two connections directly: it saves and runs Syft scan targets
(`syft_get_stepinfo`, `syft_save_scans`, `syft_run_scan`) and asks Grype to match uploaded
or manual packages (`grype_match`). It used `callNode`, which publishes on the connection's
own subject, `edge.<e>.node.<connection>.view`.

On the org-aware platform (REQ-005 D67) an app session's NATS credential names only this
app's own subjects, so the broker refuses every one of those requests. The platform did not
widen the app session's grant: a connection node cannot tell which app is asking, so a grant
there would let any member reach every connection in the org on that edge (D96). Instead the
AppNode forwards a fixed set of requests, after checking the signed-in member and that the
connection belongs to this app.

## Decision
Every request to a connection goes through the app's own subjects, re-addressed by the
platform's `routeThroughApp` (from `@datumspace/components`, the same function the bundled
Data model and Connections editors use) in `viaApp` (`pagesrc/repos/page.tsx`):

- a read on the connection's `.view` becomes `app_read_forward` on `edge.<e>.node.<app>.view`
  (`syft_get_stepinfo`, `grype_match`);
- an action on its `.edit` becomes `app_connection_forward` on `edge.<e>.node.<app>.edit`
  (`syft_save_scans`, `syft_run_scan`).

`viaApp` refuses to send anything that would leave the app's own subjects. The page never
builds a connection subject for the broker again.

## Consequences
- Adding a repo and running a scan need the member's **Development: control** grant (or
  ownership of the app); a member without it is told so, in the platform's words.
- `grype_match` is refused until the platform puts it on the AppNode's read allow-list
  (plan P1). Until then an SBOM upload is stored but reports "matching failed", and manual
  packages are not matched.
- The AppNode waits 8 s for a forwarded request. A scan answers only when it finishes, so
  "Run scan now" usually reports that the scan is running on the edge rather than its
  result (plan P3). The scan itself is unaffected.
- The live-update signal (`subscribe`) can stay silent in an app (plan P2), so the page
  also polls the newest row of its signal tables every 10 s (60 s until decision 0006).
