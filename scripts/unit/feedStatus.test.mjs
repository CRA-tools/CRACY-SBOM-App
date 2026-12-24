// Unit test of app/lib/feedStatus.ts (REQ-002 R-108, R-114; platform REQ-005 D318 (7), (10); T2124):
// a feed that does not answer (the reference edge stopped) is unavailable, never empty — its CVEs stay
// unasked and the minute's retry is set once; an interrupted pass says so; the retry timer ends when the
// page unmounts; a feed's newest row tells a write time, results only, no rows, or no answer apart.
// Run: npm run test:unit (node's own runner; the .ts is transpiled here).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const here = path.dirname(fileURLToPath(import.meta.url));
const src = fs.readFileSync(path.join(here, "../../app/lib/feedStatus.ts"), "utf8");
const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const lib = await import("data:text/javascript;base64," + Buffer.from(js).toString("base64"));

/** A fake timer pair: what is set, what is cleared, and a way to fire one. */
function fakeTimers() {
  const live = new Map();
  let n = 0;
  return {
    live,
    set: (f) => { const id = ++n; live.set(id, f); return id; },
    clear: (id) => { live.delete(id); },
    fireAll: () => { for (const [id, f] of [...live]) { live.delete(id); f(); } },
  };
}

/** One pass as the page runs it, recording what it reported. */
async function pass(want, query, o = {}) {
  const asked = o.asked ?? new Set();
  const seen = { failed: [], answered: 0, taken: [] };
  const r = await lib.runFeedPass({
    want, query, asked, chunk: o.chunk ?? 2,
    cancelled: o.cancelled ?? (() => false),
    answered: () => { seen.answered++; },
    failed: (why) => { seen.failed.push(why); },
    take: (rows, ids) => { seen.taken.push({ rows, ids: [...ids] }); },
  });
  return { r, asked, seen };
}

test("the reference edge does not answer: unavailable with its reason, no CVE marked asked, the pass not checked", async () => {
  const { r, asked, seen } = await pass(["CVE-1", "CVE-2", "CVE-3"], async () => { throw new Error("timeout waiting for org.ref reply"); });
  assert.deepEqual(r, { failed: true, cancelled: false });
  assert.deepEqual(seen.failed, ["timeout waiting for org.ref reply"]);
  assert.equal(seen.answered, 0);
  assert.equal(asked.size, 0, "no CVE reads as asked, so none reads 'not in KEV' or 'no EPSS score'");
  assert.equal(seen.taken.length, 0);
});

test("a refusal mid-pass keeps the answered chunk and stops: the rest stay unasked for the retry", async () => {
  let calls = 0;
  const { r, asked, seen } = await pass(["CVE-1", "CVE-2", "CVE-3", "CVE-4"], async (ids) => {
    if (calls++ === 0) return [{ cve: ids[0] }];
    throw "no responders";
  });
  assert.equal(r.failed, true);
  assert.deepEqual([...asked], ["CVE-1", "CVE-2"]);
  assert.deepEqual(seen.failed, ["no responders"]);
  assert.equal(seen.answered, 1);
});

test("the feed answers again: every CVE asked once, its rows handed over, nothing failed", async () => {
  const asked = new Set(["CVE-1", "CVE-2"]);
  const { r, seen } = await pass(["CVE-3", "CVE-4", "CVE-5"], async (ids) => ids.map((c) => ({ cve: c })), { asked });
  assert.deepEqual(r, { failed: false, cancelled: false });
  assert.deepEqual([...asked].sort(), ["CVE-1", "CVE-2", "CVE-3", "CVE-4", "CVE-5"]);
  assert.deepEqual(seen.taken.map((t) => t.ids), [["CVE-3", "CVE-4"], ["CVE-5"]]);
  assert.deepEqual(seen.failed, []);
});

test("an interrupted pass (newer scan data, or a retry it overtook) says cancelled and asks no further chunk", async () => {
  let stop = false;
  let calls = 0;
  const { r, asked } = await pass(["CVE-1", "CVE-2", "CVE-3"], async () => { calls++; stop = true; return []; }, { cancelled: () => stop });
  assert.deepEqual(r, { failed: false, cancelled: true });
  assert.equal(calls, 1);
  assert.deepEqual([...asked], ["CVE-1", "CVE-2"], "the answered chunk stays asked; the rest go to the next pass");
});

test("a failure's reason: the message as it came, else 'no answer'", () => {
  assert.equal(lib.feedReason(new Error("refused: reference edge stopped")), "refused: reference edge stopped");
  assert.equal(lib.feedReason("503"), "503");
  assert.equal(lib.feedReason(undefined), "no answer");
  assert.equal(lib.feedReason(new Error("")), "no answer");
});

test("the retry: one timer for any number of failures, fired once a minute later", () => {
  const t = fakeTimers();
  let fired = 0;
  const r = lib.feedRetry(() => { fired++; }, 60_000, t);
  r.schedule(); r.schedule(); r.schedule();
  assert.equal(t.live.size, 1);
  t.fireAll();
  assert.equal(fired, 1);
  assert.equal(r.pending(), false);
  r.schedule();
  assert.equal(t.live.size, 1, "a feed still down after the retry sets the next one");
});

test("the page unmounts: the retry timer is cleared, and a failure after that starts none", () => {
  const t = fakeTimers();
  let fired = 0;
  const r = lib.feedRetry(() => { fired++; }, 60_000, t);
  r.schedule();
  r.clear();
  assert.equal(t.live.size, 0);
  r.schedule();
  assert.equal(t.live.size, 0, "a read that fails after the page went away leaves no timer");
  assert.equal(fired, 0);
});

test("a feed's newest row: a write time, results only, no rows, or no answer", async () => {
  assert.deepEqual(await lib.newestRowState(async () => ({ rows: [{ _system_ts: 1766000000 }] })), { kind: "time", ms: 1766000000000 });
  assert.deepEqual(await lib.newestRowState(async () => ({ rows: [{ _system_ts: "2026-12-18 10:00:00", dateAdded: "2026-12-01" }] })).then((x) => x.kind), "time");
  assert.deepEqual(await lib.newestRowState(async () => ({ rows: [{ cve: "CVE-1", dateAdded: "2026-12-01" }] })), { kind: "results" }, "a feed column is never a write time");
  assert.deepEqual(await lib.newestRowState(async () => ({ rows: [] })), { kind: "empty" });
  assert.deepEqual(await lib.newestRowState(async () => ({})), { kind: "empty" });
  assert.deepEqual(await lib.newestRowState(async () => { throw new Error("timeout"); }), { kind: "unavailable", reason: "timeout" });
});

test("the to-do line while CISA KEV or EPSS holds no rows", () => {
  assert.equal(lib.emptyFeedsLine([]), "");
  assert.equal(lib.emptyFeedsLine(["EPSS"]), "EPSS has no rows yet, so nothing is ranked by it.");
  assert.equal(lib.emptyFeedsLine(["EPSS", "CISA KEV"]), "EPSS and CISA KEV have no rows yet, so nothing is ranked by them.");
});

// T2161, T2189 (REQ-002 R-108, answer A): no all-clear while CISA KEV, EPSS or ENISA EUVD is
// unavailable, unchecked or empty; each feed named once, under its first reason.
test("allClearHold: nothing holds it — the all-clear shows", () => {
  assert.equal(lib.allClearHold({ unavailable: [], unchecked: [], empty: [] }), "");
});

test("allClearHold: ENISA EUVD unavailable, CISA KEV and EPSS answered", () => {
  assert.equal(
    lib.allClearHold({ unavailable: ["ENISA EUVD"], unchecked: [], empty: [] }),
    "ENISA EUVD is unavailable, so nothing is ranked by it until it answers.",
  );
});

test("allClearHold: ENISA EUVD empty or still being checked, CISA KEV and EPSS answered", () => {
  assert.equal(
    lib.allClearHold({ unavailable: [], unchecked: [], empty: ["ENISA EUVD"] }),
    "ENISA EUVD has no rows yet, so nothing is ranked by it.",
  );
  assert.equal(
    lib.allClearHold({ unavailable: [], unchecked: ["ENISA EUVD"], empty: [] }),
    "ENISA EUVD is still being checked, so nothing is ranked by it yet.",
  );
});

test("allClearHold: CISA KEV unavailable and EPSS empty — one sentence per reason, in order", () => {
  assert.equal(
    lib.allClearHold({ unavailable: ["CISA KEV"], unchecked: [], empty: ["EPSS"] }),
    "CISA KEV is unavailable, so nothing is ranked by it until it answers. EPSS has no rows yet, so nothing is ranked by it.",
  );
});

test("allClearHold: a feed is named once, under the first reason that applies", () => {
  assert.equal(
    lib.allClearHold({ unavailable: ["CISA KEV"], unchecked: ["EPSS", "CISA KEV"], empty: ["EPSS", "CISA KEV"] }),
    "CISA KEV is unavailable, so nothing is ranked by it until it answers. EPSS is still being checked, so nothing is ranked by it yet.",
  );
});

test("allClearHold: plural wording", () => {
  assert.equal(
    lib.allClearHold({ unavailable: ["EPSS", "CISA KEV", "ENISA EUVD"], unchecked: [], empty: [] }),
    "EPSS, CISA KEV and ENISA EUVD are unavailable, so nothing is ranked by them until they answer.",
  );
  assert.equal(
    lib.allClearHold({ unavailable: [], unchecked: ["EPSS", "CISA KEV"], empty: [] }),
    "EPSS and CISA KEV are still being checked, so nothing is ranked by them yet.",
  );
  assert.equal(
    lib.allClearHold({ unavailable: [], unchecked: [], empty: ["EPSS", "CISA KEV"] }),
    "EPSS and CISA KEV have no rows yet, so nothing is ranked by them.",
  );
});

// T2178 (REQ-002 R-108): "checked" covers every finding's CVE, the hand-added findings' too. The
// scan pass alone sets its flag only when there are scanned findings (`want` empty and no scanned
// finding → false), so an org whose findings are all hand-added read "still being checked" for good.
test("feedChecked: only hand-added findings — unchecked until their read answered, then the all-clear may show", () => {
  // useSbomData: no scanned finding → its pass flags stay false (scanned: false, scannedAny: false).
  const hold = (manual) => {
    const unchecked = ["EPSS", "CISA KEV", "ENISA EUVD"].filter(() => !lib.feedChecked({ scanned: false, scannedAny: false, seeded: true, manual }));
    return lib.allClearHold({ unavailable: [], unchecked, empty: [] });
  };
  assert.equal(hold("pending"), "EPSS, CISA KEV and ENISA EUVD are still being checked, so nothing is ranked by them yet.");
  assert.equal(hold("asked"), "", "once the hand-added findings' read answered, nothing is still being checked");
  assert.equal(hold("none"), "");
});

test("feedChecked: each side must be done", () => {
  const c = (o) => lib.feedChecked({ scanned: false, scannedAny: false, seeded: true, manual: "none", ...o });
  assert.equal(c({}), true, "no finding at all once the scans loaded");
  assert.equal(c({ seeded: false }), false, "the seed has not ended yet, or failed: seeded stays false (the subscription never sets it)");
  assert.equal(c({ scannedAny: true }), false, "scanned findings not all asked yet");
  assert.equal(c({ scannedAny: true, scanned: true }), true);
  assert.equal(c({ scannedAny: true, scanned: true, manual: "pending" }), false, "a hand-added CVE not answered (or refused)");
  assert.equal(c({ manual: "pending" }), false, "the hand-added findings themselves not read yet (or refused)");
});

test("manualFeedRead: a refused read is unavailable with its reason, never an empty answer", async () => {
  assert.deepEqual(await lib.manualFeedRead(async () => ({ rows: [{ cve: "CVE-1" }] })), { rows: [{ cve: "CVE-1" }] });
  assert.deepEqual(await lib.manualFeedRead(async () => ({})), { rows: [] });
  assert.deepEqual(await lib.manualFeedRead(async () => { throw new Error("no responders"); }), { down: "no responders" });
});

test("manualFeedState: an answered read is asked; a refused one stays pending with its reason", () => {
  const got = [{ rows: [] }, { down: "no responders" }, { rows: [{ cve_id: "CVE-1" }] }];
  assert.deepEqual(lib.manualFeedState(["epss", "kev", "enisa"], got), {
    feed: { epss: "asked", kev: "pending", enisa: "asked" },
    down: { kev: "no responders" },
  });
  assert.deepEqual(lib.manualFeedState(["epss", "kev", "enisa"], [{ rows: [] }, { rows: [] }, { rows: [] }]), {
    feed: { epss: "asked", kev: "asked", enisa: "asked" },
    down: {},
  });
});

test("dashboardFeedLoading: the Exploited (KEV) tile, the Coverage header's exploited count and its \"none known-exploited\" wait for CISA KEV and ENISA EUVD both", () => {
  const L = (kevChecked, kevRows, enisaChecked, enisaRows) => lib.dashboardFeedLoading({ kevChecked, kevRows, enisaChecked, enisaRows });
  // ENISA still being checked (or unavailable: a failed pass leaves it unchecked), CISA KEV answered → no CISA-only count,
  // and no "✓ none known-exploited" (the three read the one `exploited` flag, answer A's reach, T2189).
  assert.deepEqual(L(true, 0, false, 0), { kev: false, enisa: true, epss: true, exploited: true });
  assert.deepEqual(L(false, 0, true, 0), { kev: true, enisa: false, epss: true, exploited: true });
  // Both checked, none of our CVEs on either list (the feeds hold rows) → the tile counts.
  assert.deepEqual(L(true, 0, true, 0), { kev: false, enisa: false, epss: true, exploited: false });
  // Rows already arrived count as answered for each feed's own mark, never for the exploited count: a pass still
  // running, or one that failed after some rows (ENISA unavailable), keeps it waiting.
  assert.deepEqual(L(false, 3, false, 2), { kev: false, enisa: false, epss: true, exploited: true });
  assert.deepEqual(L(true, 3, false, 2), { kev: false, enisa: false, epss: true, exploited: true });
  assert.deepEqual(L(true, 3, true, 2), { kev: false, enisa: false, epss: true, exploited: false });
});

// T2212 (REQ-002 R-108, answer A's reach): the top bar badge, the Sources cards and a source's page
// wait for CISA KEV and ENISA EUVD as the Dashboard does, and the badge says which feed and why.
test("exploitedWait: nothing to wait for once both feeds are checked and neither is unavailable", () => {
  assert.equal(lib.exploitedWait({ kevChecked: true, enisaChecked: true, kevDown: false, enisaDown: false }), "");
});

test("exploitedWait: ENISA EUVD still being checked, or unavailable, CISA KEV answered", () => {
  assert.equal(lib.exploitedWait({ kevChecked: true, enisaChecked: false, kevDown: false, enisaDown: false }), "ENISA EUVD is still being checked");
  assert.equal(lib.exploitedWait({ kevChecked: true, enisaChecked: false, kevDown: false, enisaDown: true }), "ENISA EUVD is unavailable");
  // Unavailable after it was checked still holds the count (answer A: unavailable or not yet checked).
  assert.equal(lib.exploitedWait({ kevChecked: true, enisaChecked: true, kevDown: false, enisaDown: true }), "ENISA EUVD is unavailable");
});

test("exploitedWait: unavailable first, one clause per reason; plural wording", () => {
  assert.equal(lib.exploitedWait({ kevChecked: false, enisaChecked: false, kevDown: true, enisaDown: false }), "CISA KEV is unavailable; ENISA EUVD is still being checked");
  assert.equal(lib.exploitedWait({ kevChecked: false, enisaChecked: false, kevDown: false, enisaDown: false }), "CISA KEV and ENISA EUVD are still being checked");
  assert.equal(lib.exploitedWait({ kevChecked: false, enisaChecked: false, kevDown: true, enisaDown: true }), "CISA KEV and ENISA EUVD are unavailable");
});

// T2223 (REQ-002 R-108, answer A's reach): an empty CISA KEV or ENISA EUVD (read, no rows yet) is no all-clear either.
test("dashboardFeedLoading: CISA KEV or ENISA EUVD checked but holding no rows keeps the exploited count waiting", () => {
  const L = (kevEmpty, enisaEmpty) => lib.dashboardFeedLoading({ kevChecked: true, kevRows: 0, enisaChecked: true, enisaRows: 0, kevEmpty, enisaEmpty });
  assert.deepEqual(L(true, false), { kev: false, enisa: false, epss: true, exploited: true });
  assert.deepEqual(L(false, true), { kev: false, enisa: false, epss: true, exploited: true });
  assert.deepEqual(L(false, false), { kev: false, enisa: false, epss: true, exploited: false });
});

test("exploitedWait: no rows yet, in the to-do list's words, after the other reasons, each feed named once", () => {
  const W = (o) => lib.exploitedWait({ kevChecked: true, enisaChecked: true, kevDown: false, enisaDown: false, ...o });
  assert.equal(W({ enisaEmpty: true }), "ENISA EUVD has no rows yet");
  assert.equal(W({ kevEmpty: true, enisaEmpty: true }), "CISA KEV and ENISA EUVD have no rows yet");
  assert.equal(W({ kevEmpty: true, enisaChecked: false }), "ENISA EUVD is still being checked; CISA KEV has no rows yet");
  // Unavailable or still being checked wins over empty for the same feed.
  assert.equal(W({ kevEmpty: true, kevDown: true }), "CISA KEV is unavailable");
  assert.equal(W({ enisaEmpty: true, enisaChecked: false }), "ENISA EUVD is still being checked");
});

// T2224 (REQ-002 R-108, the product owner's answer B, 2026-12-19): the Remediation worklist's KEV column,
// priority and order while CISA KEV or ENISA EUVD is unavailable, still being checked or empty.
test("worklistRow: a listed CVE reads KEV and P1, wait or not; an unlisted one reads … unless critical", () => {
  const W = "ENISA EUVD is still being checked";
  const R = (o) => lib.worklistRow({ analyser: false, cve: true, severity: "high", listed: false, wait: "", ...o });
  assert.deepEqual(R({ listed: true, wait: W }), { kev: "KEV", prio: "P1" });
  assert.deepEqual(R({ listed: true, severity: "low" }), { kev: "KEV", prio: "P1" });
  assert.deepEqual(R({ wait: W }), { kev: "…", prio: "…" });
  assert.deepEqual(R({ wait: W, severity: "Critical" }), { kev: "…", prio: "P1" });
  assert.deepEqual(R({ wait: W, severity: "medium" }), { kev: "…", prio: "…" });
  // Once the wait ends: —, P1, P2 or P3 as before.
  assert.deepEqual(R({}), { kev: "—", prio: "P2" });
  assert.deepEqual(R({ severity: "critical" }), { kev: "—", prio: "P1" });
  assert.deepEqual(R({ severity: "medium" }), { kev: "—", prio: "P3" });
  // A row with no CVE to check (a GHSA id with none behind it) has nothing to wait for.
  assert.deepEqual(R({ cve: false, wait: W }), { kev: "—", prio: "P2" });
});

test("worklistRow: AI model and Ansible findings keep — and their severity priority throughout", () => {
  const W = "CISA KEV is unavailable";
  assert.deepEqual(lib.worklistRow({ analyser: true, cve: false, severity: "high", listed: false, wait: W }), { kev: "—", prio: "P2" });
  assert.deepEqual(lib.worklistRow({ analyser: true, cve: false, severity: "critical", listed: false, wait: W }), { kev: "—", prio: "P1" });
  assert.deepEqual(lib.worklistRow({ analyser: true, cve: false, severity: "low", listed: true, wait: "" }), { kev: "—", prio: "P3" });
});

test("worklistOrder: while waiting, severity then EPSS, a listed row in its severity group; ranked once, exploited first, when the wait ends", () => {
  // sev: 0 critical, 1 high, 2 medium; -1 none.
  const rows = [
    { id: "high-listed-lowEPSS", analyser: false, listed: true, sev: 1, epss: 0.1 },
    { id: "high-unlisted-highEPSS", analyser: false, listed: false, sev: 1, epss: 0.9 },
    { id: "crit-unlisted", analyser: false, listed: false, sev: 0, epss: 0.2 },
    { id: "medium-listed", analyser: false, listed: true, sev: 2, epss: 0.5 },
    { id: "ai-critical", analyser: true, listed: true, sev: 0, epss: 0.99 },
    { id: "none-sev", analyser: false, listed: false, sev: -1, epss: 0.3 },
  ];
  const ids = (w) => lib.worklistOrder(rows, (r) => r, w).map((r) => r.id);
  const waiting = ids("ENISA EUVD is still being checked");
  assert.deepEqual(waiting, ["crit-unlisted", "ai-critical", "high-unlisted-highEPSS", "high-listed-lowEPSS", "medium-listed", "none-sev"]);
  // The same order whichever exploited feed answered first: the wait's words do not enter the order.
  assert.deepEqual(ids("CISA KEV is unavailable"), waiting);
  assert.deepEqual(ids("CISA KEV and ENISA EUVD have no rows yet"), waiting);
  // Both answered: exploited (KEV) first; an analyser finding is never exploited and has no EPSS.
  assert.deepEqual(ids(""), ["high-listed-lowEPSS", "medium-listed", "crit-unlisted", "ai-critical", "high-unlisted-highEPSS", "none-sev"]);
  // A sorted copy: the input is untouched.
  assert.equal(rows[0].id, "high-listed-lowEPSS");
});

test("cvesFrom: every CVE in cve_urls, and the id itself when it is a CVE; a GHSA id alone gives none", () => {
  assert.deepEqual(lib.cvesFrom({ vulnerability_id: "GHSA-aaaa-bbbb-cccc", cve_urls: "https://nvd.nist.gov/vuln/detail/cve-2024-1 https://x/CVE-2024-22" }), ["CVE-2024-1", "CVE-2024-22"]);
  assert.deepEqual(lib.cvesFrom({ cve_id: "CVE-2023-9" }), ["CVE-2023-9"]);
  assert.deepEqual(lib.cvesFrom({ vulnerability_id: "GHSA-mh6f-8j2x-4483", cve_urls: "" }), []);
});

test("manualCves: the distinct CVEs behind the hand-added findings, a GHSA finding's from its links", () => {
  const rows = [
    { cve: "GHSA-aaaa-bbbb-cccc", vulnerability_id: "GHSA-aaaa-bbbb-cccc", cve_urls: "https://nvd.nist.gov/vuln/detail/CVE-2024-1" },
    { cve: "CVE-2024-1", vulnerability_id: "CVE-2024-1", cve_urls: "" },
    { cve: "GHSA-mh6f-8j2x-4483", vulnerability_id: "GHSA-mh6f-8j2x-4483", cve_urls: "" },
    { cve: "CVE-2024-2", vulnerability_id: "CVE-2024-2" },
  ];
  assert.deepEqual(lib.manualCves(rows), ["CVE-2024-1", "CVE-2024-2"]);
  assert.deepEqual(lib.manualCves([rows[2]]), []);
});

test("worklistLookup: listed when CISA KEV or ENISA lists any CVE behind the row; EPSS the highest score, else null", () => {
  const kev = { "CVE-2024-2": {} }, enisa = { "CVE-2024-3": {} }, epss = { "CVE-2024-1": { epss_score: "0.2" }, "CVE-2024-2": { epss: 0.7 } };
  assert.deepEqual(lib.worklistLookup(["CVE-2024-1", "CVE-2024-2"], kev, enisa, epss), { listed: true, epss: 0.7 });
  assert.deepEqual(lib.worklistLookup(["CVE-2024-3"], kev, enisa, epss), { listed: true, epss: null });
  assert.deepEqual(lib.worklistLookup(["CVE-2024-1"], kev, enisa, epss), { listed: false, epss: 0.2 });
  assert.deepEqual(lib.worklistLookup([], kev, enisa, epss), { listed: false, epss: null });
});

test("remediationCounts: KEV-exploited waits only while a row in scope has a CVE; GHSA rows with none read their count", () => {
  const ghsa = { status: "Open", analyser: false, hasCve: false, listed: false, fixed: false };
  assert.deepEqual(lib.remediationCounts([ghsa, ghsa], "CISA KEV is still being checked"), { open: 2, kev: 0, fix: 0, acc: 0 });
  const rows = [
    ghsa,
    { status: "In progress", analyser: false, hasCve: true, listed: true, fixed: true },
    { status: "Accepted risk", analyser: true, hasCve: false, listed: false, fixed: false },
  ];
  assert.deepEqual(lib.remediationCounts(rows, "waiting"), { open: 2, kev: null, fix: 1, acc: 1 });
  assert.deepEqual(lib.remediationCounts(rows, ""), { open: 2, kev: 1, fix: 1, acc: 1 });
});

// T2302 (REQ-002 R-107): every other count reads a finding through the CVEs behind it.
const nvd = (...ids) => ids.map((c) => "https://nvd.nist.gov/vuln/detail/" + c).join(" ");

test("exploitedCves: a listed CVE past the first in cve_urls counts; a hand-added GHSA finding counts as its CVE; a CVE in two rows once", () => {
  const kev = { "CVE-2024-2": { vendor: "v" } };
  const enisa = { "CVE-2024-9": { euvd_id: "EUVD-1" } };
  const rows = [
    { vulnerability_id: "GHSA-aaaa-bbbb-cccc", cve: "CVE-2024-1", cve_urls: nvd("CVE-2024-1", "CVE-2024-2") }, // scanned, listed CVE second
    { vulnerability_id: "GHSA-dddd-eeee-ffff", cve_urls: nvd("CVE-2024-9") }, // hand-added GHSA, no v.cve
    { vulnerability_id: "CVE-2024-2", cve_urls: "" }, // the same listed CVE in another row
    { vulnerability_id: "GHSA-mh6f-8j2x-4483", cve_urls: "" }, // no CVE behind it
  ];
  const r = lib.exploitedCves(rows, kev, enisa);
  assert.deepEqual([...r.cves].sort(), ["CVE-2024-1", "CVE-2024-2", "CVE-2024-9"]);
  assert.deepEqual([...r.listed].sort(), ["CVE-2024-2", "CVE-2024-9"]);
  // A source of GHSA rows with no CVE behind them has nothing to wait for (no "…" on Products, SB25 step 4).
  assert.equal(lib.exploitedCves([rows[3]], kev, enisa).cves.size, 0);
  assert.equal(lib.exploitedCves([], kev, enisa).listed.size, 0);
});

test("listedRow: the feed row of the first of a row's CVEs the feed lists, else undefined", () => {
  const kev = { "CVE-2024-2": { vendor: "two" }, "CVE-2024-3": { vendor: "three" } };
  assert.deepEqual(lib.listedRow(["CVE-2024-1", "CVE-2024-2", "CVE-2024-3"], kev), { vendor: "two" });
  assert.equal(lib.listedRow(["CVE-2024-1"], kev), undefined);
  assert.equal(lib.listedRow([], kev), undefined);
});

test("topEpssRow: the EPSS row of the highest-scored CVE behind a row, a score of 0 included; undefined when none has one", () => {
  const epss = { "CVE-2024-1": { epss_score: "0.2", percentile: "0.5" }, "CVE-2024-2": { epss_score: "0.7", percentile: "0.9" }, "CVE-2024-4": { epss_score: "0" }, "CVE-2024-5": { epss_score: "" } };
  assert.deepEqual(lib.topEpssRow(["CVE-2024-1", "CVE-2024-2"], epss), { epss_score: "0.7", percentile: "0.9" });
  assert.deepEqual(lib.topEpssRow(["CVE-2024-5", "CVE-2024-4"], epss), { epss_score: "0" });
  assert.equal(lib.topEpssRow(["CVE-2024-3", "CVE-2024-5"], epss), undefined);
  // It picks the same CVE worklistLookup ranks by (T2301).
  assert.equal(lib.worklistLookup(["CVE-2024-1", "CVE-2024-2"], {}, {}, epss).epss, parseFloat(lib.topEpssRow(["CVE-2024-1", "CVE-2024-2"], epss).epss_score));
});

test("rowsByCve: a row under two CVEs is under both, one with none under neither, a CVE in two rows holds both", () => {
  const a = { vulnerability_id: "GHSA-aaaa-bbbb-cccc", cve_urls: nvd("CVE-2024-1", "CVE-2024-2") };
  const b = { vulnerability_id: "CVE-2024-2", cve_urls: "" };
  const c = { vulnerability_id: "GHSA-mh6f-8j2x-4483", cve_urls: "" };
  const m = lib.rowsByCve([a, b, c]);
  assert.deepEqual([...m.keys()], ["CVE-2024-1", "CVE-2024-2"]);
  assert.deepEqual(m.get("CVE-2024-1"), [a]);
  assert.deepEqual(m.get("CVE-2024-2"), [a, b]);
});

test("sourceCsvLine: the feed columns read through the CVEs behind a row, every CVE in the cves column, cves last", () => {
  assert.equal(lib.SOURCE_CSV_HEADER.at(-1), "cves");
  assert.equal(lib.SOURCE_CSV_HEADER.length, 20);
  const look = {
    kev: { "CVE-2024-2": { vendor: "Acme", product: "Widget", date_added: "2024-05-01" } },
    enisa: { "CVE-2024-2": { euvd_id: "EUVD-2", base_score: "9.8", exploited_since: "2024-04-30", epss: "0.1" } },
    epss: { "CVE-2024-1": { epss_score: "0.2", percentile: "0.5" }, "CVE-2024-2": { epss_score: "0.7", percentile: "0.9" } },
  };
  // A scanned GHSA row whose listed CVE is the second in cve_urls (the case R-107 names).
  const v = { cve: "CVE-2024-1", vulnerability_id: "GHSA-aaaa-bbbb-cccc", severity: "High", score: "8.1", cve_urls: nvd("CVE-2024-1", "CVE-2024-2"), fixed_version: "1.2.3", description: 'a "quoted" word', source_url: "https://github.com/o/r" };
  const cells = lib.sourceCsvLine(v, look, "lib@1.0.0", "runtime").split(",");
  assert.equal(cells.length, lib.SOURCE_CSV_HEADER.length);
  const col = (name) => cells[lib.SOURCE_CSV_HEADER.indexOf(name)];
  assert.equal(col("cve_id"), '"CVE-2024-1"');
  assert.equal(col("ghsa_id"), '"GHSA-aaaa-bbbb-cccc"');
  assert.equal(col("epss_score"), '"0.7"');
  assert.equal(col("percentile"), '"0.9"');
  assert.equal(col("cisa_kev"), "yes");
  assert.equal(col("cisa_vendor"), '"Acme"');
  assert.equal(col("cisa_date_added"), '"2024-05-01"');
  assert.equal(col("enisa_kev"), "yes");
  assert.equal(col("enisa_euvd"), '"EUVD-2"');
  assert.equal(col("package"), '"lib@1.0.0"');
  assert.equal(col("description"), '"a ""quoted"" word"');
  assert.equal(col("ci_context"), '"runtime"');
  assert.equal(col("cves"), '"CVE-2024-1 CVE-2024-2"');
  // A row no feed lists, with no CVE behind it: no marks, empty feed cells, an empty cves cell.
  const g = lib.sourceCsvLine({ vulnerability_id: "GHSA-mh6f-8j2x-4483", cve_urls: "" }, look, "", "").split(",");
  const gc = (name) => g[lib.SOURCE_CSV_HEADER.indexOf(name)];
  assert.equal(gc("cisa_kev"), "no");
  assert.equal(gc("enisa_kev"), "no");
  assert.equal(gc("epss_score"), '""');
  assert.equal(gc("cves"), '""');
});

test("vulnsCsvLine: the Vulnerabilities page's CSV line, the same cells exportCsv wrote before T2311, cves last", () => {
  assert.deepEqual([...lib.VULNS_CSV_HEADER], ["cve", "severity", "cvss", "epss", "cisa_kev", "enisa", "repo", "package", "version", "path", "fix", "ci_context", "cves"]);
  // The page's own builder before T2311 moved it here (pagesrc/repos/page.tsx VulnsPage exportCsv, T2302).
  const before = (a, o, ci) => {
    const esc = (s) => `"${String(s == null ? "" : s).replace(/"/g, '""')}"`;
    return [esc(a.id), esc(a.sev), a.score || "", a.epss || "", a.cisa ? "yes" : "no", a.enisa ? "yes" : "no", esc(o.repoLabel), esc(o.pkg), esc(o.version), esc(o.path), esc(o.fix), esc(ci), esc(a.cves.join(" "))].join(",");
  };
  // A GHSA entry read through two CVEs, CISA KEV listing the second; a quote and a comma in its cells.
  const a = { id: "GHSA-aaaa-bbbb-cccc", sev: "High", score: 8.1, epss: 0.7, cisa: true, enisa: false, cves: ["CVE-2024-1", "CVE-2024-2"] };
  const o = { repoLabel: "o/r", pkg: 'lib "x", y', version: "1.0.0", path: "/go.sum", fix: "1.2.3" };
  const line = lib.vulnsCsvLine(a, o, "ci-workflow");
  assert.equal(line, before(a, o, "ci-workflow"));
  assert.equal(line, '"GHSA-aaaa-bbbb-cccc","High",8.1,0.7,yes,no,"o/r","lib ""x"", y","1.0.0","/go.sum","1.2.3","ci-workflow","CVE-2024-1 CVE-2024-2"');
  // An entry with no CVE behind it, no score and no EPSS, an occurrence with missing fields: empty cells, never "undefined".
  const g = { id: "GHSA-mh6f-8j2x-4483", sev: "Critical", score: 0, epss: 0, cisa: false, enisa: false, cves: [] };
  const line2 = lib.vulnsCsvLine(g, {}, "");
  assert.equal(line2, before(g, {}, ""));
  assert.equal(line2, '"GHSA-mh6f-8j2x-4483","Critical",,,no,no,"","","","","","",""');
});

test("threatIntelEmpty: not-matched words first, then no CVE behind the findings, then no findings", () => {
  const none = { words: "", partial: "" };
  // Findings in scope, none with a CVE behind it (every one a GHSA id): the new words, never "Add a repository".
  const g = lib.threatIntelEmpty({ findings: 3, notMatched: none });
  assert.equal(g.words, lib.TI_NO_CVES);
  assert.equal(g.noCves, true);
  assert.match(g.words, /^No CVEs behind the findings in scope: /);
  assert.doesNotMatch(g.words, /Add a repository/);
  // No findings: the words as before.
  assert.deepEqual(lib.threatIntelEmpty({ findings: 0, notMatched: none }), { words: "No CVEs in scope yet. Add a repository from Add Repo, then Run Scan on Sources.", noCves: false });
  // The scanner could not match: its words first, with findings or without, after "N of M sources matched".
  const nm = { words: "Not matched: Match vulnerabilities is off on the connection", partial: "1 of 2 sources matched" };
  assert.deepEqual(lib.threatIntelEmpty({ findings: 3, notMatched: nm }), { words: "1 of 2 sources matched · Not matched: Match vulnerabilities is off on the connection", noCves: false });
  assert.deepEqual(lib.threatIntelEmpty({ findings: 0, notMatched: { words: nm.words, partial: "" } }), { words: nm.words, noCves: false });
});

// The page's own three lookups, cut out of pagesrc/repos/page.tsx and run with a small stand-in for React:
// a state change runs the effect again when one of its dependencies changed, after its cleanup.
const pageSrc = fs.readFileSync(path.join(here, "../../pagesrc/repos/page.tsx"), "utf8");
const FEEDS = [
  { name: "EPSS", v: "epss", S: "Epss", consts: { EPSS_TS: "t", EPSS_CVE_TAG: "c", EPSS_SCORE_TAG: "s", EPSS_PCT_TAG: "p" }, row: (cve) => ({ cve, epss: "0.9" }) },
  { name: "CISA KEV", v: "kev7", S: "Kev7", consts: { KEV7_TS: "t", KEV7_CVE_TAG: "c", KEV7_VENDOR_TAG: "v", KEV7_PROD_TAG: "p", KEV7_DATE_TAG: "a", KEV7_DUE_TAG: "d" }, row: (cve) => ({ cveID: cve }) },
  { name: "ENISA EUVD", v: "enisa", S: "Enisa", consts: { ENISA_TS: "t" }, row: (cve) => ({ cve_id: cve }) },
];

function lookup(feed, vulns) {
  const { v, S } = feed;
  const from = pageSrc.indexOf(`useEffect(()=>{\n    if(!natsClient?.queryData||${v}Busy.current)return;`);
  const end = `},[natsClient,vulns,${v}Pass,feedRetry]);`;
  const to = pageSrc.indexOf(end, from);
  assert.ok(from > 0 && to > from, `${feed.name}'s lookup is found in pagesrc/repos/page.tsx`);
  const effect = ts.transpileModule(pageSrc.slice(from, to + end.length), { compilerOptions: { target: ts.ScriptTarget.ES2022 } }).outputText;

  const asks = []; // one per request: { ids, answer() }
  const natsClient = { queryData: ({ query }) => new Promise((resolve) => asks.push({ ids: query.filter.value, answer: (ids = query.filter.value) => resolve({ rows: ids.map(feed.row) }) })) };
  const state = { vulns, pass: 0, shown: {}, checked: false, unchecked: 0, feedRetry: 0, scheduled: 0, now: 0 };
  const refs = { [`${v}Map`]: { current: {} }, [`${v}Queried`]: { current: new Set() }, [`${v}Busy`]: { current: false }, [`${v}Again`]: { current: false },
    epssNoRow: { current: new Map() }, retry: { current: { schedule: () => { state.scheduled++; } } } };
  const set = { [`set${S}Checked`]: (x) => { state.checked = x; if (!x) state.unchecked++; }, [`set${S}Pass`]: (f) => { state.pass = f(state.pass); queueMicrotask(render); } };
  // The page's own reask, with the other two feeds' names left undefined.
  const reask = (() => {
    const at = pageSrc.indexOf("const reask=useCallback("), stop = pageSrc.indexOf("},[]);", at);
    assert.ok(at > 0 && stop > at, "reask is found in pagesrc/repos/page.tsx");
    const js = ts.transpileModule(pageSrc.slice(at, stop + 6), { compilerOptions: { target: ts.ScriptTarget.ES2022 } }).outputText;
    const names = FEEDS.flatMap((f) => [`set${f.S}Checked`, `${f.v}Busy`, `${f.v}Again`, `${f.v}Queried`, `set${f.S}Pass`]).concat("epssNoRow");
    const got = { ...refs, ...set };
    return new Function("useCallback", ...names, `${js}\nreturn reask;`)((fn) => fn, ...names.map((n) => got[n]));
  })();
  let deps, cleanup;
  const render = () => {
    const scope = {
      ...feed.consts, ...refs, Date: { now: () => state.now }, natsClient, vulns: state.vulns, feedRetry: state.feedRetry, [`${v}Pass`]: state.pass,
      runFeedPass: lib.runFeedPass, feedAnswered: () => {}, feedFailed: () => {},
      [`set${S}Lookup`]: (x) => { state.shown = x; }, ...set,
      useEffect: (fn, next) => {
        if (deps && next.every((d, i) => Object.is(d, deps[i]))) return;
        cleanup?.(); deps = next; cleanup = fn();
      },
    };
    new Function(...Object.keys(scope), effect)(...Object.values(scope));
  };
  render();
  return { asks, state, reask: () => reask({ epss: "epss", kev7: "kev", enisa: "enisa" }[v]), reload: (next) => { state.vulns = next; render(); }, minute: () => { state.now += 60_000; state.feedRetry++; render(); }, settle: () => new Promise((r) => setTimeout(r, 5)) };
}
const finding = (i, id = `GHSA-${i}`) => ({ vulnerability_id: id, cve_urls: `https://nvd.nist.gov/vuln/detail/CVE-2025-${1000 + i}` });
const findings = Array.from({ length: 185 }, (_, i) => finding(i));

for (const feed of FEEDS) {
  test(`${feed.name}: findings reloaded while the lookup runs — every row is shown, then the feed is checked`, async () => {
    const p = lookup(feed, findings);
    assert.equal(p.asks.length, 1);
    p.reload([...findings, finding(0, "GHSA-NEW")]); // the same CVEs, one more finding behind the first
    p.asks[0].answer();
    await p.settle();
    assert.equal(p.asks.length, 1, "no CVE is asked twice");
    assert.equal(Object.keys(p.state.shown).filter((k) => k.startsWith("CVE-")).length, 185);
    assert.equal(p.state.checked, true);
  });

  test(`${feed.name}: a reload that brings a new CVE — the rows held are shown, not checked until the new one answered`, async () => {
    const p = lookup(feed, findings);
    p.reload([...findings, finding(500)]);
    p.asks[0].answer();
    await p.settle();
    assert.equal(Object.keys(p.state.shown).filter((k) => k.startsWith("CVE-")).length, 185);
    assert.equal(p.state.checked, false);
    assert.deepEqual(p.asks[1].ids, ["CVE-2025-1500"]);
    p.asks[1].answer();
    await p.settle();
    assert.equal(Object.keys(p.state.shown).filter((k) => k.startsWith("CVE-")).length, 186);
    assert.equal(p.state.checked, true);
  });

  test(`${feed.name}: no reload — every row is shown and the feed is checked`, async () => {
    const p = lookup(feed, findings);
    p.asks[0].answer();
    await p.settle();
    assert.equal(Object.keys(p.state.shown).filter((k) => k.startsWith("CVE-")).length, 185);
    assert.equal(p.state.checked, true);
  });
}

const EPSS = FEEDS[0];
const cves = (p) => Object.keys(p.state.shown).filter((k) => k.startsWith("CVE-")).length;

test("EPSS: an answer without rows (the table is being filled) is asked again each minute until rows come", async () => {
  const p = lookup(EPSS, findings);
  for (let i = 0; i < 3; i++) {
    p.asks[i].answer([]);
    await p.settle();
    assert.equal(p.asks.length, i + 1, "asked again only a minute later");
    assert.equal(p.state.scheduled, i + 1);
    assert.equal(p.state.checked, i > 0, "still being checked until asked a second time");
    p.minute();
    assert.equal(p.asks[i + 1].ids.length, 185);
  }
  p.asks[3].answer();
  await p.settle();
  assert.equal(cves(p), 185);
  assert.equal(p.state.checked, true);
  assert.equal(p.state.unchecked, 3, "before the first ask, after it, and at the first repeat: never again");
  assert.equal(p.state.scheduled, 3, "nothing left to ask");
});

test("EPSS: a CVE missing from a part answer is asked again once, then left without a score", async () => {
  const p = lookup(EPSS, findings);
  p.asks[0].answer(p.asks[0].ids.slice(0, 100));
  await p.settle();
  assert.equal(cves(p), 100);
  assert.equal(p.state.checked, false);
  p.minute();
  assert.deepEqual(p.asks[1].ids, p.asks[0].ids.slice(100));
  p.asks[1].answer(p.asks[1].ids.slice(0, 84)); // one CVE EPSS does not score
  await p.settle();
  assert.equal(cves(p), 184);
  assert.equal(p.state.checked, true);
  assert.equal(p.state.scheduled, 1, "the CVE without a score is not asked a third time");
  p.minute();
  assert.equal(p.asks.length, 2);
});

// REQ-002 R-115: the table turned from empty to filled after both asks found nothing.
test("EPSS: asked twice while its table was empty, then the table fills — every CVE is asked again, twice where it gives no score", async () => {
  const p = lookup(EPSS, findings);
  p.asks[0].answer([]);
  await p.settle();
  p.minute();
  p.asks[1].answer([]);
  await p.settle();
  assert.equal(p.state.checked, true, "asked twice: checked, against an empty table");
  p.reask();
  assert.equal(p.state.checked, false, "unchecked at once");
  await p.settle();
  assert.equal(p.asks.length, 3);
  assert.equal(p.asks[2].ids.length, 185, "every CVE again");
  p.asks[2].answer(p.asks[2].ids.slice(1)); // one CVE EPSS does not score
  await p.settle();
  assert.equal(cves(p), 184);
  assert.equal(p.state.checked, false, "its count starts again: one ask of the filled table is not enough");
  p.minute();
  assert.deepEqual(p.asks[3].ids, p.asks[2].ids.slice(0, 1));
  p.asks[3].answer([]);
  await p.settle();
  assert.equal(p.state.checked, true);
});

test("EPSS: the table fills while a pass runs — that pass ends unchecked and every CVE is asked again", async () => {
  const p = lookup(EPSS, findings);
  p.reask();
  await p.settle();
  assert.equal(p.asks.length, 1, "not beside the running pass");
  p.asks[0].answer([]);
  await p.settle();
  assert.equal(p.state.checked, false);
  assert.equal(p.asks.length, 2);
  assert.equal(p.asks[1].ids.length, 185);
  p.asks[1].answer();
  await p.settle();
  assert.equal(cves(p), 185);
  assert.equal(p.state.checked, true);
});

test("EPSS: a reload just after a part answer does not use up the repeat", async () => {
  const p = lookup(EPSS, findings);
  p.asks[0].answer(p.asks[0].ids.slice(0, 100));
  await p.settle();
  p.state.now += 1_000;
  p.reload([...findings]); // the same CVEs, still inside the fill
  assert.equal(p.asks.length, 1, "nothing is due yet");
  assert.equal(p.state.checked, false);
  p.reload([...findings, finding(500)]);
  assert.deepEqual(p.asks[1].ids, ["CVE-2025-1500"], "only the new CVE is asked");
  p.asks[1].answer();
  await p.settle();
  assert.equal(p.state.checked, false);
  p.minute();
  assert.deepEqual(p.asks[2].ids, p.asks[0].ids.slice(100));
  p.asks[2].answer();
  await p.settle();
  assert.equal(cves(p), 186);
  assert.equal(p.state.checked, true);
});

test("EPSS: a retry that comes early waits its minute out", async () => {
  const p = lookup(EPSS, findings);
  p.asks[0].answer([]);
  await p.settle();
  p.state.now += 5_000; p.state.feedRetry++; // another feed's timer
  p.reload([...findings]);
  assert.equal(p.asks.length, 1);
  assert.equal(p.state.scheduled, 2, "the timer is started again");
  p.minute();
  assert.equal(p.asks.length, 2);
});

// R-115: the EPSS badge and the "EPSS ≥ 50%" tile, as the page computes them (feedChecked, then the mark).
test("dashboardFeedLoading: EPSS with nothing to score is ready; with a CVE it waits for the second ask, a table with rows and an answer", () => {
  const E = ({ scannedAny = true, scanned = true, seeded = true, manual = "none", rows = 0, hasCve = true, down = false, table = "rows" }) =>
    lib.dashboardFeedLoading({ kevChecked: true, kevRows: 0, enisaChecked: true, enisaRows: 0,
      epssChecked: lib.feedChecked({ scanned, scannedAny, seeded, manual }), epssRows: rows, epssWait: hasCve && (down || table !== "rows") }).epss;
  // No finding at all: ready, whatever its table holds; not before the stored findings were read.
  assert.equal(E({ scannedAny: false, scanned: false, hasCve: false, table: "empty" }), false);
  assert.equal(E({ scannedAny: false, scanned: false, hasCve: false, table: "pending" }), false);
  assert.equal(E({ scannedAny: false, scanned: false, hasCve: false, seeded: false }), true);
  assert.equal(E({ scannedAny: false, scanned: false, manual: "pending" }), true);
  // Asked once, the second ask due (firstRepeatDone is false): waits.
  assert.equal(E({ scanned: false }), true);
  // Asked twice: table empty, then refused, not known yet → waits; filled and no score → 0.
  assert.equal(E({ table: "empty" }), true);
  assert.equal(E({ down: true }), true);
  assert.equal(E({ table: "pending" }), true);
  assert.equal(E({}), false);
  // Table filled since, not asked since: reask("epss") marked it unchecked before "rows" landed.
  assert.equal(E({ scanned: false, table: "rows" }), true);
  // A score it gave shows at once.
  assert.equal(E({ scanned: false, rows: 1, table: "pending" }), false);
});

// R-116: the Feeds page's Grype row.
test("grypeDbStatus: the reported build time and record count, never a stand-in", () => {
  const S = (v) => lib.grypeDbStatus({ text: typeof v === "string" ? v : JSON.stringify(v) });
  assert.equal(lib.GRYPE_DB_FRESH_H, 120);
  assert.deepEqual(S({ built: "2026-12-24T06:30:00Z", rows: 912345, reason: "" }), { built: Date.UTC(2026, 11, 24, 6, 30), rows: 912345, reason: "" });
  assert.deepEqual(S({ built: "2026-12-24T06:30:00Z", rows: null, reason: "not counted" }), { built: Date.UTC(2026, 11, 24, 6, 30), rows: null, reason: "not counted" });
  assert.deepEqual(S({ built: "", rows: null, reason: "no copy yet" }), { built: null, rows: null, reason: "no copy yet" });
  assert.match(lib.grypeDbStatus(null).reason, /^not reported: the SBOM scans connection/);
  for (const bad of ["", "nope", "null", "[]", "7", "{}", JSON.stringify({ built: "yesterday", rows: 3 })]) assert.deepEqual(S(bad), { built: null, rows: null, reason: "not readable" });
  assert.deepEqual(lib.grypeDbStatus({ text: undefined }), { built: null, rows: null, reason: "not readable" });
  for (const rows of ["867585", -1, 1.5]) assert.equal(S({ built: "2026-12-24T06:30:00Z", rows }).rows, null);
});
