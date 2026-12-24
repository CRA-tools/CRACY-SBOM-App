// Unit test of app/lib/sbomTargets.ts's Remove (REQ-001 R-009, answer A):
// an uploaded SBOM's hand-added packages go with it, only once its target's
// remove succeeded (T1935, as a repository's).
// Run: npm run test:unit (node's own runner; the .ts is transpiled here).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const here = path.dirname(fileURLToPath(import.meta.url));
async function load(rel) { // an import-free .ts module of the app, transpiled
  const src = fs.readFileSync(path.join(here, rel), "utf8");
  const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
  return import("data:text/javascript;base64," + Buffer.from(js).toString("base64"));
}
const lib = await load("../../app/lib/sbomTargets.ts");
const home = await load("../../app/lib/homeSections.ts");

const A = "t" + "a".repeat(32), B = "t" + "b".repeat(32);
const PKG = "f_t61474dd45cae4761aac390555dfffce8";

function fakeClient({ refuse = "", refuseRead = "" } = {}) { // refuse: a pkg_id or graph xuid whose delete is refused; refuseRead: the targets read's refusal
  const calls = [];
  return {
    calls,
    async queryRecords(o) {
      calls.push(["query", o.tablespaceXUID]);
      return { rows: [
        { pkg_id: "manual:a1", source_url: `sbom:${A}/bom.json` },
        { pkg_id: "manual:a2", source_url: `sbom:${A}/bom.json` },
        { pkg_id: "manual:b1", source_url: `sbom:${B}/bom.json` },
        { pkg_id: "manual:r1", source_url: "https://github.com/x/y" },
      ] };
    },
    async queryGraphRecords(o) {
      calls.push(["graph", o.tablespaceXUID]);
      return { rows: [{ xuid: "g-a1", [PKG]: "manual:a1" }, { xuid: "g-b1", [PKG]: "manual:b1" }] };
    },
    async deleteRecord(o) {
      calls.push(["delete", o.tablespaceXUID, o.row.pkg_id ?? o.row.xuid]);
      if (refuse && (o.row.pkg_id ?? o.row.xuid) === refuse) return { status: "error", message: "not allowed to delete" };
      return { status: "success" };
    },
    async callAppVerb(verb, msgType, data) {
      calls.push(["verb", verb, msgType, data.request.msg_type, JSON.stringify(data.request.data)]);
      if (refuseRead && data.request.msg_type === "custom_view_node_info") throw new Error(refuseRead);
      return {};
    },
  };
}

test("Remove removes the target with its rows, then the SBOM's hand-added packages and their graph nodes (T1935)", async () => {
  const nc = fakeClient();
  assert.deepEqual(await lib.removeTarget(nc, A), { rows_pending: false });
  assert.deepEqual(nc.calls[0].slice(0, 4), ["verb", "view", "app_read_forward", "custom_view_node_info"], "the connection right is read first");
  assert.equal(nc.calls[1][0], "verb", "then the target goes, before any hand-added read");
  assert.equal(nc.calls[1][3], "custom_remove_stream");
  assert.deepEqual(JSON.parse(nc.calls[1][4]), { id: A, rows_of: { key: "source_url", value: "sbom:" + A } });
  const deletes = nc.calls.filter((c) => c[0] === "delete");
  assert.deepEqual(deletes, [
    ["delete", lib.GRAPH_TS, "g-a1"],
    ["delete", lib.MANUAL_TS, "manual:a1"],
    ["delete", lib.MANUAL_TS, "manual:a2"],
  ], "only A's hand-added rows, and the graph node one of them has");
});

test("A refused remove deletes nothing a person typed (T1935)", async () => {
  const nc = fakeClient();
  nc.callAppVerb = async (verb, msgType, data) => {
    nc.calls.push(["verb", verb, msgType, data.request.msg_type]);
    if (data.request.msg_type === "custom_remove_stream") throw new Error("you may not change this connection");
    return {};
  };
  await assert.rejects(lib.removeTarget(nc, A), /you may not change this connection/);
  assert.equal(nc.calls.some((c) => c[0] === "query" || c[0] === "graph" || c[0] === "delete"), false, "no hand-added package read or deleted");
});

test("A hand-added delete refused after the remove is a HandAddedError carrying rows_pending (T1935)", async () => {
  const nc = fakeClient({ refuse: "manual:a2" });
  const verb = nc.callAppVerb;
  nc.callAppVerb = async (v, m, data) => (data.request.msg_type === "custom_remove_stream" ? { id: A, rows_pending: true } : verb(v, m, data));
  await assert.rejects(lib.removeTarget(nc, A), (e) => e instanceof lib.HandAddedError && e.rows_pending === true && /not allowed to delete/.test(e.message));
});

test("A refused graph node delete stops before its row goes, so the next Remove finds the row again", async () => {
  const nc = fakeClient({ refuse: "g-a1" });
  await assert.rejects(lib.removeTarget(nc, A), (e) => e instanceof lib.HandAddedError && /not allowed to delete/.test(e.message));
  assert.equal(nc.calls.some((c) => c[0] === "delete" && c[1] === lib.MANUAL_TS), false, "no manual row deleted");
});

test("The SBOMs hand-added packages name are listed by their sbom: source_urls, a repository's not (T1935)", async () => {
  assert.deepEqual((await lib.handAddedSbomSources(fakeClient())).sort(), [`sbom:${A}/bom.json`, `sbom:${B}/bom.json`]);
});

test("An sbom: id not of the target-id form is not listed, so no entry gets a Remove refused for its form", async () => {
  const nc = fakeClient();
  nc.queryRecords = async () => ({ rows: [
    { pkg_id: "manual:x1", source_url: "sbom:typed-by-hand/bom.json" },
    { pkg_id: "manual:x2", source_url: `sbom:T${"A".repeat(32)}/bom.json` },
    { pkg_id: "manual:a1", source_url: `sbom:${A}/bom.json` },
  ] });
  const hand = await lib.handAddedSbomSources(nc);
  assert.deepEqual(hand, [`sbom:${A}/bom.json`]);
  assert.deepEqual(lib.uploadedSbomIds([], hand), [A], "the list's ids from them");
});

// T1940: the hand-added reads ask the edge for the rows under a prefix and page
// through them, so no count of hand-added packages hides one.
function pagedClient(manual, graph) { // the edge: starts_with (case-blind) and pkg_id >, pkg_id order, limit; graph first/offset
  const calls = [];
  const leaf = (f, r) => !f ? true : f.op === "starts_with" ? r[f.field].toLowerCase().startsWith(String(f.value).toLowerCase())
    : f.op === ">" ? r[f.field] > f.value : f.op === "and" ? f.and.every((g) => leaf(g, r)) : assert.fail("op " + f.op);
  return {
    calls,
    async queryRecords(o) {
      const q = o.query;
      calls.push(["query", q.filter, q.order_by, q.limit, q.offset]);
      const rows = manual.filter((r) => leaf(q.filter, r)).sort((a, b) => (a.pkg_id < b.pkg_id ? -1 : a.pkg_id > b.pkg_id ? 1 : 0));
      return { rows: rows.slice(0, q.limit) };
    },
    async queryGraphRecords(o) {
      calls.push(["graph", o.query.first, o.query.offset ?? 0]);
      return { rows: graph.slice(o.query.offset ?? 0, (o.query.offset ?? 0) + o.query.first) };
    },
    async deleteRecord(o) { calls.push(["delete", o.tablespaceXUID, o.row.pkg_id ?? o.row.xuid]); return { status: "success" }; },
    async callAppVerb() { calls.push(["verb"]); return {}; },
  };
}
const many = (n, f) => Array.from({ length: n }, (_, i) => f(String(i).padStart(6, "0")));
const P = 1000; // one page of the hand-added reads

test("Remove reads only the SBOM's own rows, every page of them, past the old 20000 cap (T1940)", async () => {
  const manual = [
    ...many(P, (i) => ({ pkg_id: "manual:a" + i, source_url: `sbom:${A}/bom.json` })),
    { pkg_id: "manual:zz-last", source_url: `sbom:${A}/bom.json` }, // past the first page
    ...many(25000, (i) => ({ pkg_id: "manual:r" + i, source_url: "https://github.com/x/y" })), // past the old 20000 cap
  ];
  const graph = [...many(2 * P + 5, (i) => ({ xuid: "g-o" + i, [PKG]: "manual:other" + i })), { xuid: "g-last", [PKG]: "manual:zz-last" }];
  const nc = pagedClient(manual, graph);
  assert.equal(await lib.removeHandAdded(nc, A), P + 1);
  const queries = nc.calls.filter((c) => c[0] === "query");
  const under = { op: "starts_with", field: "source_url", value: `sbom:${A}/` };
  assert.deepEqual(queries.map((c) => c[1]), [under, { op: "and", and: [under, { op: ">", field: "pkg_id", value: "manual:a000999" }] }],
    "the second page is the rows after the last pkg_id read, then none: it came back short");
  for (const c of queries) {
    assert.deepEqual(c[2], [{ target: { field: "pkg_id" }, direction: "ASC" }]);
    assert.equal(c[3], P);
    assert.equal(c[4], undefined, "no offset");
  }
  const deletes = nc.calls.filter((c) => c[0] === "delete");
  assert.ok(deletes.some((c) => c[1] === lib.GRAPH_TS && c[2] === "g-last"), "the node on the graph's last page goes");
  assert.ok(deletes.some((c) => c[1] === lib.MANUAL_TS && c[2] === "manual:zz-last"), "the row on the second page goes");
  assert.ok(!deletes.some((c) => String(c[2]).startsWith("manual:r")), "a repository's row is never touched");
  const firstDelete = nc.calls.findIndex((c) => c[0] === "delete");
  assert.ok(nc.calls.slice(firstDelete).every((c) => c[0] === "delete"), "every page is read before the first delete");
});

test("The list finds an SBOM left only by hand-added packages past the old 20000 rows, under sbom: only (T1940)", async () => {
  const manual = [
    ...many(25000, (i) => ({ pkg_id: "manual:a" + i, source_url: "https://github.com/x/y" })),
    ...many(2 * P, (i) => ({ pkg_id: "manual:b" + i, source_url: `sbom:${A}/bom.json` })),
    { pkg_id: "manual:c1", source_url: `sbom:${B}/late.json` },
    { pkg_id: "manual:c2", source_url: `SBOM:${B}/upper.json` }, // let through by the case-blind prefix, not taken
  ];
  const nc = pagedClient(manual, []);
  assert.deepEqual((await lib.handAddedSbomSources(nc)).sort(), [`sbom:${A}/bom.json`, `sbom:${B}/late.json`]);
  const queries = nc.calls.filter((c) => c[0] === "query");
  assert.equal(queries.length, 3, "two full pages, then a short one");
  const under = (c) => (c[1].op === "and" ? c[1].and[0] : c[1]);
  assert.ok(queries.every((c) => JSON.stringify(under(c)) === JSON.stringify({ op: "starts_with", field: "source_url", value: "sbom:" })));
});

test("A repository's Remove reads only the rows under its address, the exact rule still deciding (T1940)", async () => {
  const X = "https://github.com/x/y";
  const manual = [
    { pkg_id: "manual:1", source_url: X },
    { pkg_id: "manual:2", source_url: `${X}/sub` },
    { pkg_id: "manual:3", source_url: `${X}-other` }, // under the prefix, not under the address
    { pkg_id: "manual:4", source_url: "https://github.com/x/z" },
  ];
  const nc = pagedClient(manual, []);
  assert.deepEqual(await lib.removeRepo(nc, X, A), { removed: 2, rows_pending: false });
  assert.deepEqual(nc.calls.filter((c) => c[0] === "query").map((c) => c[1]), [{ op: "starts_with", field: "source_url", value: X }]);
  assert.deepEqual(nc.calls.filter((c) => c[0] === "delete").map((c) => c[2]), ["manual:1", "manual:2"]);
});

test("A package another person deletes between two pages moves no other past the page's edge (T1940)", async () => {
  const manual = many(P + 3, (i) => ({ pkg_id: "manual:a" + i, source_url: `sbom:${A}/bom.json` }));
  const nc = pagedClient(manual, []);
  const q = nc.queryRecords;
  nc.queryRecords = async (o) => { const r = await q(o); if (!o.query.filter.and) manual.splice(0, 1); return r; }; // the first row goes after page one
  assert.equal(await lib.removeHandAdded(nc, A), P + 3, "every row read once: none skipped");
});

test("A failed page read fails the hand-added read, never a part of it (T1940)", async () => {
  const nc = pagedClient(many(P + 1, (i) => ({ pkg_id: "manual:a" + i, source_url: `sbom:${A}/bom.json` })), []);
  const q = nc.queryRecords;
  nc.queryRecords = async (o) => { if (o.query.filter.and) throw new Error("request timed out"); return q(o); };
  await assert.rejects(lib.handAddedSbomSources(nc), /request timed out/);
  await assert.rejects(lib.removeHandAdded(nc, A), /request timed out/);
  assert.equal(nc.calls.some((c) => c[0] === "delete"), false, "nothing deleted on a part read");
});

test("An SBOM with no hand-added package reads no graph and deletes nothing", async () => {
  const nc = fakeClient();
  const C = "t" + "c".repeat(32);
  assert.equal(await lib.removeHandAdded(nc, C), 0);
  assert.equal(nc.calls.some((c) => c[0] === "graph" || c[0] === "delete"), false);
});

test("Remove reads the graph nodes a page of 1000 at a time and finds a node on any page (T1960)", async () => {
  for (const [total, offsets] of [[2500, [0, 1000, 2000]], [2000, [0, 1000, 2000]]]) { // a last short page; a full page then an empty one
    const calls = [], last = `manual:n${total - 1}`;
    const nc = {
      async queryRecords() { return { rows: [{ pkg_id: "manual:n5", source_url: `sbom:${A}/bom.json` }, { pkg_id: last, source_url: `sbom:${A}/bom.json` }] }; },
      async queryGraphRecords(o) {
        calls.push(["graph", o.query.first, o.query.offset]);
        const n = Math.max(0, Math.min(o.query.first, total - o.query.offset));
        return { rows: Array.from({ length: n }, (_, i) => ({ xuid: `g${o.query.offset + i}`, [PKG]: `manual:n${o.query.offset + i}` })) };
      },
      async deleteRecord(o) { calls.push(["delete", o.tablespaceXUID, o.row.pkg_id ?? o.row.xuid]); return { status: "success" }; },
    };
    assert.equal(await lib.removeHandAdded(nc, A), 2);
    assert.deepEqual(calls.filter((c) => c[0] === "graph"), offsets.map((off) => ["graph", 1000, off]), `${total} nodes: pages at ${offsets}, then no more`);
    assert.deepEqual(calls.filter((c) => c[0] === "delete"), [
      ["delete", lib.GRAPH_TS, "g5"], ["delete", lib.MANUAL_TS, "manual:n5"],
      ["delete", lib.GRAPH_TS, `g${total - 1}`], ["delete", lib.MANUAL_TS, last],
    ], `${total} nodes: the first page's node and the last page's both go`);
  }
});

test("A refused targets read stops Remove before anything is deleted (T1913)", async () => {
  const nc = fakeClient({ refuseRead: "you may not change this app's connections" });
  await assert.rejects(lib.removeTarget(nc, A), /may not change/);
  assert.equal(nc.calls.some((c) => c[0] === "query" || c[0] === "delete"), false, "no hand-added package read or deleted");
  assert.equal(nc.calls.some((c) => c[3] === "custom_remove_stream"), false, "custom_remove_stream was not sent");
});

// T1902: decision 4's one rule for what Sources and Add Repo offer, and the no-result wait.
test("addRepoNotice: the host's no or the edge's exact change refusal is the roles sentence; any other read error a Retry", () => {
  assert.equal(lib.addRepoNotice(false, ""), "roles", "the host says no: no list, no form");
  assert.equal(lib.addRepoNotice(undefined, ""), "wait", "the host has not answered yet: unknown is not no");
  assert.equal(lib.addRepoNotice(undefined, lib.CHANGE_REFUSAL), "wait", "until the host answers neither page refuses");
  assert.equal(lib.addRepoNotice(true, lib.CHANGE_REFUSAL), "roles", "the edge refused the read with CC-115's words");
  assert.equal(lib.addRepoNotice(true, "forbidden: something else"), "error", "a different forbidden is an error, not the roles sentence");
  assert.equal(lib.addRepoNotice(true, "app read forward: node did not answer"), "error");
  assert.equal(lib.addRepoNotice(true, ""), "", "a manager whose read answered gets the list and the form");
});

test("addSbomNotice: Add SBOM's own page shows the form only to a member the host says may change the connections (R-009, T2020)", () => {
  assert.equal(lib.addSbomNotice(undefined), "wait", "the host has not answered yet: unknown is not no");
  assert.equal(lib.addSbomNotice(false), "roles", "the host says no: the plain sentence, no form");
  assert.equal(lib.addSbomNotice(true), "", "a manager gets the form");
  assert.match(lib.ADD_SBOM_ROLES, /Admin.*Developer.*Connections and values · Change.*on Sources/, "names the three roles and where the SBOMs are");
});

test("Add SBOM is an Inventory page right after Add Repo, in the menu and in the home page's sections (T2020)", () => {
  const menu = fs.readFileSync(path.join(here, "../../pagesrc/app-menu-layout/page.tsx"), "utf8");
  const ids = [...menu.matchAll(/navId: "([a-z-]+)", name: "([^"]+)", group: "([A-Za-z]+)"/g)].map((m) => [m[1], m[2], m[3]]);
  const i = ids.findIndex(([id]) => id === "addrepo");
  assert.ok(i >= 0, "Add Repo is in the menu");
  assert.deepEqual(ids[i + 1], ["addsbom", "Add SBOM", "Inventory"], "the menu entry follows Add Repo");
  // The home page's own sections and its ?nav= reader (T2036: behaviour, not the page's text).
  assert.equal(home.homeSection("addsbom"), "addsbom", "?nav=addsbom is a valid section, so the menu's link lands on it");
  assert.equal(home.homeSection(" addsbom "), "addsbom", "trimmed");
  assert.equal(home.homeSection("addSBOM"), "", "an unknown value opens no section (the page then keeps its own, or the Dashboard)");
  assert.equal(home.homeSection(null), "");
  for (const [id] of ids) assert.equal(home.homeSection(id), id, `the menu's ${id} is a section of the home page`);
  const own = home.NAV_ITEMS.map((n) => [n.id, n.label, n.group]);
  const j = own.findIndex(([id]) => id === "addrepo");
  assert.deepEqual(own[j + 1], ["addsbom", "Add SBOM", "Inventory"], "the in-page list follows Add Repo too");
  // The section rendering AddSbomPage, and its Save opening Sources, are what a person sees:
  // otdots-qa 005-org-apps SBP1.
});

test("A Save landing after Cancel leaves its notice only above an empty form; the next file or Cancel clears it (T2020, T2036)", async () => {
  const c = flowClient(() => ({ id: A }));
  const p = await picked(c.nc);
  const s = p.flow.save();
  await tick(); await tick();
  p.flow.cancel(); p.flow.open(); // the page's Cancel opens the form again, empty
  c.release(); await s;
  assert.deepEqual(p.lates, [true]);
  assert.equal(p.flow.state.late, lib.LATE_SAVED, "the empty form says where the SBOM is");
  await p.flow.pick(FILE);
  assert.equal(p.flow.state.late, "", "a new file clears it");
  const d = flowClient(() => ({ id: B }));
  const q = await picked(d.nc);
  const s2 = q.flow.save();
  await tick(); await tick();
  q.flow.cancel(); q.flow.open();
  q.flow.cancel(); q.flow.open(); // Cancel again: still empty
  d.release(); await s2;
  assert.equal(q.flow.state.late, lib.LATE_SAVED, "a second Cancel leaves the form empty: the notice shows");
  q.flow.cancel(); q.flow.open();
  assert.equal(q.flow.state.late, "", "Cancel clears it");
});

test("A Save landing after Cancel and a new file says nothing above that upload (T2036)", async () => {
  const c = flowClient(() => ({ id: A }));
  const p = await picked(c.nc);
  const s = p.flow.save();
  await tick(); await tick();
  p.flow.cancel(); p.flow.open();
  await p.flow.pick(FILE); // a new file, uploading or uploaded
  c.release(); await s;
  assert.deepEqual(p.lates, [true], "still late: Sources reloads, the page stays");
  assert.equal(p.flow.state.late, "", "no notice above the new upload");
  assert.equal(p.flow.state.file, FILE, "the new file is kept");
});

test("Add Repo saves nothing when the targets cannot be read again; an address already added is refused", async () => {
  let saves = 0;
  const save = async () => { saves++; return { id: "t1" }; };
  const same = (x) => x.address.url === "https://github.com/x/y";
  await assert.rejects(lib.saveIfNew(async () => null, same, save), { message: lib.TARGETS_UNREAD });
  assert.equal(saves, 0, "a failed read never sends the save");
  assert.equal(await lib.saveIfNew(async () => [{ address: { url: "https://github.com/x/y" } }], same, save), "dup");
  assert.equal(saves, 0, "a duplicate never sends the save");
  assert.deepEqual(await lib.saveIfNew(async () => [], same, save), { id: "t1" });
  assert.equal(saves, 1);
});

test("Add Repo's save sends the new target alone, its token or password a secret and never in its address (R-001, T2054, T2056)", async () => {
  // The edit forward the page's addRepoSave sends: exactly one custom_save_stream per save.
  const sent = (nc) => {
    assert.equal(nc.calls.length, 1, "one request: no other target is sent again");
    const [, verb, msgType, inner, data] = nc.calls[0];
    assert.deepEqual([verb, msgType, inner], ["edit", "app_connection_forward", "custom_save_stream"]);
    return JSON.parse(data);
  };
  // deepEqual on the whole request is the "never in its address" proof: the address is exactly
  // the form's fields, and the token or password appears only under secrets. The forms are
  // frozen, so the save cannot add the secret to the very object the address is compared with.
  const repo = Object.freeze({ url: "https://github.com/x/y", url_type: "repository", poll_interval_sec: 86400, ai_models: false, python_usage: false, ansible: false });
  let nc = fakeClient();
  await lib.addRepoSave(nc, repo, "  ghp_secret  ", false);
  assert.deepEqual(sent(nc), { kind: "stream", address: repo, own: true, secrets: { token: "ghp_secret" } }, "no id, own set, the token only under secrets");

  const image = Object.freeze({ url: "ghcr.io/o/i:1", url_type: "image", poll_interval_sec: 0, registry_username: "bot" });
  nc = fakeClient();
  await lib.addRepoSave(nc, image, "pw", true);
  assert.deepEqual(sent(nc), { kind: "stream", address: image, own: true, secrets: { registry_password: "pw" } }, "an image's password is registry_password under secrets, never in the address");

  nc = fakeClient();
  await lib.addRepoSave(nc, repo, "   ", false);
  assert.deepEqual(sent(nc), { kind: "stream", address: repo, own: true }, "no token: no secrets at all");
});

test("the no-result wait is the scan time limit and a minute; the limit reads exactly as set", () => {
  assert.equal(lib.noResultAfterMs(600), 660_000);
  assert.equal(lib.noResultAfterMs(30), 90_000);
  assert.equal(lib.noResultAfterMs(0), 660_000, "unset is the connector's default, 600 s");
  assert.equal(lib.limitLabel(600), "10 min");
  assert.equal(lib.limitLabel(30), "30 s");
  assert.equal(lib.limitLabel(90), "1 min 30 s", "never rounded: the row names the limit the person set");
  assert.equal(lib.limitLabel(150), "2 min 30 s");
});

test("readTargets reads every page and the connection's timeout_sec from the reply's settings", async () => {
  const pages = [
    { settings: { timeout_sec: 42 }, streams_total: 2, streams: [{ id: A, address: JSON.stringify({ url: "https://github.com/x/a" }) }] },
    { settings: { timeout_sec: 42 }, streams_total: 2, streams: [{ id: B, address: { url: "https://github.com/x/b" } }] },
  ];
  const asked = [];
  const nc = { async callAppVerb(verb, msgType, data) { asked.push([verb, msgType, data.request.msg_type, data.request.data.offset]); return pages[asked.length - 1]; } };
  const r = await lib.readTargets(nc);
  assert.equal(r.timeoutSec, 42);
  assert.deepEqual(r.targets.map((t) => t.address.url), ["https://github.com/x/a", "https://github.com/x/b"]);
  assert.deepEqual(asked, [["view", "app_read_forward", "custom_view_node_info", 0], ["view", "app_read_forward", "custom_view_node_info", 100]]);
  const none = await lib.readTargets({ async callAppVerb() { return { settings: {}, streams: [], streams_total: 0 }; } });
  assert.equal(none.timeoutSec, 600, "no timeout_sec: the connector's default");
});

// Remove on a repository row (decision 4, answer A of 2026-12-17; otdots-ent CC-122's address form).
function repoClient({ refuseRemove = "", refuse = "" } = {}) {
  const nc = fakeClient({ refuse });
  const base = nc.queryRecords;
  nc.queryRecords = async (o) => {
    const r = await base(o);
    r.rows.push({ pkg_id: "manual:r2", source_url: "https://github.com/x/y/sub" }, { pkg_id: "manual:r3", source_url: "https://github.com/x/yz" });
    return r;
  };
  const verb = nc.callAppVerb;
  nc.callAppVerb = async (v, m, d) => {
    await verb(v, m, d);
    if (refuseRemove) throw new Error(refuseRemove);
    return {};
  };
  return nc;
}

test("Remove on a repository sends the address form first, then deletes its hand-added packages", async () => {
  const nc = repoClient();
  assert.deepEqual(await lib.removeRepo(nc, "https://github.com/x/y", A), { removed: 2, rows_pending: false });
  assert.deepEqual(nc.calls[0], ["verb", "edit", "app_connection_forward", "custom_remove_stream",
    JSON.stringify({ id: A, rows_of: { key: "source_url", field: "url", value: "https://github.com/x/y" } })]);
  const deleted = nc.calls.filter((c) => c[0] === "delete").map((c) => c[2]);
  assert.deepEqual(deleted, ["manual:r1", "manual:r2"], "the url and beneath it and /, never https://github.com/x/yz");
});

test("A refused repository remove deletes no hand-added package", async () => {
  const nc = repoClient({ refuseRemove: "another target of this connection holds https://github.com/x/y: its rows cannot be told apart" });
  await assert.rejects(lib.removeRepo(nc, "https://github.com/x/y", A), /cannot be told apart/);
  assert.equal(nc.calls.filter((c) => c[0] === "delete" || c[0] === "query").length, 0);
});

test("Without an id it is the rows-only form; a failed hand-added delete after it says so", async () => {
  const nc = repoClient({ refuse: "manual:r1" });
  await assert.rejects(lib.removeRepo(nc, "https://github.com/x/y"), /its scanned rows were removed, but its packages added by hand could not be \(.*not allowed to delete.*\): press Remove again/);
  assert.equal(nc.calls[0][4], JSON.stringify({ rows_of: { key: "source_url", field: "url", value: "https://github.com/x/y" } }));
});

test("A repository Remove whose rows are still going says so, keeps the address in the tab and still takes the hand-added packages (T1925)", async () => {
  const store = memStore();
  const nc = repoClient();
  const verb = nc.callAppVerb;
  nc.callAppVerb = async (v, m, d) => { await verb(v, m, d); return { id: A, unbound: [], rows_pending: true }; };
  assert.deepEqual(await lib.removeRepoRow(nc, "https://github.com/x/y", A, "github.com/x/y", store), { note: "github.com/x/y removed; its findings are still being removed" });
  assert.ok(lib.removing(store)["https://github.com/x/y"] > 0, "its entry reads still being removed");
  assert.deepEqual(nc.calls.filter((c) => c[0] === "delete").map((c) => c[2]), ["manual:r1", "manual:r2"]);
  assert.deepEqual(await lib.removeRepoRow(repoClient(), "https://github.com/x/y", A, "github.com/x/y", store), { reload: true });
});

test("A slow Remove of a target saved with surrounding spaces keeps the address as its entry lists it (T1953)", async () => {
  const store = memStore();
  const nc = repoClient();
  const verb = nc.callAppVerb;
  nc.callAppVerb = async (v, m, d) => { await verb(v, m, d); return { id: A, unbound: [], rows_pending: true }; };
  const raw = " https://github.com/x/y ";
  await lib.removeRepoRow(nc, raw, A, "github.com/x/y", store);
  assert.equal(nc.calls[0][4], JSON.stringify({ id: A, rows_of: { key: "source_url", field: "url", value: raw } }), "the edge is asked with the address as stored");
  const [entry] = lib.goneSources([], [raw]);
  assert.ok(lib.removing(store)[entry] > 0, "its entry reads still being removed");
});

test("A repository Remove with no answer says to reload and Remove again and deletes no hand-added package; a refusal is the edge's words; a late failure is gone (T1925)", async () => {
  const store = memStore();
  const quiet = repoClient({ refuseRemove: "request timed out" });
  assert.deepEqual(await lib.removeRepoRow(quiet, "https://github.com/x/y", A, "github.com/x/y", store),
    { error: "no answer yet: github.com/x/y may still be being removed; reload Sources in a minute and Remove it again if it is still listed" });
  assert.equal(quiet.calls.filter((c) => c[0] === "delete").length, 0);
  assert.deepEqual(await lib.removeRepoRow(repoClient({ refuseRemove: "you may not change this connection" }), "https://github.com/x/y", undefined, "github.com/x/y", store),
    { error: "you may not change this connection" });
  const late = await lib.removeRepoRow(repoClient({ refuse: "manual:r1" }), "https://github.com/x/y", A, "github.com/x/y", store);
  assert.match(late.gone, /press Remove again/);
  assert.deepEqual(lib.removing(store), {}, "none of them is kept as still being removed");
});

// One address form on each side (R-017, T2043): the connector stamps a target's url
// verbatim, the edge compares exactly, the app keys and writes hand-added packages trimmed.
test("storedForms, unreached and beneath with an address saved with surrounding spaces (T2043)", () => {
  assert.deepEqual(lib.storedForms("https://x", [" https://x", "https://x", "https://x/sub", "https://x "]), [" https://x", "https://x", "https://x "]);
  assert.deepEqual(lib.storedForms("https://x", []), [], "no Metadata row: no form");
  assert.deepEqual(lib.storedForms(" ", [" "]), []);
  assert.deepEqual(lib.unreached("https://x", ["https://x", "https://x/sub"]), [], "without spaces nothing more is sent");
  assert.deepEqual(lib.unreached("https://x ", ["https://x ", "https://x/sub", " https://x/sub"]), ["https://x/sub", " https://x/sub"]);
  assert.deepEqual(lib.beneath(["https://x", "https://x/sub", "https://xy"], " https://x "), ["https://x/sub"], "a spaced target's entries beneath it");
});

test("heldByAnother: a live twin that differs only by spaces, or lies beneath, is found; the target itself is not (T2043)", () => {
  const live = [{ id: A, url: " https://x" }, { id: B, url: "https://x" }];
  assert.equal(lib.heldByAnother(live, " https://x", A), "https://x");
  assert.equal(lib.heldByAnother([{ id: A, url: " https://x" }], " https://x", A), "");
  assert.equal(lib.heldByAnother([{ id: B, url: " https://x/sub " }], "https://x"), " https://x/sub ", "an entry's Remove with a live target beneath it");
  assert.equal(lib.heldByAnother([{ id: B, url: "https://xy" }], "https://x"), "");
});

test("A Remove refused for a live twin sends nothing and deletes nothing (T2043)", async () => {
  const nc = repoClient();
  await assert.rejects(lib.removeRepo(nc, " https://github.com/x/y", A, { live: [{ id: A, url: " https://github.com/x/y" }, { id: B, url: "https://github.com/x/y" }] }),
    /^Error: another target of this connection holds https:\/\/github.com\/x\/y: its rows cannot be told apart$/);
  assert.equal(nc.calls.length, 0);
});

test("A spaced target's Remove: its url as stored, then a rows-only remove per unreached form, then the trimmed hand-added packages (T2043)", async () => {
  const nc = repoClient();
  const raw = "https://github.com/x/y ";
  assert.deepEqual(await lib.removeRepo(nc, raw, A, { live: [{ id: A, url: raw }], forms: [raw, "https://github.com/x/y/sub"] }), { removed: 2, rows_pending: false });
  const asked = nc.calls.filter((c) => c[0] === "verb").map((c) => c[4]);
  assert.deepEqual(asked, [
    JSON.stringify({ id: A, rows_of: { key: "source_url", field: "url", value: raw } }),
    JSON.stringify({ rows_of: { key: "source_url", field: "url", value: "https://github.com/x/y/sub" } }),
  ]);
  assert.deepEqual(nc.calls.filter((c) => c[0] === "delete").map((c) => c[2]), ["manual:r1", "manual:r2"], "found in the trimmed form, never https://github.com/x/yz");
});

test("A \"no longer scanned\" entry whose rows hold spaces: the entry, then its stored form; a failed second remove is gone, the hand-added packages kept (T2043)", async () => {
  const nc = repoClient();
  await lib.removeRepo(nc, "https://github.com/x/y", undefined, { forms: [" https://github.com/x/y"] });
  assert.deepEqual(nc.calls.filter((c) => c[0] === "verb").map((c) => JSON.parse(c[4]).rows_of.value), ["https://github.com/x/y", " https://github.com/x/y"]);
  const failing = repoClient();
  const verb = failing.callAppVerb;
  failing.callAppVerb = async (v, m, d) => { const r = await verb(v, m, d); if (d.request.data.rows_of.value.startsWith(" ")) throw new Error("request timed out"); return r; };
  const e = await lib.removeRepo(failing, "https://github.com/x/y", undefined, { forms: [" https://github.com/x/y"] }).catch((x) => x);
  assert.equal(e.targetGone, true);
  assert.equal(e.message, 'its scanned rows were removed, but those written as " https://github.com/x/y" could not be (request timed out): press Remove again');
  assert.equal(failing.calls.filter((c) => c[0] === "delete" || c[0] === "query").length, 0);
  const store = memStore();
  assert.match((await lib.removeRepoRow(failing, "https://github.com/x/y", undefined, "github.com/x/y", store, { forms: [" https://github.com/x/y"] })).gone, /those written as/);
});

test("A spaced target's hand-added packages are read under the address without spaces (T2043, T2048)", async () => {
  const nc = repoClient();
  const base = nc.queryRecords;
  const sent = [];
  nc.queryRecords = async (o) => { sent.push(o.query.filter); return base(o); };
  await lib.removeRepo(nc, " https://github.com/x/y ", A, { live: [{ id: A, url: " https://github.com/x/y " }] });
  assert.deepEqual(sent, [{ op: "starts_with", field: "source_url", value: "https://github.com/x/y" }]);
});

test("rows_pending before a refused hand-added delete or a failed rows-only remove: the words say the rows are still going, and the address is kept (T2048)", async () => {
  const pendingClient = (o) => { const nc = repoClient(o); const verb = nc.callAppVerb; nc.callAppVerb = async (v, m, d) => { await verb(v, m, d); return { rows_pending: true }; }; return nc; };
  const store = memStore();
  const r = await lib.removeRepoRow(pendingClient({ refuse: "manual:r1" }), " https://github.com/x/y", A, "github.com/x/y", store);
  assert.match(r.gone, /^the repository was removed and its scanned rows are still being removed, but its packages added by hand could not be \(.+\): press Remove again$/);
  assert.ok(lib.removing(store)["https://github.com/x/y"] > 0, "its entry reads still being removed, keyed without spaces");
  assert.equal(lib.removeGoneSaid(r), r.gone.charAt(0).toUpperCase() + r.gone.slice(1), "a row's Remove says it in its own words, never Remove refused");
  const failing = pendingClient();
  const verb = failing.callAppVerb;
  failing.callAppVerb = async (v, m, d) => { if (d.request.data.rows_of.value.startsWith(" ")) throw new Error("request timed out"); return verb(v, m, d); };
  const e = await lib.removeRepo(failing, "https://github.com/x/y", undefined, { forms: [" https://github.com/x/y"] }).catch((x) => x);
  assert.equal(e.message, 'its scanned rows are still being removed, but those written as " https://github.com/x/y" could not be (request timed out): press Remove again');
  assert.equal(e.rows_pending, true);
  const fresh = memStore();
  const plain = await lib.removeRepoRow(repoClient({ refuse: "manual:r1" }), "https://github.com/x/y", A, "github.com/x/y", fresh);
  assert.match(plain.gone, /^the repository and its scanned rows were removed, but/);
  assert.deepEqual(lib.removing(fresh), {}, "without rows_pending nothing is kept");
});

test("formsFilter: one form =, several in (T2048)", () => {
  assert.deepEqual(lib.formsFilter(["https://x"]), { op: "=", field: "source_url", value: "https://x" });
  assert.deepEqual(lib.formsFilter(["https://x", " https://x", "https://x"]), { op: "in", field: "source_url", value: ["https://x", " https://x"] });
});

test("A \"no longer scanned\" entry's Remove: gone and no answer in their own words, only a refusal as refused (T1952)", () => {
  const gone = "its scanned rows were removed, but its packages added by hand could not be (forbidden): press Remove again";
  assert.equal(lib.removeGoneSaid({ gone }), "Its scanned rows were removed, but its packages added by hand could not be (forbidden): press Remove again");
  assert.equal(lib.removeGoneSaid({ error: "no answer yet: x may still be being removed" }), "No answer yet: x may still be being removed");
  assert.equal(lib.removeGoneSaid({ error: "you may not change this connection" }), "Remove refused: you may not change this connection");
});

test("repoSource and underUrl", () => {
  assert.ok(lib.repoSource("https://github.com/x/y"));
  for (const s of ["", `sbom:${A}/b.json`, "upload:x-1700000000", "manual:x"]) assert.ok(!lib.repoSource(s), s);
  assert.ok(lib.underUrl("https://x/a", "https://x/a"));
  assert.ok(lib.underUrl("https://x/a/b", "https://x/a"));
  assert.ok(!lib.underUrl("https://x/ab", "https://x/a"));
});

test("A failed hand-added delete after the target went is marked targetGone; an edge refusal is not", async () => {
  const late = await lib.removeRepo(repoClient({ refuse: "manual:r1" }), "https://github.com/x/y", A).catch((e) => e);
  assert.equal(late.targetGone, true);
  const refused = await lib.removeRepo(repoClient({ refuseRemove: "another target of this connection holds https://github.com/x/y: its rows cannot be told apart" }), "https://github.com/x/y", A).catch((e) => e);
  assert.ok(refused instanceof Error);
  assert.notEqual(refused.targetGone, true);
});

// Add SBOM's Save (platform custom-connectors.md "The SBOM app's Add SBOM",
// T1898): a refused Save never keeps a dead upload.
globalThis.FileReader ??= class { readAsDataURL(b) { b.arrayBuffer().then((buf) => { this.result = "data:x;base64," + Buffer.from(buf).toString("base64"); this.onload(); }); } };
const FILE = new File(["{}"], "bom.json");

function saveClient({ save, targets = [[], []] }) { // save: a function per call, throwing or returning
  const calls = [];
  let reads = 0, saves = 0;
  return {
    calls,
    async callAppVerb(verb, msgType, data) {
      const m = data.request.msg_type, d = data.request.data;
      calls.push([m, d.upload ?? d.address?.document?.upload ?? ""]);
      if (m === "custom_upload_file") return { upload: "u-new", received: FILE.size, complete: true };
      if (m === "custom_view_node_info") { const s = targets[Math.min(reads++, targets.length - 1)]; return { streams: s, streams_total: s.length }; }
      if (m === "custom_save_stream") return save(saves++);
      return {};
    },
  };
}
const refuse = (words) => () => { throw new Error(words); };

test("Save after a used-up upload sends the file again", async () => {
  const nc = saveClient({ save: refuse("the upload broke off; send the file again") });
  await assert.rejects(lib.saveSbom(nc, FILE, "u-old", () => {}), (e) => e.upload === "" && /send the file again/.test(e.message));
  const ok = saveClient({ save: () => ({ id: A }) });
  assert.deepEqual(await lib.saveSbom(ok, FILE, "", () => {}), { id: A });
  assert.deepEqual(ok.calls.filter((c) => c[0] !== "custom_view_node_info"), [["custom_upload_file", ""], ["custom_save_stream", "u-new"]], "a new upload, then the save on it");
});

test("Another refusal keeps the live upload, and the next Save reuses it", async () => {
  const nc = saveClient({ save: refuse("you may not change this connection") });
  await assert.rejects(lib.saveSbom(nc, FILE, "u-old", () => {}), (e) => e.upload === "u-old");
  assert.deepEqual(nc.calls.filter((c) => c[0] !== "custom_view_node_info"), [["custom_save_stream", "u-old"]], "no new upload");
});

test("A Save with no answer that happened is found by reading the targets again", async () => {
  const made = { id: B, kind: "stream", state: "", address: { url_type: "sbom", document: { name: "bom.json", size: FILE.size } } };
  const other = { id: "t" + "c".repeat(32), kind: "stream", state: "", address: { url_type: "sbom", document: { name: "bom.json", size: 99 } } };
  const nc = saveClient({ save: refuse("request timed out"), targets: [[], [other, made]] });
  assert.equal((await lib.saveSbom(nc, FILE, "u-old", () => {})).id, B);
});

test("A Save with no answer that did not happen gives the upload back and says to reload before saving again", async () => {
  const nc = saveClient({ save: refuse("request timed out"), targets: [[], []] });
  await assert.rejects(lib.saveSbom(nc, FILE, "u-old", () => {}), (e) => e.upload === "" && /^no answer: reload Sources to see whether bom\.json was saved/.test(e.message));
  assert.ok(nc.calls.some((c) => c[0] === "custom_upload_file" && c[1] === "u-old"), "the upload is given back before the targets are read");
});

test("A Save with no answer whose targets cannot be read again says to reload, never to send the file again", async () => {
  const nc = saveClient({ save: refuse("request timed out") });
  const call = nc.callAppVerb;
  let reads = 0;
  nc.callAppVerb = async (v, m, d) => {
    if (d.request.msg_type === "custom_view_node_info" && reads++ > 0) throw new Error("request timed out");
    return call(v, m, d);
  };
  await assert.rejects(lib.saveSbom(nc, FILE, "u-old", () => {}), (e) => e.upload === "" && /^no answer: reload Sources/.test(e.message));
});

test("Uploaded SBOMs count one per target id, not rows", () => {
  const C = "t" + "c".repeat(32);
  assert.deepEqual(lib.uploadedSbomIds([A, C], [`sbom:${A}/bom.json`, `sbom:${A}/bom-v2.json`, `sbom:${B}/x.json`, "https://github.com/x/y"]), [A, C, B],
    "two file names of one id count once; a target not matched yet counts; an id whose target is gone counts; a repository does not");
});

test("Remove tells the page when the rows are still being removed", async () => {
  const nc = fakeClient();
  nc.callAppVerb = async () => ({ id: A, unbound: [], rows_pending: true });
  assert.deepEqual(await lib.removeTarget(nc, A), { rows_pending: true });
});

test("Cancel during a Save that sends the file again stops the upload and gives it back (T1916)", async () => {
  const big = new File([new Uint8Array(lib.FILE_PART_BYTES + 10)], "big.json");
  let stop = false;
  const calls = [];
  const nc = { async callAppVerb(v, m, d) {
    const r = d.request;
    calls.push([r.msg_type, r.data.upload ?? "", r.data.offset]);
    if (r.msg_type === "custom_view_node_info") return { streams: [], streams_total: 0 };
    if (r.msg_type === "custom_upload_file" && r.data.offset === 0) { stop = true; return { upload: "u-1", received: lib.FILE_PART_BYTES, complete: false }; }
    return {};
  } };
  await assert.rejects(lib.saveSbom(nc, big, "", () => {}, () => stop), /cancelled/);
  assert.deepEqual(calls.filter((c) => c[0] !== "custom_view_node_info"), [["custom_upload_file", "", 0], ["custom_upload_file", "u-1", -1]],
    "the second part is never sent, the upload goes back, and nothing is saved");
});

function memStore() { const m = {}; return { getItem: (k) => m[k] ?? null, setItem: (k, v) => { m[k] = v; } }; }
function removeClient(answer) { const nc = fakeClient(); nc.callAppVerb = async () => answer(); return nc; }

test("A Remove whose rows went with the answer reloads Sources and keeps nothing", async () => {
  const store = memStore();
  assert.deepEqual(await lib.removeSbom(removeClient(() => ({ id: A })), A, "bom.json", store), { reload: true });
  assert.deepEqual(lib.removing(store), {});
});

test("A Remove whose rows are still going says so and keeps the id for ten minutes in the tab", async () => {
  const store = memStore();
  const r = await lib.removeSbom(removeClient(() => ({ id: A, rows_pending: true })), A, "bom.json", store);
  assert.deepEqual(r, { note: "bom.json removed; its findings are still being removed" });
  assert.equal(lib.REMOVE_RELOAD_MS, 60000, "the page reloads in a minute");
  const at = lib.removing(store)[A];
  assert.ok(at > 0, "kept, so the card reads still being removed");
  assert.deepEqual(lib.removing(store, at + lib.REMOVING_MS - 1), { [A]: at });
  assert.deepEqual(lib.removing(store, at + lib.REMOVING_MS), {}, "after ten minutes the card reads its target was removed");
  assert.ok("note" in await lib.removeSbom(removeClient(() => ({ id: B, rows_pending: true })), B, "b.json", store));
  assert.deepEqual(Object.keys(lib.removing(store)).sort(), [A, B].sort(), "a second Remove keeps the first");
  assert.ok("note" in await lib.removeSbom(removeClient(() => ({ rows_pending: true })), A, "bom.json", null), "no storage: the words alone");
});

test("A Remove with no answer says to reload and Remove again; another refusal shows the edge's words", async () => {
  const store = memStore();
  assert.deepEqual(await lib.removeSbom(removeClient(() => { throw new Error("request timed out"); }), A, "bom.json", store),
    { error: "no answer yet: bom.json may still be being removed; reload Sources in a minute and Remove it again if it is still listed" });
  assert.deepEqual(await lib.removeSbom(removeClient(() => { throw new Error("you may not change this connection"); }), A, "bom.json", store),
    { error: "you may not change this connection" });
  assert.deepEqual(lib.removing(store), {}, "neither is kept as still being removed");
});

test("A hand-added delete refused after the remove is gone, in words that say to press Remove again (T1935)", async () => {
  const store = memStore();
  const refused = (answer) => {
    const nc = fakeClient({ refuse: "manual:a1" });
    const verb = nc.callAppVerb;
    nc.callAppVerb = async (v, m, data) => (data.request.msg_type === "custom_remove_stream" ? answer : verb(v, m, data));
    return nc;
  };
  assert.deepEqual(await lib.removeSbom(refused({ id: A }), A, "bom.json", store),
    { gone: "bom.json and its findings were removed, but its packages added by hand could not be (not allowed to delete): press Remove again" });
  assert.deepEqual(lib.removing(store), {}, "its rows went: not kept as still being removed");
  assert.deepEqual(await lib.removeSbom(refused({ id: A, rows_pending: true }), A, "bom.json", store),
    { gone: "bom.json was removed and its findings are still being removed, but its packages added by hand could not be (not allowed to delete): press Remove again" });
  assert.ok(lib.removing(store)[A] > 0, "its rows still going: kept as still being removed");
});

// T2287: after a Remove that does not reload, the page's scanned rows are read again with the list:
// the rows that went leave no newer row, so when the removed SBOM is not the newest source the
// page's poll never sees them go and the card kept "its findings are still here".
test("afterRemove: a refused hand-added delete or rows still going reads the lists and the page's rows", () => {
  assert.equal(lib.afterRemove({ reload: true }), "page");
  assert.equal(lib.afterRemove({ gone: "bom.json and its findings were removed, but …" }), "lists");
  assert.equal(lib.afterRemove({ note: "bom.json removed; its findings are still being removed" }), "lists");
  assert.equal(lib.afterRemove({ error: "you may not change this connection" }), "none", "a refusal reads nothing");
});

// The card's Remove as the page drives it (removeThenRead): which reads follow each answer.
function removeReads() {
  const did = [];
  return { did, on: { page: () => did.push("page"), error: (w) => did.push("error: " + w), rows: (g) => did.push("rows" + (g ? ": " + g : "")),
    note: (w) => did.push("note: " + w), lists: async (g) => { did.push("lists" + (g ? ": " + g : "")); } } };
}
test("removeThenRead: a refused hand-added delete or rows still going read the page's rows, then the lists", async () => {
  const refused = (answer) => {
    const nc = fakeClient({ refuse: "manual:a1" });
    const verb = nc.callAppVerb;
    nc.callAppVerb = async (v, m, data) => (data.request.msg_type === "custom_remove_stream" ? answer : verb(v, m, data));
    return nc;
  };
  let x = removeReads();
  await lib.removeThenRead(refused({ id: A }), A, "bom.json", memStore(), x.on);
  assert.deepEqual(x.did, ["rows: " + A, "lists: bom.json and its findings were removed, but its packages added by hand could not be (not allowed to delete): press Remove again"],
    "gone: the page's rows are read again until the removed SBOM's are gone (T2300), so a card whose SBOM was not the newest source does not keep its findings");
  x = removeReads();
  await lib.removeThenRead(removeClient(() => ({ id: A, rows_pending: true })), A, "bom.json", memStore(), x.on);
  assert.deepEqual(x.did, ["rows", "note: bom.json removed; its findings are still being removed", "lists"]);
  x = removeReads();
  await lib.removeThenRead(removeClient(() => ({ id: A })), A, "bom.json", memStore(), x.on);
  assert.deepEqual(x.did, ["page"], "a whole remove reloads the page and reads nothing else");
  x = removeReads();
  await lib.removeThenRead(removeClient(() => { throw new Error("you may not change this connection"); }), A, "bom.json", memStore(), x.on);
  assert.deepEqual(x.did, ["error: you may not change this connection"], "a refusal reads nothing");
});

// The page's reads of its rows (useSbomData's loadSbom and a Remove's re-read) go through newestRead().run.
function gate() { let open; const p = new Promise((r) => { open = r; }); return { p, open }; }
test("newestRead: an older read that ends after the Remove's re-read is not shown", async () => {
  const reads = lib.newestRead(), shown = [], failed = [];
  // The removed SBOM (A) is not the newest source; a read the poll started before the Remove still holds its rows.
  const before = ["sbom:" + B + "/new.json", "sbom:" + A + "/bom.json"], after = ["sbom:" + B + "/new.json"];
  const g = gate();
  const old = reads.run(async () => { await g.p; return before; }, (v) => shown.push(v), (e) => failed.push(e));
  await reads.run(async () => after, (v) => shown.push(v), (e) => failed.push(e)); // the Remove's re-read: A's rows gone
  g.open(); await old;
  assert.deepEqual(shown, [after], "the older read's answer does not bring A's rows back");
  assert.deepEqual(failed, []);
  await reads.run(async () => [], (v) => shown.push(v), () => {});
  assert.deepEqual(shown, [after, []], "an empty answer is shown: the page clears its sources");
});

test("newestRead: a failed read shows nothing and says whether it was still the newest", async () => {
  const reads = lib.newestRead(), shown = [], failed = [];
  const fail = (e, newest) => failed.push([String(e.message), newest]);
  await reads.run(async () => { throw new Error("no answer"); }, (v) => shown.push(v), fail);
  assert.deepEqual(failed, [["no answer", true]], "the Remove's re-read failed as the newest: the page reads again");
  const g = gate();
  const old = reads.run(async () => { await g.p; throw new Error("late"); }, (v) => shown.push(v), fail);
  await reads.run(async () => ["x"], (v) => shown.push(v), fail);
  g.open(); await old;
  assert.deepEqual(failed[1], ["late", false], "an older read's failure after a newer read is not the newest");
  assert.deepEqual(shown, [["x"]]);
});

// T2300: after a refused hand-added delete the forced read reads again until the removed SBOM's rows are gone.
function rereads(answers) { // each answer: a list of sources, or an Error to throw
  const waits = [];
  let n = 0;
  const read = async () => { const a = answers[Math.min(n++, answers.length - 1)]; if (a instanceof Error) throw a; return a; };
  return { waits, reads: () => n, read, wait: async (ms) => { waits.push(ms); } };
}
const mineA = "sbom:" + A + "/bom.json", otherB = "sbom:" + B + "/new.json";
test("readUntilGone: reads again, 3 seconds apart, until the removed SBOM's rows are gone", async () => {
  const r = rereads([[otherB, mineA], [otherB, mineA], [otherB]]);
  assert.deepEqual(await lib.readUntilGone(r.read, (v) => v, A, () => true, r.wait), [otherB]);
  assert.equal(r.reads(), 3);
  assert.deepEqual(r.waits, [3000, 3000]);
  const once = rereads([[otherB]]);
  assert.deepEqual(await lib.readUntilGone(once.read, (v) => v, A, () => true, once.wait), [otherB], "already gone: one read");
  assert.equal(once.reads(), 1);
});
test("readUntilGone: bounded at 5 reads, the last answer returned with the rows still there", async () => {
  const r = rereads([[otherB, mineA]]);
  assert.deepEqual(await lib.readUntilGone(r.read, (v) => v, A, () => true, r.wait), [otherB, mineA]);
  assert.equal(r.reads(), lib.REMOVE_REREADS.reads);
  assert.equal(r.reads(), 5);
});
test("readUntilGone: a failed read reads again; when the last fails its error is thrown", async () => {
  const r = rereads([new Error("no answer"), [otherB]]);
  assert.deepEqual(await lib.readUntilGone(r.read, (v) => v, A, () => true, r.wait), [otherB], "a failed read reads again");
  assert.equal(r.reads(), 2);
  const f = rereads([[otherB, mineA], [otherB, mineA], [otherB, mineA], [otherB, mineA], new Error("no answer")]);
  await assert.rejects(lib.readUntilGone(f.read, (v) => v, A, () => true, f.wait), /no answer/, "the last read failed: the page's reload reads later");
  assert.equal(f.reads(), 5);
});
test("readUntilGone: stops once a later read was asked", async () => {
  const r = rereads([[otherB, mineA]]);
  let newest = true;
  const read = async () => { const v = await r.read(); newest = false; return v; };
  assert.deepEqual(await lib.readUntilGone(read, (v) => v, A, () => newest, r.wait), [otherB, mineA]);
  assert.equal(r.reads(), 1, "no read after a later one was asked");
});
test("readUntilGone through newestRead: a later read's answer is shown, the re-reads' not", async () => {
  const reads = lib.newestRead(), shown = [];
  const g = gate();
  const r = rereads([[otherB, mineA]]);
  const forced = reads.run((newest) => lib.readUntilGone(r.read, (v) => v, A, newest, async () => { await g.p; }), (v) => shown.push(v), () => {});
  await reads.run(async () => [otherB], (v) => shown.push(v), () => {}); // the poll's read, asked after
  g.open(); await forced;
  assert.deepEqual(shown, [[otherB]]);
  assert.equal(r.reads(), 1);
});

// R-011 (T2287, unit T2300): an answered Metadata read with no rows clears the sources; no row list keeps them.
test("sourcesShown: an empty Metadata answer clears the sources, a read with no row list keeps them", () => {
  assert.equal(lib.sourcesShown(true, 0), "clear", "the last source gone: the views clear");
  assert.equal(lib.sourcesShown(false, 0), "keep", "no row list (a failed or odd answer): what is shown stays");
  assert.equal(lib.sourcesShown(true, 2), "show");
});

// Add SBOM's form as the page drives it (AddSbomFlow, T1917): a Save in flight
// owns its upload, so Cancel never gives it back.
function flowClient(onSave) { // the save waits for release(), then answers onSave()
  const calls = [];
  let release;
  const held = new Promise((r) => { release = r; });
  const nc = { async callAppVerb(v, m, d) {
    const r = d.request;
    calls.push([r.msg_type, r.data.upload ?? r.data.address?.document?.upload ?? "", r.data.offset]);
    if (r.msg_type === "custom_view_node_info") return { streams: [], streams_total: 0 };
    if (r.msg_type === "custom_upload_file" && r.data.offset === 0) return { upload: "u-1", received: FILE.size, complete: true };
    if (r.msg_type === "custom_save_stream") { await held; return onSave(); }
    return {};
  } };
  return { nc, calls, release: () => release(), gaveBack: () => calls.filter((c) => c[0] === "custom_upload_file" && c[2] === -1).map((c) => c[1]) };
}
const tick = () => new Promise((r) => setTimeout(r, 0));
async function picked(nc) {
  let saved = 0; const lates = [];
  const flow = new lib.AddSbomFlow(nc, () => {}, (late) => { saved++; lates.push(late); });
  flow.open();
  await flow.pick(FILE);
  assert.equal(flow.state.upload, "u-1");
  return { flow, saved: () => saved, lates };
}

test("a Save says whether a Cancel came after it was sent: Add SBOM's page leaves only for one that did not (T2020)", async () => {
  const c = flowClient(() => ({ id: A }));
  const { flow, lates } = await picked(c.nc);
  const s = flow.save(); c.release(); await s;
  assert.deepEqual(lates, [false], "a Save with no Cancel after it: the page opens Sources");
  const d = flowClient(() => ({ id: B }));
  const p = await picked(d.nc);
  const s2 = p.flow.save();
  await tick(); await tick();
  p.flow.cancel(); p.flow.open(); // the page's Cancel opens the form again
  d.release(); await s2;
  assert.deepEqual(p.lates, [true], "a Save that lands after Cancel is late: Sources reloads, the page stays");
  assert.equal(p.flow.state.open, true, "the new form is left open");
});

test("Cancel before Save gives the form's upload back (the page wiring)", async () => {
  const c = flowClient(() => ({ id: A }));
  const { flow } = await picked(c.nc);
  flow.cancel();
  assert.deepEqual(c.gaveBack(), ["u-1"]);
  assert.equal(flow.state.open, false);
});

test("Cancel while a Save reusing the upload is in flight gives nothing back; the save still lands", async () => {
  const c = flowClient(() => ({ id: A }));
  const { flow, saved } = await picked(c.nc);
  const s = flow.save();
  await tick(); await tick();
  assert.ok(c.calls.some((x) => x[0] === "custom_save_stream"), "the save is in flight");
  flow.cancel();
  flow.dispose();
  assert.deepEqual(c.gaveBack(), [], "Cancel and leaving Sources do not give back the upload the save holds");
  c.release();
  await s;
  assert.deepEqual(c.gaveBack(), [], "a saved upload is used, not given back");
  assert.equal(saved(), 1, "Sources reloads, so the saved SBOM appears");
  assert.equal(flow.state.open, false);
});

test("Cancel while a Save is in flight that is then refused: the Save gives the upload back once", async () => {
  const c = flowClient(() => { throw new Error("you may not change this connection"); });
  const { flow } = await picked(c.nc);
  const s = flow.save();
  await tick(); await tick();
  flow.cancel();
  assert.deepEqual(c.gaveBack(), []);
  c.release();
  await s;
  assert.deepEqual(c.gaveBack(), ["u-1"]);
});

test("A refused Save without Cancel keeps the upload for the next Save", async () => {
  const c = flowClient(() => { throw new Error("you may not change this connection"); });
  const { flow } = await picked(c.nc);
  c.release();
  await flow.save();
  assert.equal(flow.state.upload, "u-1");
  assert.equal(flow.state.err, "you may not change this connection");
  assert.equal(flow.state.saving, false);
  assert.deepEqual(c.gaveBack(), []);
});

// A refusal of the file itself repeats for that file (T1914): the form lets the
// file go, so Save stays off until a file is chosen again; any other refusal keeps
// it, and Save sends the file again. The words are the edge's (otdots-ent
// datumedge/internal/connection/custom/node/files.go openUpload).
// T2046: the file box offers what the SBOM scans connection takes, no more. The edge's
// "takes ... files" words below are its words for connector 1.2.x (connector.json accept
// .json, .xml, .spdx); this pins the box to that copy, it does not read the connector.
test("SBOM_ACCEPT offers the suffixes the edge's refusal names, and no .cdx (T2046)", () => {
  const words = "Document takes .json, .xml or .spdx files";
  assert.match(words, lib.FILE_REFUSED);
  assert.deepEqual(lib.SBOM_ACCEPT.split(","), words.match(/\.\w+/g));
  assert.ok(!lib.SBOM_ACCEPT.split(",").includes(".cdx"));
  const page = fs.readFileSync(path.join(here, "../../pagesrc/repos/page.tsx"), "utf8");
  assert.match(page, /aria-label="SBOM file" type="file"[^>]*accept=\{SBOM_ACCEPT\}/);
});

test("FILE_REFUSED matches the edge's refusals of the file itself and nothing else (T1914)", () => {
  for (const w of [
    "the file's name is at most 200 characters, without /",
    "bom.json is empty",
    "bom.json is 40 MB; Document takes at most 20 MB",
    "Document takes .json, .xml or .spdx files",
    "Document takes .json files",
    "Document takes .json files, not sbom.exe", // the harness (otdots-ent custom/harness/files.go)
    "Error: bom.json is empty", // as the page reads a thrown refusal
  ]) assert.match(w, lib.FILE_REFUSED, w);
  for (const w of [
    "2 uploads are already open on this connection: wait for one to finish",
    "this connection's files would pass 256 MB: remove a target first",
    "the upload broke off; send the file again",
    "sbom.json is not uploaded yet (12 of 20 MB): wait for the upload to finish",
    "you may not change the SBOM scans connection: ask whoever manages the app",
    "No answer in 15s: the request timed out",
  ]) assert.doesNotMatch(w, lib.FILE_REFUSED, w);
});

function refusingClient(answers) { // each first part takes the next answer: a string is a refusal, else { upload }
  const calls = [];
  const nc = { async callAppVerb(v, m, d) {
    const r = d.request;
    calls.push([r.msg_type, r.data.upload ?? r.data.address?.document?.upload ?? "", r.data.offset]);
    if (r.msg_type === "custom_view_node_info") return { streams: [], streams_total: 0 };
    if (r.msg_type === "custom_upload_file" && r.data.offset === 0) {
      const a = answers.shift();
      if (typeof a === "string") throw new Error(a);
      return { upload: a.upload, received: FILE.size, complete: true };
    }
    if (r.msg_type === "custom_save_stream") return { id: A };
    return {};
  } };
  return { nc, calls, saves: () => calls.filter((c) => c[0] === "custom_save_stream").length };
}

test("A file refused for its size is let go: Save stays off until a file is chosen again, the same one included (T1914)", async () => {
  const c = refusingClient(["bom.json is 40 MB; Document takes at most 20 MB", { upload: "u-3" }]);
  const flow = new lib.AddSbomFlow(c.nc, () => {}, () => {});
  flow.open();
  await flow.pick(FILE);
  assert.equal(flow.state.err, "bom.json is 40 MB; Document takes at most 20 MB", "the edge's words are shown");
  assert.equal(flow.state.file, null, "the refused file is let go, so the page's Save is off");
  assert.equal(flow.state.refused, 1, "the page empties its file box");
  await flow.save();
  assert.equal(c.saves(), 0, "Save sends nothing");
  assert.equal(c.calls.filter((x) => x[0] === "custom_upload_file").length, 1, "nor the file again");
  await flow.pick(FILE); // chosen again, now within the limit
  assert.equal(flow.state.upload, "u-3");
  assert.equal(flow.state.err, "");
  await flow.save();
  assert.equal(c.saves(), 1, "the file chosen again is saved");
});

test("A refusal that may pass next time keeps the file: Save sends it again (T1914)", async () => {
  const c = refusingClient(["2 uploads are already open on this connection: wait for one to finish", { upload: "u-4" }]);
  const flow = new lib.AddSbomFlow(c.nc, () => {}, () => {});
  flow.open();
  await flow.pick(FILE);
  assert.equal(flow.state.file, FILE, "the file is kept");
  assert.equal(flow.state.refused, 0);
  await flow.save();
  assert.equal(c.saves(), 1, "Save sent the file again and saved it");
});

test("A Save whose re-sent file is refused for its type lets the file go (T1914)", async () => {
  const c = refusingClient(["Document takes .json, .xml or .spdx files"]);
  const flow = new lib.AddSbomFlow(c.nc, () => {}, () => {});
  flow.open();
  flow.state = { ...flow.state, file: FILE, err: "the upload broke off; send the file again" }; // a Save that must send the file again
  await flow.save();
  assert.equal(flow.state.file, null);
  assert.equal(flow.state.err, "Document takes .json, .xml or .spdx files");
  assert.equal(flow.state.refused, 1);
  assert.equal(c.saves(), 0);
});

test("Cancel after the last part or during the target read: nothing is saved and the upload goes back (T1916 LOW b)", async () => {
  let stop = false;
  const calls = [];
  const nc = { async callAppVerb(v, m, d) {
    const r = d.request;
    calls.push([r.msg_type, r.data.upload ?? "", r.data.offset]);
    if (r.msg_type === "custom_view_node_info") return { streams: [], streams_total: 0 };
    if (r.msg_type === "custom_upload_file" && r.data.offset === 0) { stop = true; return { upload: "u-1", received: FILE.size, complete: true }; }
    return {};
  } };
  await assert.rejects(lib.saveSbom(nc, FILE, "", () => {}, () => stop), (e) => e.upload === "" && /cancelled/.test(e.message));
  assert.deepEqual(calls.filter((c) => c[0] !== "custom_view_node_info"), [["custom_upload_file", "", 0], ["custom_upload_file", "u-1", -1]]);
  calls.length = 0;
  await assert.rejects(lib.saveSbom(nc, FILE, "u-live", () => {}, () => stop), /cancelled/);
  assert.deepEqual(calls.filter((c) => c[0] !== "custom_view_node_info"), [["custom_upload_file", "u-live", -1]], "a live upload: not saved, given back");
});

// A part-way upload is the sending's until it ends (T1919): Cancel, a new file
// or leaving Sources stops it, and it is given back once, at its next part (or,
// when that part was the last, by the pick that gets the finished upload).
function partClient(last = false) { // offset 0 answers part-way; the next part (the last one when last) waits for release()
  const calls = [];
  let release;
  const held = new Promise((r) => { release = r; });
  const nc = { async callAppVerb(v, m, d) {
    const r = d.request;
    calls.push([r.msg_type, r.data.upload ?? "", r.data.offset]);
    if (r.msg_type === "custom_view_node_info") return { streams: [], streams_total: 0 };
    if (r.msg_type === "custom_upload_file" && r.data.offset === 0) return { upload: "u-2", received: 1, complete: false };
    if (r.msg_type === "custom_upload_file" && r.data.offset === 1) { await held; return { upload: "u-2", received: last ? 10 : 2, complete: last }; }
    return {};
  } };
  return { nc, calls, release: () => release(), gaveBack: () => calls.filter((c) => c[0] === "custom_upload_file" && c[2] === -1).map((c) => c[1]) };
}
const BIG = new File(["0123456789"], "big.json");
const settle = async () => { for (let i = 0; i < 10; i++) await tick(); };

for (const last of [false, true]) for (const [how, stop] of [
  ["Cancel", (flow) => flow.cancel()],
  ["leaving Sources", (flow) => flow.dispose()],
  ["a new file", (flow) => { void flow.pick(null); }],
]) {
  test(`${how} while ${last ? "the last part" : "a file"} is going up gives the upload back once${last ? ", and nothing is saved" : ""} (T1919)`, async () => {
    const c = partClient(last);
    const flow = new lib.AddSbomFlow(c.nc, () => {}, () => {});
    flow.open();
    const p = flow.pick(BIG);
    await settle();
    assert.equal(flow.state.sent, 1, "the first part went up");
    assert.ok(c.calls.some((x) => x[0] === "custom_upload_file" && x[2] === 1), "the next part is in flight");
    stop(flow);
    assert.deepEqual(c.gaveBack(), [], "stopping does not give back the upload the sending holds");
    c.release();
    await p;
    assert.deepEqual(c.gaveBack(), ["u-2"], last ? "the pick gives the finished upload back once" : "the sending gives it back once, at its next part");
    assert.equal(flow.state.upload, "");
    assert.ok(!c.calls.some((x) => x[0] === "custom_save_stream"), "nothing is saved");
  });
}

test("Cancel while a Save sends the file again gives the part-way upload back once (T1919)", async () => {
  const c = partClient();
  const flow = new lib.AddSbomFlow(c.nc, () => {}, () => {});
  flow.open();
  flow.state = { ...flow.state, file: BIG, err: "the upload broke off; send the file again" }; // a Save that must send the file again
  const s = flow.save();
  await settle();
  assert.equal(flow.state.sent, 1);
  // The rule T1919 changed, seen from inside: the form never holds the part-way
  // upload (before, it did, and only saveGen kept Cancel from giving it back).
  assert.equal(flow.cur, "", "the part-way upload is the sending's, not the form's");
  flow.cancel();
  c.release();
  await s;
  assert.deepEqual(c.gaveBack(), ["u-2"]);
  assert.ok(!c.calls.some((x) => x[0] === "custom_save_stream"), "nothing is saved");
});

test("The Repositories filter hides the Uploaded SBOMs list without unmounting it (T1916 LOW a)", () => {
  const page = fs.readFileSync(path.join(here, "../../pagesrc/repos/page.tsx"), "utf8");
  assert.match(page, /<div style=\{\{display:srcFilter==="repos"\?"none":"block"\}\}><SbomTargets /, "SbomTargets stays mounted, so its count is kept");
});

test("An uploaded SBOM's newest scan row is found by its id, any file name; other sources are skipped (T1937)", () => {
  const C = "t" + "c".repeat(32);
  const rows = [ // newest first, as the page reads Analyser status
    { source_url: "https://example.com/x/y", scan_xuid: "r1", status: "failed" },
    { source_url: `sbom:${A}/bom-v2.json`, scan_xuid: "a2", status: "failed" },
    { source_url: `sbom:${B}/x.json`, scan_xuid: "b1", status: "ok" },
    { source_url: `sbom:${A}/bom.json`, scan_xuid: "a1", status: "ok" },
    { source_url: ` sbom:${C}/c.json `, scan_xuid: "c1", status: "failed" },
    { source_url: `sbom:${A}`, scan_xuid: "a0", status: "failed" },
    { source_url: `sbom:${C}x/y.json`, scan_xuid: "cx", status: "ok" },
  ];
  const got = lib.newestSbomScans(rows);
  assert.deepEqual(Object.keys(got).sort(), [A, B, C].sort(), "one per id; a repository, a bare sbom:<id> and a longer id are not an SBOM's");
  assert.equal(got[A].scan_xuid, "a2", "the newest row of A, though its file name changed");
  assert.equal(got[B].status, "ok");
  assert.equal(got[C].scan_xuid, "c1", "spaces around the source_url are trimmed");
});

test("A row's time: numbers of any unit, and times read as UTC (decision 0006)", () => {
  const ms = Date.UTC(2026, 11, 24, 14, 0, 0);
  for (const v of [ms, ms / 1000, ms * 1000, String(ms * 1e6), "2026-12-24 14:00:00.000000", "2026-12-24T14:00:00Z", "2026-12-24T15:00:00+01:00"]) assert.equal(Math.round(lib.rowTime(v)), ms, String(v));
  for (const v of ["", null, undefined, "soon"]) assert.equal(lib.rowTime(v), 0);
});

test("A scan runs while its newest row is scanning and within the time limit its words carry (decision 0006)", () => {
  const at = 1e12, row = { status: "scanning", words: "60", at };
  assert.equal(lib.scanRunning(row, at + 1000), true);
  assert.equal(lib.scanRunning(row, at + 119_000), true, "the limit and a minute");
  assert.equal(lib.scanRunning(row, at + 121_000), false, "a connector that died writes no end");
  assert.equal(lib.scanRunning({ ...row, words: "" }, at + 650_000), true, "no limit in words: 600 s");
  for (const status of ["ok", "failed", "cancelled"]) assert.equal(lib.scanRunning({ ...row, status }, at + 1000), false, status);
  assert.equal(lib.scanRunning(undefined, at), false);
});

test("What this tab started waits for a new outcome, a newer Metadata row or the limit (decision 0006)", () => {
  const kv = {}, store = { getItem: (k) => kv[k] ?? null, setItem: (k, v) => { kv[k] = v; } };
  lib.rememberStart(store, "a", { sx: "a1", at: 100, until: 5000 }, 1000);
  lib.rememberStart(store, "b", { sx: "", at: 0, until: 9000 }, 1000);
  assert.deepEqual(Object.keys(lib.startedScans(store, 2000)), ["a", "b"], "kept over a reload of the page");
  assert.deepEqual(Object.keys(lib.startedScans(store, 5000)), ["b"], "the limit passed");
  assert.deepEqual(lib.startedScans(null, 1), {});
  assert.deepEqual(lib.startedScans({ getItem: () => "{broken" }, 1), {});
  const s = { sx: "a1", at: 100, until: 5000 };
  assert.equal(lib.startEnded(s, "a1", 100), false, "nothing new yet");
  assert.equal(lib.startEnded(s, "", 0), false, "no row at all");
  assert.equal(lib.startEnded(s, "a2", 100), true, "a new outcome, ok or failed");
  assert.equal(lib.startEnded(s, "a1", 101), true, "a newer Metadata row");
  assert.equal(lib.startEnded({ sx: "", at: 0, until: 5000 }, "a1", 0), true, "the first outcome of a never-scanned source");
});

test("Scanning… reads on a running row, a start of this tab, and a result still being read (decision 0006)", () => {
  const now = 1e12, keys = (o) => [...lib.scanningKeys({ runs: {}, outcomes: {}, metaAt: {}, started: {}, settling: [], now, ...o })].sort();
  assert.deepEqual(keys({}), []);
  assert.deepEqual(keys({ runs: { r: { status: "scanning", words: "60", at: now - 1000 }, done: { status: "ok", words: "", at: now } } }), ["r"], "started anywhere: another tab, the poll");
  const started = { s: { sx: "s1", at: 5, until: now + 1 } };
  assert.deepEqual(keys({ started, outcomes: { s: { scan_xuid: "s1" } }, metaAt: { s: 5 } }), ["s"]);
  assert.deepEqual(keys({ started, runs: { s: { status: "cancelled", words: "", at: now } } }), ["s"], "a cancelled row ends no wait");
  assert.deepEqual(keys({ started, outcomes: { s: { scan_xuid: "s2" } } }), []);
  assert.deepEqual(keys({ started, now: now + 2 }), []);
  assert.deepEqual(keys({ settling: ["x"] }), ["x"]);
});

test("A read is whole when each table holds its total, all of this scan (decision 0006)", () => {
  const rows = (n, at) => Array.from({ length: n }, () => ({ _system_ts: at }));
  const prev = Date.UTC(2026, 11, 24), now = prev + 60_000;
  assert.equal(lib.wholeRead([{ total: "0", rows: [] }, { total: "0", rows: [] }], 0), true, "an empty scan");
  assert.equal(lib.wholeRead([{ total: "22", rows: [] }, { total: "21", rows: rows(21, now) }, { total: "144", rows: rows(144, now) }], 0), false, "0 packages · 21 rels · 144 vulns");
  assert.equal(lib.wholeRead([{ total: "22", rows: rows(22, now) }, { total: "21", rows: rows(21, now) }, { total: undefined, rows: [] }], 0), true, "no vulnerability total: not matched");
  assert.equal(lib.wholeRead([{ total: "2", rows: [...rows(1, now), ...rows(1, prev)] }], prev), false, "one row is the scan before");
  assert.equal(lib.wholeRead([{ total: "2", rows: rows(2, now) }], prev), true);
});

test("A scan that is not whole keeps the last one shown, for a bounded time (decision 0006)", () => {
  const at = (o) => lib.readShown({ whole: false, fresh: true, waitedMs: 0, last: true, ...o });
  assert.equal(at({ whole: true }), "new");
  assert.equal(at({}), "last");
  assert.equal(at({ last: false }), "none", "a first scan: Scanning… in place of the counts");
  assert.equal(at({ waitedMs: lib.SETTLE.forMs }), "new", "the bound: never waits for ever");
  assert.equal(at({ fresh: false, last: false }), "new", "an old scan with missing rows shows what there is");
});

test("A new scan's counts and its row on Sources change in one step, within the bound (decision 0006)", () => {
  const { okMs, forMs, youngMs } = lib.SETTLE, now = 1e12;
  const held = (o) => lib.heldForRow({ runAt: 0, awaited: false, fresh: true, metaAt: now, waitedMs: 0, ...o });
  assert.equal(held({}), false, "nothing runs");
  assert.equal(held({ runAt: now - 9000 }), true, "Metadata before `ok`: the row still says the scan runs");
  assert.equal(held({ runAt: now + 1 }), false, "a scan runs again: the scan before it is shown");
  assert.equal(held({ awaited: true }), true, "`ok` seen, the read after it not ended");
  assert.equal(held({ awaited: true, fresh: false }), false, "an old Metadata row is the scan before");
  assert.equal(held({ awaited: true, runAt: now - 9000, waitedMs: forMs }), false, "the bound");

  const read = (o) => lib.okRead({ since: now, began: now + okMs, meta: true, now: now + okMs + 200, ...o });
  assert.equal(read({}), true);
  assert.equal(read({ began: now + 600 }), false, "a read that began too early may miss its rows");
  assert.equal(read({ meta: false }), false, "`ok` before its Metadata row: still Scanning…");
  assert.equal(read({ meta: false, now: now + forMs }), true, "within the bound");

  const waits = (o) => lib.okAwaits({ opened: false, okAt: now, startAt: now - 9000, shownAt: 0, now, ...o });
  assert.equal(waits({}), true);
  assert.equal(waits({ shownAt: now - 100 }), false, "its rows are already shown: never back to Scanning…");
  assert.equal(waits({ shownAt: now - 90_000 }), true, "the scan before is shown");
  assert.equal(waits({ opened: true, okAt: now - youngMs }), false, "a page opened on an old result");
  assert.equal(waits({ opened: true }), true, "a page opened just after it ended");
});

test("The Uploaded SBOMs card reads its newest scan row: read newest first, its failure in words (T1937, T2030, T2036)", () => {
  // The newest row reaches the card only if every step keeps it (T2030): the scan rows are read
  // newest first, newestSbomScans keeps an id's first, and the card's line comes from that row.
  const q = lib.analyserRowsQuery("scan", true);
  assert.deepEqual(q.filter, { op: "=", field: "analyser", value: "scan" }, "the scan rows' own query");
  assert.deepEqual(q.order_by, [{ target: { field: "_system_ts" }, direction: "DESC" }], "newest first");
  assert.equal(q.limit, 4000, "two rows a scan: scanning, then its result");
  const o = lib.analyserRowsQuery("scan", false);
  assert.deepEqual(o.filter, { op: "!=", field: "analyser", value: "scan" }, "every other row, in a query of its own");
  assert.deepEqual(o.order_by, q.order_by);
  assert.equal(o.limit, 5000);
  const card = (rows) => lib.sbomScanFailure(lib.newestSbomScans(rows)[A]);
  assert.equal(card([{ source_url: `sbom:${A}/b.json`, status: "failed", words: "not an SBOM" }, { source_url: `sbom:${A}/b.json`, status: "ok" }]),
    "Scan failed: not an SBOM", "a newer failure over an older good scan");
  assert.equal(card([{ source_url: `sbom:${A}/b.json`, status: "ok" }, { source_url: `sbom:${A}/b.json`, status: "failed", words: "x" }]), "", "a newer good scan clears it");
  assert.equal(lib.sbomScanFailure({ status: "failed", words: "" }), "Scan failed: no reason given");
  assert.equal(lib.sbomScanFailure(undefined), "", "no scan row yet");
  assert.equal(lib.sbomScanFailure({ status: "queued", words: "x" }), "");
  // The loader handing those rows to the card, and Run scan's wait, are what a person sees:
  // otdots-qa 005-org-apps SBU3.
});


test("Remove is offered only with the connection right and read and delete on both TableSpaces (T1913)", () => {
  const all = () => "CRED";
  assert.equal(lib.mayRemove(true, all), true);
  assert.equal(lib.mayRemove(false, all), false, "no connection right");
  assert.equal(lib.mayRemove(true, () => "CRE"), false, "no delete");
  assert.equal(lib.mayRemove(true, () => "D"), false, "no read");
  assert.equal(lib.mayRemove(true, (ts) => (ts === lib.GRAPH_TS ? "R" : "CRED")), false, "no delete on the graph nodes");
  assert.equal(lib.mayRemove(true, (ts) => (ts === lib.MANUAL_TS ? "" : "CRED")), false, "nothing on the hand-added rows");
});

test("Without Remove a manager reads one line naming both rights and every table mayRemove checks (T1956)", () => {
  assert.deepEqual(lib.REMOVE_TABLES.map((t) => t.ts), [lib.MANUAL_TS, lib.GRAPH_TS], "the line and mayRemove read one list");
  assert.equal(lib.REMOVE_ROLES, "Removing needs both: a role in this app that may change its connections (the app's Admin, a Developer for the app, or Connections and values · Change), and Read and Delete on manual packages and manual_package nodes.");
  assert.equal(lib.showRemoveRoles(true, false, 1), true, "a manager without the delete grant, one entry");
  assert.equal(lib.showRemoveRoles(true, false, 0), false, "never under an empty list");
  assert.equal(lib.showRemoveRoles(true, true, 3), false, "Remove offered: no line");
  assert.equal(lib.showRemoveRoles(false, false, 3), false, "no connection right: no line (no list either)");
});

test("The list reads the hand-added sources only for a person who may read manual packages, else nothing and no error (T2029)", async () => {
  let asked = 0;
  const nc = fakeClient();
  const q = nc.queryRecords;
  nc.queryRecords = async (o) => { asked++; return q(o); };
  assert.deepEqual(await lib.handAddedSbomSourcesFor(nc, (ts) => (ts === lib.MANUAL_TS ? "CE" : "CRED")), [], "no R on manual packages: nothing");
  assert.equal(asked, 0, "and the edge is never asked, so no refusal reaches the page");
  assert.deepEqual((await lib.handAddedSbomSourcesFor(nc, (ts) => (ts === lib.MANUAL_TS ? "R" : ""))).sort(), [`sbom:${A}/bom.json`, `sbom:${B}/bom.json`]);
  assert.ok(asked > 0);
  const page = fs.readFileSync(path.join(here, "../../pagesrc/repos/page.tsx"), "utf8");
  assert.match(page, /handAddedSbomSourcesFor\(natsClient,verbsOf\)/, "the Uploaded SBOMs list reads through it");
});

test("The hand-added packages are read a page at a time past the first thousand (R-017: nothing left)", async () => {
  const all = Array.from({ length: 2500 }, (_, i) => ({ pkg_id: `manual:${String(i).padStart(5, "0")}`, source_url: i === 2400 ? "https://github.com/x/late" : "https://github.com/x/y" }));
  const queries = [];
  const nc = {
    async queryRecords(o) {
      queries.push(o.query);
      const after = o.query.filter?.value ?? "";
      return { rows: all.filter((r) => r.pkg_id > after).slice(0, o.query.limit) };
    },
  };
  const srcs = await lib.handAddedSources(nc);
  assert.deepEqual(srcs.sort(), ["https://github.com/x/late", "https://github.com/x/y"], "a source past the first page is listed");
  assert.equal(queries.length, 3, "three pages of 1000");
  assert.equal(queries[1].filter.value, "manual:00999", "the next page starts after the last key read");
});

test("A source beneath a live target with no target of its own is gone, and the live target's Remove names it", () => {
  const X = "https://github.com/x/y";
  const gone = lib.goneSources([X, "https://github.com/X/Z"], [X, `${X}/sub`, "https://github.com/x/z", `sbom:${A}/bom.json`, "manual:p"]);
  assert.deepEqual(gone, [`${X}/sub`, "https://github.com/x/z"], "exact addresses only: case counts, as on the edge");
  assert.deepEqual(lib.beneath(gone, X), [`${X}/sub`], "the live row's question names the entry beneath it");
});

test("A Remove's question names the no-longer-scanned entries beneath its address, and only those (R-017, T1966)", () => {
  const X = "https://github.com/x/y";
  const gone = lib.goneSources([X], [X, `${X}/sub`, `${X}/sub/deep.git`, `${X}-other`, "https://github.com/x/z"]);
  // A live row: the entries beneath its address, not a sibling whose address merely starts the same.
  const live = lib.beneath(gone, X);
  assert.deepEqual(live, [`${X}/sub`, `${X}/sub/deep.git`]);
  assert.equal(lib.alsoGoes(live), "\n\nIt also removes, beneath its address: github.com/x/y/sub, github.com/x/y/sub/deep.");
  // A no-longer-scanned entry: those beneath it, itself left out.
  const sub = lib.beneath(gone, `${X}/sub`);
  assert.deepEqual(sub, [`${X}/sub/deep.git`]);
  assert.equal(lib.alsoGoes(sub), "\n\nIt also removes, beneath its address: github.com/x/y/sub/deep.");
  // Nothing beneath: the question carries no tail.
  assert.deepEqual(lib.beneath(gone, "https://github.com/x/z"), []);
  assert.equal(lib.alsoGoes([]), "");
});

test("a card shows the exploited count it has, and no all-clear over missing or unmatched rows", () => {
  const o = { loaded: true, partial: false, wait: false, listed: 0, cves: 3, unmatched: false };
  assert.equal(lib.cardExploited(o), "clear");
  assert.equal(lib.cardExploited({ ...o, listed: 2 }), "count");
  assert.equal(lib.cardExploited({ ...o, partial: true }), "");
  assert.equal(lib.cardExploited({ ...o, partial: true, listed: 2 }), "count");
  assert.equal(lib.cardExploited({ ...o, unmatched: true }), "");
  assert.equal(lib.cardExploited({ ...o, wait: true }), "wait");
  assert.equal(lib.cardExploited({ ...o, wait: true, cves: 0 }), "clear");
  assert.equal(lib.cardExploited({ ...o, wait: true, unmatched: true }), "");
  assert.equal(lib.cardExploited({ ...o, loaded: false, listed: 2 }), "");
});

test("a card with rows missing and no vulnerability row read is not called clean", () => {
  assert.equal(lib.cardNoClean(true, 0), true);
  assert.equal(lib.cardNoClean(true, 4), false);
  assert.equal(lib.cardNoClean(false, 0), false);
});

test("a source's page with rows missing does not say that none were found", () => {
  assert.equal(lib.noVulnsWords("", false), "No vulnerabilities found in this scan.");
  assert.equal(lib.noVulnsWords("", true), "Some rows of this scan did not arrive. Run the scan again.");
  assert.equal(lib.noVulnsWords("Not matched yet", true), "Not matched yet");
  assert.equal(lib.exploitedTile({ wait: false, partial: true, count: 0 }), "—");
  assert.equal(lib.exploitedTile({ wait: false, partial: true, count: 2 }), "2");
  assert.equal(lib.exploitedTile({ wait: false, partial: false, count: 0 }), "0");
  assert.equal(lib.exploitedTile({ wait: true, partial: true, count: 0 }), "…");
  // Packages, Relationships and Vulns: the scan's own total, as on the card; never a plain 0.
  assert.equal(lib.sourceTotal(true, 0, "144"), "144");
  assert.equal(lib.sourceTotal(true, 30, "144"), "144");
  assert.equal(lib.sourceTotal(true, 3, undefined), "3");
  assert.equal(lib.sourceTotal(true, 0, undefined), "—");
  assert.equal(lib.sourceTotal(true, 0, "0"), "—");
  assert.equal(lib.sourceTotal(false, 0, "0"), "0");
  assert.equal(lib.sourceTotal(false, 12, "9"), "12");
});
