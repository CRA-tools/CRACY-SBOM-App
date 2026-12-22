// Unit test of app/lib/recordPages.ts (T1945, REQ-002 R-110, REQ-003 R-210):
// the remediation statuses are read whole, a page at a time by finding_key with
// no row cap, and an export reads only its own repository's row.
// Run: npm run test:unit (node's own runner; the .ts is transpiled here).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const here = path.dirname(fileURLToPath(import.meta.url));
const src = fs.readFileSync(path.join(here, "../../app/lib/recordPages.ts"), "utf8");
const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const lib = await import("data:text/javascript;base64," + Buffer.from(js).toString("base64"));

const TS = "taa4f359fc01540d4b177eb32393b4f94";

/** A Records table that answers the way the edge does: in, >, order_by ASC, limit. */
function fakeTable(rows, key) {
  const calls = [];
  return {
    calls,
    async queryRecords(o) {
      calls.push(o);
      const q = o.query;
      let out = rows.slice();
      const f = q.filter;
      if (f?.op === ">") out = out.filter((r) => String(r[f.field]) > f.value);
      if (f?.op === "in") out = out.filter((r) => f.value.includes(r[f.field]));
      if (q.order_by) out.sort((a, b) => (String(a[key]) < String(b[key]) ? -1 : String(a[key]) > String(b[key]) ? 1 : 0));
      return { rows: out.slice(0, q.limit) };
    },
  };
}

const statuses = (n) => Array.from({ length: n }, (_, i) => ({ finding_key: "k" + String(i).padStart(6, "0"), status: i % 2 ? "Fixed" : "Open" }));

test("every status row is read, past the old 20000 cap, a page at a time after the last key", async () => {
  const rows = statuses(20_500);
  const nc = fakeTable(rows.slice().reverse(), "finding_key");
  const got = await lib.readAllByKey(nc, TS, "finding_key");
  assert.equal(got.length, 20_500);
  assert.equal(new Set(got.map((r) => r.finding_key)).size, 20_500);
  assert.equal(nc.calls.length, 21); // 20 full pages and a short one
  assert.equal(nc.calls[0].query.filter, undefined);
  assert.deepEqual(nc.calls[1].query.filter, { op: ">", field: "finding_key", value: "k000999" });
  for (const c of nc.calls) {
    assert.equal(c.tablespaceXUID, TS);
    assert.equal(c.query.table, TS);
    assert.equal(c.query.limit, lib.RECORD_PAGE);
    assert.deepEqual(c.query.order_by, [{ target: { field: "finding_key" }, direction: "ASC" }]);
  }
});

test("an exact multiple of a page ends on the empty page after it", async () => {
  const nc = fakeTable(statuses(2000), "finding_key");
  assert.equal((await lib.readAllByKey(nc, TS, "finding_key")).length, 2000);
  assert.equal(nc.calls.length, 3);
});

test("an empty table is one read", async () => {
  const nc = fakeTable([], "finding_key");
  assert.deepEqual(await lib.readAllByKey(nc, TS, "finding_key"), []);
  assert.equal(nc.calls.length, 1);
});

test("a page that gets no further stops the read instead of looping", async () => {
  const page = statuses(1000);
  const calls = [];
  const nc = { async queryRecords(o) { calls.push(o); return { rows: page }; } }; // ignores the filter
  const got = await lib.readAllByKey(nc, TS, "finding_key");
  assert.equal(calls.length, 2);
  assert.equal(got.length, 2000);
});

test("a refused page throws (the caller keeps what it had)", async () => {
  let n = 0;
  const nc = { async queryRecords() { if (n++) throw new Error("Not permitted"); return { rows: statuses(1000) }; } };
  await assert.rejects(lib.readAllByKey(nc, TS, "finding_key"), /Not permitted/);
});

test("an export reads only its own repository's row, by the primary key", async () => {
  const EX = "tde5cf06b9a06513586b544d7cfab3399";
  const rows = Array.from({ length: 25_000 }, (_, i) => ({ source_url: "https://github.com/o/r" + i, serial: "urn:uuid:" + i, version: 3 }));
  const nc = fakeTable(rows, "source_url");
  const row = await lib.readRowByKey(nc, EX, "source_url", "https://github.com/o/r24999");
  assert.equal(row?.serial, "urn:uuid:24999");
  assert.equal(nc.calls.length, 1);
  assert.deepEqual(nc.calls[0].query, { table: EX, filter: { op: "in", field: "source_url", value: ["https://github.com/o/r24999"] }, limit: 1 });
  assert.equal(await lib.readRowByKey(nc, EX, "source_url", "https://github.com/o/none"), undefined);
});
