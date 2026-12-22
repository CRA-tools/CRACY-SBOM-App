// Unit test of app/lib/vulnCoverage.ts (platform T1921, CC-129): while no source's vulnerabilities were
// matched the pages say why in words, never 0; while only some were, how many.
// Run: npm run test:unit (node's own runner; the .ts is transpiled here).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const here = path.dirname(fileURLToPath(import.meta.url));
const src = fs.readFileSync(path.join(here, "../../app/lib/vulnCoverage.ts"), "utf8");
const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { vulnCoverage, notMatchedWords, tileWords, NOT_MATCHED } = await import("data:text/javascript;base64," + Buffer.from(js).toString("base64"));

test("no source matched yet on an empty edge: the words, not a count", () => {
  const c = vulnCoverage({ a: { vuln_status: "waiting" }, b: { vuln_status: "waiting" }, c: { vuln_status: "waiting" } });
  assert.equal(c.none, true);
  assert.match(c.words, /^Not matched yet: this edge has no vulnerability database yet/);
  assert.equal(c.partial, "");
});

test("some matched: how many sources the count covers", () => {
  const c = vulnCoverage({ a: { vuln_status: "matched" }, b: { vuln_status: "waiting" }, c: { vuln_status: "matched" } });
  assert.equal(c.none, false);
  assert.equal(c.partial, "2 of 3 sources matched");
});

test("all matched, and 1.2.0 rows without vuln_status, read as matched", () => {
  for (const m of [{ a: { vuln_status: "matched" } }, { a: {}, b: {} }, {}]) {
    assert.deepEqual(vulnCoverage(m), { none: false, words: "", partial: "" });
  }
});

test("each reason has its own words; waiting comes first", () => {
  assert.equal(vulnCoverage({ a: { vuln_status: "off" } }).words, NOT_MATCHED.off);
  assert.equal(vulnCoverage({ a: { vuln_status: "predates" } }).words, NOT_MATCHED.predates);
  assert.equal(vulnCoverage({ a: { vuln_status: "off" }, b: { vuln_status: "waiting" } }).words, NOT_MATCHED.waiting);
  assert.equal(notMatchedWords("matched"), "");
  assert.equal(notMatchedWords(undefined), "");
  assert.equal(notMatchedWords("predates"), NOT_MATCHED.predates);
  assert.equal(notMatchedWords("something-new"), NOT_MATCHED.waiting);
});

test("uploaded or hand-added findings while no scan matched: their counts show, never hidden as none", () => {
  const c = vulnCoverage({ a: { vuln_status: "waiting" }, b: { vuln_status: "waiting" } }, 5);
  assert.equal(c.none, false);
  assert.equal(c.partial, "0 of 2 sources matched");
  assert.match(c.words, /^Not matched yet/);
  assert.equal(vulnCoverage({ a: { vuln_status: "waiting" } }, 0).none, true);
});

test("two waiting sources and one 1.2.0 row without vuln_status: partial, not none", () => {
  const c = vulnCoverage({ a: { vuln_status: "waiting" }, b: { vuln_status: "waiting" }, c: {} });
  assert.equal(c.none, false);
  assert.equal(c.partial, "1 of 3 sources matched");
});

test("the KEV, EPSS and Fix Available tiles: not matched, partial, all matched (T1982)", () => {
  const none = vulnCoverage({ a: { vuln_status: "off" } });
  assert.equal(tileWords(none, "on CISA / ENISA KEV"), "vulnerabilities not matched yet");
  const some = vulnCoverage({ a: { vuln_status: "matched" }, b: { vuln_status: "off" } });
  assert.equal(tileWords(some, "on CISA / ENISA KEV"), "1 of 2 sources matched · on CISA / ENISA KEV");
  assert.equal(tileWords(vulnCoverage({ a: { vuln_status: "matched" } }), "patches exist"), "patches exist");
});
