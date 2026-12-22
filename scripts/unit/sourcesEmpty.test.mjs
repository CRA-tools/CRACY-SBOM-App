// Unit test of app/lib/sbomTargets.ts's sourcesNoScansLine (REQ-001 R-005, T1950):
// Sources has one empty state with one Add Repo (the targets list's own); the
// no-scans line, which has no button, shows only when targets exist but none has
// scanned, or when the targets could not be read.
// Run: npm run test:unit (node's own runner; the .ts is transpiled here).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const here = path.dirname(fileURLToPath(import.meta.url));
const src = fs.readFileSync(path.join(here, "../../app/lib/sbomTargets.ts"), "utf8");
const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const lib = await import("data:text/javascript;base64," + Buffer.from(js).toString("base64"));

const base = { connected: true, scanned: 0, uploadedOnly: false, targets: 0, refused: false };
const line = (o) => lib.sourcesNoScansLine({ ...base, ...o });

test("a fresh app (no target, no scan) shows no no-scans line: the list's empty row is the only empty state", () => {
  assert.equal(line({}), "");
});

test("targets added but none scanned: one line that asks for nothing (their first scan has started)", () => {
  assert.equal(line({ targets: 2 }), lib.NO_SCANS_WITH_TARGETS);
  assert.equal(lib.NO_SCANS_WITH_TARGETS, "No repository or image scanned yet. Each one is scanned as it is added; its row shows the result.");
  assert.doesNotMatch(lib.NO_SCANS_WITH_TARGETS + lib.NO_SCANS_UNLISTED, /Add Repo/);
  // It asks for nothing: Run Scan pressed during the add's first scan cancels and restarts it (T2235).
  assert.doesNotMatch(lib.NO_SCANS_WITH_TARGETS, /Run Scan/);
});

test("the targets could not be read (the list is not shown): the plain no-scans line", () => {
  assert.equal(line({ targets: null, refused: true }), lib.NO_SCANS_UNLISTED);
});

test("while the targets are still being read, nothing is said", () => {
  assert.equal(line({ targets: null, refused: false }), "");
});

test("no line once a repository is scanned, while connecting, or on Uploaded SBOMs alone", () => {
  for (const o of [{ scanned: 1, targets: 1 }, { scanned: 1, targets: null, refused: true }, { connected: false, targets: 1 }, { uploadedOnly: true, targets: 1 }, { uploadedOnly: true, targets: null, refused: true }]) {
    assert.equal(line(o), "", JSON.stringify(o));
  }
});
