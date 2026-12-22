// Unit test of datum/: every binding a tag names is also a row of
// datum/inbound_refs.json. An import builds each connection's bindings from
// that list alone (the edge's appdef DefaultBindings), so a tag whose ref is
// missing there gets an empty column: vuln_status (REQ-002 R-113, connector
// 1.2.2) read NULL on every scan until its row was added.
// Run: npm run test:unit (node's own runner).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const datum = path.join(path.dirname(fileURLToPath(import.meta.url)), "../../datum");
const listed = new Set(JSON.parse(fs.readFileSync(path.join(datum, "inbound_refs.json"), "utf8")).map((r) => r.xuid));

function tagFiles(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? tagFiles(path.join(dir, e.name)) : e.name.endsWith(".json") ? [path.join(dir, e.name)] : []);
}

function namedRefs(node, out) {
  if (Array.isArray(node)) node.forEach((v) => namedRefs(v, out));
  else if (node && typeof node === "object") {
    for (const r of node.inbound_refs || []) if (r && r.xuid) out.push({ tag: node.name, xuid: r.xuid, key: r.json_key });
    Object.values(node).forEach((v) => namedRefs(v, out));
  }
  return out;
}

test("every tag's inbound ref is a row of datum/inbound_refs.json", () => {
  const missing = tagFiles(path.join(datum, "tags")).flatMap((f) =>
    namedRefs(JSON.parse(fs.readFileSync(f, "utf8")), []).filter((r) => !listed.has(r.xuid))
      .map((r) => `${path.relative(datum, f)}: ${r.tag} (${r.xuid}, ${r.key})`));
  assert.deepEqual(missing, []);
});

test("the metadata stream's vuln_status is bound", () => {
  const refs = JSON.parse(fs.readFileSync(path.join(datum, "inbound_refs.json"), "utf8"));
  assert.ok(refs.some((r) => r.json_key === "vuln_status" && /"output":"metadata"/.test(r.custom_address)));
});
