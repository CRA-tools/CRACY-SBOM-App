// Unit test of app/lib/menuItems.ts (otdots-ent T2135, platform REQ-005 D318 (4)): the menu
// offers only what the shell passed, so the reference maintainer sees Connections alone.
// Run: npm run test:unit (node's own runner; the .ts is transpiled here).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const here = path.dirname(fileURLToPath(import.meta.url));
const src = fs.readFileSync(path.join(here, "../../app/lib/menuItems.ts"), "utf8");
const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { offeredItems } = await import("data:text/javascript;base64," + Buffer.from(js).toString("base64"));

const ITEMS = [
  { navId: "dashboard", name: "Dashboard" },
  { navId: "feeds", name: "Feeds" },
  { route: "data-model", name: "Data Model" },
  { route: "connections", name: "Connections" },
];
const names = (pages) => offeredItems(ITEMS, pages, "repos").map((i) => i.name);

test("the reference maintainer, given the connections page alone, is offered Connections alone", () => {
  assert.deepEqual(names([{ route: "connections" }]), ["Connections"]);
});

test("a person given every page is offered every item, in the menu's order", () => {
  assert.deepEqual(names([{ route: "connections" }, { route: "repos" }, { route: "data-model" }]), ["Dashboard", "Feeds", "Data Model", "Connections"]);
});

test("the home page alone offers its sections and no platform page", () => {
  assert.deepEqual(names([{ route: "repos" }]), ["Dashboard", "Feeds"]);
});

test("no page passed offers nothing", () => {
  assert.deepEqual(names([]), []);
  assert.deepEqual(names(undefined), []);
});
