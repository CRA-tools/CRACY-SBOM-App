#!/usr/bin/env node
// datum-pull-check.mjs — OFFLINE detector for data-model changes brought in by a
// git pull. Pure git: no network, no credentials, no platform contact.
//
// ⚠ A DETECTOR, not a validator. It compares two COMMITS to notice that someone
// else's model change arrived and must still be applied; it never opens the
// working tree and never says whether the files are correct. The validator is
// scripts/datum-validate.mjs (`npm run datum:validate`) — run that after you
// AUTHOR or edit datum/, this one runs itself from the post-merge hook.
//
//   node scripts/datum-pull-check.mjs --old <sha> --new <sha>
//   npm run datum:check            (defaults: --old ORIG_HEAD --new HEAD)
//
// Run by .git/hooks/post-merge whenever a pull touched datum/. It answers two
// questions the pull itself cannot:
//
//   1. DID the model change?  → record it, so the platform sync
//      (`node scripts/otdots/datum.mjs apply`, signed in as the person — creates +
//      edits, applied platform-side) is never forgotten. The session-start guard surfaces the pending file until the
//      sync runs.
//   2. Was anything DELETED?  → the next apply (datum.mjs apply, or Apply on a
//      version in the console) PRUNES every owned tag the files no longer declare,
//      and retires them (their rows kept under Retired data, REQ-002 APP-62). They are listed
//      here and held in the pending file so the owner reviews each one BEFORE that
//      apply; to keep one, restore its file first. There is no separate delete
//      tool — the apply is the retirement.
//
// Identity is the XUID, not the file path: a rename moves a file but keeps its
// xuids, so comparing xuid SETS between the two commits is rename-proof — a
// path diff would misread every rename as delete+create.
//
// State lives at .git/datum-sync-pending.json — inside .git/ on purpose: the
// scaffolder never touches it, the datum/ write-guard never sees it, and it is
// per-clone (each machine tracks its own unapplied pulls).
import { execFileSync } from "node:child_process";
import { writeFileSync, readFileSync } from "node:fs";
import { join } from "node:path";

const args = process.argv.slice(2);
const opt = (name, dflt) => {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1] : dflt;
};
const OLD = opt("--old", "ORIG_HEAD");
const NEW = opt("--new", "HEAD");

const git = (...a) => execFileSync("git", a, { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
const ROOT = git("rev-parse", "--show-toplevel").trim();
const GITDIR = git("rev-parse", "--git-dir").trim();
const PENDING = join(ROOT, GITDIR, "datum-sync-pending.json");

let oldSha, newSha;
try {
  oldSha = git("rev-parse", OLD).trim();
  newSha = git("rev-parse", NEW).trim();
} catch {
  console.log("datum-pull-check: cannot resolve " + OLD + ".." + NEW + " — nothing to do.");
  process.exit(0);
}
if (oldSha === newSha) process.exit(0);

// Which datum files changed at all? (fast path out when none did)
const changed = git("diff", "--name-only", oldSha, newSha, "--", "datum/")
  .split("\n").map((s) => s.trim()).filter(Boolean);
if (!changed.length) process.exit(0);

// Every model xuid at a commit: container.xuid + tags[].xuid of every file under
// datum/tags/. Read via `git show` so the WORKTREE is never involved.
function modelXuids(sha) {
  const out = new Map(); // xuid -> {name, kind, path}
  let files;
  try {
    files = git("ls-tree", "-r", "--name-only", sha, "datum/tags/").split("\n").filter((f) => f.endsWith(".json"));
  } catch { return out; }
  for (const f of files) {
    let d;
    try { d = JSON.parse(git("show", sha + ":" + f)); } catch { continue; }
    const kindOf = (t) => t?.tag_type === "folder_tablespace_tag" ? "tablespace"
      : t?.tag_type === "edge_tag" ? "relation"
      : t?.tag_type === "folder_app_tag" ? "folder" : "field";
    if (d?.container?.xuid) out.set(String(d.container.xuid), { name: String(d.container.name ?? ""), kind: kindOf(d.container), path: f });
    for (const t of d?.tags ?? []) if (t?.xuid) out.set(String(t.xuid), { name: String(t.name ?? ""), kind: kindOf(t), path: f });
  }
  return out;
}

const before = modelXuids(oldSha);
const after = modelXuids(newSha);
const deletions = [...before].filter(([x]) => !after.has(x))
  .map(([xuid, m]) => ({ xuid, name: m.name, kind: m.kind, path: m.path }));
const additions = [...after.keys()].filter((x) => !before.has(x)).length;

// A second pull before the first sync ran must MERGE, not replace: pull A's
// deletion of X is invisible to pull B's diff (X is already gone from B's old
// side), so overwriting would silently drop the one record of X ever existing —
// and the platform's apply retires it without asking, so this list is the only
// prompt to review it. Held deletions survive until reviewed; a xuid that REAPPEARED
// in the meantime (rare: re-added upstream) is dropped from the held list.
let prior = null;
try { prior = JSON.parse(readFileSync(PENDING, "utf8")); } catch {}
const held = new Map(deletions.map((d) => [d.xuid, d]));
for (const d of (Array.isArray(prior?.deletions) ? prior.deletions : []))
  if (d?.xuid && !held.has(d.xuid) && !after.has(String(d.xuid))) held.set(d.xuid, d);
const allDeletions = [...held.values()];

writeFileSync(PENDING, JSON.stringify({
  pulledAt: new Date().toISOString(),
  old: prior?.old || oldSha, new: newSha,   // span from the OLDEST unsynced pull
  changedFiles: changed.length + (Number(prior?.changedFiles) || 0),
  additions: additions + (Number(prior?.additions) || 0),
  deletions: allDeletions,
}, null, 2) + "\n");

const line = "─".repeat(72);
console.log("\n" + line);
console.log("⚠ DATA-MODEL CHANGES arrived with this pull (" + changed.length + " datum file(s))");
console.log("  They are NOT yet applied to the platform.");
console.log("  → Apply creates/edits: node scripts/otdots/datum.mjs apply, in the edge checkout");
console.log("    (signed in as you; or Apply on this commit in the console's Versions tab).");
if (allDeletions.length) {
  console.log("  → " + allDeletions.length + " DELETION(S): the next apply RETIRES these (rows kept under Retired data):");
  for (const d of allDeletions.slice(0, 20)) console.log("      · " + (d.name || "?") + " — " + d.kind + " — " + d.xuid);
  if (allDeletions.length > 20) console.log("      · … and " + (allDeletions.length - 20) + " more");
  console.log("    Review each BEFORE applying; to keep one, restore its datum/ file first.");
}
console.log("  Pending state: " + PENDING);
console.log(line + "\n");
process.exit(0);
