#!/usr/bin/env node
// setup-git-hooks.mjs — install the repo's canonical git hooks (scripts/git-hooks/*)
// into .git/hooks/. Runs from `npm install` (postinstall), so every clone gets the
// post-merge data-model detector without anyone remembering a setup step.
//
// .git/hooks is never versioned — a fresh clone starts with NO hooks — which is
// why this installer exists and why it must stay idempotent and silent-on-ok.
// Never fails the install: a repo without .git (CI tarball) is simply skipped.
import { readFileSync, writeFileSync, readdirSync, existsSync, mkdirSync, chmodSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const SRC = join(ROOT, "scripts", "git-hooks");

try {
  // --git-path hooks, not --git-dir: in a linked worktree the latter is the
  // per-worktree admin dir while git executes hooks from the common dir.
  const hooksDir = execFileSync("git", ["rev-parse", "--git-path", "hooks"], { cwd: ROOT, encoding: "utf8" }).trim();
  const hookDir = hooksDir.startsWith("/") ? hooksDir : join(ROOT, hooksDir);
  mkdirSync(hookDir, { recursive: true });
  for (const f of readdirSync(SRC)) {
    const want = readFileSync(join(SRC, f), "utf8");
    const dst = join(hookDir, f);
    const have = existsSync(dst) ? readFileSync(dst, "utf8") : null;
    // chmod even on byte-match: a hook that lost its executable bit is
    // silently ignored by git, and bytes alone read as installed.
    if (have === want) { chmodSync(dst, 0o755); continue; }
    writeFileSync(dst, want);
    chmodSync(dst, 0o755);
    console.log(`✓ git hook ${f} ${have === null ? "installed" : "updated"}`);
  }
} catch {
  // not a git checkout — nothing to install
}
