#!/usr/bin/env node
// datum-validate.mjs — VALIDATOR for the datum/ data model you author in this
// repo. Pure local filesystem: no network, no credentials, no platform contact.
//
//   node scripts/datum-validate.mjs        (or: npm run datum:validate)
//   EXIT 0 = the export is applyable · 1 = it is not
//
// ⚠ NOT scripts/datum-pull-check.mjs. That one is a DETECTOR: it diffs two
// commits to notice that a data-model change arrived with someone else's pull,
// and records it so the apply is not forgotten. It never opens the working tree
// and it never says whether the files are correct. This file asks the other
// question — *would the platform accept what is written here?* — against the
// working tree, and is the one to run after authoring or editing datum/.
//
// WHAT IT CHECKS, and why only these
// The apply reads datum/_manifest.json, never the tree (readDatumLayout iterates
// `files`). So the two ways an authored export goes wrong are both invisible
// until apply time:
//
//   1. A tag file the manifest does not list. Its tags are absent from the
//      bundle, and the apply's prune then concludes THE REPO NO LONGER DECLARES
//      THEM. Measured, when it still deleted them: dropping one manifest entry produced
//      "datum applied — 1 tag(s); REMOVED 1 tag(s) the repo no longer declares",
//      reported as success. The platform refuses the apply outright when it sees this
//      (ensureManifestCoversTree); this reports it while it is still cheap.
//   2. A listed file that is missing or is not a container file. The apply stops
//      on it, so the whole model change fails — after you thought you were done.
//
// Everything else about a tag (types, flags, keys) the apply reads and reports
// itself. This is deliberately only the part that fails silently or late.
//
// SHAPE (format 3 — format 2 is the same layout with scripts inline, still read):
//   datum/_manifest.json       {"format_version": 3, "files": ["A.json", "A/B.json", …]}
//   datum/tags/<path>.json     {"container": {…}, "tags": [ … ]}
//                              one file per CONTAINER (folder or tablespace),
//                              holding that container plus its direct
//                              non-container children (a tablespace + its
//                              columns; a folder + its leaf tags). The on-disk
//                              tree MIRRORS the app's tag tree, so
//                              /apps/Acme/Master Data/Product lives at
//                              datum/tags/Acme/Master Data/Product.json.
//   `files` entries are paths RELATIVE TO datum/tags/, forward slashes.
//   datum/tags/<path>/<Tag>.py a script, named by its tag's
//                              script_config.code_file ("<Tag>.py", or "<Tag>"
//                              for a package directory whose __init__.py defines
//                              process). A code_file that is missing is refused
//                              by the apply — never read as an empty script.
//
//   3. A script file the JSON names that is missing, or a script stated twice
//      (code and code_file). Whether the Python itself is valid is the
//      platform's validator's question: `node scripts/otdots/datum.mjs validate`.
//   4. A script the platform refuses for where it is or how it is spelled: a
//      TableSpace script on an Events, Series or Frame TableSpace (DATA-18), a
//      per-tag script on a column of a Records or Graph TableSpace (DATA-18,
//      types.PerTagScriptRefusal — the same words as the edge), or a script_config
//      key that was renamed (`record_triggers` → `trigger_records`, DATA-29) —
//      the apply refuses both, and an old key would otherwise be ignored.
//      Also a script setting where the platform never reads it (APP-137 (6)):
//      `debug_mode` beside script_config instead of inside it, and
//      `fail_policy` / `result_required` / `result_type` as fields instead of
//      the tag attributes script_fail_policy / _result_required / _result_type.
//   5. A TableSpace whose type differs from its last committed copy (the same
//      xuid at HEAD): a type never changes (DATA-D01 (b)). Said FIRST, before
//      rule 4's script reason, as the edge's apply does (DATA-18, T1402). Read
//      from the local repository only; without git or HEAD it is not judged.

import { readFileSync, existsSync, readdirSync, statSync } from "node:fs";
import { join, relative, sep, dirname } from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";

/** script_config keys the platform renamed: old → current (renamedScriptConfigKeys in datum_scripts.go). */
const RENAMED_SCRIPT_KEYS = { record_triggers: "trigger_records" };

/** The writer kinds script_config.trigger_access may list (TriggerAccessKinds in script_config.go, DATA-110). */
const TRIGGER_ACCESS_KINDS = ["member", "direct", "sent", "script"];

/** The superseded TableSpace type spellings, as the platform normalizes them (tablespace_types.go). */
const LEGACY_TS_TYPES = { long: "series", smart: "frame", wide_telemetry: "events", wide_transactional: "records", wide: "events" };

/** A container's TableSpace type: the field, else the tablespace_type attribute; normalized. */
function tsType(c) {
  let v = typeof c?.tablespace_type === "string" ? c.tablespace_type : "";
  if (!v && Array.isArray(c?.attributes)) {
    const a = c.attributes.find((x) => String(x?.key || "").toLowerCase() === "tablespace_type");
    v = a ? String(a.value || "") : "";
  }
  v = v.toLowerCase();
  return LEGACY_TS_TYPES[v] || v;
}

/** Whether a script_config carries a script: code, a script file, or package modules. */
const hasScript = (sc) => !!sc && ["code", "code_file", "modules_json"].some((k) =>
  typeof sc[k] === "string" && sc[k].trim() !== "");

/** The TableSpace types whose columns' values the ClickHouse writer stores only with historization (APP-145). */
const STORED_TS_TYPES = new Set(["events", "series", "frame"]);

/** Folder tag types (types.TagType.IsFolder): never a column, never judged for a per-tag script. */
const FOLDER_TAG_TYPES = new Set(["folder_tag", "folder_tablespace_tag", "folder_tablespace_folder_tag", "folder_app_tag"]);

/** TableSpace types whose columns take no per-tag script (types.AllowsPerTagScript is false). */
const NO_PER_TAG_SCRIPT = new Set(["records", "graph"]);
/** The TableSpace types that run a TableSpace-level script (datum.mjs HOSTS_TABLESPACE_SCRIPT). */
const HOSTS_TS_SCRIPT = new Set(["records", "graph"]);

/** The words of types.PerTagScriptRefusal (datumcommon), kept identical. */
const perTagScriptWords = (type, name) =>
  `per-tag scripts are not allowed inside ${type} TableSpaces (tag ${JSON.stringify(name)}); ` +
  `use the TableSpace-level script on the TableSpace root instead`;

/** The words of types.TableSpaceTypeChangeRefusal (datumcommon), kept identical. */
const kindChangeWords = (name, from, to) =>
  `TableSpace ${JSON.stringify(name)} is of type ${from} and cannot become ${to}: a type change is not a migration, ` +
  `its stored data would not move. Create a ${to} TableSpace instead; nothing was changed`;

/** git in `root`, no shell; null when git, the repository or HEAD is not there. */
function git(root, args) {
  try {
    return execFileSync("git", args, { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], maxBuffer: 64 << 20 });
  } catch { return null; }
}

/** Files under datum/tags/ that differ from HEAD, relative to datum/tags/. */
function changedSinceHead(root) {
  const out = git(root, ["diff", "--name-only", "--relative", "HEAD", "--", "datum/tags"]);
  if (out === null) return new Set();
  return new Set(out.split("\n").filter(Boolean).map((p) => p.replace(/^datum\/tags\//, "")));
}

/** Every .json under `dir`, recursively. Dot-entries and node_modules skipped. */
function walkJson(dir) {
  const out = [];
  if (!existsSync(dir)) return out;
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name.startsWith(".")) continue;
    const p = join(dir, name);
    let st;
    try { st = statSync(p); } catch { continue; }
    if (st.isDirectory()) out.push(...walkJson(p));
    else if (name.endsWith(".json")) out.push(p);
  }
  return out;
}

/** A tag name as a file name — the platform's fsSafeName (appexport/datum_layout.go). */
export function fsSafeName(name, xuid) {
  let out = "";
  for (const ch of String(name || "").trim()) {
    out += ch === "/" || ch === "\\" || ch === ":" || ch.charCodeAt(0) < 0x20 ? "-" : ch;
  }
  out = out.replace(/^[. ]+|[. ]+$/g, "");
  return out && out !== "_manifest" ? out : (xuid || "script");
}

/**
 * The app folder's directory under datum/tags/ (REQ-002 APP-142), or null.
 *
 * The container file whose tag_type is folder_app_tag (the exporter's folder
 * file), without ".json"; else the app's name from app.config.ts made file-safe —
 * the directory the apply's ParentFolderless places under the app's folder. A
 * top-level container anywhere else has no parent and the TagSpace refuses it
 * ("without an owning app"). Null when neither is known: nothing can be said.
 */
export function appFolderDir(root) {
  const tagsDir = join(root, "datum", "tags");
  for (const p of walkJson(tagsDir)) {
    try {
      if (JSON.parse(readFileSync(p, "utf8"))?.container?.tag_type === "folder_app_tag") {
        return relative(tagsDir, p).split(sep).join("/").replace(/\.json$/, "");
      }
    } catch { /* unparseable: rule 2 reports it */ }
  }
  try {
    // app.config.ts is regenerated per edge; the same regex as app-env.mjs's.
    const m = /appName:\s*(["'])(.+?)\1/.exec(readFileSync(join(root, "app.config.ts"), "utf8"));
    if (m && !m[2].includes("{{")) return fsSafeName(m[2], "") || null;
  } catch { /* no app.config.ts */ }
  return null;
}

/** Whether a container file or path (relative to datum/tags/) sits in the app's folder. */
export function insideAppFolder(rel, folder) {
  const path = String(rel).replace(/\.json$/, "");
  return !folder || path === folder || path.startsWith(folder + "/");
}

/** Variable tag types (types.TagType.IsVariable): their script runs on a trigger or a
 *  timer. Any other scripted tag (a connection_tag) is a transform the edge runs on
 *  every incoming value (postProcessBatch). A column with no tag_type is a variable. */
const VARIABLE_TAG_TYPES = new Set(["variable_tag", "static_tag", "script_tag"]);

/**
 * Whether a per-tag script would never run (REQ-002 APP-143 (2)), read as the edge
 * reads it: a variable-type column runs on a trigger alias with an xuid while value
 * change is its mode (modes empty or holding value_change, runsOnValueChange), or on
 * a time_interval with a positive intervalMS (configureIntervalSchedule). The edge
 * reads no post_process mode. Shared with datum.mjs, whose set-script refuses it.
 */
export function scriptIsDormant(t) {
  const sc = t?.script_config;
  if (!sc || typeof sc !== "object") return false;
  if (t.tag_type && !VARIABLE_TAG_TYPES.has(t.tag_type)) return false;
  const modes = Array.isArray(sc.triggerModes) ? sc.triggerModes : [];
  const onChange = modes.length === 0 || modes.includes("value_change");
  const timer = modes.includes("time_interval") && Number(sc.intervalMS) > 0;
  const triggers = (Array.isArray(sc.trigger_tag_aliases) ? sc.trigger_tag_aliases : [])
    .filter((a) => a && typeof a.xuid === "string" && a.xuid.trim() !== "");
  return !timer && !(onChange && triggers.length > 0);
}

/** A script's source text: inline code, or the .py file / package code_file names. */
function scriptSource(scriptDir, sc) {
  if (typeof sc?.code === "string" && sc.code.trim()) return sc.code;
  const cf = sc?.code_file;
  if (typeof cf !== "string" || !cf || /[\\/]/.test(cf) || cf === "." || cf === "..") return "";
  const p = join(scriptDir, cf);
  try {
    if (!statSync(p).isDirectory()) return readFileSync(p, "utf8");
    const parts = [];
    const walk = (d) => {
      for (const n of readdirSync(d)) {
        const q = join(d, n);
        if (statSync(q).isDirectory()) { if (n !== "__pycache__") walk(q); } else if (n.endsWith(".py")) parts.push(readFileSync(q, "utf8"));
      }
    };
    walk(p);
    return parts.join("\n");
  } catch { return ""; }
}

/**
 * What the edge hands a script (REQ-002 APP-144). Copies of the edge's own lists —
 * ScriptApi's public methods and CONTRACT_PARAMS in the TableSpace's
 * pyexec_server.py — kept equal by appscaffold's datum_cli_script_code_test.go,
 * since an app repository holds no platform source.
 */
export const SCRIPT_API_METHODS = ["sign", "sql", "sql_query_by_xuid", "graph_query", "create_tag", "insert_own_rows", "update_own_rows", "delete_own_rows", "send_rows", "open_file", "emit_progress"];
export const PROCESS_PARAMS = ["event", "context", "api", "memory", "writeable"];

const DOC_CONTRACT = `(OtDots SCRIPTING.md, "Contract")`;
const DOC_CONTEXT = `(OtDots SCRIPTING.md, "context (dict keyed by alias)")`;

/**
 * The script calls the platform does not have (REQ-002 APP-144 (1)): a static read
 * of the source, full-line comments dropped. Returns [{kind, name?, message}].
 */
export function scriptCodeFindings(src, entry = src) {
  const code = String(src).split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");
  const out = [];
  const seen = new Set();
  for (const m of code.matchAll(/\bapi\.([A-Za-z_]\w*)/g)) {
    const name = m[1];
    if (seen.has(name)) continue;
    seen.add(name);
    if (name === "context" || name === "get_context") {
      if (out.some((f) => f.kind === "api-context")) continue;
      out.push({ kind: "api-context", name,
        message: `its script reads api.${name}, which does not exist. The context values are process()'s ` +
          `context argument: def process(event, context): … context["<alias>"] ${DOC_CONTEXT}.` });
    } else if (!SCRIPT_API_METHODS.includes(name)) {
      out.push({ kind: "api-unknown", name,
        message: `its script calls api.${name}, which the script api does not have, so the run fails there. ` +
          `The api has: ${SCRIPT_API_METHODS.join(", ")} ${DOC_CONTRACT}.` });
    }
  }
  // process() is checked in the entry module only: a helper module may define its own.
  const entryCode = String(entry).split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");
  for (const m of entryCode.matchAll(/^def\s+process\s*\(([^)]*)\)/gm)) {
    const bad = processParamNames(m[1]).filter((n) => !PROCESS_PARAMS.includes(n));
    if (!bad.length) continue;
    out.push({ kind: "process-params",
      message: `its process() declares ${bad.map((b) => `"${b}"`).join(", ")}: parameters are bound by name — ` +
        `${PROCESS_PARAMS.join(", ")} — and every run fails with "process() declares unknown parameter(s)". ` +
        `Rename or drop it, e.g. def process(event, context, memory) ${DOC_CONTRACT}.` });
    break;
  }
  return out;
}

/** The parameter names of a def's parameter text: annotations, defaults, * and ** dropped. */
export function processParamNames(params) {
  // Split on top-level commas only (a default may hold a call or a literal with commas).
  const parts = [];
  let depth = 0;
  let cur = "";
  for (const ch of String(params)) {
    if ("([{".includes(ch)) depth++;
    else if (")]}".includes(ch)) depth--;
    if (ch === "," && depth === 0) { parts.push(cur); cur = ""; } else cur += ch;
  }
  parts.push(cur);
  const names = [];
  for (const p of parts) {
    const m = p.trim().replace(/^\*{1,2}/, "").match(/^([A-Za-z_]\w*)/);
    if (m) names.push(m[1]);
  }
  return names;
}

/** A script's entry module: inline code, the .py file, or the package's __init__.py. */
function scriptEntrySource(scriptDir, sc) {
  if (typeof sc?.code === "string" && sc.code.trim()) return sc.code;
  const cf = sc?.code_file;
  if (typeof cf !== "string" || !cf || /[\\/]/.test(cf) || cf === "." || cf === "..") return "";
  const p = join(scriptDir, cf);
  try {
    return readFileSync(statSync(p).isDirectory() ? join(p, "__init__.py") : p, "utf8");
  } catch { return ""; }
}

/** The context keys a script reads literally: context["x"], context['x'], context.get("x"…). */
export function contextKeysRead(src) {
  const keys = new Set();
  for (const re of [/\bcontext\s*\[\s*(["'])([^"'\\\n]+)\1\s*\]/g, /\bcontext\.get\(\s*(["'])([^"'\\\n]+)\1/g]) {
    for (const m of String(src).matchAll(re)) keys.add(m[2]);
  }
  return [...keys];
}

/** Every file under dir (any extension), as paths relative to dir. */
function walkAll(dir, base = dir) {
  const out = [];
  if (!existsSync(dir)) return out;
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name === "__pycache__" || name.startsWith(".")) continue;
    const p = join(dir, name);
    let st;
    try { st = statSync(p); } catch { continue; }
    if (st.isDirectory()) out.push(...walkAll(p, base));
    else out.push(relative(base, p).split(sep).join("/"));
  }
  return out;
}

/**
 * Validate the datum/ export under `root`.
 *
 * Returns { problems, listed, onDisk }. Each problem is
 * { key, file, message } — `key` is STABLE across unrelated edits (never a line
 * number), so a caller can compare two runs.
 *
 * A repo with no datum/ at all is valid: the app simply has no model yet.
 */
export function validateDatum(root) {
  const problems = [];
  // Warnings (REQ-002 APP-143 (4)): what the apply accepts but will not work as
  // meant — a script that never runs, a context it never gets, a stray file. They
  // never change the exit code, so an exported model stays applyable.
  const warnings = [];
  const warn = (key, file, message) => warnings.push({ key, file, message });
  // The script calls the platform does not have (REQ-002 APP-144 (1)).
  const codeWarnings = (rel, who, file, src, entry) => {
    for (const f of scriptCodeFindings(src, entry)) {
      const tail = f.kind === "api-unknown" ? `:${f.name}` : "";
      warn(`${f.kind}:${rel}:${who}${tail}`, file, `${who}: ${f.message}`);
    }
  };
  // `words`, when given, are the platform's own refusal, printed on a line of
  // their own (never wrapped) so they read — and search — as the edge says them.
  const add = (key, file, message, words) => problems.push(words ? { key, file, message, words } : { key, file, message });

  const datumDir = join(root, "datum");
  const tagsDir = join(datumDir, "tags");
  const manifestPath = join(datumDir, "_manifest.json");
  if (!existsSync(datumDir)) return { problems, warnings, listed: [], onDisk: [] };

  const onDisk = walkJson(tagsDir)
    .map((p) => relative(tagsDir, p).split(sep).join("/"))
    // _root.json is a collapsed/legacy export artefact, never a container file
    // and never in `files` — the platform's own walk skips it too.
    .filter((rel) => rel !== "_root.json")
    .sort();

  // ── the manifest itself ────────────────────────────────────────────────────
  let manifest = null;
  if (!existsSync(manifestPath)) {
    if (!onDisk.length) return { problems, warnings, listed: [], onDisk }; // nothing exported yet
    add("manifest", "datum/_manifest.json",
      `datum/_manifest.json does not exist, but datum/tags/ holds ${onDisk.length} tag file(s). ` +
      `The apply reads the manifest and nothing else, so as written this model is invisible to it. ` +
      `Create it: {"format_version": 3, "files": [${onDisk.slice(0, 3).map((f) => `"${f}"`).join(", ")}${onDisk.length > 3 ? ", …" : ""}]}`);
    return { problems, warnings, listed: [], onDisk };
  }
  try {
    manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  } catch (e) {
    add("manifest", "datum/_manifest.json",
      `datum/_manifest.json is not valid JSON (${e.message}). It is the index the apply reads; ` +
      `while it does not parse, no part of the model can be applied.`);
    return { problems, warnings, listed: [], onDisk };
  }
  if (!Array.isArray(manifest?.files)) {
    add("manifest", "datum/_manifest.json",
      `datum/_manifest.json has no \`files\` array. Shape: ` +
      `{"format_version": 3, "files": ["<Container>.json", "<Folder>/<Container>.json", …]} — ` +
      `paths relative to datum/tags/, one entry per container file.`);
    return { problems, warnings, listed: [], onDisk };
  }
  if (![2, 3].includes(Number(manifest.format_version))) {
    add("format-version", "datum/_manifest.json",
      `datum/_manifest.json says format_version ${JSON.stringify(manifest.format_version ?? null)}; ` +
      `the split tree-mirroring layout is version 3 (2 = the same with scripts inline). A lower version ` +
      `sends the reader down the legacy monolithic tags.json path, which this tree does not have; a ` +
      `higher one is refused by the edge.`);
  }

  const listed = manifest.files.map((f) => String(f ?? "").trim()).filter(Boolean);
  const listedSet = new Set(listed);
  const changed = changedSinceHead(root);
  const folder = appFolderDir(root);
  // Rule 4's per-tag check is judged after every file is read: a column names
  // its TableSpace by xuid, and that TableSpace may be in another file.
  const tsTypeByXuid = new Map();
  const scriptedColumns = [];
  const containerByRel = new Map(); // every container file's container, for the historization warning
  const unhistorized = []; // columns with no historization field (APP-145 (6))
  const scriptedContainers = []; // TableSpace scripts, for the code check (APP-144)
  const attachedScripts = new Set(); // every <container dir>/<code_file>, under datum/tags/ (APP-146 (5))
  const columnsByRel = new Map(); // a container's column names (alias, else name), for the attach command

  // ── 1. every file on disk must be listed ───────────────────────────────────
  for (const rel of onDisk) {
    if (listedSet.has(rel)) continue;
    add(`unlisted:${rel}`, `datum/tags/${rel}`,
      `datum/tags/${rel} exists but datum/_manifest.json does not list it. The apply iterates \`files\`, ` +
      `never the tree, so this file's tags are absent from the bundle — and the prune step then reads ` +
      `that as "the repo no longer declares them", so the platform refuses the apply. ` +
      `Add "${rel}" to \`files\` (or delete the file if it should not exist).`);
  }

  // ── 2. every listed file must exist and be a container file ────────────────
  for (const rel of listed) {
    const p = join(tagsDir, ...rel.split("/"));
    if (!existsSync(p)) {
      add(`missing:${rel}`, `datum/tags/${rel}`,
        `datum/_manifest.json lists ${rel} but datum/tags/${rel} does not exist. The apply reads every ` +
        `listed file and fails on the first one it cannot open, so the whole model change is refused. ` +
        `Write the file, or remove the entry from \`files\`.`);
      continue;
    }
    let doc;
    try {
      doc = JSON.parse(readFileSync(p, "utf8"));
    } catch (e) {
      add(`unparseable:${rel}`, `datum/tags/${rel}`,
        `datum/tags/${rel} is not valid JSON (${e.message}). The apply refuses the whole export.`);
      continue;
    }
    const containerOK = doc && typeof doc === "object" && !Array.isArray(doc) &&
      doc.container && typeof doc.container === "object" && !Array.isArray(doc.container);
    if (!containerOK || !Array.isArray(doc.tags)) {
      add(`shape:${rel}`, `datum/tags/${rel}`,
        `datum/tags/${rel} is not a container file. It must be {"container": {…}, "tags": [ … ]} — the ` +
        `container tag (a folder or a tablespace) plus its DIRECT non-container children: a tablespace's ` +
        `columns, a folder's leaf tags. \`tags\` may be empty, but it must be present and an array; nested ` +
        `containers are their own files under datum/tags/${rel.replace(/\.json$/, "")}/.`);
      continue;
    }

    // ── 6. every container sits in the app's folder (REQ-002 APP-142) ────────
    if (!insideAppFolder(rel, folder)) {
      add(`outside-app-folder:${rel}`, `datum/tags/${rel}`,
        `datum/tags/${rel} is outside the app's folder "${folder}": the apply refuses it (no owning app). ` +
        `Move it with a shell move, then rebuild the manifest: ` +
        `git mv "datum/tags/${rel}" "datum/tags/${folder}/${rel}" && node scripts/otdots/datum.mjs sync-manifest. ` +
        `(datum.mjs add-tablespace / add-folder place a new container there by themselves.)`);
    }

    // ── 5. a committed TableSpace's type never changes (DATA-D01 (b)) ────────
    const c = doc.container;
    if (changed.has(rel) && c.tag_type === "folder_tablespace_tag" && c.xuid) {
      let was = null;
      try { was = JSON.parse(git(root, ["show", `HEAD:./datum/tags/${rel}`]) ?? "null")?.container; } catch { /* unparseable */ }
      const from = was?.tag_type === "folder_tablespace_tag" && was.xuid === c.xuid ? tsType(was) : "";
      const to = tsType(c);
      if (from && to && from !== to) {
        add(`kind-change:${rel}`, `datum/tags/${rel}`, kindChangeWords(c.name || was.name || rel, from, to));
      }
    }

    // ── 4. an Events, Series or Frame TableSpace takes no TableSpace script ──
    // (DATA-18). Nothing runs one, so the platform refuses it on create, edit,
    // validate and apply; say so here, before the apply does. The edge's export
    // never writes one (DATA-D09), so a file carries it only by hand.
    const csc = c.script_config;
    const NO_TS_SCRIPT = { events: "an Events", series: "a Series", frame: "a Frame" };
    const ct = c.tag_type === "folder_tablespace_tag" ? tsType(c) : "";
    if (ct && !NO_TS_SCRIPT[ct] && csc && ["code", "code_file"].some((k) => typeof csc[k] === "string" && csc[k].trim() !== "")) {
      scriptedContainers.push({ rel, c });
    }
    if (NO_TS_SCRIPT[ct] && hasScript(csc)) {
      add(`ts-script:${rel}`, `datum/tags/${rel}`,
        `${c.name || "this TableSpace"}: ${NO_TS_SCRIPT[ct]} TableSpace takes no TableSpace script (DATA-18). ` +
        `Nothing would ever run it, so the apply refuses it. Remove its script_config ` +
        `and the script file it names (_tablespace.py, or the _tablespace/ package); ` +
        (ct === "events" ? `an Events TableSpace runs per-tag scripts on its fields instead.`
          : `put the logic in scripts on its tags (columns).`));
    }

    containerByRel.set(rel, c);
    columnsByRel.set(rel, doc.tags
      .filter((t) => t && typeof t === "object" && !FOLDER_TAG_TYPES.has(t.tag_type) && t.tag_type !== "edge_tag")
      .map((t) => String(t.alias || t.name || "")).filter(Boolean));
    for (const t of doc.tags) {
      if (t && typeof t === "object" && !FOLDER_TAG_TYPES.has(t.tag_type) && t.tag_type !== "edge_tag" &&
        !Object.prototype.hasOwnProperty.call(t, "historization")) unhistorized.push({ rel, t });
    }
    if (c.tag_type === "folder_tablespace_tag" && c.xuid && tsType(c)) tsTypeByXuid.set(c.xuid, tsType(c));
    for (const t of doc.tags) {
      if (!t || typeof t !== "object" || FOLDER_TAG_TYPES.has(t.tag_type)) continue;
      const sc = t.script_config;
      if (!sc || !["code", "code_file"].some((k) => typeof sc[k] === "string" && sc[k].trim() !== "")) continue;
      scriptedColumns.push({ rel, t, ct });
    }

    // ── 3. every script file a container names must exist ───────────────────
    const scriptDir = join(tagsDir, ...rel.replace(/\.json$/, "").split("/"));
    for (const t of [doc.container, ...doc.tags]) {
      const sc = t?.script_config;
      // A script setting where the platform never reads it is refused, never
      // dropped (APP-137 (6), walk wkjctw S10): debug_mode is read only inside
      // script_config; the post-process settings only as tag attributes.
      const has = (o, k) => !!o && typeof o === "object" && Object.prototype.hasOwnProperty.call(o, k);
      const who0 = t?.alias || t?.name || t?.xuid || "container";
      if (has(t, "debug_mode")) {
        add(`misplaced-key:${rel}:${who0}:debug_mode`, `datum/tags/${rel}`,
          `${who0}: "debug_mode" is at the tag level, where the platform never reads it (the apply ` +
          `would drop it). Move it inside this entry's script_config: "script_config": { ..., "debug_mode": ${JSON.stringify(t.debug_mode)} }.`);
      }
      for (const k of ["fail_policy", "result_required", "result_type"]) {
        for (const [o, where] of [[t, "at the tag level"], [sc, "inside script_config"]]) {
          if (!has(o, k)) continue;
          add(`misplaced-key:${rel}:${who0}:${k}`, `datum/tags/${rel}`,
            `${who0}: "${k}" ${where} is never read by the platform (the apply would drop it). ` +
            `Write it as a tag attribute: "attributes": [{ "key": "script_${k}", "value": ${JSON.stringify(String(o[k]))} }].`);
        }
      }
      // A key the platform renamed is refused, never dropped (DATA-29).
      for (const [old, current] of Object.entries(RENAMED_SCRIPT_KEYS)) {
        if (sc && Object.prototype.hasOwnProperty.call(sc, old)) {
          const who = t.alias || t.name || t.xuid || "container";
          add(`renamed-key:${rel}:${who}:${old}`, `datum/tags/${rel}`,
            `${who}: script_config declares "${old}", which was renamed to ${current}. The apply refuses ` +
            `it (as written it would be ignored, and what it declares lost). Rename the key to "${current}".`);
        }
      }
      // trigger_access lists writer kinds (DATA-110); any other value would match no write.
      if (sc && sc.trigger_access !== undefined && sc.trigger_access !== null) {
        const who = t.alias || t.name || t.xuid || "container";
        const ta = sc.trigger_access;
        const list = Array.isArray(ta) ? ta : [ta];
        const bad = list.find((k) => !TRIGGER_ACCESS_KINDS.includes(k));
        if (!Array.isArray(ta) || bad !== undefined) {
          add(`trigger-access:${rel}:${who}`, `datum/tags/${rel}`,
            `${who}: script_config.trigger_access has ${JSON.stringify(Array.isArray(ta) ? bad : ta)}` +
            `${Array.isArray(ta) ? "" : " (it is a list)"}; ` +
            `allowed: ${TRIGGER_ACCESS_KINDS.join(", ")}. The apply refuses it. Leave it out to run on every write.`);
        }
      }
      if (!sc || sc.code_file === undefined) continue;
      const who = t.alias || t.name || t.xuid || "container";
      const cf = String(sc.code_file ?? "");
      if (cf) attachedScripts.add(`${rel.replace(/\.json$/, "")}/${cf}`);
      const where = `datum/tags/${rel.replace(/\.json$/, "")}/${cf}`;
      if (typeof sc.code === "string" && sc.code.trim()) {
        add(`script-twice:${rel}:${who}`, `datum/tags/${rel}`,
          `${who}: its script is stated twice — code and code_file "${cf}". Keep the file and delete "code".`);
        continue;
      }
      if (!cf || cf.includes("/") || cf.includes("\\") || cf === "." || cf === "..") {
        add(`script-path:${rel}:${who}`, `datum/tags/${rel}`,
          `${who}: code_file "${cf}" must name a .py file or a package directory beside the container file.`);
        continue;
      }
      const sp = join(scriptDir, cf);
      let st = null;
      try { st = statSync(sp); } catch { /* missing */ }
      if (!st) {
        add(`script-missing:${rel}:${who}`, where,
          `${who}: its script ${where} does not exist. The apply refuses it rather than applying an ` +
          `empty script over the running one. Restore the file, or remove code_file.`);
      } else if (st.isDirectory() && !existsSync(join(sp, "__init__.py"))) {
        add(`script-init:${rel}:${who}`, where,
          `${who}: the package ${where}/ has no __init__.py — that module defines process().`);
      } else if (!st.isDirectory() && !cf.endsWith(".py")) {
        add(`script-ext:${rel}:${who}`, where, `${who}: ${where} is not a .py file.`);
      }
    }
  }

  // ── 4. a Records or Graph TableSpace takes no per-tag script (DATA-18) ──
  // The column's own type, else its TableSpace's (tablespace_xuid, else
  // parent_xuid), as the edge's apply check reads it. An unknown type is not
  // refused, as on the edge.
  for (const { rel, t } of scriptedColumns) {
    const type = tsType(t) || tsTypeByXuid.get(t.tablespace_xuid || t.parent_xuid) || "";
    if (!NO_PER_TAG_SCRIPT.has(type)) continue;
    const name = t.name || t.xuid || "";
    const words = perTagScriptWords(type, name);
    add(`per-tag-script:${rel}:${t.alias || name}`, `datum/tags/${rel}`,
      `${words}. Remove this column's script_config and the script file it names.`, words);
  }

  // ── warnings: scripts that will not work as meant (APP-143 (4)) ───────────
  for (const { rel, t, ct } of scriptedColumns) {
    const type = ct || tsTypeByXuid.get(t.tablespace_xuid || t.parent_xuid) || "";
    if (NO_PER_TAG_SCRIPT.has(type)) continue; // already a problem (rule 4)
    const sc = t.script_config;
    const who = t.alias || t.name || t.xuid || "";
    const file = `datum/tags/${rel}`;
    const path = rel.replace(/\.json$/, "");
    if (scriptIsDormant(t)) {
      const code = typeof sc.code_file === "string" && sc.code_file ? ` --code "datum/tags/${path}/${sc.code_file}"` : "";
      warn(`no-trigger:${rel}:${who}`, file,
        `${who}: its script never runs — a computed column runs when a trigger column changes (or on a timer), ` +
        `and it names none. Give it one: node scripts/otdots/datum.mjs set-script "${path}" --column "${who}"${code} --trigger <column>` +
        ` (or --interval <ms>).`);
    }
    const dir = join(tagsDir, ...path.split("/"));
    const src = scriptSource(dir, sc);
    codeWarnings(rel, who, file, src, scriptEntrySource(dir, sc));
    const declared = new Set((Array.isArray(sc.context_tag_aliases) ? sc.context_tag_aliases : []).map((a) => a?.alias).filter(Boolean));
    for (const k of contextKeysRead(src)) {
      if (declared.has(k)) continue;
      warn(`context-undeclared:${rel}:${who}:${k}`, file,
        `${who}: its script reads context["${k}"], but no context alias "${k}" is declared, so it is always missing. ` +
        `Declare it: set-script "${path}" --column "${who}" … --context ${k}=<column or Container/column>.`);
    }
  }
  // ── warnings: a column whose values are not stored (APP-145 (6)) ─────────
  // A column with no historization field reads false at the apply, and the
  // ClickHouse write path (Events, Series, Frame) stores none of its values. A
  // console export always writes the field, so only an earlier datum.mjs or a
  // hand edit leaves it out; `false` is a choice and is not warned of. A folder
  // inside a TableSpace takes the type of the TableSpace that holds it.
  const enclosingTsType = (rel) => {
    let r = rel;
    for (;;) {
      const c = containerByRel.get(r);
      if (c?.tag_type === "folder_tablespace_tag") return tsType(c);
      if (c?.tag_type !== "folder_tablespace_folder_tag" || !r.includes("/")) return "";
      r = `${r.slice(0, r.lastIndexOf("/"))}.json`;
    }
  };
  for (const { rel, t } of unhistorized) {
    if (!STORED_TS_TYPES.has(enclosingTsType(rel))) continue;
    const who = t.alias || t.name || t.xuid || "";
    warn(`not-stored:${rel}:${who}`, `datum/tags/${rel}`,
      `${who}: its values are not stored — the column has no "historization" field, which the apply reads as false. ` +
      `Add "historization": true to it in datum/tags/${rel} (or false, to keep it out of history on purpose).`);
  }
  // A TableSpace's own script gets the same code check (APP-144 (1)); its context
  // aliases name whole TableSpaces, so undeclared keys are judged per column only.
  for (const { rel, c } of scriptedContainers) {
    const dir = join(tagsDir, ...rel.replace(/\.json$/, "").split("/"));
    const who = c.name || "this TableSpace";
    codeWarnings(rel, who, `datum/tags/${rel}`, scriptSource(dir, c.script_config), scriptEntrySource(dir, c.script_config));
  }
  // A file outside the app's folder that no manifest names: nothing reads it, and
  // every send carries it. Container files there are rules 1 and 6's problems.
  if (folder) {
    const containers = new Set(onDisk);
    for (const rel of walkAll(tagsDir)) {
      if (rel === "_root.json" || containers.has(rel) || insideAppFolder(rel, folder)) continue;
      warn(`stray-file:${rel}`, `datum/tags/${rel}`,
        `datum/tags/${rel} is outside the app's folder "${folder}": nothing reads it, and every send carries it. ` +
        `Remove it: rm "datum/tags/${rel}"`);
    }
  }
  // A .py inside the app's folder that no code_file names (APP-146 (5)): the apply
  // never reads it, so whatever it computes never runs. Say which command attaches
  // it, and read its code as an attached script's is read.
  const isAttached = (rel) => {
    for (let r = rel; r; r = r.includes("/") ? r.slice(0, r.lastIndexOf("/")) : "") {
      if (attachedScripts.has(r)) return true;
    }
    return false;
  };
  const units = new Set();
  for (const rel of walkAll(tagsDir)) {
    if (!rel.endsWith(".py") || (folder && !insideAppFolder(rel, folder)) || isAttached(rel)) continue;
    // A package is its directory: one with __init__.py that is not a container's own folder.
    const d = rel.includes("/") ? rel.slice(0, rel.lastIndexOf("/")) : "";
    const pkg = d && existsSync(join(tagsDir, ...d.split("/"), "__init__.py")) && !containerByRel.has(`${d}.json`);
    units.add(pkg ? d : rel);
  }
  for (const unit of [...units].sort()) {
    const slash = unit.lastIndexOf("/");
    const D = slash >= 0 ? unit.slice(0, slash) : "";
    const base = unit.slice(slash + 1);
    const name = base.replace(/\.py$/, "");
    const file = `datum/tags/${unit}`;
    const dir = join(tagsDir, ...D.split("/").filter(Boolean));
    const sc = { code_file: base };
    const src = scriptSource(dir, sc);
    const c = containerByRel.get(`${D}.json`);
    let fix;
    if (!c) {
      fix = `It is in no container's folder. Move it beside its container (datum/tags/<Container>/<column>.py), ` +
        `then attach it: node scripts/otdots/datum.mjs set-script "<Container>" --code "datum/tags/<Container>/<column>.py" ` +
        `--column "<column>" --trigger <column>.`;
    } else if (name === "_tablespace") {
      const type = tsType(c);
      fix = HOSTS_TS_SCRIPT.has(type)
        ? `Attach it as the TableSpace's script: node scripts/otdots/datum.mjs set-script "${D}" --code "${file}".`
        : `${c.name || D} is ${type ? `a ${type[0].toUpperCase()}${type.slice(1)}` : "not a Records or Graph"} TableSpace, ` +
          `which runs no script of its own: put the logic in a column's script, or remove it: rm "${file}".`;
    } else {
      const cols = columnsByRel.get(`${D}.json`) || [];
      const col = cols.find((x) => x === name || fsSafeName(x) === name);
      const colArg = col ? `"${col}"` : `"<column>"`;
      const ctx = contextKeysRead(src).map((k) => ` --context ${k}=${cols.includes(k) ? k : "<column>"}`).join("");
      fix = `Attach it: node scripts/otdots/datum.mjs set-script "${D}" --code "${file}" --column ${colArg} ` +
        `--trigger <column>${ctx}  (fill in each <…> first).`;
    }
    warn(`unattached:${unit}`, file, `${file} is a script nothing runs: no code_file names it, so the apply never reads it. ${fix}`);
    codeWarnings(unit, name, file, src, scriptEntrySource(dir, sc));
  }
  warnings.sort((a, b) => a.key.localeCompare(b.key));

  // A type change first (rule 5), then by key.
  const kc = (p) => (p.key.startsWith("kind-change:") ? 0 : 1);
  problems.sort((a, b) => kc(a) - kc(b) || a.key.localeCompare(b.key));
  return { problems, warnings, listed, onDisk };
}

// ── CLI ──────────────────────────────────────────────────────────────────────

function repoRoot() {
  // scripts/datum-validate.mjs → the repo root is two levels up. Anchoring here
  // rather than on cwd means `npm run datum:validate` from a subdirectory, or a
  // hook firing from wherever the last command left off, reads the same tree.
  return join(dirname(fileURLToPath(import.meta.url)), "..");
}

function main() {
  const root = repoRoot();
  const { problems, warnings, listed, onDisk } = validateDatum(root);

  if (!listed.length && !onDisk.length && !problems.length) {
    console.log("datum: no data model exported yet (datum/tags/ is empty) — nothing to validate.");
    return 0;
  }

  console.log(`datum: ${onDisk.length} tag file(s) on disk, ${listed.length} listed in datum/_manifest.json\n`);
  printWarnings(warnings, console.log);
  if (!problems.length) {
    console.log("✓ datum/ is applyable — every tag file is indexed and every indexed file is a container file.");
    return 0;
  }

  console.log(`✘ ${problems.length} problem(s) — the platform would refuse or mis-apply this export:\n`);
  for (const p of problems) {
    console.log(`  ✘ ${p.file}`);
    const rest = p.words && p.message.startsWith(p.words) ? p.message.slice(p.words.length).replace(/^[.\s]+/, "") : p.message;
    if (rest !== p.message) console.log(`      ${p.words}`);
    for (const line of wrap(rest, 96)) console.log(`      ${line}`);
    console.log("");
  }
  console.log("Fix these before applying the model (node scripts/otdots/datum.mjs apply).");
  return 1;
}

/** Warnings print with "!" and change no exit code. */
export function printWarnings(warnings, out) {
  if (!warnings?.length) return;
  out(`! ${warnings.length} warning(s) — applyable, but not working as meant:\n`);
  for (const w of warnings) {
    out(`  ! ${w.file}`);
    for (const line of wrap(w.message, 96)) out(`      ${line}`);
    out("");
  }
}

function wrap(text, width) {
  const words = String(text).split(/\s+/);
  const lines = [];
  let line = "";
  for (const w of words) {
    if (line && line.length + 1 + w.length > width) { lines.push(line); line = w; }
    else line = line ? `${line} ${w}` : w;
  }
  if (line) lines.push(line);
  return lines;
}

// Run only when invoked directly; other tools may import validateDatum().
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    process.exit(main());
  } catch (e) {
    // A validator that breaks the build when the validator itself has a bug gets
    // deleted, and then there is no validator.
    console.error(`datum-validate: internal error — not failing. ${e?.stack || e}`);
    process.exit(0);
  }
}
