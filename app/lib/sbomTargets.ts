// The app's SBOM scans connection (otdots.sbom), as the console's Streams form
// drives it: every request goes through the app's connection forward
// (app_connection_forward, op "node", verb "edit") or read forward
// (app_read_forward), so the edge's own gate (platform CC-115) decides, and
// its words are shown as they come (platform custom-connectors.md "The SBOM
// app's Add SBOM").
//
// The app's one client of the connection: Add SBOM, Uploaded SBOMs, Add Repo,
// Scan targets, Run Scan and Remove all send through these functions (decision 0004).

import type { SourceClient } from "./sourceClient";

/** The "SBOM scans" connection's XUID (datum/connections.json). */
export const SBOM_CONN = "t5b0c2a7e4d1f4e8a9c3b6d2e1f0a7c94";
/** A part's raw bytes: 512 KiB as base64, the edge's limit for one part. */
export const FILE_PART_BYTES = 384 * 1024;

export interface StoredFile { name: string; size: number; sha256?: string }
export interface Target {
  id: string;
  kind: string;
  address: { url_type?: string; url?: string; name?: string; document?: StoredFile; [k: string]: unknown };
  state: string;
}

function edit(nc: SourceClient, msgType: string, data: unknown) {
  return nc.callAppVerb("edit", "app_connection_forward", { op: "node", verb: "edit", conn_xuid: SBOM_CONN, request: { msg_type: msgType, data } });
}

function read(nc: SourceClient, msgType: string, data: unknown) {
  return nc.callAppVerb("view", "app_read_forward", { target: "node", node_xuid: SBOM_CONN, request: { msg_type: msgType, data } });
}

function partBase64(b: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(String(r.result).replace(/^data:[^,]*,/, ""));
    r.onerror = () => reject(r.error);
    r.readAsDataURL(b);
  });
}

/** Uploads f in parts for the address field `field`; onPart gets the bytes the
 *  edge holds and the upload's id. Resolves with the id once it is complete;
 *  throws the edge's words (the upload, when one started, is given back). */
export async function uploadFile(nc: SourceClient, f: File, field: string, onPart: (received: number, upload: string) => void, stopped: () => boolean = () => false): Promise<string> {
  let upload = "", offset = 0;
  for (;;) {
    let r: { upload?: string; received?: number; complete?: boolean };
    try {
      const data = await partBase64(f.slice(offset, offset + FILE_PART_BYTES));
      if (stopped()) throw new Error("the upload was cancelled");
      r = (await edit(nc, "custom_upload_file", upload ? { upload, offset, data } : { field, name: f.name, size: f.size, offset: 0, data })) as typeof r;
    } catch (e) {
      if (upload) giveBack(nc, upload);
      throw e;
    }
    if (!r?.upload || ((r.received ?? 0) <= offset && !r.complete)) {
      giveBack(nc, r?.upload || upload);
      throw new Error("the upload broke off; send the file again");
    }
    upload = r.upload;
    offset = r.received ?? 0;
    onPart(offset, upload);
    if (r.complete) return upload;
  }
}

/** Gives back an upload no longer needed: one part out of order ends it. */
export function giveBack(nc: SourceClient, upload: string) {
  if (upload) void edit(nc, "custom_upload_file", { upload, offset: -1, data: "" }).catch(() => undefined);
}

/** Saves a stream target (a new one without id); resolves with the stored row.
 *  Add Repo passes own (the organisation's own target, never written into datum,
 *  platform CC-108) and the repository's token as secrets. */
export async function saveTarget(nc: SourceClient, address: Record<string, unknown>, id?: string, extra: { own?: boolean; secrets?: Record<string, string> } = {}): Promise<Target> {
  return (await edit(nc, "custom_save_stream", { ...(id ? { id } : {}), kind: "stream", address, ...extra })) as unknown as Target;
}

/** Run scan on one target: the re-match for an uploaded SBOM. */
export function runScan(nc: SourceClient, target: string) {
  return edit(nc, "custom_action", { name: "run_scan", target });
}

/** The app's hand-added packages (R-007) and their graph nodes (R-008). */
export const MANUAL_TS = "tdb8f8fed29314fc0ab634674c79c1b92";
export const GRAPH_TS = "tab3a99cf4b2b4be3849fa7ad87d09ae4";
const GRAPH_PKG_ID = "f_t61474dd45cae4761aac390555dfffce8";

/** Deletes the packages added by hand to the uploaded SBOM id (their source_url
 *  is `sbom:<id>/<file>`) with their graph nodes; resolves with how many went.
 *  Each package's graph node goes before its row, so a refusal (thrown with the
 *  edge's words) leaves the row to find again on the next Remove. */
export function removeHandAdded(nc: SourceClient, id: string): Promise<number> {
  return removeHandAddedWhere(nc, "sbom:" + id + "/", (su) => sbomSource(su)?.id === id);
}

/** Deletes the hand-added packages whose source_url `of` accepts, with their
 *  graph nodes (removeHandAdded's work, for any source). Only the rows whose
 *  source_url begins with prefix are read (T1940); `of` still decides each. */
async function removeHandAddedWhere(nc: SourceClient, prefix: string, of: (sourceUrl: string) => boolean): Promise<number> {
  const pids = (await manualRows(nc, prefix))
    .filter((row) => of(String(row.source_url ?? "")))
    .map((row) => String(row.pkg_id ?? ""))
    .filter(Boolean);
  if (!pids.length) return 0;
  const nodes: Record<string, string> = {};
  // Every package node, a page at a time (first/offset), so none past a cap keeps its node.
  for (let offset = 0; ; offset += 1000) {
    const g = await nc.queryGraphRecords({ tablespaceXUID: GRAPH_TS, query: { mode: "flat", fields: [GRAPH_PKG_ID], first: 1000, offset } });
    const page = g?.rows ?? [];
    for (const n of page) {
      const pid = String(n[GRAPH_PKG_ID] ?? n.pkg_id ?? "");
      const xuid = String(n.xuid ?? n._xuid ?? n._id ?? n.node_xuid ?? "");
      if (pid && xuid) nodes[pid] = xuid;
    }
    if (page.length < 1000) break;
  }
  const done = (res: { status?: string; message?: string } | undefined) => {
    if (res?.status !== "success") throw new Error(res?.message || "Delete failed");
  };
  for (const pid of pids) {
    if (nodes[pid]) done(await nc.deleteRecord({ tablespaceXUID: GRAPH_TS, row: { xuid: nodes[pid] } }));
    done(await nc.deleteRecord({ tablespaceXUID: MANUAL_TS, row: { pkg_id: pid } }));
  }
  return pids.length;
}

/** Whether Remove is offered (T1913, platform CC-122 answer A): it needs the
 *  connection right (manager) and read and delete on every TableSpace it
 *  touches; verbsOf gives the "CRED" letters of the person's grants on one. */
export function mayRemove(manager: boolean, verbsOf: (ts: string) => string): boolean {
  return manager && REMOVE_TABLES.every(({ ts }) => /R/.test(verbsOf(ts)) && /D/.test(verbsOf(ts)));
}

/** The TableSpaces Remove reads and deletes from, by id and the name App roles shows:
 *  the one list mayRemove checks and REMOVE_ROLES names (T1956). */
export const REMOVE_TABLES: { ts: string; name: string }[] = [
  { ts: MANUAL_TS, name: "manual packages" },
  { ts: GRAPH_TS, name: "manual_package nodes" },
];

/** The app roles that may change its connections, as REMOVE_ROLES and ADD_SBOM_ROLES both name them (T2040). */
const CHANGE_ROLES = "the app's Admin, a Developer for the app, or Connections and values · Change";

/** Whether a list of n entries shows REMOVE_ROLES: to a manager who may not Remove, never under an empty list. */
export const showRemoveRoles = (manager: boolean, canRemove: boolean, n: number) => manager && !canRemove && n > 0;
/** What a person with the connection right alone reads under a list with no Remove (R-017, R-009, T1956). */
export const REMOVE_ROLES = `Removing needs both: a role in this app that may change its connections (${CHANGE_ROLES}), and Read and Delete on ${REMOVE_TABLES.map((t) => t.name).join(" and ")}.`;

/** Every `manual packages` row, or with a prefix only those whose source_url
 *  begins with it (T1940: the edge's starts_with, which ignores case, so the
 *  callers still match each row exactly), a page at a time by pkg_id until a
 *  short page (recordPages.readAllByKey's pattern, inlined so this module stays
 *  self-contained): no cap leaves a hand-added package unlisted or undeleted. */
async function manualRows(nc: SourceClient, prefix = ""): Promise<Record<string, unknown>[]> {
  const rows: Record<string, unknown>[] = [];
  const under = prefix ? [{ op: "starts_with", field: "source_url", value: prefix }] : [];
  for (let after = ""; ; ) {
    const parts = [...under, ...(after ? [{ op: ">", field: "pkg_id", value: after }] : [])];
    const r = await nc.queryRecords({ tablespaceXUID: MANUAL_TS, query: {
      table: MANUAL_TS,
      ...(parts.length > 1 ? { filter: { op: "and", and: parts } } : parts.length ? { filter: parts[0] } : {}),
      order_by: [{ target: { field: "pkg_id" }, direction: "ASC" }],
      limit: 1000,
    } });
    const page = (r?.rows ?? []) as Record<string, unknown>[];
    rows.push(...page);
    const last = String(page[page.length - 1]?.pkg_id ?? "");
    if (page.length < 1000 || !last || last === after) return rows;
    after = last;
  }
}

/** Removes an uploaded SBOM whole (R-009, answer A): the connection right
 *  proved by a read of the targets, then the target, its stored file and the
 *  rows its scans wrote (rows_of, platform CC-122), or for an id the connection
 *  no longer holds the rows alone; then, only once that succeeded (T1935:
 *  packages a person typed are never lost to a refused remove), the packages
 *  added to it by hand. A refused remove (the edge's words, thrown) deletes
 *  nothing; a hand-added delete that fails after it is thrown as a
 *  HandAddedError, the SBOM left listed by its hand-added packages to press
 *  Remove again. */
export async function removeTarget(nc: SourceClient, id: string): Promise<{ rows_pending?: boolean }> {
  // The connection right first (T1913, platform CC-122): the edge gates this
  // read as a change, so a refusal throws its words before anything is deleted.
  await read(nc, "custom_view_node_info", { offset: 0, limit: 1 });
  const r = (await edit(nc, "custom_remove_stream", { id, rows_of: { key: "source_url", value: "sbom:" + id } })) as { rows_pending?: boolean } | null;
  const rows_pending = r?.rows_pending === true;
  try {
    await removeHandAdded(nc, id);
  } catch (e) {
    throw new HandAddedError(String((e as Error)?.message || e), rows_pending);
  }
  return { rows_pending };
}

/** The target and its rows went (or are going: rows_pending), but a delete of
 *  its hand-added packages was refused; message is the edge's words (T1935). */
export class HandAddedError extends Error {
  constructor(message: string, public rows_pending: boolean) { super(message); }
}

/** Where Sources keeps the SBOMs a Remove left with rows still going, and for how long. */
export const REMOVING_KEY = "sbom-removing";
export const REMOVING_MS = 10 * 60 * 1000;
/** How long after such a Remove the page reloads. */
export const REMOVE_RELOAD_MS = 60 * 1000;
type Store = Pick<Storage, "getItem" | "setItem"> | null;

/** The ids a Remove in this tab left with rows still going, younger than REMOVING_MS. */
export function removing(store: Store, now = Date.now()): Record<string, number> {
  try {
    const m = JSON.parse(store?.getItem(REMOVING_KEY) || "{}");
    return Object.fromEntries(Object.entries(m).filter(([, t]) => now - Number(t) < REMOVING_MS)) as Record<string, number>;
  } catch { return {}; }
}

/** Remove as an Uploaded SBOMs card runs it (T1898): reload when the rows went
 *  with the answer; when they are still going, keep the id in store and say so
 *  (the page reloads after REMOVE_RELOAD_MS); with no answer, say to reload and
 *  Remove again; a hand-added delete refused after the remove is `gone` (the
 *  page reads the list again, T1935); any other refusal in the edge's words. */
export async function removeSbom(nc: SourceClient, id: string, name: string, store: Store): Promise<{ reload: true } | { note: string } | { error: string } | { gone: string }> {
  try {
    if (!(await removeTarget(nc, id)).rows_pending) return { reload: true };
  } catch (e) {
    const w = String((e as Error)?.message ?? e);
    if (e instanceof HandAddedError) {
      if (e.rows_pending) keepRemoving(store, id);
      return { gone: `${name} ${e.rows_pending ? "was removed and its findings are still being removed" : "and its findings were removed"}, but its packages added by hand could not be (${w}): press Remove again` };
    }
    return { error: NO_ANSWER.test(w) ? `no answer yet: ${name} may still be being removed; reload Sources in a minute and Remove it again if it is still listed` : w };
  }
  keepRemoving(store, id);
  return { note: `${name} removed; its findings are still being removed` };
}

/** What a card's Remove reads after its answer (T2287): the whole page on `reload`; on `gone` or `note`
 *  the list's targets and hand-added sources and the page's scanned rows, since the rows that went leave no
 *  newer row for the page's poll to see; nothing on a refusal. */
export function afterRemove(r: { reload: true } | { note: string } | { error: string } | { gone: string }): "page" | "lists" | "none" {
  return "reload" in r ? "page" : "error" in r ? "none" : "lists";
}

/** A card's Remove and the reads that follow its answer (T2287), as `afterRemove` decides them: the page
 *  reloads; a refusal shows its words; otherwise the page's rows are read again first, then the lists. */
export type RemoveReads = { page: () => void; error: (words: string) => void; rows: (gone?: string) => void; note: (words: string) => void; lists: (gone?: string) => Promise<void> };
export async function removeThenRead(nc: SourceClient, id: string, name: string, store: Store, on: RemoveReads): Promise<void> {
  const r = await removeSbom(nc, id, name, store);
  const next = afterRemove(r);
  if (next === "page") return on.page();
  if (next === "none") return on.error((r as { error: string }).error);
  // The rows that went leave no newer row for the page's poll; after a refused hand-added delete they
  // should be gone, so that read reads again until they are (readUntilGone, T2300).
  on.rows("gone" in r ? id : undefined);
  if ("gone" in r) return on.lists(r.gone);
  on.note((r as { note: string }).note);
  return on.lists();
}

/** Of reads started one after another, only the one asked last is shown (T2287): an older read
 *  that ends later never brings back rows a newer one found gone. `run` reads, then shows the answer
 *  only while no later read was asked; a failed read shows nothing and calls `failed` (`newest`: no
 *  later read was asked). */
export function newestRead() {
  let n = 0;
  const start = () => ++n, isNewest = (k: number) => k === n;
  async function run<T>(read: (newest: () => boolean) => Promise<T>, show: (v: T) => void, failed: (e: unknown, newest: boolean) => void): Promise<void> {
    const k = start();
    let v: T;
    try { v = await read(() => isNewest(k)); } catch (e) { failed(e, isNewest(k)); return; }
    if (isNewest(k)) show(v);
  }
  return { start, isNewest, run };
}

/** The forced read's bound after a refused hand-added delete (T2300): 5 reads 3 seconds apart. */
export const REMOVE_REREADS = { reads: 5, gapMs: 3000 };
/** Reads until no source of the removed SBOM `id` (`sbom:<id>/`) is left, as the edge's delete may not yet be
 *  visible to the first read (T2300): a read that fails reads again too; at most `bound.reads` reads, stopped
 *  once `newest` says a later read was asked. The last answer is returned even with the rows still there;
 *  when the last read failed, its error is thrown (the page's reload reads later). */
export async function readUntilGone<T>(read: () => Promise<T>, sources: (v: T) => string[], id: string, newest: () => boolean,
  wait: (ms: number) => Promise<void> = (ms) => new Promise((r) => setTimeout(r, ms)), bound = REMOVE_REREADS): Promise<T> {
  const mine = `sbom:${id}/`;
  let last: { v: T } | { e: unknown } = { e: new Error("not read") };
  for (let i = 0; i < bound.reads; i++) {
    if (i) { await wait(bound.gapMs); if (!newest()) break; }
    try { const v = await read(); last = { v }; if (!sources(v).some((s) => s.startsWith(mine))) return v; } catch (e) { last = { e }; }
  }
  if ("v" in last) return last.v;
  throw last.e;
}

/** What a read of the Metadata rows does to the sources shown (R-011, T2287): `show` its sources; with none,
 *  `clear` when the edge answered a row list (the last source gone), else `keep` what is shown. */
export function sourcesShown(answered: boolean, sources: number): "show" | "clear" | "keep" {
  return sources ? "show" : answered ? "clear" : "keep";
}

function keepRemoving(store: Store, id: string) {
  try { store?.setItem(REMOVING_KEY, JSON.stringify({ ...removing(store), [id]: Date.now() })); } catch { /* no storage: the words alone */ }
}

/** The edge's words when an upload is used up or gone: the file must go again. */
const UPLOAD_USED = /(upload it|upload the file|send the file) again/;
/** The edge's refusals of an upload's first part that name the file itself, so they
 *  come back for that file on every Save (otdots-ent datumedge/internal/connection/custom/node/files.go
 *  openUpload: its name, an empty file, its size, its type; T1914). Any other refusal
 *  (two uploads open, the connection's 256 MB, a part that broke off) may pass next time. */
export const FILE_REFUSED = /the file's name is at most \d+ characters|\S is empty$|\S is \d+ MB; .+ takes at most \d+ MB| takes \.\S+(, \.\S+)*( or \.\S+)? files\b/;
/** The file box's offer: the suffixes the SBOM scans connection's Document stream takes
 *  (otdots/sbom-connector connector.json, its `accept`; the edge refuses any other suffix on
 *  the first part, files.go openUpload). Only the browser's offer: the edge's refusal stays
 *  the rule. No `.cdx`: the edge refuses it, and CycloneDX files go as .json/.xml (T2046). */
export const SBOM_ACCEPT = ".json,.xml,.spdx";
/** No answer from the edge: the save may have happened. */
const NO_ANSWER = /request timed out|did not answer|timeout/i;

/** Add SBOM's Save (platform custom-connectors.md "The SBOM app's Add SBOM"):
 *  uploads f when there is no live upload, then saves the target, and resolves
 *  with it. A refusal whose words say the upload is used up throws a SaveError
 *  with upload "" so the next Save sends the file again; any other refusal
 *  keeps the upload. With no answer the upload is given back (it frees the
 *  connection's upload slot; a save that already took the file still goes on),
 *  then the targets are read again: a new sbom target of the same name and size
 *  is the save. Otherwise, or when the targets cannot be read before or after,
 *  it throws with upload "" and words that say to reload Sources before saving
 *  again: a save stored late is then seen, never made twice. A new upload
 *  stops, and goes back, once stopped() says so (Cancel, T1916), and a save not
 *  sent yet is not sent (T1917). From call to return the upload is this Save's:
 *  saved, given back, or handed back as SaveError.upload. */
export async function saveSbom(
  nc: SourceClient, f: File, upload: string, onPart: (received: number, upload: string) => void,
  stopped: () => boolean = () => false,
): Promise<Target> {
  let before: Set<string> | null = null;
  try {
    before = new Set((await listTargets(nc)).map((t) => t.id));
  } catch { /* no snapshot: a no-answer save is then not looked for */ }
  const live = upload || (await uploadFile(nc, f, "document", onPart, stopped));
  // A Cancel while the last part or the target list was in flight: nothing is
  // sent, and the upload this Save holds goes back (T1917).
  if (stopped()) {
    giveBack(nc, live);
    throw new SaveError("the save was cancelled", "");
  }
  try {
    return await saveTarget(nc, { url_type: "sbom", document: { upload: live } });
  } catch (e) {
    const words = String((e as Error)?.message ?? e);
    if (NO_ANSWER.test(words)) {
      // Deliberate: the upload goes back before the targets are read, so a save
      // the edge has not started yet is refused, never made twice ("never twice"
      // over "maybe once"; the customer saves again).
      await edit(nc, "custom_upload_file", { upload: live, offset: -1, data: "" }).catch(() => undefined);
      const reload = new SaveError(`no answer: reload Sources to see whether ${f.name} was saved before saving it again`, "");
      if (!before) throw reload;
      const seen = before;
      const now = await listTargets(nc).catch(() => null);
      const found = now?.find((t) =>
        !seen.has(t.id) && t.address?.url_type === "sbom" && t.address.document?.name === f.name && t.address.document?.size === f.size);
      if (found) return found;
      throw reload;
    }
    throw new SaveError(words, UPLOAD_USED.test(words) ? "" : live);
  }
}

/** A refused Save; upload is the upload still live for the next Save ("" when
 *  the file must go again). */
export class SaveError extends Error {
  constructor(message: string, public upload: string) { super(message); }
}

/** late: the notice of a Save that landed after a Cancel, while the form holds no file (T2036).
 *  refused: how many times a refusal of the file itself (FILE_REFUSED) let the file go, so the
 *  page empties its file box and the same file can be chosen again (T1914). */
export interface AddSbomState { open: boolean; file: File | null; upload: string; sent: number; err: string; saving: boolean; late: string; refused: number }
const CLOSED: AddSbomState = { open: false, file: null, upload: "", sent: 0, err: "", saving: false, late: "", refused: 0 };
/** Add SBOM's page, after a late Save (R-009, T2020). */
export const LATE_SAVED = "The SBOM saved before Cancel is listed on Sources.";

/** Add SBOM's form (R-009); AddSbom only renders `state`. The upload has one
 *  owner at a time (T1917): the form while no Save runs, the Save (saveSbom)
 *  from its start to its end. So cancel() and dispose() (Sources left) give
 *  back the form's upload, never one a Save in flight holds: they stop that
 *  Save, which gives it back itself unless it was already sent. A part-way
 *  upload is the sending's (uploadFile) until it ends (T1919): Cancel, a new
 *  file or dispose() only stop it, and it gives the upload back once. */
export class AddSbomFlow {
  state: AddSbomState = CLOSED;
  private gen = 0;        // a Cancel or a new file starts a new one; older work only cleans up
  private saveGen = -1;   // the gen whose Save is in flight
  private cur = "";       // the form's finished upload (a part-way one is uploadFile's, T1919)
  /** onSaved(late, id): a Save made the SBOM; late when a Cancel (or a new file) came after it was
   *  sent, so the form already moved on: Sources still reloads, Add SBOM's page stays (T2020).
   *  A late Save sets state.late only while the form holds no file, so its notice never sits
   *  above an upload; the next file or Cancel clears it (T2036). */
  constructor(private nc: SourceClient, private onChange: (s: AddSbomState) => void, private onSaved: (late: boolean, id: string) => void) {}

  private set(p: Partial<AddSbomState>) { this.state = { ...this.state, ...p }; this.onChange(this.state); }
  private drop() {
    if (this.cur && this.saveGen !== this.gen) giveBack(this.nc, this.cur);
    this.cur = "";
  }
  private part(g: number) {
    return (n: number) => { if (g === this.gen) this.set({ sent: n }); };
  }

  /** A refusal of the file itself repeats for that file: the form lets it go, so Save
   *  stays off until a file is chosen again (T1914); any other keeps it, and Save sends it again. */
  private refuse(words: string, upload: string) {
    if (FILE_REFUSED.test(words)) this.set({ file: null, upload: "", sent: 0, err: words, refused: this.state.refused + 1 });
    else this.set({ upload, err: words });
  }

  open() { this.set({ open: true }); }
  cancel() { this.drop(); this.gen++; this.set({ ...CLOSED, refused: this.state.refused }); }
  dispose() { this.drop(); this.gen++; }

  async pick(f: File | null) {
    this.drop();
    const g = ++this.gen;
    this.set({ file: f, upload: "", sent: 0, err: "", late: "" });
    if (!f) return;
    try {
      const id = await uploadFile(this.nc, f, "document", this.part(g), () => g !== this.gen);
      if (g !== this.gen) { giveBack(this.nc, id); return; }
      this.cur = id;
      this.set({ upload: id });
    } catch (e) {
      if (g === this.gen) this.refuse(String((e as Error)?.message ?? e), "");
    }
  }

  async save() {
    const { file, upload } = this.state;
    if (!file || this.state.saving) return;
    const g = this.gen;
    this.saveGen = g;
    this.set({ saving: true, err: "", ...(upload ? {} : { sent: 0 }) });
    try {
      const saved = await saveSbom(this.nc, file, upload, this.part(g), () => g !== this.gen);
      const late = g !== this.gen;
      if (!late) { this.cur = ""; this.cancel(); }
      else if (!this.state.file) this.set({ late: LATE_SAVED });
      this.onSaved(late, String(saved?.id ?? ""));
    } catch (e) {
      const kept = e instanceof SaveError ? e.upload : "";
      if (g !== this.gen) { giveBack(this.nc, kept); return; }
      this.cur = kept;
      this.refuse(String((e as Error)?.message ?? e), kept);
    } finally {
      if (this.saveGen === g) this.saveGen = -1;
      if (g === this.gen) this.set({ saving: false });
    }
  }
}

/** Every target of the connection, each page read until the total, and the
 *  connection's scan time limit (its `timeout_sec`, "Scan time limit (seconds)",
 *  default 600 in otdots/sbom-connector's connector.json), from the same reply. */
export async function readTargets(nc: SourceClient): Promise<{ targets: Target[]; timeoutSec: number }> {
  const out: Target[] = [];
  let timeoutSec = 600;
  for (let offset = 0; ; offset += 100) {
    const v = (await read(nc, "custom_view_node_info", { offset, limit: 100 })) as { streams?: Target[]; streams_total?: number; settings?: Record<string, unknown> };
    const t = Number(v?.settings?.timeout_sec);
    if (offset === 0 && t > 0) timeoutSec = t;
    const page = v?.streams ?? [];
    out.push(...page.map((t) => ({ ...t, address: typeof t.address === "string" ? JSON.parse(t.address) : t.address ?? {} })));
    if (!page.length || out.length >= (v?.streams_total ?? 0)) return { targets: out, timeoutSec };
  }
}

/** A source_url under a repository's url: the url itself or beneath it and
 *  `/`, the platform's rows_of rule (otdots-ent CC-122). */
export function underUrl(sourceUrl: string, url: string): boolean {
  return sourceUrl === url || sourceUrl.startsWith(url + "/");
}

/** The repository and image sources with rows and no target of exactly their
 *  address (R-017's "no longer scanned" entries; exact, as the edge compares).
 *  One beneath a live target is listed too: that target's Remove takes its
 *  rows, so its question names it (decision 0004). */
export function goneSources(liveUrls: string[], sources: string[]): string[] {
  const live = new Set(liveUrls.map((u) => String(u || "").trim()));
  return [...new Set(sources.map((su) => String(su || "").trim()))].filter((su) => repoSource(su) && !live.has(su)).sort();
}

/** The "no longer scanned" entries beneath an address, itself left out: what a
 *  Remove of that address also takes (R-017, decision 0004). */
export function beneath(gone: string[], url: string): string[] {
  const u = String(url || "").trim(); // a target saved with surrounding spaces still finds its entries (T2043)
  return gone.filter((o) => o !== u && underUrl(o, u));
}

/** The forms in which the Metadata rows of an entry were written (R-017, T2043):
 *  the stored `source_url`s that are the entry without surrounding spaces (the
 *  connector stamps a target's url verbatim). */
export function storedForms(entry: string, stored: string[] = []): string[] {
  const e = String(entry || "").trim();
  return e ? [...new Set(stored.filter((s) => String(s).trim() === e))] : [];
}

/** The filter that reads a source's rows in every form its Metadata rows were
 *  written in (R-017, T2048): one form `=`, several `in`. */
export function formsFilter(forms: string[]): { op: string; field: string; value: string | string[] } {
  const f = [...new Set(forms)];
  return f.length > 1 ? { op: "in", field: "source_url", value: f } : { op: "=", field: "source_url", value: f[0] ?? "" };
}

/** The forms a Remove's value does not reach (equal, or beneath it and `/`, as the
 *  edge compares): each needs a rows-only remove of its own (R-017, T2043). */
export function unreached(sent: string, forms: string[]): string[] {
  return [...new Set(forms)].filter((f) => !underUrl(f, sent));
}

/** The address of another live target that, without surrounding spaces, equals or
 *  lies beneath the removed address: the edge compares exactly and cannot see it,
 *  and the hand-added packages, compared without spaces, would go with it (R-017,
 *  T2043). "" when there is none. */
export function heldByAnother(live: { id?: string; url: string }[], url: string, id?: string): string {
  const u = String(url || "").trim();
  const other = live.find((t) => (!id || t.id !== id) && underUrl(String(t.url || "").trim(), u));
  return other ? String(other.url) : "";
}

/** What a repository Remove also needs (R-017, T2043): the live targets, for the
 *  refusal of a twin that differs only by spaces, and the forms the rows of the
 *  removed address and of the entries its question names were written in. */
export type RemoveWith = { live?: { id?: string; url: string }[]; forms?: string[] };

/** An address as the page shows it: no scheme, no `.git`, no trailing `/`. */
export function shortUrl(url: string): string {
  if (!url) return "—";
  return url.replace(/^https?:\/\//, "").replace(/\.git$/, "").replace(/\/$/, "");
}

/** The Remove question's tail naming the "no longer scanned" entries its
 *  address form also takes; none, nothing (R-017, T1966). */
export function alsoGoes(nested: string[]): string {
  return nested.length ? `\n\nIt also removes, beneath its address: ${nested.map(shortUrl).join(", ")}.` : "";
}

/** Whether a source_url is a repository's or image's (not an uploaded SBOM's,
 *  a legacy upload's or a manual entry's). */
export function repoSource(sourceUrl: string): boolean {
  return !!sourceUrl && !/^(sbom|upload|manual):/.test(sourceUrl);
}

/** Removes a repository or image (decision 4, answer A of 2026-12-17): the
 *  target and the rows its scans wrote (rows_of's address form, otdots-ent
 *  CC-122), or, without an id, the rows alone of one no target holds; then,
 *  only once that succeeded, the packages added to it by hand. A refusal (the
 *  edge's words, thrown) deletes nothing; a hand-added delete that fails after
 *  it is thrown in words, its entry left on Sources to press again. */
export async function removeRepo(nc: SourceClient, url: string, id?: string, w: RemoveWith = {}): Promise<{ removed: number; rows_pending: boolean }> {
  const held = heldByAnother(w.live ?? [], url, id);
  if (held) throw new Error(`another target of this connection holds ${url.trim()}: its rows cannot be told apart`);
  const ask = async (value: string, withId?: string) =>
    ((await edit(nc, "custom_remove_stream", { ...(withId ? { id: withId } : {}), rows_of: { key: "source_url", field: "url", value } })) as { rows_pending?: boolean } | null)?.rows_pending === true;
  let pending = await ask(url, id);
  // targetGone: the edge's remove succeeded, so the page lists the source again as
  // "no longer scanned" (a retry with the id would be "no such stream target"); rows_pending:
  // an earlier remove's rows are still going, and the words say so (T2048).
  const gone = (what: string, e: unknown) => Object.assign(new Error(`${pending ? (id ? "the repository was removed and its" : "its") + " scanned rows are still being removed" : (id ? "the repository and its" : "its") + " scanned rows were removed"}, but ${what} could not be (${String((e as Error)?.message || e)}): press Remove again`), { targetGone: true, rows_pending: pending });
  // The forms the value sent does not reach (rows written with surrounding spaces), each rows-only (T2043).
  for (const f of unreached(url, w.forms ?? [])) {
    try {
      pending = (await ask(f)) || pending;
    } catch (e) {
      throw gone(`those written as "${f}"`, e);
    }
  }
  // The hand-added packages are written without surrounding spaces (the page's key), so compared so.
  const t = url.trim();
  try {
    return { removed: await removeHandAddedWhere(nc, t, (su) => underUrl(su.trim(), t)), rows_pending: pending };
  } catch (e) {
    throw gone("its packages added by hand", e);
  }
}

/** Remove as a repository's row or its "no longer scanned" entry runs it
 *  (R-017, T1925), answering as removeSbom does: reload when the rows went with
 *  the answer; when they are still going, keep the address in store (its entry
 *  reads "still being removed") and say so; with no answer, say to reload and
 *  Remove again (its hand-added packages wait for that Remove); a hand-added
 *  delete that failed after the remove is `gone`; any other refusal in the
 *  edge's words. */
export async function removeRepoRow(nc: SourceClient, url: string, id: string | undefined, name: string, store: Store, w: RemoveWith = {}): Promise<{ reload: true } | { note: string } | { error: string } | { gone: string }> {
  // Kept as its "no longer scanned" entry lists it (goneSources trims), so a target
  // saved with surrounding spaces still finds its entry; the edge is asked with `url` as stored (T1953).
  const keep = () => { try { store?.setItem(REMOVING_KEY, JSON.stringify({ ...removing(store), [url.trim()]: Date.now() })); } catch { /* no storage: the words alone */ } };
  try {
    if (!(await removeRepo(nc, url, id, w)).rows_pending) return { reload: true };
  } catch (e) {
    const w = String((e as Error)?.message ?? e);
    const g = e as { targetGone?: boolean; rows_pending?: boolean };
    if (g?.targetGone) { if (g.rows_pending) keep(); return { gone: w }; } // as removeSbom keeps a HandAddedError's (T2048)
    return { error: NO_ANSWER.test(w) ? `no answer yet: ${name} may still be being removed; reload Sources in a minute and Remove it again if it is still listed` : w };
  }
  keep();
  return { note: `${name} removed; its findings are still being removed` };
}

/** What a "no longer scanned" entry's Remove says when it neither reloads nor
 *  notes (T1952): a `gone` answer (its rows went, its hand-added packages did not)
 *  and a "no answer yet" in their own words, capitalised; only an edge refusal
 *  reads "Remove refused: <words>". */
export function removeGoneSaid(r: { error: string } | { gone: string }): string {
  const w = "gone" in r ? r.gone : r.error;
  return "gone" in r || NO_ANSWER_YET.test(w) ? w.charAt(0).toUpperCase() + w.slice(1) : "Remove refused: " + w;
}
const NO_ANSWER_YET = /^no answer yet/;

/** The uploaded SBOMs' source_urls (`sbom:<id>/<file>`) that hand-added
 *  packages name, read under `sbom:` only (T1940): to a person who may change
 *  the connection, an SBOM whose target and rows went but whose hand-added
 *  delete failed stays listed by these (T1935). */
export async function handAddedSbomSources(nc: SourceClient): Promise<string[]> {
  return [...new Set((await manualRows(nc, "sbom:")).map((row) => String(row.source_url ?? "")).filter((su) => !!sbomSource(su)))];
}

/** The source_urls the hand-added packages name (every row: a repository's or
 *  image's address shares no prefix to ask for). */
export async function handAddedSources(nc: SourceClient): Promise<string[]> {
  return [...new Set((await manualRows(nc)).map((row) => String(row.source_url ?? "").trim()).filter(Boolean))];
}

/** Every target of the connection: each page read until the total. */
export async function listTargets(nc: SourceClient): Promise<Target[]> {
  return (await readTargets(nc)).targets;
}

/** The edge's refusal of a change to the organisation's connections, word for word
 *  (otdots-ent datumcommon/appaccess OrgDataChangeRefusal, CC-115). */
export const CHANGE_REFUSAL = "forbidden: changing this organisation's connections and values needs an app role with Connections and values · Change, Developer for this app, or the app's Admin";

/** What Sources and Add Repo say instead of the target list or the form (decision 4's
 *  one rule): "roles" when the host says the member may not change the app's connections,
 *  or the edge refused the read with exactly CC-115's words; "error" (shown with a Retry)
 *  for any other read error; "wait" while the host has not answered (unknown is not no);
 *  "" when the page may offer it. */
export function addRepoNotice(manager: boolean | undefined, readError: string): "roles" | "error" | "wait" | "" {
  if (manager === undefined) return "wait";
  if (manager === false || readError === CHANGE_REFUSAL) return "roles";
  return readError ? "error" : "";
}

/** Add Repo's refusal when the targets could not be read again just before a save. */
export const TARGETS_UNREAD = "The repositories and images already added could not be read: press Retry first, then add.";

/** Add SBOM's own page (R-009, T2020) says this instead of the form to a member the
 *  host says may not change the app's connections. */
export const ADD_SBOM_ROLES = `Adding an SBOM needs a role in this app that may change its connections: ${CHANGE_ROLES}. The SBOMs uploaded so far are on Sources.`;

/** What Add SBOM's page shows: "wait" while the host has not answered (unknown is not
 *  no), "roles" (ADD_SBOM_ROLES) when it says no, "" for the form. The page reads no
 *  target list, so unlike addRepoNotice it has no read error to show. */
export function addSbomNotice(manager: boolean | undefined): "wait" | "roles" | "" {
  if (manager === undefined) return "wait";
  return manager ? "" : "roles";
}

/** Add Repo's save (decision 4): the targets are read again first and an address already
 *  added is refused ("dup"), because the edge does not check. When that read fails nothing
 *  is saved: it throws TARGETS_UNREAD instead of comparing against an empty list. */
export async function saveIfNew<T, R>(load: () => Promise<T[] | null>, same: (x: T) => boolean, save: () => Promise<R>): Promise<R | "dup"> {
  const now = await load();
  if (now === null) throw new Error(TARGETS_UNREAD);
  if (now.some(same)) return "dup";
  return save();
}

/** The request Add Repo sends once saveIfNew lets it (R-001, T2054): the new target alone,
 *  no id, own set, the token (an image's registry password) only under secrets, never in
 *  the address; with no token, no secrets at all. */
export function addRepoSave(nc: SourceClient, address: Record<string, unknown>, token: string, isImage: boolean): Promise<Target> {
  const t = token.trim();
  return saveTarget(nc, address, undefined, { own: true, ...(t ? { secrets: isImage ? { registry_password: t } : { token: t } } : {}) });
}

/** How long after Run Scan a row waits for a result before it says none came:
 *  the scan time limit and a minute. */
export function noResultAfterMs(timeoutSec: number): number {
  return ((timeoutSec > 0 ? timeoutSec : 600) + 60) * 1000;
}

/** The scan time limit in words, exactly as set: "30 s", "10 min", "1 min 30 s". */
export function limitLabel(timeoutSec: number): string {
  const min = Math.floor(timeoutSec / 60), sec = timeoutSec % 60;
  if (min === 0) return `${sec} s`;
  return sec === 0 ? `${min} min` : `${min} min ${sec} s`;
}

/** The uploaded SBOMs Sources lists and counts: one per target id, from the
 *  connection's sbom targets and the ids the scan rows' source_urls name (a
 *  target not matched yet, and an id whose target is gone, count; two file
 *  names of one id count once). */
export function uploadedSbomIds(targetIds: string[], sourceUrls: string[]): string[] {
  return [...new Set([...targetIds, ...sourceUrls.map((s) => sbomSource(s)?.id ?? "").filter(Boolean)])];
}

/** The target id and file name of an uploaded SBOM's source_url, `sbom:<id>/<file>`. */
export function sbomSource(sourceUrl: string): { id: string; file: string } | null {
  const m = /^sbom:(t[0-9a-f]{32})\/(.*)$/.exec(sourceUrl || "");
  return m ? { id: m[1], file: m[2] } : null;
}

// Sources' one empty state (REQ-001 R-005, T1950): with no target, the list's own empty row
// (Add Repo) is the only one. RepoList adds a no-scans line, with no button, only when it is
// connected, no repository or image has been scanned (uploaded SBOMs aside: the line speaks of
// those two only), the view is not Uploaded SBOMs alone, and the targets have been read: some
// exist but none has scanned, or there is no list (the host says the member may not change the
// app's connections, so nothing is read, or the read failed: alike on purpose, the list is not
// shown either way). While the host or the targets have not answered it says nothing. The line
// asks for nothing: an added target's first scan has already started (platform CC-108 rule B,
// T2234); it stays after a failed first scan, whose row reads Scan failed.
export const NO_SCANS_WITH_TARGETS = "No repository or image scanned yet. Each one is scanned as it is added; its row shows the result.";
export const NO_SCANS_UNLISTED = "No repository or image scanned yet.";
export function sourcesNoScansLine(o: { connected: boolean; scanned: number; uploadedOnly: boolean; targets: number | null; refused: boolean }): string {
  if (!o.connected || o.scanned > 0 || o.uploadedOnly) return "";
  if (o.targets === null) return o.refused ? NO_SCANS_UNLISTED : "";
  return o.targets > 0 ? NO_SCANS_WITH_TARGETS : "";
}

/** The Uploaded SBOMs list's hand-added sources for one load (T2029): read
 *  only for a person whose app role reads `manual packages` (verbsOf gives the
 *  "CRED" letters of their grants on a TableSpace); for anyone else nothing,
 *  so no refusal of a right they were never given stands as a lasting error. */
export function handAddedSbomSourcesFor(nc: SourceClient, verbsOf: (ts: string) => string): Promise<string[]> {
  return /R/.test(verbsOf(MANUAL_TS)) ? handAddedSbomSources(nc) : Promise.resolve([]);
}

/** The page's query of Analyser status (T1937, T2036): the connector's `scan` rows (scan true,
 *  analyser = scanRow, newest 4,000: two a scan since connector 1.2.14) or every other row (newest 5,000), newest first by
 *  `_system_ts`, as newestSbomScans and the analysers' newest-row rule need. */
export function analyserRowsQuery(scanRow: string, scan: boolean) {
  return {
    filter: { op: scan ? "=" : "!=", field: "analyser", value: scanRow },
    order_by: [{ target: { field: "_system_ts" }, direction: "DESC" }],
    limit: scan ? 4000 : 5000,
  };
}

/** An uploaded SBOM card's failure line: "Scan failed: <words>" while its newest `ok` or
 *  `failed` `scan` row is `failed`, else "". */
export function sbomScanFailure(row?: { status?: string; words?: string } | null): string {
  return row?.status === "failed" ? `Scan failed: ${row.words || "no reason given"}` : "";
}

/** The newest connector `scan` row of each uploaded SBOM (platform CC-108, T1937): from rows
 *  given newest first, one per target id their `source_url` (`sbom:<id>/<file>`, any file name)
 *  names; rows of other sources are skipped. */
export function newestSbomScans<R extends { source_url: string }>(rows: R[]): Record<string, R> {
  const out: Record<string, R> = {};
  for (const r of rows) {
    const id = sbomSource(String(r?.source_url ?? "").trim())?.id;
    if (id && !out[id]) out[id] = r;
  }
  return out;
}

// ── A running scan (decision 0006) ───────────────
/** A row's `_system_ts` in milliseconds, 0 when it has none: a number (s, ms, µs or ns), or a
 *  time, read as UTC when it names no zone. */
export function rowTime(v: unknown): number {
  const s = String(v ?? "").trim();
  if (!s) return 0;
  if (/^\d+(\.\d+)?$/.test(s)) { let n = Number(s); if (n < 1e11) n *= 1000; while (n >= 1e14) n /= 1000; return n; }
  const iso = s.replace(" ", "T");
  return Date.parse(/(Z|[+-]\d\d:?\d\d)$/i.test(iso) ? iso : iso + "Z") || 0;
}

/** A `scan` row that tells a scan's result: `scanning` and `cancelled` tell none, so neither
 *  ends a wait nor clears an earlier failure. */
export function isOutcome(status: string): boolean { return status === "ok" || status === "failed"; }

/** Whether a source's newest `scan` row says a scan runs: `scanning`, and younger than the scan
 *  time limit its `words` carry (in seconds) and a minute. */
export function scanRunning(row: { status: string; words: string; at: number } | undefined, now: number): boolean {
  return row?.status === "scanning" && now - row.at < noResultAfterMs(Number(row.words) || 0);
}

/** What this tab started for a source: its newest outcome's scan_xuid and Metadata time then, and
 *  when the wait gives up. */
export type StartedScan = { sx: string; at: number; until: number };
const STARTED_KEY = "sbom-started-scans";
export function startedScans(store: Store, now: number): Record<string, StartedScan> {
  let all: Record<string, StartedScan> = {};
  try { all = JSON.parse(store?.getItem(STARTED_KEY) || "{}") || {}; } catch { /* unreadable: none */ }
  return Object.fromEntries(Object.entries(all).filter(([, s]) => s && s.until > now));
}
export function rememberStart(store: Store, key: string, s: StartedScan, now: number): void {
  try { store?.setItem(STARTED_KEY, JSON.stringify({ ...startedScans(store, now), [key]: s })); } catch { /* no storage: the connector's row alone */ }
}
/** Ended by an outcome with another scan_xuid, or a newer Metadata row; never by `scanning` or `cancelled`. */
export function startEnded(s: StartedScan, outcomeSx: string, metaAt: number): boolean {
  return (!!outcomeSx && outcomeSx !== s.sx) || metaAt > s.at;
}

/** The keys of the sources that read "Scanning…": a running row, a start of this tab not ended yet,
 *  or a result whose rows are still being read (`settling`). */
export function scanningKeys(o: { runs: Record<string, { status: string; words: string; at: number }>; outcomes: Record<string, { scan_xuid: string }>;
  metaAt: Record<string, number>; started: Record<string, StartedScan>; settling: Iterable<string>; now: number }): Set<string> {
  const keys = new Set<string>(o.settling);
  for (const [k, row] of Object.entries(o.runs)) if (scanRunning(row, o.now)) keys.add(k);
  for (const [k, s] of Object.entries(o.started)) if (s.until > o.now && !startEnded(s, o.outcomes[k]?.scan_xuid || "", o.metaAt[k] || 0)) keys.add(k);
  return keys;
}

/** The tables of one scan are stored apart, in any order, within about a second: a source not whole
 *  is read again every `gapMs`, for `forMs` at most; after an `ok` row it is read `okMs` later. */
export const SETTLE = { gapMs: 3000, forMs: 15000, okMs: 1300, youngMs: 60000 };

/** Whether a source's read holds the whole scan its Metadata row names: each table has the row's
 *  total (a total the row does not carry asks nothing), all sent after the Metadata row before it. */
export function wholeRead(parts: { total: unknown; rows: { _system_ts?: unknown }[] }[], prevAt: number): boolean {
  return parts.every((p) => {
    const n = parseInt(String(p.total ?? ""), 10) || 0;
    return p.rows.length >= n && p.rows.slice(0, n).every((r) => { const at = rowTime(r?._system_ts); return !at || at > prevAt; });
  });
}

/** What the pages show of a source's read: the `new` one when it is whole, its Metadata row is
 *  neither young nor seen to arrive, or the time to wait is over; else the `last` one shown, or `none` yet. */
export function readShown(o: { whole: boolean; fresh: boolean; waitedMs: number; last: boolean }): "new" | "last" | "none" {
  if (o.whole || !o.fresh || o.waitedMs >= SETTLE.forMs) return "new";
  return o.last ? "last" : "none";
}

/** Whether a new scan's rows, whole or not, wait for its row on Sources, so that both change in one step:
 *  its Metadata row is in while its scan row still says it runs (`runAt`, that row's time; 0: none runs),
 *  or its `ok` row is in and the read after it (`okRead`) has not ended. Never past `forMs`. */
export function heldForRow(o: { runAt: number; awaited: boolean; fresh: boolean; metaAt: number; waitedMs: number }): boolean {
  return o.waitedMs < SETTLE.forMs && ((o.awaited && o.fresh) || (o.runAt > 0 && o.metaAt > o.runAt));
}

/** Whether a new `ok` row keeps "Scanning…" until the sources were read after it: not when the page has
 *  just opened on an older one, nor when that scan's rows are already shown (`startAt`: its `scanning` row's time). */
export function okAwaits(o: { opened: boolean; okAt: number; startAt: number; shownAt: number; now: number }): boolean {
  return (!o.opened || o.now - o.okAt < SETTLE.youngMs) && !(o.shownAt > o.startAt);
}

/** Whether that wait has ended: a read begun `okMs` after the `ok` row was seen (`since`) has a Metadata row
 *  of the source; with none, or no such read, after `forMs`. */
export function okRead(o: { since: number; began: number; meta: boolean; now: number }): boolean {
  return (o.meta && o.began >= o.since + SETTLE.okMs - 50) || o.now - o.since >= SETTLE.forMs;
}

/** A source card's line on exploited vulnerabilities: `count` whenever some are listed, `clear` ("none
 *  known-exploited") only over a whole, matched scan, `wait` while CISA KEV or ENISA EUVD has not answered
 *  and one of the two would show (R-108), else none. */
export function cardExploited(o: { loaded: boolean; partial: boolean; wait: boolean; listed: number; cves: number; unmatched: boolean }): "wait" | "count" | "clear" | "" {
  if (!o.loaded) return "";
  if (o.wait && o.cves > 0 && (o.listed > 0 || !o.unmatched)) return "wait";
  if (o.listed > 0) return "count";
  return o.unmatched || o.partial ? "" : "clear";
}

/** Whether a source shows no severity badges (its card a dash, its page none): a scan with rows missing
 *  (`partial`) and no vulnerability row read would read "clean". */
export const cardNoClean = (partial: boolean, vulnRows: number): boolean => partial && vulnRows === 0;

/** A source page's line above its tabs, whatever is filtered, while its scan has rows missing. */
export const ROWS_MISSING = "Some rows of this scan did not arrive. Run the scan again.";

/** A source page's Packages, Relationships or Vulns number: the rows read; over a scan with rows missing the
 *  scan's own total (its Metadata row, as its card shows) when that is more, and a dash in place of 0. */
export function sourceTotal(partial: boolean, rows: number, metaTotal?: string): string {
  const n = partial ? Math.max(rows, Number(metaTotal) || 0) : rows;
  return partial && n === 0 ? "—" : String(n);
}

/** A source page's words over an empty Vulnerabilities tab: why it was not matched, that rows are missing
 *  (`partial`), or that the whole scan found none. */
export const noVulnsWords = (notMatched: string, partial: boolean): string =>
  notMatched || (partial ? ROWS_MISSING : "No vulnerabilities found in this scan.");

/** A source page's KEV/ENISA number: "…" while the lists are awaited, a dash for 0 over a scan with rows missing. */
export const exploitedTile = (o: { wait: boolean; partial: boolean; count: number }): string =>
  o.wait ? "…" : o.partial && o.count === 0 ? "—" : String(o.count);
