// The rules of the page's import control (REQ-003 DATA-106 U3,
// tablespace-and-tagspace.md "U3, the page's import control"). No React here:
// fileImportControl.tsx shows what these decide, and Jest
// (frontend/tests/apptemplate/fileImport.test.ts) proves them.
// Platform runtime: REGENERATED.
//
// It sends nothing new: the upload is app_file_upload on the app's .edit with the
// member's X-App-Token (callAppVerb), the row is the page's ordinary
// ts_record_create, and the reads are ts_record_view of the two TableSpaces.

/** The AppNode's own limits (DATA-106 (a)); the browser checks them only to save a wasted upload. */
export const MAX_FILE_BYTES = 20 * 1024 * 1024;
export const CHUNK_BYTES = 256 * 1024;
/** A file is kept 7 days; Resume ends an hour before (the sweep is hourly). */
export const KEEP_MS = 7 * 24 * 3600 * 1000;
/**
 * How far back each read goes: twice the 7 days. Resume ends within its file's 7 days,
 * so a file with an import row of the last 7 days has its first row within the last 14.
 */
export const READ_BACK_MS = 2 * KEEP_MS;
/** The most rows of each TableSpace the control lists; past it the read is refused in words. */
export const READ_CAP = 2000;
export const TOO_MANY =
  "Too many imports in the last 14 days to show them here (more than 2,000). The list shows again when 2,000 or fewer are from the last 14 days.";
export const RESUME_MARGIN_MS = 3600 * 1000;
/** The installation's default run ceiling, when the page gives no run limit. */
export const DEFAULT_RUN_LIMIT_MS = 300 * 1000;
/** Read again this often while a file is waiting or importing. */
export const POLL_MS = 5000;

export const TOO_BIG = "a file is at most 20 MiB";
export const WRONG_KIND = "only .xlsx and .csv files are taken";

/** Why the browser does not send this file, or null. The AppNode's content check stays the rule. */
export function checkFile(name: string, size: number): string | null {
  if (size > MAX_FILE_BYTES) return TOO_BIG;
  if (!/\.(xlsx|csv)$/i.test(name)) return WRONG_KIND;
  return null;
}

export interface UploadChunk {
  upload_id: string;
  seq: number;
  total: number;
  chunk_b64: string;
  tablespace_xuid: string;
  original_name: string;
}

function toBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...Array.from(bytes.subarray(i, i + 0x8000)));
  }
  return btoa(bin);
}

/** The file's chunks, 256 KiB each, in order, under one upload_id. An empty file is one empty chunk. */
export function uploadChunks(uploadId: string, tablespaceXUID: string, originalName: string, bytes: Uint8Array): UploadChunk[] {
  const total = Math.max(1, Math.ceil(bytes.length / CHUNK_BYTES));
  const out: UploadChunk[] = [];
  for (let i = 0; i < total; i++) {
    out.push({
      upload_id: uploadId,
      seq: i + 1,
      total,
      chunk_b64: toBase64(bytes.subarray(i * CHUNK_BYTES, (i + 1) * CHUNK_BYTES)),
      tablespace_xuid: tablespaceXUID,
      original_name: originalName,
    });
  }
  return out;
}

/** A fresh upload_id: one per file. */
export function newUploadId(): string {
  const c = (globalThis as { crypto?: { randomUUID?: () => string } }).crypto;
  if (c?.randomUUID) return c.randomUUID();
  return `up-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}

/** The last chunk's answer (DATA-106 (a)). */
export interface UploadAnswer {
  file_name: string;
  original_name?: string;
  delete_after?: string;
  sha256?: string;
  size?: number;
  type?: string;
  upload_id?: string;
}

/**
 * Sends the chunks in order through send (callAppVerb("edit", "app_file_upload", …),
 * which throws the AppNode's refusal) and returns the last chunk's answer. The first
 * refusal stops the upload: its error carries the AppNode's own words.
 */
export async function sendUpload(
  send: (chunk: UploadChunk) => Promise<Record<string, unknown>>,
  chunks: UploadChunk[],
): Promise<UploadAnswer> {
  let last: Record<string, unknown> = {};
  for (const c of chunks) last = await send(c);
  if (typeof last.file_name !== "string" || !last.file_name) throw new Error("the upload's answer names no file");
  return last as unknown as UploadAnswer;
}

/** The import row the control saves (ts_record_create into the import TableSpace). */
export function importRow(fileName: string, originalName: string): Record<string, unknown> {
  return { file_name: fileName, original_name: originalName };
}

function since(field: string, now: number): Record<string, unknown> {
  return {
    filter: { op: ">=", field, value: new Date(now - READ_BACK_MS).toISOString() },
    order_by: [{ target: { field }, direction: "DESC" }],
    limit: READ_CAP + 1,
  };
}
/** ts_record_view query of the import TableSpace: rows of the last 14 days by _created_at, one past the cap. */
export const importsQuery = (now: number): Record<string, unknown> => since("_created_at", now);
/** ts_record_view query of the progress TableSpace: rows written in the last 14 days (_updated_at), one past the cap. */
export const progressQuery = (now: number): Record<string, unknown> => since("_updated_at", now);

/** One read's rows; past the cap it throws TOO_MANY: never a cut list, which could miss a file's first row. */
export function withinCap(rows: Record<string, unknown>[] | undefined): Record<string, unknown>[] {
  const r = rows ?? [];
  if (r.length > READ_CAP) throw new Error(TOO_MANY);
  return r;
}

export type ImportState = "imported" | "importing" | "stopped" | "waiting" | "not-started" | "deleted";

export interface ImportLine {
  fileName: string;
  originalName: string;
  uploadedBy: string;
  uploadedAt: number;
  state: ImportState;
  done?: number;
  total?: number;
  canResume: boolean;
}

function ms(v: unknown): number | null {
  if (typeof v === "number" && Number.isFinite(v)) return v;
  if (typeof v === "string" && v.trim()) {
    const t = Date.parse(v);
    return Number.isNaN(t) ? null : t;
  }
  return null;
}
function num(v: unknown): number | undefined {
  const n = typeof v === "number" ? v : typeof v === "string" && v.trim() ? Number(v) : NaN;
  return Number.isFinite(n) ? n : undefined;
}
const str = (v: unknown): string => (v == null ? "" : String(v));

/**
 * One line per file, newest upload first, from the rows only. A file shows while its
 * newest import row is younger than 7 days; its first import row names the uploader, and
 * only the uploader's own rows count toward "waiting" (design DATA-106 U3, States).
 */
export function importLines(
  imports: Record<string, unknown>[],
  progress: Record<string, unknown>[],
  opts: { now: number; me: string | null; runLimitMs?: number },
): ImportLine[] {
  const { now, me } = opts;
  const files = new Map<string, { first: Record<string, unknown>; firstAt: number; newestAt: number }>();
  for (const r of imports) {
    const name = str(r.file_name);
    const at = ms(r._created_at);
    if (!name || at == null) continue;
    const f = files.get(name);
    if (!f) {
      files.set(name, { first: r, firstAt: at, newestAt: at });
      continue;
    }
    if (at < f.firstAt) {
      f.first = r;
      f.firstAt = at;
    }
    if (at > f.newestAt) f.newestAt = at;
  }
  const prog = new Map<string, { row: Record<string, unknown>; at: number }>();
  for (const r of progress) {
    const name = str(r.file_name);
    if (!name) continue;
    const at = ms(r.updated_at) ?? ms(r._updated_at) ?? 0;
    const p = prog.get(name);
    if (!p || at > p.at) prog.set(name, { row: r, at });
  }
  // The uploader's newest import row: only their rows make the line wait (another member's never do).
  const mine = new Map<string, number>();
  for (const r of imports) {
    const name = str(r.file_name);
    const at = ms(r._created_at);
    const f = files.get(name);
    if (!f || at == null || str(r._created_by) !== str(f.first._created_by)) continue;
    if (at > (mine.get(name) ?? -Infinity)) mine.set(name, at);
  }
  // Without the script's own bound: twice the page's run limit, else twice the default ceiling.
  const defaultStale = (opts.runLimitMs && opts.runLimitMs > 0 ? opts.runLimitMs : DEFAULT_RUN_LIMIT_MS) * 2;

  const lines: ImportLine[] = [];
  for (const [name, f] of files) {
    if (now - f.newestAt >= KEEP_MS) continue; // no older file can be acted on
    const p = prog.get(name);
    const done = p ? num(p.row.done) : undefined;
    const total = p ? num(p.row.total) : undefined;
    const pState = p ? str(p.row.state) : "";
    const stale = (p && num(p.row.stale_after_ms)) || defaultStale;
    let state: ImportState;
    if (pState === "done" || (done != null && total != null && total > 0 && done >= total)) state = "imported";
    else if (pState === "file deleted" || now - f.firstAt >= KEEP_MS) state = "deleted";
    else {
      const mineAt = mine.get(name) ?? f.firstAt; // the first row is the uploader's own
      const resumed = now - mineAt < stale; // the uploader pressed (or uploaded) within the bound
      if (p && now - p.at <= stale) state = "importing";
      else if (p) state = mineAt > p.at && resumed ? "waiting" : "stopped"; // a Resume of a stopped file
      else state = resumed ? "waiting" : "not-started";
    }
    const uploadedBy = str(f.first._created_by);
    const canResume =
      (state === "stopped" || state === "not-started") &&
      !!me &&
      me === uploadedBy &&
      now < f.firstAt + KEEP_MS - RESUME_MARGIN_MS;
    lines.push({ fileName: name, originalName: str(f.first.original_name) || name, uploadedBy, uploadedAt: f.firstAt, state, done, total, canResume });
  }
  return lines.sort((a, b) => b.uploadedAt - a.uploadedAt);
}

/** The state as the line shows it. */
export function stateText(l: ImportLine): string {
  const of = `${l.done ?? 0} of ${l.total ?? "?"}`;
  switch (l.state) {
    case "imported":
      return "imported";
    case "importing":
      return `importing ${of}`;
    case "stopped":
      return `stopped at ${of}`;
    case "waiting":
      return "waiting";
    case "not-started":
      return "not started";
    case "deleted":
      return "file deleted";
  }
}

/** Read again every 5 s while a file is waiting or importing. */
export const needsPoll = (lines: ImportLine[]): boolean => lines.some((l) => l.state === "waiting" || l.state === "importing");

/** The refused read's line; the too-many refusal (design Q17, C′) shows in its own words. */
export const readRefusal = (words: string): string =>
  words === TOO_MANY ? TOO_MANY : `the imports cannot be read: ${words}`;
