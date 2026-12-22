// makeSourceClient — a standalone port of useSourcePageNatsClient's surface,
// built on a live NatsConnection. This is the object injected into rendered
// pages as the `natsClient` prop (and shared with @datumspace components via
// NatsClientContext). Subjects/payloads mirror the platform exactly.

import type { NatsConnection } from "nats.ws";
import { request, requestChunked, requestStream, viewSubject, edgeViewSubject, requestTimeoutFor, wasNotSent } from "./nats";
import {
  liveSubject, progressSubject, liveRelaySubject, liveRelayProgressSubject,
  parseDataFrame, parseProgressFrame, type ProgressUpdate,
} from "./liveFrame";
import { memberFromToken } from "./subject";
import { storedAppToken } from "./session";
import { uploadAppFile, type UploadedFile } from "./appFile";

/** The platform reads this mark from a release before building it: a release
 *  without it takes live values the old way (platform REQ-005 D314). Keep it
 *  beside the relay code. */
export const LIVE_RELAY_MARK = "otdots-live-relay-1";
export type { ProgressUpdate } from "./liveFrame";

export interface SourceClientCtx {
  edgeXUID: string;
  appXUID: string;
  pageXUID: string;
}

export interface QueryDataResult {
  columns?: string[];
  rows?: Record<string, unknown>[];
  count?: number;
  column_order?: string[];
}

export interface RecordWriteResult {
  status: "success" | "error";
  message?: string;
  data?: unknown;
}

function recordVerbSubject(ctx: SourceClientCtx, ts: string, verb: string) {
  return `edge.${ctx.edgeXUID}.node.${ctx.appXUID}.tablespace.${ts}.${verb}`;
}

function interpretWrite(r: { status: string; data: unknown; error: string | null }): RecordWriteResult {
  if (r.status !== "success") return { status: "error", message: r.error || "request failed" };
  const data = (r.data || {}) as Record<string, unknown>;
  const innerStatus = data.status === "error" ? "error" : "success";
  const innerMsg =
    typeof data.msg === "string" ? data.msg : typeof data.message === "string" ? (data.message as string) : undefined;
  return { status: innerStatus, message: innerMsg, data: data.data };
}


/** One leaf tag's picker-relevant metadata (page_tag_catalog). */
export interface CatalogTag {
  xuid: string;
  name: string;
  tag_type: string;
  data_type?: string;
  /** Protocol address — machine-independent signal key (e.g. focas "status.run"). */
  address?: string;
  source_type?: string;
  connection_xuid?: string;
  connection_name?: string;
}

/** One TableSpace with its leaf tags — filtered to what this caller may read. */
export interface CatalogTablespace {
  xuid: string;
  name: string;
  tablespace_type?: string;
  path?: string;
  tags: CatalogTag[];
}

/** One step of the AI assistant's answer (page_ask's steps event). */
export interface AskStep {
  tool: string;
  args?: Record<string, unknown>;
  rows?: number;
  error?: string;
  duration_ms?: number;
}

/** One event of page_ask's stream (platform REQ-007 AI-14, AI-19, AI-21, AI-22). */
export interface AskEvent {
  type: "status" | "delta" | "table" | "steps" | "final" | "error" | string;
  text?: string;
  position?: number;
  table?: string;
  columns?: string[];
  rows?: Record<string, unknown>[];
  total?: number;
  truncated?: boolean;
  steps?: AskStep[];
  outcome?: "answered" | "partial" | "refused" | string;
  answer?: string;
  code?: string;
}

/** How a question ended: the stream's end, a refusal or failure in words, or
 * stopped by the page (askAssistant's signal). */
/** unknown: the edge may have acted (an Apply past its wait, or broken after
 * it was sent); otherwise a failed Apply was refused before anything changed. */
export type AskEnd = { status: "ended" } | { status: "failed"; message: string; unknown?: boolean } | { status: "stopped" };

/** The whole wait for one question: the edge's queue (3 min) and loop (3 min)
 * plus 20 s (design "The panel in the app template"). */
export const ASK_TOTAL_MS = 380_000;
export const ASK_NO_ANSWER = "No answer from the AI assistant; try again";

/** page_ask_allowed's answer: may this person ask (`allowed`) and build
 * (`mayBuild`, REQ-007 AI-29/AI-30), with the edge's words when not. */
export interface AssistantAccess {
  allowed: boolean;
  reason: string;
  mayBuild: boolean;
  buildReason: string;
  /** false when the edge gave no answer (no reply, or a failure reply), as
   * opposed to an answer that admits nothing. */
  answered?: boolean;
}

/** One proposal item, file and the proposal itself (app_build_ask's
 * `proposal` event, platform ai-assistant.md "Messages"). */
export interface BuildItem {
  kind: string;
  name: string;
  words: string;
}
export interface BuildFile {
  path: string;
  change: "add" | "modify" | "delete" | string;
  diff: string;
}
export interface BuildProposal {
  proposal_id: string;
  summary: string;
  items: BuildItem[];
  files: BuildFile[];
  model_change: boolean;
  restart: boolean;
  left_out?: string[];
}

/** The app as built after an applied step ("Step 4.4 as built" 11). */
export interface BuiltSoFar {
  tablespaces: { path: string; kind: string; columns: string[] }[];
  pages: { slug: string; name: string; home: boolean; hidden: boolean }[];
  not_pushed: number;
}

/** One event of app_build_ask's or app_build_apply's stream. */
export interface BuildEvent extends AskEvent {
  proposal_id?: string;
  summary?: string;
  items?: BuildItem[];
  files?: BuildFile[] | string[];
  model_change?: boolean;
  restart?: boolean;
  left_out?: string[];
  commit?: string;
  restarted?: boolean;
  not_applied?: string[];
  words?: string[];
  built_so_far?: BuiltSoFar;
}

/** A build request's whole wait: the edge's queue (3 min) and build loop
 * (10 min) plus 20 s ("Step 4.6 as built" 5). */
export const BUILD_TOTAL_MS = 800_000;
/** Apply's whole wait: the Stop, the model send, the Start and the pages. */
export const APPLY_TOTAL_MS = 900_000;
export const APPLY_NO_ANSWER = "No answer from Apply yet; look at the app's Data Model and pages before asking again";

export interface SourceClient {
  isConnected: boolean;
  pageXUID: string;
  queryData(opts: { tablespaceXUID: string; queryType: string; query: unknown; onProgress?: (received: number, total: number) => void }): Promise<QueryDataResult>;
  tagCatalog(): Promise<CatalogTablespace[]>;
  queryRecords(opts: { tablespaceXUID: string; query: Record<string, unknown>; tablespaceEdgeXUID?: string }): Promise<QueryDataResult>;
  createRecord(opts: RecordWriteOpts): Promise<RecordWriteResult>;
  editRecord(opts: RecordWriteOpts): Promise<RecordWriteResult>;
  deleteRecord(opts: RecordWriteOpts): Promise<RecordWriteResult>;
  submitForm(opts: { formID: string; action: string; data: unknown; targetXUID?: string }): Promise<{ status: string; message?: string; success: boolean }>;
  queryGraphRecords(opts: { tablespaceXUID: string; query: Record<string, unknown>; tablespaceEdgeXUID?: string }): Promise<QueryDataResult>;
  queryTablespaceDirect(tablespaceXUID: string, msgType: string, payload: Record<string, unknown>): Promise<Record<string, unknown>>;
  // timeoutMs: how long to wait for the reply (default 15 s). Pass more for a verb
  // that does all its work before replying, e.g. "rest_run_endpoint" on a slow endpoint.
  callNode(nodeXUID: string, msgType: string, data: Record<string, unknown>, opts?: { timeoutMs?: number }): Promise<Record<string, unknown>>;
  /** Request on the EDGE-level view subject. See edgeViewSubject for why this
   *  is authorised by a PLATFORM permission rather than by the app's RBAC. */
  callEdge(msgType: string, data: Record<string, unknown>): Promise<Record<string, unknown>>;
  /**
   * Request on a node's subject with an explicit VERB — `create`, `edit`,
   * `delete`, … — rather than callNode's hardcoded `view`.
   *
   * The data model is written this way: the tagspace node takes an ARRAY of
   * tags on `edge.{edge}.node.tagspace.{verb}`, which is why `data` is unknown
   * here and Record<string, unknown> on callNode.
   *
   * ⚠ A person reaches only THIS app's node subjects (`.view`, and with a
   *  grant that writes `.edit`, `.create`, `.source` and `tablespace.*`) and
   *  its edge's AppMgr, from their access to the app (REQ-005 D227); another
   *  node's subject is refused at the broker. Prefer callAppVerb.
   */
  callNodeVerb(nodeXUID: string, verb: string, msgType: string, data: unknown): Promise<Record<string, unknown>>;
  /**
   * Request on THIS APP's own node subject — `edge.{edge}.node.{app}.{verb}`.
   *
   * This is the only shape an app page can publish on. An app-user's NATS
   * allow-list is hard-prefixed to `edge.{edge}.node.{its own app}.` by the auth
   * callout, and the subjects granted within it are only `.view`, `.edit` and
   * `tablespace.{ts}.{verb}`. So anything an app page asks for must arrive here
   * and be dispatched by `msgType` — which is exactly how data-model writes and
   * graph record writes both work.
   *
   * Prefer this over callNodeVerb with the app's XUID: it cannot be handed the
   * wrong node.
   */
  callAppVerb(verb: string, msgType: string, data: unknown): Promise<Record<string, unknown>>;
  declareLiveInterest(tablespaceXUIDs: string[]): void;
  /**
   * Live values of the TableSpaces. `opts.onProgress` also asks for a running
   * script's api.emit_progress reports (REQ-003 DATA-46): it is called with
   * `{tablespaceXUID, value, timestamp}` for each one, on a subject of their own —
   * `cb` never receives a progress report, and a page that passes no `onProgress`
   * subscribes to nothing extra.
   */
  subscribe(tablespaceXUIDs: string[], cb: (updates: LiveTagUpdate[]) => void, opts?: { onProgress?: (p: ProgressUpdate) => void }): () => void;
  navigate(to: string, pageXuid?: string): void;
  /**
   * Place a file (an image or a PDF drawing, at most 25 MiB) in this app — the
   * builder's logos, pictures and drawings, never what members record (REQ-002
   * APP-152 (4)). Needs Developer for the app; a refusal rejects with core's words.
   */
  uploadFile(file: File): Promise<UploadedFile>;
  /**
   * Ask the AI assistant about this app's data (page_ask, platform REQ-007).
   * Each streamed event goes to `onEvent`; the promise ends with the stream.
   * `signal` stops waiting (the caller sends cancelAsk). Past ASK_TOTAL_MS it
   * sends page_ask_cancel itself and ends failed with ASK_NO_ANSWER.
   */
  askAssistant(opts: { question: string; conversationId: string; pageXUID: string; onEvent: (e: AskEvent) => void; signal?: AbortSignal }): Promise<AskEnd>;
  /** Stop the person's own question of that conversation (page_ask_cancel). */
  cancelAsk(conversationId: string): Promise<void>;
  /** page_ask_allowed: may this person ask here (the app's switch, their grant,
   * the licence and the org)? False on any failure or no answer. */
  mayAsk(): Promise<boolean>;
  /** page_ask_allowed's whole answer; nothing admitted on any failure. */
  assistantAccess(): Promise<AssistantAccess>;
  /** Ask the assistant to build a step (app_build_ask on the app's .view):
   * the stream ends with `proposal`, `final` or `error`. Past BUILD_TOTAL_MS
   * it sends app_build_cancel itself and ends failed with ASK_NO_ANSWER. */
  buildAssistant(opts: { request: string; conversationId: string; onEvent: (e: BuildEvent) => void; signal?: AbortSignal }): Promise<AskEnd>;
  /** Stop the person's own build request of that conversation (app_build_cancel). */
  cancelBuild(conversationId: string): Promise<void>;
  /** Apply a held proposal (app_build_apply on the app's .edit): `status`
   * events, then `applied` or `error`. Past APPLY_TOTAL_MS it ends failed with
   * APPLY_NO_ANSWER and sends nothing (Apply has no cancel). */
  applyBuild(opts: { proposalId: string; onEvent: (e: BuildEvent) => void; signal?: AbortSignal }): Promise<AskEnd>;
  /** Discard a held proposal (app_build_discard on the app's .edit). */
  discardBuild(proposalId: string): Promise<{ ok: boolean; message: string }>;
  /** The app's Development mode (platform REQ-002 APP-149, T1532):
   * app_dev_mode_get on this app's own .view with its app token, relayed by
   * the app's node to the app manager as this person.
   * Answered to a Developer of the app only. */
  devMode(): Promise<DevModeAnswer>;
  /** Turn it on or off: app_dev_mode_set on this app's own .edit, relayed the same way. */
  setDevMode(on: boolean): Promise<DevModeAnswer>;
}

/** The app manager's answer: the mode and why a build or Apply last turned it
 * off (`reason` "", "version_apply" or "production_build"), or its refusal. */
export type DevModeAnswer = { ok: true; on: boolean; reason: string } | { ok: false; message: string };

interface RecordWriteOpts {
  tablespaceXUID: string;
  row?: Record<string, unknown>;
  rows?: Record<string, unknown>[];
  tablespaceEdgeXUID?: string;
  formAddrXUID?: string;
}

export interface LiveTagUpdate {
  tagXUID: string;
  value: unknown;
  timestamp?: number;
  [k: string]: unknown;
}

// The long-action wait lives in ./nats, where request() applies it to every
// request that names no wait (REQ-004 CONN-35); re-exported for callers here.
export { LONG_APP_ACTIONS, requestTimeoutFor } from "./nats";
export type { UploadedFile } from "./appFile";

function newWatchId(): string {
  const c = globalThis.crypto as Crypto | undefined;
  if (c?.randomUUID) return "w" + c.randomUUID().replace(/-/g, "").slice(0, 24);
  return "w" + Math.random().toString(36).slice(2, 14) + Date.now().toString(36);
}

/** What the edge answered a watch start: whether it was accepted, the lease
 *  it gave in ms (0: none) and whether it relays (REQ-005 D314). */
interface LiveWatchAnswer {
  ok: boolean;
  leaseMs: number;
  relay: boolean;
}

/** Start or stop this page's live interest through the app (app_live_watch).
 *  A start asks for a lease (REQ-005 D185, T400) and for the app's relay
 *  (REQ-005 D314); every start does, renewals included. */
function liveWatch(nc: NatsConnection, view: string, watchId: string, tablespaceXUIDs: string[], action: "start" | "stop"): Promise<LiveWatchAnswer> {
  return request<{ lease_seconds?: number; relay?: boolean }>(nc, view, {
    msg_type: "app_live_watch",
    data: { watch_id: watchId, tablespace_xuids: tablespaceXUIDs, action, ...(action === "start" ? { lease: true, relay: true } : {}) },
  })
    .then((res) => {
      if (res.status !== "success") {
        console.warn(`live data ${action} was refused: ${res.error || res.msg || "unknown reason"}`);
        return { ok: false, leaseMs: 0, relay: false };
      }
      return { ok: true, leaseMs: Math.max(0, Number(res.data?.lease_seconds) || 0) * 1000, relay: res.data?.relay === true };
    })
    .catch((err) => {
      console.warn(`live data ${action} failed:`, err);
      return { ok: false, leaseMs: 0, relay: false };
    });
}

/** The default lease (2 min): renewed every quarter of it until the edge names its own. */
const DEFAULT_LIVE_LEASE_MS = 120_000;

/**
 * Keeps one live watch's lease (T400): starts it, renews it every quarter of
 * the lease the edge names (at least 1 s) and whenever the tab is shown again;
 * an interest not renewed expires on the edge and holds the app no more. A
 * renewal lost while the connection is down is sent again at the next tick.
 * `set` changes the TableSpaces renewed (and renews at once); `stop` ends the
 * timer and releases the watch. `onAnswer` hears whether each accepted start
 * was relayed (a refused or failed one says nothing, REQ-005 D314).
 */
function keepLiveWatch(nc: NatsConnection, view: string, watchId: string, initial: string[], onAnswer?: (relay: boolean) => void) {
  let tablespaceXUIDs = initial;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let stopped = false;
  const renew = () => {
    if (stopped) return;
    if (timer) clearTimeout(timer);
    void liveWatch(nc, view, watchId, tablespaceXUIDs, "start").then(({ ok, leaseMs, relay }) => {
      if (stopped) return;
      if (ok) onAnswer?.(relay);
      if (timer) clearTimeout(timer);
      timer = setTimeout(renew, Math.max(1_000, (leaseMs || DEFAULT_LIVE_LEASE_MS) / 4));
    });
  };
  const onVisible = () => {
    if (typeof document !== "undefined" && document.visibilityState === "visible") renew();
  };
  if (typeof document !== "undefined") document.addEventListener("visibilitychange", onVisible);
  renew();
  return {
    set(next: string[]) {
      tablespaceXUIDs = next;
      renew();
    },
    stop() {
      stopped = true;
      if (timer) clearTimeout(timer);
      if (typeof document !== "undefined") document.removeEventListener("visibilitychange", onVisible);
      void liveWatch(nc, view, watchId, tablespaceXUIDs, "stop");
    },
  };
}

export function makeSourceClient(nc: NatsConnection, ctx: SourceClientCtx): SourceClient {
  const view = viewSubject(ctx.edgeXUID, ctx.appXUID);
  // The app's own .edit subject: Apply and Discard of a build proposal.
  const edit = `edge.${ctx.edgeXUID}.node.${ctx.appXUID}.edit`;
  // Development mode: asked of this app's own node, which relays it to the
  // app manager as this person (platform REQ-002 APP-149, T1532); the app
  // session reaches only its own app's subjects.
  const askDevMode = async (verb: "view" | "edit", msgType: string, data: Record<string, unknown>): Promise<DevModeAnswer> => {
    try {
      const r = await request<{ on?: unknown; reason?: unknown }>(
        nc,
        `edge.${ctx.edgeXUID}.node.${ctx.appXUID}.${verb}`,
        { msg_type: msgType, data },
      );
      if (r.status !== "success") return { ok: false, message: r.msg || "Development mode: no answer" };
      if (typeof r.data?.on !== "boolean") return { ok: false, message: "Development mode: no answer" };
      return { ok: true, on: r.data.on, reason: typeof r.data.reason === "string" ? r.data.reason : "" };
    } catch (err) {
      return { ok: false, message: err instanceof Error ? err.message : String(err) };
    }
  };
  // declareLiveInterest's one watch for this client, kept (renewed) from its first declaration.
  const declaredWatchId = newWatchId();
  let declared: ReturnType<typeof keepLiveWatch> | undefined;

  const writeVerb = async (verb: "create" | "edit" | "delete", o: RecordWriteOpts): Promise<RecordWriteResult> => {
    const res = await request(nc, recordVerbSubject(ctx, o.tablespaceXUID, verb), {
      msg_type: `ts_record_${verb}`,
      data: {
        tablespace_xuid: o.tablespaceXUID,
        tablespace_edge_xuid: o.tablespaceEdgeXUID || ctx.edgeXUID,
        form_addr_xuid: o.formAddrXUID || "",
        action: verb,
        ...(o.rows && o.rows.length ? { rows: o.rows } : { row: o.row ?? {} }),
      },
    });
    return interpretWrite(res);
  };

  return {
    isConnected: true,
    pageXUID: ctx.pageXUID,

    async queryData(opts) {
      // chunk_reply lets the AppNode fragment an oversized result (e.g. a large
      // scheduling prediction) so it clears the broker's 1 MB max_payload;
      // requestChunked reassembles transparently. Small results still arrive as
      // a single message. onProgress surfaces fragment-reassembly progress.
      const res = await requestChunked<QueryDataResult>(nc, view, {
        msg_type: "page_query_data",
        data: { page_xuid: ctx.pageXUID, tablespace_xuid: opts.tablespaceXUID, query_type: opts.queryType, query: opts.query, chunk_reply: true },
      }, { onProgress: opts.onProgress });
      if (res.status === "success" && res.data) return res.data;
      throw new Error(res.error || "queryData failed");
    },

    // Tag/TableSpace metadata catalog — powers variable pickers. The edge
    // lists only the app's own and borrowed TableSpaces (REQ-005 D311), of
    // those the ones this caller's entity grants allow.
    async tagCatalog() {
      const res = await request<CatalogTablespace[]>(nc, view, {
        msg_type: "page_tag_catalog",
        data: {},
      });
      if (res.status === "success" && Array.isArray(res.data)) return res.data;
      throw new Error(res.error || "tagCatalog failed");
    },

    async queryRecords(opts) {
      const res = await request<QueryDataResult>(nc, recordVerbSubject(ctx, opts.tablespaceXUID, "view"), {
        msg_type: "ts_record_view",
        data: {
          tablespace_xuid: opts.tablespaceXUID,
          tablespace_edge_xuid: opts.tablespaceEdgeXUID || ctx.edgeXUID,
          query: opts.query,
        },
      });
      if (res.status === "success" && res.data) return res.data;
      throw new Error(res.error || "queryRecords failed");
    },

    createRecord: (o) => writeVerb("create", o),
    editRecord: (o) => writeVerb("edit", o),
    deleteRecord: (o) => writeVerb("delete", o),

    async submitForm(opts) {
      // page_form_submit rides the .edit subject (see appaccess/resolve.go) —
      // the .view handler rejects it with "unsupported view msg_type".
      const edit = view.replace(/\.view$/, ".edit");
      const res = await request<{ status?: string; msg?: string; message?: string }>(nc, edit, {
        msg_type: "page_form_submit",
        data: { page_xuid: ctx.pageXUID, form_id: opts.formID, data: opts.data, action: opts.action, target_xuid: opts.targetXUID },
      });
      // The node wraps the tablespace write outcome (RespTSFormWrite) inside a
      // SUCCESS envelope — the real verdict is the inner {status, message}.
      const inner = (res as { data?: { status?: string; message?: string; msg?: string } }).data;
      const innerStatus = String(inner?.status ?? "success");
      // "processing": the write is durable and its post-process scripts (e.g. a
      // scheduling engine) are still running in the background. This is NOT an
      // error — the caller should poll for the result (queryData) rather than
      // treat it as a failure. Only a transport failure or an explicit inner
      // status:"error" surfaces as an error.
      const isError = res.status !== "success" || innerStatus === "error";
      const status = isError ? "error" : innerStatus === "processing" ? "processing" : "success";
      const message = inner?.message || inner?.msg || res.msg || res.error || undefined;
      return { status, message, success: !isError };
    },

    subscribe(tablespaceXUIDs, cb, opts) {
      // Live updates publish on live.edge.{edge}.node.{ts} as raw frames shaped
      // { tag_xuid, value, timestamp }. The frame does NOT carry the tablespace
      // id (it's only in the subject), so we stamp tablespaceXUID from `ts` and
      // map tag_xuid -> tagXUID — matching the platform client's contract, which
      // is what page code (u.tablespaceXUID / u.tagXUID) reads.
      //
      // Through the app (platform REQ-005 D314): the app republishes those
      // frames, for the TableSpaces this page's watch passed, on this member's
      // own relay — the only live subjects a narrowed app session may
      // subscribe. The relay is always listened on (silent until the app
      // relays); the old subjects are added only when an accepted start says
      // the edge does not relay (an edge before D314), and dropped again if a
      // later one says it does, so no frame arrives twice.
      const onProgress = opts?.onProgress;
      type Sub = ReturnType<NatsConnection["subscribe"]>;
      const listen = (subject: string, ts: string, progress: boolean): Sub => {
        const sub = nc.subscribe(subject);
        (async () => {
          const { StringCodec } = await import("nats.ws");
          const sc = StringCodec();
          for await (const m of sub) {
            try {
              const data = JSON.parse(sc.decode(m.data)) as Record<string, unknown>;
              if (progress) {
                const p = parseProgressFrame(ts, data);
                if (p && onProgress) onProgress(p);
              } else {
                const updates: LiveTagUpdate[] = parseDataFrame(ts, data);
                if (updates.length) cb(updates);
              }
            } catch {
              /* ignore a malformed frame */
            }
          }
        })();
        return sub;
      };
      // A running script's progress reports come on their own subject, and only
      // for a page that asked: the data subscription never carries one.
      const listenAll = (data: (ts: string) => string, prog: (ts: string) => string): Sub[] => {
        const out = tablespaceXUIDs.map((ts) => listen(data(ts), ts, false));
        if (onProgress) for (const ts of tablespaceXUIDs) out.push(listen(prog(ts), ts, true));
        return out;
      };
      const member = memberFromToken(storedAppToken(ctx.appXUID) ?? "");
      const subs: Sub[] = member
        ? listenAll(
          (ts) => liveRelaySubject(ctx.edgeXUID, ctx.appXUID, member, ts),
          (ts) => liveRelayProgressSubject(ctx.edgeXUID, ctx.appXUID, member, ts),
        )
        : [];
      let legacy: Sub[] | null = null;
      const onAnswer = (relay: boolean) => {
        if (relay && legacy) {
          legacy.forEach((s) => s.unsubscribe());
          legacy = null;
        } else if (!relay && !legacy) {
          legacy = listenAll((ts) => liveSubject(ctx.edgeXUID, ts), (ts) => progressSubject(ctx.edgeXUID, ts));
        }
      };
      // Declare interest — action:"start" is REQUIRED. The tagspace node forwards
      // it to each tablespace's watch handler, which only calls StartWatching
      // (opening the live-publish gate) when action === "start". Omit it and the
      // edge logs "Unknown watch action" and never publishes → no live data.
      // Through the app (REQ-005 D124): an app session may not address the
      // TagSpace, so the AppNode starts the watch for TableSpaces this app owns
      // or borrows and the member may read. A refusal is reported, not hidden.
      // The watch is leased: kept renewed while subscribed (T400).
      const watch = keepLiveWatch(nc, view, newWatchId(), tablespaceXUIDs, onAnswer);
      return () => {
        subs.forEach((s) => s.unsubscribe());
        legacy?.forEach((s) => s.unsubscribe());
        legacy = null;
        // Release this watch so the edge stops publishing once nobody watches.
        watch.stop();
      };
    },

    queryGraphRecords(opts) {
      // Graph reads go through the same verb subject family, view verb.
      return (async () => {
        const res = await request<QueryDataResult>(nc, recordVerbSubject(ctx, opts.tablespaceXUID, "view"), {
          msg_type: "graph_record_view",
          data: {
            tablespace_xuid: opts.tablespaceXUID,
            tablespace_edge_xuid: opts.tablespaceEdgeXUID || ctx.edgeXUID,
            query: opts.query,
          },
        });
        if (res.status === "success" && res.data) return res.data;
        throw new Error(res.error || "queryGraphRecords failed");
      })();
    },

    async queryTablespaceDirect(tablespaceXUID, msgType, payload) {
      // Port of useSourcePageNatsClient.queryTablespaceDirect: graph/record ops
      // route through AppNode's verb-subject family; map msg_type → verb.
      const verb =
        msgType === "graph_record_create" ? "create"
          : msgType === "graph_record_edit" ? "edit"
            : msgType === "graph_record_delete" ? "delete"
              : "view";
      const res = await request<Record<string, unknown>>(nc, recordVerbSubject(ctx, tablespaceXUID, verb), {
        msg_type: msgType,
        data: { tablespace_xuid: tablespaceXUID, tablespace_edge_xuid: ctx.edgeXUID, query: payload },
      });
      if (res.status === "success" && res.data) return res.data;
      throw new Error(res.error || "queryTablespaceDirect failed");
    },

    async callNode(nodeXUID, msgType, data, opts) {
      // Send a request to ANY node's .view subject (e.g. a matcher/connection node's
      // custom verb like "custom_action"). Returns the reply's data payload; throws on error.
      // Subject mirrors BaseNode's dispatch: edge.<edge>.node.<node>.view
      const res = await request<Record<string, unknown>>(nc, `edge.${ctx.edgeXUID}.node.${nodeXUID}.view`, {
        msg_type: msgType,
        data,
      }, opts?.timeoutMs);
      if (res.status === "success" && res.data) return res.data;
      throw new Error(res.error || `callNode ${msgType} failed`);
    },

    async callAppVerb(verb, msgType, data) {
      return this.callNodeVerb(ctx.appXUID, verb, msgType, data);
    },

    async callNodeVerb(nodeXUID, verb, msgType, data) {
      const res = await request<Record<string, unknown>>(
        nc,
        `edge.${ctx.edgeXUID}.node.${nodeXUID}.${verb}`,
        { msg_type: msgType, data },
        requestTimeoutFor(msgType, data),
      );
      if (res.status === "success") return res.data ?? {};
      throw new Error(res.error || `${msgType} failed`);
    },

    async callEdge(msgType, data) {
      const res = await request<Record<string, unknown>>(nc, edgeViewSubject(ctx.edgeXUID), {
        msg_type: msgType,
        data,
      });
      if (res.status === "success" && res.data) return res.data;
      throw new Error(res.error || `callEdge ${msgType} failed`);
    },

    declareLiveInterest(tablespaceXUIDs) {
      // Renewed, with the last declared set, for as long as the page lives (T400).
      if (declared) declared.set(tablespaceXUIDs);
      else declared = keepLiveWatch(nc, view, declaredWatchId, tablespaceXUIDs);
    },

    navigate(to, pageXuid) {
      const params = new URLSearchParams(window.location.search);
      if (pageXuid) params.set("page_xuid", pageXuid);
      // Base-path aware: when the platform serves this app under a prefix
      // (/dev/<app_xuid> or /apps/<slug>), an absolute /render would escape
      // the app and 404 on the console. NEXT_PUBLIC_DATUM_BASE_PATH is
      // inlined at build/dev time from DATUM_BASE_PATH (see next.config.mjs).
      const base = process.env.NEXT_PUBLIC_DATUM_BASE_PATH || "";
      window.location.href = `${base}/render?${params.toString()}#${to}`;
    },

    uploadFile(file) {
      return uploadAppFile(ctx.appXUID, file);
    },

    async askAssistant({ question, conversationId, pageXUID, onEvent, signal }) {
      const payload = { msg_type: "page_ask", data: { conversation_id: conversationId, question, page_xuid: pageXUID } };
      try {
        const r = await requestStream(nc, view, payload, {
          onEvent: (e) => onEvent(e as unknown as AskEvent),
          totalMs: ASK_TOTAL_MS,
          signal,
        });
        if (r.done === "end") return { status: "ended" };
        if (r.done === "aborted") return { status: "stopped" };
        if (r.done === "timeout") {
          void this.cancelAsk(conversationId);
          return { status: "failed", message: ASK_NO_ANSWER };
        }
        return { status: "failed", message: r.failure?.msg || ASK_NO_ANSWER };
      } catch (err) {
        return { status: "failed", message: err instanceof Error ? err.message : String(err) };
      }
    },

    async cancelAsk(conversationId) {
      try {
        await request(nc, view, { msg_type: "page_ask_cancel", data: { conversation_id: conversationId } });
      } catch {
        /* nothing to stop, or the edge is gone: the question ends with it */
      }
    },

    async mayAsk() {
      return (await this.assistantAccess()).allowed;
    },

    async assistantAccess() {
      try {
        const r = await request<{ allowed?: boolean; reason?: string; may_build?: boolean; build_reason?: string }>(nc, view, { msg_type: "page_ask_allowed", data: {} });
        if (r.status !== "success" || !r.data) return { allowed: false, reason: r.msg || "", mayBuild: false, buildReason: "", answered: false };
        return {
          allowed: r.data.allowed === true,
          reason: r.data.reason || "",
          mayBuild: r.data.may_build === true,
          buildReason: r.data.build_reason || "",
        };
      } catch {
        return { allowed: false, reason: "", mayBuild: false, buildReason: "", answered: false };
      }
    },

    async buildAssistant({ request: text, conversationId, onEvent, signal }) {
      const payload = { msg_type: "app_build_ask", data: { conversation_id: conversationId, request: text } };
      try {
        const r = await requestStream(nc, view, payload, {
          onEvent: (e) => onEvent(e as unknown as BuildEvent),
          totalMs: BUILD_TOTAL_MS,
          signal,
        });
        if (r.done === "end") return { status: "ended" };
        if (r.done === "aborted") return { status: "stopped" };
        if (r.done === "timeout") {
          void this.cancelBuild(conversationId);
          return { status: "failed", message: ASK_NO_ANSWER };
        }
        return { status: "failed", message: r.failure?.msg || ASK_NO_ANSWER };
      } catch (err) {
        return { status: "failed", message: err instanceof Error ? err.message : String(err) };
      }
    },

    async cancelBuild(conversationId) {
      try {
        await request(nc, view, { msg_type: "app_build_cancel", data: { conversation_id: conversationId } });
      } catch {
        /* nothing to stop, or the edge is gone: the request ends with it */
      }
    },

    async applyBuild({ proposalId, onEvent, signal }) {
      const payload = { msg_type: "app_build_apply", data: { proposal_id: proposalId } };
      try {
        const r = await requestStream(nc, edit, payload, {
          onEvent: (e) => onEvent(e as unknown as BuildEvent),
          totalMs: APPLY_TOTAL_MS,
          signal,
        });
        if (r.done === "end") return { status: "ended" };
        if (r.done === "aborted") return { status: "stopped" };
        // Past APPLY_TOTAL_MS the outcome is unknown; a failure reply is a
        // refusal from before anything changed, and the proposal is still held.
        if (r.done === "timeout") return { status: "failed", message: APPLY_NO_ANSWER, unknown: true };
        return { status: "failed", message: r.failure?.msg || APPLY_NO_ANSWER };
      } catch (err) {
        // Refused before it was sent: nothing changed. Broken after the publish,
        // with or without an event: the edge took the proposal and may be
        // applying it (T051).
        if (!wasNotSent(err)) return { status: "failed", message: APPLY_NO_ANSWER, unknown: true };
        return { status: "failed", message: err instanceof Error ? err.message : String(err) };
      }
    },

    async discardBuild(proposalId) {
      try {
        const r = await request(nc, edit, { msg_type: "app_build_discard", data: { proposal_id: proposalId } });
        return r.status === "success" ? { ok: true, message: "" } : { ok: false, message: r.msg || "Not discarded" };
      } catch (err) {
        return { ok: false, message: err instanceof Error ? err.message : String(err) };
      }
    },

    devMode() {
      return askDevMode("view", "app_dev_mode_get", {});
    },

    setDevMode(on) {
      return askDevMode("edit", "app_dev_mode_set", { on });
    },
  };
}
