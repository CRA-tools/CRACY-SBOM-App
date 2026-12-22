// Minimal NATS client for the dev app — a standalone port of the platform's
// connection (NatsContext) + request-reply (useInboxRequest) + queryData
// (useSourcePageNatsClient), lifted out of React so it can run anywhere.

import {
  connect,
  StringCodec,
  credsAuthenticator,
  createInbox,
  headers as natsHeaders,
  type NatsConnection,
} from "nats.ws";
import axios from "axios";
import { getApiUrl } from "./config";
import { SessionError, dropAppSession, ensureAppSession, exchangedWithin, onSignInChanged, renewAppSession, storedAppToken } from "./session";
import { NO_ORG_IN_SESSION, orgFromToken, scopedToOrg } from "./subject";
import { asRefusal, failOnPublishDenied, isPermissionViolation, wireSubject } from "./natsRefusal";

// A token exchanged this recently cannot have expired (see retryHeaders).
const JUST_EXCHANGED_MS = 30_000;

const sc = StringCodec();

export interface UnifiedResponse<T = unknown> {
  status: string; // "success" | "failure"
  msg: string;
  data: T | null;
  error: string | null;
}

/** Fetch NATS creds + a valid token, then open the WebSocket — mirrors
 * NatsContext.connectToNats: wss://<host>/ws-nats/ with creds + user/pass. */
export function defaultWsUrl(): string {
  if (process.env.NEXT_PUBLIC_NATS_WS_URL) return process.env.NEXT_PUBLIC_NATS_WS_URL;
  if (typeof window !== "undefined") {
    const { protocol, host } = window.location;
    // Hand-run dev (`npm run dev`, http://localhost:3001): connect to the local
    // dev server's SAME-ORIGIN plaintext ws proxy (server.mjs), which terminates
    // TLS to NATS on the server side. This sidesteps the browser silently
    // refusing a wss handshake to the platform's untrusted self-signed cert —
    // the reason a hand-run app used to show "❌ undefined" until you'd opened
    // (and cert-accepted) the platform UI. `host` keeps the dev port.
    if (protocol === "http:") return `ws://${host}/ws-nats/`;
    // Platform-managed modes: served over https same-origin behind nginx, where
    // /ws-nats/ shares the page's already-trusted cert.
    // `host`, PORT INCLUDED: on a port-only apps host (:8443) `hostname`
    // reached the console's nginx on 443.
    return `wss://${host}/ws-nats/`;
  }
  return "ws://localhost:3001/ws-nats/";
}

export async function connectNats(
  appXUID: string,
  wsUrlArg?: string,
  onLog: (m: string) => void = () => {},
): Promise<NatsConnection> {
  // The app session (lib/session.ts, exchanged from the console sign-in) is
  // both the bearer for the app-scoped cred-file AND the NATS connection
  // password. The auth callout parses it and returns an allow-list templated to
  // this app only.
  onLog("getting the app session…");
  let { token, res } = await fetchCreds(appXUID);
  if (res.status === 401 || res.status === 403) {
    // Refused. A token this tab did not just exchange may only have gone stale
    // (a membership changed, a key rotated): exchange once more and ask again.
    // A just-exchanged token refused is the answer.
    if (!exchangedWithin(appXUID, JUST_EXCHANGED_MS)) {
      dropAppSession(appXUID);
      ({ token, res } = await fetchCreds(appXUID));
    }
    // 403: not given this app (any more). 401 with a token core just issued is
    // not the console session ending — say so and let the person try again,
    // rather than sending them round the sign-in page in a loop.
    if (res.status === 403) throw new SessionError("no-access", "You don't have access to this app");
    if (res.status === 401) throw new SessionError("retry", "The platform did not accept the app session");
  }
  if (res.status !== 200) throw new SessionError("retry", `cred-file answered ${res.status}`);
  const creds: string | undefined = res.data?.creds;
  if (!creds) throw new Error("cred-file returned no creds");
  // This member's own reply inbox (REQ-005 D67): the platform lets the session
  // subscribe to no other, so request() must build its inboxes under it.
  const inboxPrefix: string | undefined =
    typeof res.data?.inbox_prefix === "string" ? res.data.inbox_prefix : undefined;
  onLog(`creds ok (${creds.length} bytes)`);
  // Everything the app sends is its app user's org's (REQ-005 D52); a token
  // that names none is refused before any connection opens (D272).
  const org = orgFromToken(token);
  if (!org) throw new SessionError("retry", NO_ORG_IN_SESSION);

  // Default mirrors the platform (nginx-proxied WSS). Caller can override to
  // hit the NATS WebSocket port directly (e.g. wss://<host>:8999) if nginx/443
  // isn't up.
  const wsUrl = wsUrlArg || defaultWsUrl();
  onLog(`opening WebSocket: ${wsUrl} (page origin: ${typeof window !== "undefined" ? window.location.origin : "?"})`);
  console.log("[devapp] connecting to NATS:", wsUrl, "creds bytes:", creds.length);

  // waitOnFirstConnect:false so an unreachable/refused server REJECTS connect()
  // immediately instead of retrying forever (which looked like "no response").
  // reconnect:false so a close surfaces once rather than silently looping.
  let nc: NatsConnection;
  try {
    nc = await connect({
      servers: wsUrl,
      authenticator: credsAuthenticator(new TextEncoder().encode(creds)),
      timeout: 10000,
      waitOnFirstConnect: false,
      reconnect: false,
      inboxPrefix,
      user: "alice",
      pass: token,
    });
  } catch (e) {
    // A browser WebSocket handshake failure reaches us through nats.ws as a
    // NatsError whose message is empty/"undefined" — the browser's error Event
    // carries no detail (see nats.ws ws_transport onerror). Rewrite that opaque
    // failure into an actionable message so callers don't render "❌ undefined".
    throw describeNatsConnectError(e, wsUrl);
  }
  onLog(`✅ connected to ${nc.getServer()}`);
  console.log("[devapp] NATS connected:", nc.getServer());
  return scopedToOrg(nc, org);
}

// The app session and the NATS credentials it opens. Any HTTP answer is
// returned for the caller to read; only an unreachable platform throws.
async function fetchCreds(appXUID: string) {
  const token = await ensureAppSession(appXUID);
  try {
    const res = await axios.get<{ creds?: string; inbox_prefix?: string }>(getApiUrl(`/api/app/${appXUID}/cred-file`), {
      headers: { Authorization: `Bearer ${token}` },
      validateStatus: () => true,
    });
    return { token, res };
  } catch {
    throw new SessionError("retry", "Could not reach the platform");
  }
}

/**
 * Turn nats.ws's opaque WebSocket-handshake rejection into a message that says
 * what to do. In local dev the usual cause is an UNTRUSTED self-signed TLS cert
 * on the wss:// host: a browser silently refuses a WSS handshake to a
 * certificate it hasn't accepted and — unlike a normal page load — never shows a
 * prompt, so nats.ws only sees a detail-less error Event. This is exactly why
 * the app connects only after you've opened the platform UI (same https://
 * origin) and accepted its certificate in this browser; accepting that cert once
 * is all that's needed — a platform login is not.
 */
function describeNatsConnectError(e: unknown, wsUrl: string): Error {
  const raw = e instanceof Error ? e.message : String(e);
  if (raw && raw !== "undefined") return e instanceof Error ? e : new Error(raw);
  // wss://host[:port]/path → https://host[:port]/ : the origin to trust once.
  let trustOrigin = wsUrl;
  try {
    const u = new URL(wsUrl);
    trustOrigin = `${u.protocol === "ws:" ? "http:" : "https:"}//${u.host}/`;
  } catch {
    /* non-URL override — keep wsUrl in the message as-is */
  }
  return new Error(
    `Could not open the realtime connection to ${wsUrl}. This is usually an ` +
      `untrusted self-signed certificate: open ${trustOrigin} in this browser once, ` +
      `accept the certificate, then reload this page. (A platform login is not required.)`,
  );
}

/** A reply inbox under the connection's own prefix (REQ-005 D67): the session
 * may subscribe only to `<inbox_prefix>.>`, the prefix it connected with. */
export function inboxFor(nc: NatsConnection): string {
  const prefix = (nc as unknown as { options?: { inboxPrefix?: string } }).options?.inboxPrefix;
  return createInbox(prefix || "");
}

/** Inbox request-reply — port of useInboxRequest.request (non-stream path). */
// Largest request we will put on the wire. The broker's max_payload is 1 MB
// (services/broker/init-nats.sh) and a violation is NOT a local error: the
// server answers -ERR and CLOSES the connection. Since this app connects with
// reconnect:false, one oversized publish takes the whole session down — every
// page after it renders empty until a reload, which is exactly what a
// ~1.65 MB batch-plan snapshot did. Refusing here turns that into one page's
// error message instead of an app-wide outage. 900 KB leaves room for headers
// and the envelope.
const MAX_PUBLISH_BYTES = 900 * 1024;

function tooBig(subject: string, body: Uint8Array): Error | null {
  if (body.length <= MAX_PUBLISH_BYTES) return null;
  const mb = (n: number) => (n / 1048576).toFixed(2) + " MB";
  return new Error(
    `payload too large for one message: ${mb(body.length)} (limit ${mb(MAX_PUBLISH_BYTES)}) on ${subject}. ` +
    `Sending it would close the connection and blank the app. Split the write, or store less per record.`,
  );
}

/** Long connection actions forwarded through the app: a REST endpoint's Run answers
 * when it finishes, and the AppNode waits up to 5 minutes for it (REQ-005 D124). */
// custom_action: an imported connector's action answers within 20 s, and the
// app's forward waits 60 s for it (CUSTOM CC-79); 15 s would cut it off.
// custom_test: an imported connector's test ends within its 50 s budget and
// SIGTERM's 5 s, inside the forward's 60 s (CUSTOM CC-87, CC-89).
export const LONG_APP_ACTIONS = new Set(["rest_run_endpoint", "custom_action", "custom_test", "custom_use_version"]);
const LONG_ACTION_TIMEOUT_MS = 5 * 60 * 1000 + 15000;

/** The wait for a request: long for a wrapped endpoint run, else the default. */
export function requestTimeoutFor(msgType: string, data: unknown): number | undefined {
  if (LONG_APP_ACTIONS.has(msgType)) return LONG_ACTION_TIMEOUT_MS;
  if (msgType === "app_read_forward" || msgType === "app_connection_forward") {
    const inner = (data as { request?: { msg_type?: unknown } } | null)?.request?.msg_type;
    if (typeof inner === "string" && LONG_APP_ACTIONS.has(inner)) return LONG_ACTION_TIMEOUT_MS;
  }
  return undefined;
}

/** The default wait: 15 s, or the long-action wait for an endpoint run. */
const DEFAULT_TIMEOUT_MS = 15000;

/** What a request asked (REQ-002 APP-139): a TableSpace, else a tag, else the
 * node a wrapped read goes to, and the action in plain words. Only these
 * identifiers are read; no payload value, header or token. */
function askedOf(subject: string, payload: Record<string, unknown>): { kind: string; xuid: string; action: string } {
  type Req = { msg_type?: unknown; data?: Record<string, unknown> | null };
  let req = payload as Req;
  const str = (r: Req, k: string) => (typeof r.data?.[k] === "string" ? String(r.data[k]) : "");
  const node = str(req, "node_xuid"); // app_read_forward names the node it reads
  const inner = (req.data as { request?: Req } | null | undefined)?.request;
  if (/^app_(read|connection)_forward$/.test(String(req.msg_type)) && inner) req = inner;
  const t = typeof req.msg_type === "string" ? req.msg_type : "";
  const record = /^(tablespace|ts|graph)_/.test(t);
  const ts = str(req, "tablespace_xuid") || str(req, "table") || (record ? node : "") || /\.tablespace\.([^.]+)\./.exec(subject)?.[1] || "";
  const tag = str(req, "tag_xuid");
  const [kind, xuid]: [string, string] = ts ? ["TableSpace", ts] : tag ? ["tag", tag] : node ? ["node", node] : ["", ""];
  const action = /script_logs/.test(t) ? "script log read"
    : /audit/.test(t) ? "audit read"
      : /_count$/.test(t) ? "record count"
        : /_create$/.test(t) ? "new record"
          : /_edit$/.test(t) ? "record edit"
            : /_delete$/.test(t) ? "record delete"
              : /form_(submit|write)$/.test(t) ? "form submit"
                : /record_view$|query|_rows$/.test(t) ? "records query"
                  : t.replace(/_/g, " ") || "request";
  return { kind, xuid, action };
}

// The names the page learnt after sign-in, as the caller (APP-139 (3), (4)):
// memory only, keyed <org>|<app>|<xuid>, emptied when the sign-in changes in
// another tab; a sign-out here leaves the page. Never put into the build.
const names = new Map<string, { name: string; path: string }>();
const lookedUp = new Set<string>();
onSignInChanged(() => { names.clear(); lookedUp.clear(); });

/** A request's key prefix: the org its token names and the app its subject names. */
function scopeOf(subject: string, hdrs: AppTokenHeaders | undefined): string {
  const app = appXUIDFromSubject(subject);
  return app && hdrs ? `${orgFromToken(hdrs.get("X-App-Token"))}|${app}|` : "";
}

/** (a): keep each tag (`xuid`, `name`, a `tag_type` ending `_tag`) of a successful
 * reply, three levels deep and at most 2000 values, so a large reply costs little. */
function learn<T>(scope: string, r: UnifiedResponse<T>): UnifiedResponse<T> {
  let budget = scope && r.status === "success" ? 2000 : 0;
  const walk = (v: unknown, depth: number): void => {
    if (budget-- <= 0 || depth > 3 || !v || typeof v !== "object") return;
    const o = v as Record<string, unknown>;
    if (typeof o.xuid === "string" && typeof o.name === "string" && /_tag$/.test(String(o.tag_type)))
      names.set(scope + o.xuid, { name: o.name, path: typeof o.path === "string" ? o.path : "" });
    for (const k in o) walk(o[k], depth + 1);
  };
  walk(r.data, 0);
  return r;
}

/** The name the line shows: its path in the app when two XUIDs share it. */
function nameOf(scope: string, xuid: string): string {
  const known = scope ? names.get(scope + xuid) : undefined;
  if (!known) return "";
  for (const [k, o] of names)
    if (o.name === known.name && k !== scope + xuid && k.startsWith(scope))
      return known.path.replace(/^\/apps\/[^/]+\//, "") || known.name;
  return known.name;
}

/** (b): ONE lookup of a TableSpace's or tag's name, sent while its request still
 * waits (after 5 s, or a third of a shorter wait), as pages already ask a tag's
 * properties through the app. Each XUID once; a refusal leaves the XUID. */
function lookupWhileWaiting(nc: NatsConnection, subject: string, payload: Record<string, unknown>,
  timeoutMs: number, hdrs: AppTokenHeaders | undefined, scope: string): ReturnType<typeof setTimeout> | undefined {
  const { kind, xuid } = askedOf(subject, payload);
  if (!scope || (kind !== "TableSpace" && kind !== "tag") || timeoutMs < 1500) return undefined;
  const after = Math.min(5000, timeoutMs / 3);
  return setTimeout(() => {
    if (names.has(scope + xuid) || lookedUp.has(scope + xuid)) return;
    lookedUp.add(scope + xuid);
    const ask = { msg_type: "app_read_forward", data: { target: "node", node_xuid: "tagspace",
      request: { msg_type: "tagspace_get_property", data: { xuid } } } };
    const view = subject.split(".").slice(0, 4).join(".") + ".view";
    requestOnce(nc, view, ask, timeoutMs - after, hdrs, false).catch(() => {});
  }, after);
}

/** A request nobody answered, in words a person can pass on (REQ-002 APP-139):
 * the wait rounded up, what it asked by name (by XUID when the page does not
 * know the name) and the action. */
export function timedOut(subject: string, payload: Record<string, unknown>, ms: number, scope = ""): Error {
  const a = askedOf(subject, payload);
  const what = nameOf(scope, a.xuid) || (a.xuid ? `${a.kind} ${a.xuid}` : "the app");
  const s = Math.max(1, Math.ceil(ms / 1000));
  const wait = s < 120 ? `${s} s` : `${Math.ceil(s / 60)} min`;
  return new Error(
    `No answer in ${wait} from ${what} (${a.action}): the request timed out. ` +
      `Try again; if it keeps happening, tell your administrator.`,
  );
}

export async function request<T = unknown>(
  nc: NatsConnection,
  subject: string,
  payload: Record<string, unknown>,
  timeoutMs?: number,
): Promise<UnifiedResponse<T>> {
  // A request that names no wait gets the long-action wait when it is an
  // endpoint run — also when withAppRouting wrapped it in app_read_forward /
  // app_connection_forward, which is how the bundled connection editors send
  // it inside an app (REQ-004 CONN-35): otherwise it times out at 15 s.
  if (timeoutMs === undefined) {
    const mt = typeof payload.msg_type === "string" ? payload.msg_type : "";
    timeoutMs = requestTimeoutFor(mt, payload.data) ?? DEFAULT_TIMEOUT_MS;
  }
  const sent = await appTokenHeaders(subject);
  const first = await requestOnce<T>(nc, subject, payload, timeoutMs, sent);
  const again = await retryHeaders(subject, first, sent);
  return again ? requestOnce<T>(nc, subject, payload, timeoutMs, again) : first;
}

async function requestOnce<T>(
  nc: NatsConnection,
  subject: string,
  payload: Record<string, unknown>,
  timeoutMs: number,
  hdrs: AppTokenHeaders | undefined,
  lookup = true,
): Promise<UnifiedResponse<T>> {
  const scope = scopeOf(subject, hdrs);
  const inbox = inboxFor(nc);
  const sub = nc.subscribe(inbox, { max: 1 });
  // A publish the broker refuses ends the wait at once (REQ-005 D148).
  failOnPublishDenied(sub, wireSubject(nc, subject));
  const body = sc.encode(JSON.stringify(payload));
  const oversized = tooBig(subject, body);
  if (oversized) throw oversized;                     // refuse BEFORE the broker closes us
  nc.publish(subject, body, { reply: inbox, headers: hdrs });
  const look = lookup ? lookupWhileWaiting(nc, subject, payload, timeoutMs, hdrs, scope) : undefined;

  const timer = new Promise<never>((_, reject) =>
    setTimeout(() => reject(timedOut(subject, payload, timeoutMs, scope)), timeoutMs),
  );

  const reader = (async (): Promise<UnifiedResponse<T>> => {
    for await (const m of sub) {
      return learn(scope, parseUnified<T>(sc.decode(m.data)));
    }
    return { status: "failure", msg: "no response", data: null, error: "no response" };
  })();

  try {
    return await Promise.race([reader, timer]);
  } catch (err) {
    throw asRefusal(err); // "Not permitted for your role", not the raw violation
  } finally {
    clearTimeout(look);
    sub.unsubscribe();
  }
}

/** Chunk-aware inbox request. Reassembles a fragmented reply produced by the
 * AppNode when a result is too large for one NATS message (broker max_payload =
 * 1 MB) — e.g. a scheduling prediction for a many-batch order. The reply inbox
 * delivers either a single ReplyMsg JSON (small result, same as request()) or a
 * header {"_chunked":true,"chunks":N} followed by N raw byte fragments that
 * concatenate back to the ReplyMsg JSON. onProgress reports fragments received.
 * The timeout is per-message (reset on each fragment) so a legitimately large
 * multi-fragment reply isn't cut off mid-stream. */
export async function requestChunked<T = unknown>(
  nc: NatsConnection,
  subject: string,
  payload: Record<string, unknown>,
  opts: { timeoutMs?: number; onProgress?: (received: number, total: number) => void } = {},
): Promise<UnifiedResponse<T>> {
  const sent = await appTokenHeaders(subject);
  const first = await requestChunkedOnce<T>(nc, subject, payload, opts, sent);
  const again = await retryHeaders(subject, first, sent);
  return again ? requestChunkedOnce<T>(nc, subject, payload, opts, again) : first;
}

async function requestChunkedOnce<T>(
  nc: NatsConnection,
  subject: string,
  payload: Record<string, unknown>,
  opts: { timeoutMs?: number; onProgress?: (received: number, total: number) => void },
  hdrs: AppTokenHeaders | undefined,
): Promise<UnifiedResponse<T>> {
  const timeoutMs = opts.timeoutMs ?? 20000;
  const scope = scopeOf(subject, hdrs);
  const inbox = inboxFor(nc);
  const sub = nc.subscribe(inbox); // no max:1 — a chunked reply is header + N fragments
  failOnPublishDenied(sub, wireSubject(nc, subject)); // REQ-005 D148
  const body = sc.encode(JSON.stringify(payload));
  const oversized = tooBig(subject, body);
  if (oversized) throw oversized;                     // refuse BEFORE the broker closes us
  nc.publish(subject, body, { reply: inbox, headers: hdrs });
  const look = lookupWhileWaiting(nc, subject, payload, timeoutMs, hdrs, scope);

  let lastMsgAt = Date.now();
  let timerId: ReturnType<typeof setInterval> | undefined;
  const timer = new Promise<never>((_, reject) => {
    timerId = setInterval(() => {
      if (Date.now() - lastMsgAt > timeoutMs) reject(timedOut(subject, payload, timeoutMs, scope));
    }, 500);
  });

  const reader = (async (): Promise<UnifiedResponse<T>> => {
    let expect = 0;
    const frags: Uint8Array[] = [];
    for await (const m of sub) {
      lastMsgAt = Date.now();
      clearTimeout(look); // an answer is coming: no lookup
      if (expect === 0) {
        // First message: a chunk header, or a complete single reply.
        const text = sc.decode(m.data).trim();
        let head: { _chunked?: boolean; chunks?: number } | null = null;
        try {
          head = JSON.parse(text);
        } catch {
          /* not JSON — treat as a raw single reply */
        }
        if (head && head._chunked === true && typeof head.chunks === "number" && head.chunks > 0) {
          expect = head.chunks;
          opts.onProgress?.(0, expect);
          continue; // fragments follow
        }
        return learn(scope, parseUnified<T>(text)); // normal single reply
      }
      // Reassembly: collect raw fragment bytes; decode ONCE after concatenation
      // so a multi-byte UTF-8 char split across a fragment boundary is preserved.
      frags.push(m.data);
      opts.onProgress?.(frags.length, expect);
      if (frags.length >= expect) {
        const total = frags.reduce((a, f) => a + f.length, 0);
        const buf = new Uint8Array(total);
        let off = 0;
        for (const f of frags) {
          buf.set(f, off);
          off += f.length;
        }
        return learn(scope, parseUnified<T>(sc.decode(buf)));
      }
    }
    return { status: "failure", msg: "no response", data: null, error: "no response" };
  })();

  try {
    return await Promise.race([reader, timer]);
  } catch (err) {
    throw asRefusal(err);
  } finally {
    clearTimeout(look);
    if (timerId !== undefined) clearInterval(timerId);
    sub.unsubscribe();
  }
}

/** How a streamed request ended (requestStream). */
export interface StreamEnd {
  /** end: the empty end marker; failure: a one-message failure reply (its
   * words in `failure`); timeout: totalMs passed without the end; aborted: the
   * signal fired. */
  done: "end" | "failure" | "timeout" | "aborted";
  failure?: UnifiedResponse<unknown>;
}

const NOT_SENT = Symbol.for("otdots.notSent");

/** Mark err as one requestStream raised before the edge could have the
 * request: the session not verified, the request too big, the broker refusing
 * the publish (platform ai-assistant.md "Step 4.6 as built" 5, T051). */
function notSent(err: unknown): unknown {
  if (err && typeof err === "object") (err as Record<symbol, unknown>)[NOT_SENT] = true;
  return err;
}

/** Whether requestStream threw err before the edge could have the request.
 * Any other error came after the publish: the edge may be acting on it. */
export function wasNotSent(err: unknown): boolean {
  return !!err && typeof err === "object" && (err as Record<symbol, unknown>)[NOT_SENT] === true;
}

/** A streamed request, as the AppNode answers page_ask (platform REQ-007
 * AI-14): each message is one JSON event with a `type`, an empty message ends
 * the stream, and a refusal before the stream is one ordinary failure reply.
 * The app token is sent as request() sends it, with one new token and one
 * resend when the first answer refuses the token. totalMs bounds the whole
 * stream, both sends included. */
export async function requestStream(
  nc: NatsConnection,
  subject: string,
  payload: Record<string, unknown>,
  opts: { onEvent: (e: Record<string, unknown>) => void; totalMs: number; signal?: AbortSignal },
): Promise<StreamEnd> {
  const started = Date.now();
  let sent: AppTokenHeaders | undefined;
  try {
    sent = await appTokenHeaders(subject);
  } catch (err) {
    throw notSent(err);
  }
  const first = await requestStreamOnce(nc, subject, payload, opts, sent, started);
  if (first.done !== "failure" || !first.failure) return first;
  const again = await retryHeaders(subject, first.failure, sent);
  return again ? requestStreamOnce(nc, subject, payload, opts, again, started) : first;
}

async function requestStreamOnce(
  nc: NatsConnection,
  subject: string,
  payload: Record<string, unknown>,
  opts: { onEvent: (e: Record<string, unknown>) => void; totalMs: number; signal?: AbortSignal },
  hdrs: AppTokenHeaders | undefined,
  started: number,
): Promise<StreamEnd> {
  if (opts.signal?.aborted) return { done: "aborted" };
  const body = sc.encode(JSON.stringify(payload));
  const oversized = tooBig(subject, body);
  if (oversized) throw notSent(oversized);            // refuse BEFORE the broker closes us
  const inbox = inboxFor(nc);
  const sub = nc.subscribe(inbox); // no max: the answer is many messages
  failOnPublishDenied(sub, wireSubject(nc, subject)); // REQ-005 D148
  nc.publish(subject, body, { reply: inbox, headers: hdrs });

  let timerId: ReturnType<typeof setTimeout> | undefined;
  let onAbort: (() => void) | undefined;
  const stop = new Promise<StreamEnd>((resolve) => {
    timerId = setTimeout(() => resolve({ done: "timeout" }), Math.max(0, opts.totalMs - (Date.now() - started)));
    onAbort = () => resolve({ done: "aborted" });
    opts.signal?.addEventListener("abort", onAbort, { once: true });
  });

  const reader = (async (): Promise<StreamEnd> => {
    for await (const m of sub) {
      if (m.data.length === 0) return { done: "end" };
      const text = sc.decode(m.data);
      let e: unknown;
      try {
        e = JSON.parse(text);
      } catch {
        continue; // not an event: skipped, the stream goes on
      }
      if (e && typeof e === "object" && typeof (e as { type?: unknown }).type === "string") {
        opts.onEvent(e as Record<string, unknown>);
        continue;
      }
      return { done: "failure", failure: parseUnified<unknown>(text) };
    }
    return { done: "aborted" };
  })();

  try {
    return await Promise.race([reader, stop]);
  } catch (err) {
    // The broker refused the publish: the edge never saw it. Anything else
    // broke the stream after the request went out.
    throw isPermissionViolation(err) ? notSent(asRefusal(err)) : err;
  } finally {
    clearTimeout(timerId);
    if (onAbort) opts.signal?.removeEventListener("abort", onAbort);
    sub.unsubscribe();
  }
}

// appXUIDFromSubject extracts {app} from edge.{edge}.node.{app}.… Every request
// this dev app makes is app-scoped, so this lets request() attach the caller's
// verified app-user token (X-App-Token) — the non-spoofable identity the edge's
// per-app RBAC gate resolves grants from.
function appXUIDFromSubject(subject: string): string {
  const parts = subject.split(".");
  return parts[0] === "edge" && parts[2] === "node" ? parts[3] ?? "" : "";
}

/** What a person is told when their app session's token cannot be had. */
export const SESSION_UNVERIFIED = "Could not verify your session — sign in again";

type AppTokenHeaders = ReturnType<typeof natsHeaders>;

// appTokenHeaders builds message headers carrying the app-user access token for
// the edge RBAC gate — awaited before anything is subscribed or sent. An
// app-route request NEVER goes without it (platform REQ-005 D182): the edge
// refuses an unverified sender on an app's data routes, so a request sent bare
// came back as an empty list. With no usable app session it throws
// SESSION_UNVERIFIED instead — shown, not sent.
async function appTokenHeaders(subject: string): Promise<AppTokenHeaders | undefined> {
  const app = appXUIDFromSubject(subject);
  if (!app) return undefined;
  let token: string;
  try {
    token = await ensureAppSession(app);
  } catch {
    throw new Error(SESSION_UNVERIFIED);
  }
  if (!token) throw new Error(SESSION_UNVERIFIED);
  return tokenHeaders(token);
}

function tokenHeaders(token: string): AppTokenHeaders {
  const h = natsHeaders();
  h.set("X-App-Token", token);
  return h;
}

// The headers to send a request again with, or null. Only when the reply
// refused the token itself — the AppNode's "not authorized for this app…" for a
// sender it could not verify, or the org check's "not available" for a token
// that no longer verifies — on an app route, and only with ANOTHER token: the
// one a concurrent retry already stored, else a newly exchanged one. An
// exchange that fails leaves the edge's own answer standing (never "sign in
// again" for what was a real refusal).
async function retryHeaders(
  subject: string,
  r: UnifiedResponse<unknown>,
  sent: AppTokenHeaders | undefined,
): Promise<AppTokenHeaders | null> {
  const app = appXUIDFromSubject(subject);
  if (!app || !sent || r.status === "success") return null;
  const m = (r.msg ?? "").trim().toLowerCase();
  if (!m.startsWith("not authorized for this app") && m !== "not available") return null;
  const refused = sent.get("X-App-Token");
  const stored = storedAppToken(app);
  // Just exchanged and still the one stored: it did not expire — a real refusal.
  if (stored === refused && exchangedWithin(app, JUST_EXCHANGED_MS)) return null;
  let token: string;
  try {
    token = stored && stored !== refused ? await ensureAppSession(app) : await renewAppSession(app);
  } catch {
    return null;
  }
  return token && token !== refused ? tokenHeaders(token) : null;
}

function parseUnified<T>(raw: string): UnifiedResponse<T> {
  const trimmed = raw.trim();
  if (!trimmed) return { status: "failure", msg: "empty response", data: null, error: "empty response" };
  try {
    const p = JSON.parse(trimmed) as { status?: string; msg?: string; data?: T | null };
    const status = p.status || "failure";
    const msg = p.msg || (status === "success" ? "" : "Unknown error");
    return { status, msg, data: p.data ?? null, error: status === "success" ? null : msg };
  } catch {
    return { status: "failure", msg: "malformed JSON", data: null, error: "malformed JSON" };
  }
}

// ---- convenience subject builders + calls (match the platform) ----

export const viewSubject = (edgeXUID: string, appXUID: string) =>
  `edge.${edgeXUID}.node.${appXUID}.view`;

/**
 * The EDGE-level view subject — three tokens, not five.
 *
 * A handful of things an app legitimately needs to show are owned by the edge
 * rather than by the app's own node: the connections feeding it, chiefly.
 * Those answer on `edge.{edge}.view`, which no node subject matches.
 *
 * ⚠ AUTHORISATION IS DIFFERENT HERE, and the difference is invisible at the
 * call site, so it is written down instead. appXUIDFromSubject only finds an
 * app in a 5-token node subject, so a request on this subject carries NO
 * X-App-Token — the edge sees an ungated platform caller. What gates it is the
 * caller's NATS allow-list (REQ-005 D284): only the platform permission Manage
 * edges resolves to `edge.*.view` (usermgr/types.PermissionToNats), or a
 * person's own edge scope naming this edge, and both count only in the first
 * organisation. So an app user without either — every person of another
 * organisation among them — gets a NATS permissions violation, NOT an empty
 * list: request() ends on it with "Not permitted for your role", and a caller
 * must present that as "you are not permitted", never as "there are none".
 */
export const edgeViewSubject = (edgeXUID: string) => `edge.${edgeXUID}.view`;

/** List an app's pages — proves a live, authed request-reply to the AppNode
 * with real data, needing only edge + app XUIDs (no tablespace/AST). */
export function listPages(nc: NatsConnection, edgeXUID: string, appXUID: string) {
  return request(nc, viewSubject(edgeXUID, appXUID), {
    msg_type: "page_list",
    data: { app_xuid: appXUID },
  });
}

/** queryData — port of useSourcePageNatsClient.queryData. */
export function queryData(
  nc: NatsConnection,
  args: {
    edgeXUID: string;
    appXUID: string;
    pageXUID: string;
    tablespaceXUID: string;
    queryType: string; // "ast_rows" | "ast_count" | "sql_rows" | "sql_count"
    query: unknown;
  },
) {
  return request(nc, viewSubject(args.edgeXUID, args.appXUID), {
    msg_type: "page_query_data",
    data: {
      page_xuid: args.pageXUID,
      tablespace_xuid: args.tablespaceXUID,
      query_type: args.queryType,
      query: args.query,
    },
  });
}
