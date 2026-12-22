// The app's session, made from the person's console sign-in (platform REQ-005
// D201, MULTI_TENANCY "One login"). An app has no sign-in of its own: it is
// served on the console's origin, reads the console's tokens, and exchanges the
// console access token at core for a short-lived app token —
//
//   POST /api/app/:app/auth/session   Authorization: Bearer <console access token>
//     200 { access_token, expires_at, user:{username,name,org,is_admin}, org_read_only? }
//     401 the console session is not valid → sign in to the console again
//     403 { reason:"no_access", org_name } → this person has not been given the app
//     503 the platform could not check right now → try again
//
// The app token is what the app presents everywhere (cred-file, REST Bearer,
// the X-App-Token NATS header). It has no refresh token: when it is about to
// end, the console token is exchanged again.
//
// The console rotates its refresh token on every use, so a refresh made here
// and one made by a console tab at the same moment would sign the person out.
// Both take the Web Lock CONSOLE_REFRESH_LOCK and re-read the stored tokens
// once they hold it; a browser without Web Locks still makes one refresh per tab
// at a time (REQ-005 D209 accepts the rest).

import { getApiUrl } from "./config";

/** Who the app session belongs to, as core said at the exchange. */
export interface SessionUser {
  username: string;
  name: string;
  org: string;
  is_admin: boolean;
}

interface StoredSession {
  access_token: string;
  /** Absolute expiry in ms. */
  expires_at: number;
  /** When this tab's exchange stored it, ms. */
  exchanged_at: number;
  user: SessionUser;
}

/**
 * Why a session could not be had:
 *  - "signed-out": the console session is not valid — sign in to the console;
 *  - "no-access":  the person is signed in but was not given this app, or
 *                  their organisation reaches no installation of it (404 app_gone);
 *  - "retry":      the platform could not be asked (a 5xx, the network) —
 *                  never a reason to sign anyone out (REQ-005 D173).
 */
export type SessionFailure = "signed-out" | "no-access" | "retry";

export class SessionError extends Error {
  readonly kind: SessionFailure;
  /** The organisation that holds the app, on "no-access". */
  readonly orgName: string;
  constructor(kind: SessionFailure, message: string, orgName = "") {
    super(message);
    this.name = "SessionError";
    this.kind = kind;
    this.orgName = orgName;
  }
}

/** One rule for what a failure means: a SessionError says; a 401 from the
 * platform is a session it refused, a 403 an app not given; anything else
 * (a 5xx, the network, a refused NATS connect) is worth trying again. */
export function classifySessionError(e: unknown): SessionFailure {
  if (e instanceof SessionError) return e.kind;
  const status = (e as { response?: { status?: number } } | null)?.response?.status;
  if (status === 401) return "signed-out";
  if (status === 403) return "no-access";
  return "retry";
}

// The console's own keys (frontend/app/(auth)/getValidAccessToken.ts).
const CONSOLE_ACCESS = "access_token";
const CONSOLE_REFRESH = "refresh_token";
const CONSOLE_EXPIRES = "access_expires_at";
/** The Web Lock every console tab and every app takes to refresh. */
export const CONSOLE_REFRESH_LOCK = "otdots-console-refresh";
/** Written (the time) when the person signs out or in — the console's Logout,
 * any console sign-in, this frame's Sign out; every open app tab reloads on it,
 * so it never goes on as the person before (REQ-005 D271). */
export const SIGN_IN_CHANGED = "otdots_sign_in_changed";

const SESSION_PREFIX = "app_session:";
const sessionKey = (app: string) => SESSION_PREFIX + app;
/** Why this app's organisation is read-only, when it is (REQ-005 D164). */
export const readOnlyKey = (app: string) => `app_org_read_only:${app}`;
// Keys the app's own sign-in used to keep; Sign out removes them.
const LEGACY_PREFIXES = ["app_access_token:", "app_refresh_token:", "app_access_expires_at:"];

/** An app token ending within this is exchanged again before use. */
const RENEW_WITHIN_MS = 60_000;
/** A console token ending within this is refreshed before an exchange. */
const CONSOLE_MARGIN_MS = 30_000;

function storage(): Storage | null {
  try {
    return typeof window === "undefined" ? null : window.localStorage;
  } catch {
    return null;
  }
}

// Backends send Unix seconds or ms; normalise to ms. Anything below ~1e12 is s.
function toMillis(at: unknown): number {
  const n = Number(at);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return n < 1e12 ? n * 1000 : n;
}

function readSession(app: string): StoredSession | null {
  const raw = storage()?.getItem(sessionKey(app));
  if (!raw) return null;
  try {
    const s = JSON.parse(raw) as StoredSession;
    return s && typeof s.access_token === "string" && s.access_token ? s : null;
  } catch {
    return null;
  }
}

/** The app token stored for app, without checking its expiry, or null. */
export function storedAppToken(app: string): string | null {
  return readSession(app)?.access_token ?? null;
}

/** The person the stored session names, or null. */
export function sessionUser(app: string): SessionUser | null {
  return readSession(app)?.user ?? null;
}

/**
 * Whether app's stored token was exchanged within the last ms — by any tab of
 * this browser: the session is in localStorage, shared by all of them.
 */
export function exchangedWithin(app: string, ms: number): boolean {
  const s = readSession(app);
  return !!s && Date.now() - s.exchanged_at < ms;
}

/** Forget app's session (the console sign-in stays). */
export function dropAppSession(app: string): void {
  storage()?.removeItem(sessionKey(app));
}

/** Keep the reply of an exchange. Exported for tests. */
export function storeAppSession(
  app: string,
  reply: { access_token: string; expires_at: number; user?: Partial<SessionUser>; org_read_only?: string },
): void {
  const st = storage();
  if (!st) return;
  const u = reply.user ?? {};
  const s: StoredSession = {
    access_token: reply.access_token,
    expires_at: toMillis(reply.expires_at),
    exchanged_at: Date.now(),
    user: {
      username: String(u.username ?? ""),
      name: String(u.name ?? ""),
      org: String(u.org ?? ""),
      is_admin: !!u.is_admin,
    },
  };
  st.setItem(sessionKey(app), JSON.stringify(s));
  if (reply.org_read_only) st.setItem(readOnlyKey(app), reply.org_read_only);
  else st.removeItem(readOnlyKey(app));
}

const exchanges = new Map<string, Promise<string>>();

/**
 * A usable app token for app: the stored one, or — when there is none or it
 * ends within a minute — a new one from the console sign-in. Throws a
 * SessionError saying why there is none.
 */
export async function ensureAppSession(app: string): Promise<string> {
  // A stored app session outlives nothing: with no console sign-in in this
  // browser it belongs to someone who signed out (REQ-005 D271).
  const c = readConsole();
  if (!c.access && !c.refresh) {
    dropAppSession(app);
    throw new SessionError("signed-out", "You are not signed in");
  }
  const s = readSession(app);
  if (s && s.expires_at - Date.now() > RENEW_WITHIN_MS) return s.access_token;
  return renewAppSession(app);
}

/** Exchange the console token for a new app token now — one exchange per app
 * at a time, however many callers ask. */
export function renewAppSession(app: string): Promise<string> {
  let p = exchanges.get(app);
  if (!p) {
    p = exchange(app).finally(() => exchanges.delete(app));
    exchanges.set(app, p);
  }
  return p;
}

interface ExchangeReply {
  access_token?: string;
  expires_at?: number;
  user?: Partial<SessionUser>;
  org_read_only?: string;
  reason?: string;
  org_name?: string;
}

/** POST body as JSON; any status is a reply, only an unreachable platform throws. */
async function postJSON<T>(path: string, body: unknown, headers: Record<string, string> = {}): Promise<{ status: number; data: T | null }> {
  let res: Response;
  try {
    res = await fetch(getApiUrl(path), {
      method: "POST",
      headers: { "Content-Type": "application/json", ...headers },
      body: JSON.stringify(body),
    });
  } catch {
    throw new SessionError("retry", "Could not reach the platform");
  }
  let data: T | null = null;
  try {
    data = (await res.json()) as T;
  } catch {
    data = null;
  }
  return { status: res.status, data };
}

function postSession(app: string, consoleToken: string) {
  return postJSON<ExchangeReply>(`/api/app/${app}/auth/session`, {}, { Authorization: `Bearer ${consoleToken}` });
}

async function exchange(app: string): Promise<string> {
  let consoleToken = await validConsoleToken();
  let res = await postSession(app, consoleToken);
  if (res.status === 401) {
    // The console token may have ended between the check and the exchange.
    consoleToken = await refreshConsoleToken(consoleToken);
    res = await postSession(app, consoleToken);
    if (res.status === 401) {
      dropAppSession(app);
      clearConsoleTokens();
      throw new SessionError("signed-out", "Your sign-in has ended");
    }
  }
  if (res.status === 403) {
    dropAppSession(app);
    throw new SessionError("no-access", "You don't have access to this app", res.data?.org_name ?? "");
  }
  // The person's organisation reaches no installation of the app: another
  // organisation's app, or a deleted one (REQ-005 D232). A refusal like the
  // 403, never a fault to retry, and it names no organisation (D201 as
  // amended 2026-11-16, T485). A 404 without the reason is retried below.
  if (res.status === 404 && res.data?.reason === "app_gone") {
    dropAppSession(app);
    throw new SessionError("no-access", "You don't have access to this app");
  }
  const data = res.data;
  if (res.status !== 200 || !data?.access_token) {
    throw new SessionError("retry", `The platform could not start the app session (${res.status})`);
  }
  storeAppSession(app, {
    access_token: data.access_token,
    expires_at: data.expires_at ?? 0,
    user: data.user,
    org_read_only: data.org_read_only,
  });
  return data.access_token;
}

// ---- the console's tokens ----

function readConsole() {
  const st = storage();
  return {
    access: st?.getItem(CONSOLE_ACCESS) || "",
    refresh: st?.getItem(CONSOLE_REFRESH) || "",
    expiresAt: toMillis(st?.getItem(CONSOLE_EXPIRES)),
  };
}

const consoleUsable = (c: ReturnType<typeof readConsole>) =>
  !!c.access && (!c.expiresAt || c.expiresAt - Date.now() > CONSOLE_MARGIN_MS);

function clearConsoleTokens(): void {
  const st = storage();
  st?.removeItem(CONSOLE_ACCESS);
  st?.removeItem(CONSOLE_REFRESH);
  st?.removeItem(CONSOLE_EXPIRES);
}

/** The console access token, refreshed first when it is about to end. Also
 * what an app file upload presents (appFile.ts): core's upload checks a console
 * sign-in and Developer, which the app token does not carry (REQ-002 APP-152). */
export async function validConsoleToken(): Promise<string> {
  const c = readConsole();
  if (consoleUsable(c)) return c.access;
  return refreshConsoleToken(c.access);
}

let consoleRefresh: Promise<string> | null = null;

/** A console access token other than `refused`: the one another tab stored
 * meanwhile, or a refreshed one. One refresh per tab at a time. Also what an
 * app file upload calls once when core answers 401 (appFile.ts, T1700). */
export function refreshConsoleToken(refused: string): Promise<string> {
  if (!consoleRefresh) {
    consoleRefresh = withConsoleLock(() => refreshUnderLock(refused)).finally(() => {
      consoleRefresh = null;
    });
  }
  return consoleRefresh;
}

type WebLocks = { request(name: string, cb: () => Promise<unknown>): Promise<unknown> };

async function withConsoleLock<T>(fn: () => Promise<T>): Promise<T> {
  const locks = typeof navigator === "undefined" ? undefined : (navigator as unknown as { locks?: WebLocks }).locks;
  if (locks && typeof locks.request === "function") return (await locks.request(CONSOLE_REFRESH_LOCK, fn)) as T;
  return fn();
}

/** Whether the refresh's answer says the sign-in itself ended (D293). */
export function refreshEnded(status: number, data: unknown): boolean {
  if (status === 401) return true;
  const said = JSON.stringify(data ?? "");
  return status === 500 && (said.includes("invalid_grant") || said.includes("token_inactive"));
}

async function refreshUnderLock(refused: string): Promise<string> {
  // Read again now the lock is held: another tab may have refreshed already,
  // and its refresh token is the only one that still works.
  const c = readConsole();
  if (c.access && c.access !== refused && consoleUsable(c)) return c.access;
  if (!c.refresh) throw new SessionError("signed-out", "You are not signed in");
  const res = await postJSON<{ access_token?: string; refresh_token?: string; expires_in?: number }>(
    "/api/oauth2/refresh",
    { refresh_token: c.refresh },
  );
  const data = res.data;
  if (res.status !== 200 || !data?.access_token) {
    // Only a refused refresh ends the sign-in (REQ-005 D293): a 401 (ended or
    // disabled), or an older core's 500 naming Hydra's refusal. Anything else
    // (core or Hydra not answering) keeps the tokens and is retried.
    if (!refreshEnded(res.status, res.data)) {
      throw new SessionError("retry", `The platform could not renew the sign-in (${res.status})`);
    }
    clearConsoleTokens();
    throw new SessionError("signed-out", "Your sign-in has ended");
  }
  const st = storage();
  st?.setItem(CONSOLE_ACCESS, data.access_token);
  if (data.refresh_token) st?.setItem(CONSOLE_REFRESH, data.refresh_token);
  if (data.expires_in) st?.setItem(CONSOLE_EXPIRES, String(Date.now() + data.expires_in * 1000));
  return data.access_token;
}

// ---- leaving ----

/** Call cb when the person signs out or in from another tab of this browser
 * (REQ-005 D271): a `storage` event on SIGN_IN_CHANGED, or storage cleared.
 * Returns the unsubscribe. A tab never hears its own writes. */
export function onSignInChanged(cb: () => void): () => void {
  if (typeof window === "undefined") return () => {};
  const h = (e: StorageEvent) => {
    if (e.key === SIGN_IN_CHANGED || e.key === null) cb();
  };
  window.addEventListener("storage", h);
  return () => window.removeEventListener("storage", h);
}

/** The console sign-in, coming back to returnTo — by default where the person
 * is now. The console honours only a same-origin `/apps/`, `/dev/` (the
 * development preview, D213) or `/view/` path. */
export function signInUrl(returnTo?: string): string {
  if (returnTo === undefined) {
    if (typeof window === "undefined") return "/";
    returnTo = window.location.pathname + window.location.search;
  }
  return "/?return_to=" + encodeURIComponent(returnTo);
}

/** Where the console sign-in's "Create account" leads for this app, or null:
 * `/apps/<slug>/signup` on the published app (REQ-005 D206). A dev server
 * (`/dev/<key>/`) has none: its sign-up page is the published app's, though
 * the console's sign-in does bring a person back to it (D213). */
export function signupOfferPath(pathname: string): string | null {
  const m = /^\/apps\/([a-z0-9-]+)\//.exec(pathname);
  return m ? `/apps/${m[1]}/signup` : null;
}

/** Leave for the console sign-in, coming back here. When this app is open for
 * new accounts (the public sign-up info says so within `waitMs`), the sign-in
 * also offers "Create account", leading to this app's sign-up page. A failure
 * or no answer offers nothing; the sign-up page and core check again. */
export async function goToSignIn(
  app: string,
  isOpen: (app: string, waitMs: number) => Promise<boolean>,
  waitMs = 3000,
): Promise<void> {
  if (typeof window === "undefined") return;
  let url = signInUrl();
  const offer = signupOfferPath(window.location.pathname);
  if (offer && (await isOpen(app, waitMs).catch(() => false))) {
    url += "&signup=" + encodeURIComponent(offer);
  }
  window.location.replace(url);
}

// The IDE and development preview sessions the console's Open minted in this
// browser (REQ-005 D214): kept by the console under this key, ended by core.
const SURFACE_SESSIONS = "otdots_surface_sessions";
const SURFACE_KEY = /^[A-Za-z0-9_-]{1,128}$/;

/** End the IDE and preview sessions the console remembers here (D214). */
function endSurfaceSessions(st: Storage): void {
  let list: unknown = [];
  try {
    list = JSON.parse(st.getItem(SURFACE_SESSIONS) || "[]");
  } catch {
    list = [];
  }
  st.removeItem(SURFACE_SESSIONS);
  if (!Array.isArray(list)) return;
  for (const surface of ["ide", "dev"]) {
    const keys = list
      .filter((e) => e && e.surface === surface && typeof e.key === "string" && SURFACE_KEY.test(e.key))
      .map((e) => e.key as string)
      .slice(-32);
    if (keys.length === 0) continue;
    // keepalive: the page leaves for the sign-in at once; this still completes.
    fetch(getApiUrl(`/api/${surface}/session/end`), {
      method: "POST",
      keepalive: true,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ keys }),
    }).catch(() => {});
  }
}

/** Sign out as the console does — its tokens, every app's session and the
 * IDE and preview sessions go — and land on the console sign-in. */
export function signOut(): void {
  const st = storage();
  if (st) {
    clearConsoleTokens();
    endSurfaceSessions(st);
    const gone: string[] = [];
    for (let i = 0; i < st.length; i++) {
      const k = st.key(i) ?? "";
      if (k.startsWith(SESSION_PREFIX) || k.startsWith("app_org_read_only:") || LEGACY_PREFIXES.some((p) => k.startsWith(p))) {
        gone.push(k);
      }
    }
    gone.forEach((k) => st.removeItem(k));
    // The app tabs open in this browser follow (D271).
    try {
      st.setItem(SIGN_IN_CHANGED, String(Date.now()));
    } catch {
      // Storage full: they find no console sign-in at their next request.
    }
  }
  exchanges.clear();
  if (typeof window !== "undefined") window.location.assign("/");
}
