"use client";

// What the signed-in person holds in this app, and what the shell does with it
// (platform REQ-005 D202–D204, MULTI_TENANCY "Inside the app").
//
// The person is the app's Admin — everything in it — or a User, holding the app
// roles the app's Admins made plus any exceptions. Core resolves that union;
// GET /api/app/:app/auth/me returns it with the app token:
//
//   200 { username, name, org, is_admin, role_names, grants, admins }
//   403 the person is not given the app (any more)
//   503 the platform could not check — asked again, never a sign-out (D173)
//
// The shell asks once when the app opens, then shows only the pages the grants
// let the person view, lands on the first of them, and answers a link to any
// other page with "Not available for your role" — never a silent redirect.

import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { getApiUrl } from "./config";
import {
  SessionError,
  classifySessionError,
  dropAppSession,
  ensureAppSession,
  exchangedWithin,
  renewAppSession,
  goToSignIn,
  onSignInChanged,
  sessionUser,
} from "./session";
import { signupAvailable } from "./signup";
import { APP_CONFIG } from "../../app.config";
import { contentPages, landingPage, navRegistryPages, type RegistryPage } from "./navPages";

/** A person's grants in this app, as core resolved them (datumcommon/appaccess
 * ResolvedGrants). Pages: "v" view, "ve" view and edit, "-" not given; an entry
 * wins over all_pages. Entities: a subset of "CRED", "-" not given. */
export interface AppGrants {
  is_admin: boolean;
  all_pages: boolean;
  all_pages_mode: string;
  pages: Record<string, string>;
  all_entities: string;
  entities: Record<string, string>;
  development: string;
  production: string;
  /** Connections and values: "" | "view" | "change" (platform REQ-005 D275). */
  connections: string;
  /** The app's own Connections page, by what it is (the Reference data
   * maintainer, platform REQ-005 D318 (4)): toInfo turns it into view of the
   * registry's page of slug "connections". */
  connections_page?: boolean;
}

export interface AppAccessInfo {
  username: string;
  name: string;
  org: string;
  isAdmin: boolean;
  roleNames: string[];
  grants: AppGrants;
  /**
   * Every permission the person holds here: the platform's and this app's own
   * from datum/permissions.json (REQ-002 APP-148), as their roles give them
   * (an Admin: every declared one not role_only). Test a permission by name —
   * `holds(access, "x.approve")` — never a role's name.
   */
  permissions: string[];
  /** The display names of the app's Admins — who to ask. */
  admins: string[];
}

export type AppAccessState =
  | { kind: "checking" }
  | { kind: "retry"; message: string }
  | { kind: "no-access"; orgName: string }
  | { kind: "ready"; access: AppAccessInfo };

/** The path of the app's own Admin pages (Users and App roles). Reserved: an
 * authored page cannot take the slug "access". */
export const ACCESS_SLUG = "access";

const NO_GRANTS: AppGrants = {
  is_admin: false,
  all_pages: false,
  all_pages_mode: "",
  pages: {},
  all_entities: "",
  entities: {},
  development: "",
  production: "",
  connections: "",
};

/** pages with view of the app's Connections page when the grants name that
 * page by what it is (connections_page) and not already by its XUID; the
 * platform's edge decides the same and is the rule. */
function withConnectionsPage(g: Partial<AppGrants>, pages: Record<string, string>): Record<string, string> {
  if (!g.connections_page) return pages;
  const page = contentPages().find((p) => p.slug === "connections");
  if (!page || page.pageXUID in pages) return pages;
  return { ...pages, [page.pageXUID]: "v" };
}

function toInfo(data: Record<string, unknown>): AppAccessInfo {
  const g = (data.grants ?? {}) as Partial<AppGrants>;
  const isAdmin = !!data.is_admin || !!g.is_admin;
  return {
    username: String(data.username ?? ""),
    name: String(data.name ?? ""),
    org: String(data.org ?? ""),
    isAdmin,
    roleNames: Array.isArray(data.role_names) ? data.role_names.map(String) : [],
    grants: { ...NO_GRANTS, ...g, pages: withConnectionsPage(g, g.pages ?? {}), entities: g.entities ?? {}, is_admin: isAdmin },
    permissions: Array.isArray(data.permissions) ? data.permissions.map(String) : [],
    admins: Array.isArray(data.admins) ? data.admins.map(String).filter(Boolean) : [],
  };
}

/** "ve", "v" or "" — what grants give on pageXUID. */
export function pageMode(grants: AppGrants | null | undefined, pageXUID: string): "v" | "ve" | "" {
  if (!grants) return "";
  if (grants.is_admin) return "ve";
  const own = grants.pages?.[pageXUID];
  if (own === "-") return "";
  if (own === "v" || own === "ve") return own;
  if (grants.all_pages) return grants.all_pages_mode === "ve" ? "ve" : "v";
  return "";
}

export const canViewPage = (g: AppGrants | null | undefined, pageXUID: string) => pageMode(g, pageXUID) !== "";
export const canEditPage = (g: AppGrants | null | undefined, pageXUID: string) => pageMode(g, pageXUID) === "ve";

/** The "CRED" letters grants give on a TableSpace ("" for none). */
export function entityVerbs(grants: AppGrants | null | undefined, tsXUID: string): string {
  if (!grants) return "";
  if (grants.is_admin) return "CRED";
  const own = grants.entities?.[tsXUID];
  if (own === "-") return "";
  return own || grants.all_entities || "";
}

/** The menu's pages that grants let the person view. */
export function viewableNavPages(grants: AppGrants, excludeSlug?: string): RegistryPage[] {
  return navRegistryPages(excludeSlug).filter((p) => canViewPage(grants, p.pageXUID));
}

/** Where the app lands for this person: the home page when they may view it,
 * else the first page they may view; "" when there is none. */
export function firstViewableSlug(grants: AppGrants): string {
  return landingPage(contentPages().filter((p) => canViewPage(grants, p.pageXUID)))?.slug ?? "";
}

/** True when the app has pages but grants give none of them: the person was
 * given the app with nothing in it yet. */
export function nothingGiven(access: AppAccessInfo): boolean {
  return !access.isAdmin && contentPages().length > 0 && firstViewableSlug(access.grants) === "";
}

/** Whether the page at slug may be shown: the Admin pages to Admins only, an
 * authored page to whoever may view it. A slug the app does not have is left to
 * the router. */
export function slugAllowed(access: AppAccessInfo, slug: string): boolean {
  if (!slug) return true;
  if (slug === ACCESS_SLUG) return access.isAdmin;
  const page = contentPages().find((p) => p.slug === slug);
  return !page || canViewPage(access.grants, page.pageXUID);
}

async function getMe(app: string, token: string): Promise<{ status: number; data: Record<string, unknown> | null }> {
  let res: Response;
  try {
    res = await fetch(getApiUrl(`/api/app/${app}/auth/me`), { headers: { Authorization: `Bearer ${token}` } });
  } catch {
    throw new SessionError("retry", "Could not reach the platform");
  }
  let data: Record<string, unknown> | null = null;
  try {
    data = (await res.json()) as Record<string, unknown>;
  } catch {
    data = null;
  }
  return { status: res.status, data };
}

// A token exchanged this recently was issued against what the person holds now
// (the same window as nats.ts connectNats).
const JUST_EXCHANGED_MS = 30_000;

/** Ask core once what the person holds. Throws a SessionError saying why not. */
export async function loadAppAccess(app: string): Promise<AppAccessInfo> {
  let res = await getMe(app, await ensureAppSession(app));
  if ((res.status === 401 || res.status === 403) && !exchangedWithin(app, JUST_EXCHANGED_MS)) {
    // Refused. A token not exchanged a moment ago may only have gone stale (a
    // re-issue, a membership changed, a Developer's token standing on an edge
    // the app was disabled on — REQ-005 D275 (6)): exchange once and ask again,
    // as connectNats does. A just-exchanged token refused is the answer.
    dropAppSession(app);
    res = await getMe(app, await renewAppSession(app));
  }
  if (res.status === 200 && res.data) return toInfo(res.data);
  if (res.status === 403) {
    throw new SessionError("no-access", "You don't have access to this app", sessionUser(app)?.org ?? "");
  }
  // A 401 on a token exchanged a moment ago is the platform's trouble, not the
  // person's: asking again beats a sign-in loop.
  throw new SessionError("retry", `The platform could not say what you hold (${res.status})`);
}

/**
 * The person's access to this app, asked when the shell mounts and again on
 * checkAgain(). No console sign-in sends the person to it, coming back here; a
 * failure that is not a refusal is retried, backing off up to 15 s.
 */
export function useAppAccess(app: string = APP_CONFIG.appXUID): { state: AppAccessState; checkAgain: () => void } {
  const [state, setState] = useState<AppAccessState>({ kind: "checking" });
  const [round, setRound] = useState(0);

  useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let attempt = 0;
    const run = async () => {
      try {
        const access = await loadAppAccess(app);
        if (!cancelled) setState({ kind: "ready", access });
      } catch (e) {
        // A cleaned-up effect decides nothing.
        if (cancelled) return;
        const kind = classifySessionError(e);
        if (kind === "signed-out") {
          void goToSignIn(app, signupAvailable);
          return;
        }
        if (kind === "no-access") {
          const orgName = (e instanceof SessionError && e.orgName) || sessionUser(app)?.org || "";
          setState({ kind: "no-access", orgName });
          return;
        }
        setState({ kind: "retry", message: e instanceof Error ? e.message : String(e) });
        const delay = Math.min(15000, 1000 * Math.pow(2, Math.min(attempt, 3)));
        attempt += 1;
        timer = setTimeout(() => {
          timer = null;
          void run();
        }, delay);
      }
    };
    void run();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [app, round]);

  // Someone signed out or in from another tab of this browser: reload, so this
  // tab asks again as whoever is signed in now, or goes to the sign-in
  // (REQ-005 D271). Every shell mounts this hook once.
  useEffect(() => onSignInChanged(() => window.location.reload()), []);

  const checkAgain = useCallback(() => {
    setState({ kind: "checking" });
    setRound((r) => r + 1);
  }, []);
  return { state, checkAgain };
}

/** The resolved access the shell provides to every page. */
export const AppAccessContext = createContext<AppAccessInfo | null>(null);

/** In a page: what the signed-in person holds — null under a host that gives no
 * access (treat as full access, as the console's preview does). */
export function useAppAccessInfo(): AppAccessInfo | null {
  return useContext(AppAccessContext);
}

/** Whether the person holds the permission `name` (REQ-005 D310: code checks a
 * permission, never a role). Null access — a host that gives none, such as the
 * console's preview — holds everything, as elsewhere in this file. */
export function holds(access: AppAccessInfo | null, name: string): boolean {
  return access === null || access.permissions.includes(name);
}

/** Who to ask, as words: "Ana or Ben", "Ana, Ben or Cy"; "an Admin of this app"
 * when the reply named none. */
export function askWhom(names: string[]): string {
  const n = names.filter(Boolean);
  if (n.length === 0) return "an Admin of this app";
  if (n.length === 1) return n[0];
  return n.slice(0, -1).join(", ") + " or " + n[n.length - 1];
}

const appName = () => APP_CONFIG.appName || "this app";

/** Shown in place of the app when the person was not given it. */
export function NoAccessNotice({ orgName, onCheckAgain, onSignOut }: NoticeActions & { orgName: string }) {
  return (
    <Notice title={`You don't have access to ${appName()}`} onCheckAgain={onCheckAgain} onSignOut={onSignOut} backToYourApps>
      Ask an administrator of {orgName || "your organisation"}.
    </Notice>
  );
}

/** Shown when the person was given the app with nothing in it yet. */
export function NothingGivenNotice({ admins, onCheckAgain, onSignOut }: NoticeActions & { admins: string[] }) {
  return (
    <Notice title={`Nothing in ${appName()} is given to you yet`} onCheckAgain={onCheckAgain} onSignOut={onSignOut} backToYourApps>
      Ask {askWhom(admins)}.
    </Notice>
  );
}

/** Shown in place of a page the person's grants do not reach. */
export function NotForYourRole({ admins }: { admins: string[] }) {
  return (
    <Notice title="Not available for your role">
      This page is not given to you. Ask {askWhom(admins)} if you need it.
    </Notice>
  );
}

interface NoticeActions {
  /** Ask again — what is given takes effect at the next request, no sign-out needed. */
  onCheckAgain?: () => void;
  onSignOut?: () => void;
}

/** backToYourApps: a link to the console's Your apps, same tab (D306) — only on the notices that
 * stand in place of the whole app; "Not available for your role" keeps the app's menu. */
function Notice({
  title,
  children,
  onCheckAgain,
  onSignOut,
  backToYourApps,
}: NoticeActions & { title: string; children: React.ReactNode; backToYourApps?: boolean }) {
  return (
    <div role="status" style={noticeBox}>
      <h2 style={{ fontSize: 18, fontWeight: 600, margin: 0, color: "var(--ink)" }}>{title}</h2>
      <p style={{ margin: "8px 0 0", color: "var(--ink-3)" }}>{children}</p>
      {(onCheckAgain || onSignOut || backToYourApps) && (
        <div style={{ display: "flex", gap: 8, marginTop: 16 }}>
          {onCheckAgain && (
            <button type="button" onClick={onCheckAgain} style={noticeButton}>
              Check again
            </button>
          )}
          {onSignOut && (
            <button type="button" onClick={onSignOut} style={noticeButton}>
              Sign out
            </button>
          )}
          {backToYourApps && (
            <a href="/your-apps" style={{ ...noticeButton, textDecoration: "none" }}>
              Back to Your apps
            </a>
          )}
        </div>
      )}
    </div>
  );
}

const noticeBox: React.CSSProperties = {
  maxWidth: 520,
  margin: "64px auto",
  padding: 24,
  border: "1px solid var(--border)",
  borderRadius: "var(--r-md)",
  background: "var(--surface, var(--bg))",
};
const noticeButton: React.CSSProperties = {
  padding: "6px 14px",
  borderRadius: "var(--r-md)",
  border: "1px solid var(--border)",
  background: "var(--bg)",
  color: "var(--ink)",
  cursor: "pointer",
  fontFamily: "inherit",
};
