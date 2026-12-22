// NATS subjects for an app (REQ-005 D52). Every subject an app sends is its
// app user's org's: `org.<code>.<subject>`. The app builds subjects as before;
// the connection connectNats returns adds the prefix (scopedToOrg), so app code
// never writes `org.` by hand.

import type { NatsConnection } from "nats.ws";
import { WIRE_SUBJECT, wireSubject } from "./natsRefusal";

/**
 * The refusal of a session whose token names no organisation. The platform
 * always names one (REQ-005 D272); the app never fills one in, so nothing is
 * sent to an organisation the person did not sign in to.
 */
export const NO_ORG_IN_SESSION = "This app session names no organisation, so nothing was sent. Sign in again.";

// A reply inbox is `_INBOX.<id>` or a session's own `_INBOX_<member>.<id>`
// (REQ-005 D67) — never org-prefixed.
const hasFamily = (s: string) =>
  s.startsWith("org.") || s.startsWith("sys.") || s.startsWith("_INBOX") || s.startsWith("$");

/** s as org's subject; a subject that already names its family is unchanged. */
export function scopeSubject(org: string, s: string): string {
  return hasFamily(s) ? s : `org.${org}.${s}`;
}

/** An app-user token's claims, unverified (the platform verifies; this only reads). */
function tokenClaims(token: string): { org?: unknown; sub?: unknown; typ?: unknown; exp?: unknown } {
  try {
    const part = token.split(".")[1] ?? "";
    const json = atob(part.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((part.length + 3) % 4));
    return JSON.parse(json) as { org?: unknown; sub?: unknown; typ?: unknown; exp?: unknown };
  } catch {
    return {};
  }
}

/** A token's expiry in ms since the epoch (its `exp` claim), or 0. */
export function tokenExpiryMs(token: string): number {
  const exp = tokenClaims(token).exp;
  return typeof exp === "number" && exp > 0 ? exp * 1000 : 0;
}

/** The org an app-user token names (its `org` claim), or "" (refused by the caller, D272). */
export function orgFromToken(token: string): string {
  const org = tokenClaims(token).org;
  return typeof org === "string" ? org.trim() : "";
}

/**
 * The membership an app-user token names (its `sub` claim), or "". It names
 * the subject the app relays this member's browse-session values on
 * (platform REQ-005 D170) — the one livedata subject the session may subscribe.
 */
export function memberFromToken(token: string): string {
  const sub = tokenClaims(token).sub;
  return typeof sub === "string" ? sub : "";
}

/** A connection whose publish, request, requestMany and subscribe go out as org. */
export function scopedToOrg(nc: NatsConnection, org: string): NatsConnection {
  const scoped = new Set(["publish", "request", "requestMany", "subscribe"]);
  return new Proxy(nc, {
    get(target, prop, receiver) {
      // The subject this connection really publishes for s (natsRefusal.ts, D148).
      if (prop === WIRE_SUBJECT) return (s: string) => wireSubject(target, scopeSubject(org, s));
      const value = Reflect.get(target, prop, receiver);
      if (typeof value !== "function") return value;
      if (typeof prop === "string" && scoped.has(prop)) {
        return (subject: string, ...rest: unknown[]) =>
          (value as (...a: unknown[]) => unknown).call(target, scopeSubject(org, subject), ...rest);
      }
      return (value as (...a: unknown[]) => unknown).bind(target);
    },
  });
}
