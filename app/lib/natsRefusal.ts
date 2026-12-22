// A request the broker refuses reads as a refusal, at once (REQ-005 D148).
//
// A member's request outside its role (a Viewer's `.edit`, an Editor's
// `tablespace.<ts>.delete`) is not in its NATS allow-list: the broker drops the
// publish and answers the connection with
// `-ERR 'Permissions Violation for Publish to "<subject>"'`; the edge never sees
// it, so no reply ever comes. nats.ws turns that into a PERMISSIONS_VIOLATION
// error and hands it to the subscription whose `requestSubject` is the refused
// subject. request()/requestChunked() mark their reply inbox that way, so the
// wait ends at once with "Not permitted for your role" instead of timing out.
// (The same module lives in the platform console: frontend/app/Utils/natsRefusal.ts.)

import { APP_CONFIG } from "../../app.config";
import { readOnlyKey } from "./session";

// Structural types, not nats.ws's: this file has no other dependency to resolve.
type AnyConnection = object;
type AnySubscription = object;

/** What a person is told when the broker refuses their request. */
export const NOT_PERMITTED_MESSAGE = "Not permitted for your role";

/** Answered by the org-scoping proxy (subject.ts scopedToOrg): the subject it really publishes. */
export const WIRE_SUBJECT = Symbol.for("otdots.wireSubject");

/** The subject nc puts on the wire for subject (its org prefix included). */
export function wireSubject(nc: AnyConnection, subject: string): string {
  const fn = (nc as unknown as Record<symbol, unknown>)[WIRE_SUBJECT];
  return typeof fn === "function" ? (fn as (s: string) => string)(subject) : subject;
}

/** Mark sub as the reply inbox of a request published on wire. */
export function failOnPublishDenied<S extends AnySubscription>(sub: S, wire: string): S {
  (sub as unknown as { requestSubject?: string }).requestSubject = wire;
  return sub;
}

/** Whether err is the broker refusing a publish or subscription. */
export function isPermissionViolation(err: unknown): boolean {
  const e = err as { code?: unknown; message?: unknown } | null | undefined;
  if (!e) return false;
  if (e.code === "PERMISSIONS_VIOLATION") return true;
  return typeof e.message === "string" && /permissions violation/i.test(e.message);
}

/** err as a person should read it: the refusal, or err itself. While the
 * organisation is read-only because its trial ended (REQ-005 D164), the
 * refusal says so instead of blaming the role. */
export function asRefusal(err: unknown): unknown {
  if (!isPermissionViolation(err)) return err;
  return new Error(readOnlyNotice() || NOT_PERMITTED_MESSAGE);
}

/** The read-only notice the session stored for this app (session.ts), if any. */
function readOnlyNotice(): string {
  try {
    if (typeof window === "undefined") return "";
    return localStorage.getItem(readOnlyKey(APP_CONFIG.appXUID)) || "";
  } catch {
    return "";
  }
}
