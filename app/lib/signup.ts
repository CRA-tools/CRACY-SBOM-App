// Self-service "Create account" (REQ-005 ORG-30, D162) for the standalone app.
//
// Public platform endpoints (no token): a visitor confirms an email with a
// 6-digit code, then names an organisation and their sign-in; the platform
// creates the organisation and a console person in it who is this app's Admin
// (REQ-005 D206, D210). There is no app sign-in: the person then signs in to
// the console, which brings them back to the app. Offered only when the
// platform says the app is open for sign-up (/info).

import axios from "axios";
import { getApiUrl } from "./config";

const base = (app: string) => `/api/signup/${encodeURIComponent(app)}`;

/** The org-code rule (ORG-03), kept in step with the platform's check. */
export const ORG_CODE_PATTERN = /^[a-z][a-z0-9-]{1,30}$/;

/** The platform's message, or a fallback (never echoes a code or password). */
export function signupError(err: unknown, fallback: string): string {
  if (axios.isAxiosError(err)) {
    const data = err.response?.data as { error?: string } | undefined;
    if (err.response?.status === 429) return data?.error || "Too many attempts. Please wait a moment.";
    return data?.error || fallback;
  }
  return fallback;
}

/** Whether the platform says this app is open for new accounts; false on any
 * failure, or when no answer came within `waitMs` (0: no limit). */
export async function signupAvailable(app: string, waitMs = 0): Promise<boolean> {
  try {
    const res = await axios.get(getApiUrl(`${base(app)}/info`), waitMs > 0 ? { timeout: waitMs } : undefined);
    return !!(res.data as { available?: boolean })?.available;
  } catch {
    return false;
  }
}

export async function requestSignupCode(app: string, email: string): Promise<number> {
  const res = await axios.post(getApiUrl(`${base(app)}/code`), { email });
  return (res.data as { resend_after?: number })?.resend_after ?? 60;
}

export async function verifySignupCode(app: string, email: string, code: string): Promise<string> {
  const res = await axios.post(getApiUrl(`${base(app)}/verify`), { email, code });
  return (res.data as { ticket: string }).ticket;
}

export async function orgCodeAvailable(
  app: string,
  ticket: string,
  code: string,
): Promise<{ available: boolean; reason?: string }> {
  const res = await axios.get(getApiUrl(`${base(app)}/org-available`), {
    params: { code },
    headers: { "X-Signup-Ticket": ticket },
  });
  return res.data as { available: boolean; reason?: string };
}

/** Where the console's sign-in brings the person back to: this app's root,
 * read from where the sign-up page is served (`/apps/<slug>/signup`). */
export function appRootPath(pathname: string): string {
  const root = pathname.replace(/\/signup\/?$/, "/");
  return root.endsWith("/") ? root : root + "/";
}

/** The console sign-in for a new account: the platform's own link when it
 * sends one (a same-origin path), else one built here. */
export function signInAfterSignup(reply: { sign_in_url?: unknown }, pathname: string, username: string): string {
  const url = reply.sign_in_url;
  if (typeof url === "string" && url.startsWith("/") && !url.startsWith("//")) return url;
  return `/?return_to=${encodeURIComponent(appRootPath(pathname))}&username=${encodeURIComponent(username)}`;
}

/** Create the organisation and its first person. Returns the org code and the
 * console sign-in to send the browser to. */
export async function completeSignup(
  app: string,
  req: { ticket: string; org_code: string; org_name: string; username: string; password: string },
  pathname: string,
): Promise<{ org: string; signInUrl: string }> {
  // Building the organisation and its copy of the app takes minutes, not seconds.
  const res = await axios.post(getApiUrl(`${base(app)}/complete`), req, { timeout: 15 * 60 * 1000 });
  const data = res.data as { org: string; username?: string; sign_in_url?: string };
  const username = data.username || req.username.trim().toLowerCase();
  return { org: data.org, signInUrl: signInAfterSignup(data, pathname, username) };
}
