// Where the platform's REST API is, for the app.
//
// Mirrors the platform frontend's getApiUrl (frontend/app/Utils/getApiUrl.ts).
// The app has no sign-in of its own: its session comes from the console's
// (lib/session.ts).

// datumcore REST API port for direct (http) dev access. Override the whole base
// with NEXT_PUBLIC_PLATFORM_API_BASE if your platform sits behind nginx on a
// different host (e.g. "https://my-edge.local").
const REST_API_PORT = 4900;

/**
 * Absolute URL to a platform REST endpoint.
 *
 * - If NEXT_PUBLIC_PLATFORM_API_BASE is set, use it verbatim as the base.
 * - HTTPS page (platform behind nginx): same-origin host, nginx proxies /api/.
 * - HTTP dev page: call datumcore directly on REST_API_PORT.
 */
export function getApiUrl(path: string): string {
  const override = process.env.NEXT_PUBLIC_PLATFORM_API_BASE;
  if (override) return `${override.replace(/\/$/, "")}${path}`;

  if (typeof window !== "undefined") {
    const proto = window.location.protocol;
    // Same origin, PORT INCLUDED: `hostname` would drop a port-only apps host's
    // port (:8443) and send the app's calls to the console's origin.
    if (proto === "https:") return `https://${window.location.host}${path}`;
    return `http://${window.location.hostname}:${REST_API_PORT}${path}`;
  }
  // SSR fallback (unused — all calls run client-side).
  return `http://localhost:${REST_API_PORT}${path}`;
}
