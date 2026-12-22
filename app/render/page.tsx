"use client";

// Compat shim for the console-style /render URL. api.navigate() (sourceClient)
// and pasted console links land here as /render?page_xuid=…#/<route>/; this
// standalone app routes pages at /app/<slug>, so resolve the target against the
// page registry and redirect to the local route.
//
// Base-path aware: when the platform serves this app under a prefix
// (/dev/<app_xuid> for the dev server, /apps/<slug> for the static deploy), the
// redirect MUST keep that prefix — a bare /app/<slug> is same-origin ABSOLUTE
// and escapes the app onto the console origin, which 404s ("edge_xuid is
// required"). NEXT_PUBLIC_DATUM_BASE_PATH is inlined at build/dev time from
// DATUM_BASE_PATH (see next.config.mjs); "" for plain local dev. The hash is
// client-only, so this must run in the browser — hence a client page.
import { useEffect } from "react";
import { APP_CONFIG } from "@/app.config";

export default function RenderRedirect() {
  useEffect(() => {
    const base = process.env.NEXT_PUBLIC_DATUM_BASE_PATH || "";
    const slug = window.location.hash.replace(/^#/, "").replace(/^\/+|\/+$/g, "");
    const pageXuid = new URLSearchParams(window.location.search).get("page_xuid");
    const page =
      APP_CONFIG.pages.find((p) => p.slug === slug) ||
      (pageXuid ? APP_CONFIG.pages.find((p) => p.pageXUID === pageXuid) : undefined);
    const target = page ? `/app/${page.slug}` : slug ? `/app/${slug}` : "/app";
    window.location.replace(`${base}${target}`);
  }, []);
  return null;
}
