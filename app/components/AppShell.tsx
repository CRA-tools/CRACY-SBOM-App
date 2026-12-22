"use client";

// Shared inner app layout for the dev app — the ONE place that authenticates,
// opens the live NATS connection, builds the SourceClient, and wires the
// DataRequestContext seam (so prebuilt @datumspace components fetch through this
// app's own connection instead of the platform's provider tree).
//
// Both layout variants mount this and differ only in the menu they render:
//   - app/app/layout.tsx passes a flat nav (used before a menu page exists).
//   - the menu-page shell written by appscaffold's WriteAppMenuShell passes the
//     app's real page_type="layout" page, mirroring the platform.
// Previously each variant hand-rolled the auth + NATS bootstrap (and the menu
// shell existed only as a Go raw-string template); this collapses that
// duplication into a single component both mount.

import React, { useEffect, useRef, useState } from "react";
import { useRouter, usePathname } from "next/navigation";
import type { NatsConnection } from "nats.ws";
import { connectNats, defaultWsUrl, request } from "../lib/nats";
import { makeSourceClient, type SourceClient } from "../lib/sourceClient";
import { NatsClientContext } from "../lib/clientContext";
import { DataRequestContext, type DataRequestFn } from "@/app/(main)/app/components/dataRequest";
import { APP_CONFIG } from "../../app.config";
import { navMenuItems } from "../lib/navPages";
import { goToSignIn } from "../lib/session";
import { signupAvailable } from "../lib/signup";

/** Menu-item shape a platform page_type="layout" page consumes. */
export type MenuItem = { xuid: string; name: string; route: string; page_type: string };

/**
 * Map the local page registry (APP_CONFIG.pages) into the menu-item shape the
 * platform's layout pages expect. Delegates the filtering rule (drop chrome
 * pages + the home page once other content exists) to navMenuItems so every nav
 * surface agrees. `excludeSlug` drops the menu page itself.
 */
export function menuItems(excludeSlug?: string): MenuItem[] {
  return navMenuItems(excludeSlug).map((p) => ({ xuid: p.xuid, name: p.name, route: p.route, page_type: p.page_type }));
}

/** State handed to renderMenu — everything a menu needs, none of it client-bound. */
export interface ShellNav {
  /** Slug of the page currently in the URL (first segment after /app/). */
  currentSlug: string;
  /** Navigate to /app/<route>. */
  onNavigate: (page: { route: string }) => void;
  /** Human-readable connection status ("connecting…", "connected", errors). */
  status: string;
}

export default function AppShell({
  renderMenu,
  children,
}: {
  renderMenu: (nav: ShellNav) => React.ReactNode;
  children: React.ReactNode;
}) {
  const router = useRouter();
  const pathname = usePathname();
  const ncRef = useRef<NatsConnection | null>(null);
  const [client, setClient] = useState<SourceClient | null>(null);
  // One client for every page; its requests name the page in the URL (REQ-002
  // APP-150): set during render below, read by the client when a request is sent.
  const ctxRef = useRef({ edgeXUID: APP_CONFIG.edgeXUID, appXUID: APP_CONFIG.appXUID, pageXUID: "" });
  // Raw request adapter for prebuilt @datumspace data components (DataTable,
  // ChartView), which fetch via useDataRequest()/DataRequestContext.
  const [dataRequest, setDataRequest] = useState<DataRequestFn | null>(null);
  const [status, setStatus] = useState("connecting…");

  useEffect(() => {
    // No console sign-in at all → sign in there, coming back here (REQ-005
    // D201), with "Create account" offered when the app is open for it (D206).
    // An expired one is refreshed inside connectNats().
    if (!localStorage.getItem("access_token") && !localStorage.getItem("refresh_token")) {
      void goToSignIn(APP_CONFIG.appXUID, signupAvailable);
      return;
    }
    let cancelled = false;
    (async () => {
      try {
        const nc = await connectNats(APP_CONFIG.appXUID, defaultWsUrl());
        if (cancelled) {
          nc.close();
          return;
        }
        ncRef.current = nc;
        nc.closed().then(() => setStatus("disconnected"));
        setClient(
          makeSourceClient(nc, ctxRef.current),
        );
        setDataRequest(() => (subject: string, payload: Record<string, unknown>) => request(nc, subject, payload));
        setStatus("connected");
      } catch (e) {
        setStatus("❌ " + (e instanceof Error ? e.message : String(e)));
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [router]);

  const currentSlug = (pathname || "").replace(/^\/app\//, "").split("/")[0];
  ctxRef.current.pageXUID = APP_CONFIG.pages.find((p) => p.slug === currentSlug)?.pageXUID || "";
  const onNavigate = (page: { route: string }) => router.push("/app/" + page.route);
  const nav: ShellNav = { currentSlug, onNavigate, status };

  return (
    <div style={{ display: "flex", minHeight: "100vh" }}>
      <aside style={{ width: 264, flexShrink: 0, position: "sticky", top: 0, height: "100vh" }}>
        {renderMenu(nav)}
      </aside>
      <div style={{ flex: 1, minWidth: 0 }}>
        {client ? (
          <DataRequestContext.Provider value={dataRequest}>
            <NatsClientContext.Provider value={client}>{children}</NatsClientContext.Provider>
          </DataRequestContext.Provider>
        ) : (
          <div style={{ padding: 24, opacity: 0.7 }}>{status}</div>
        )}
      </div>
    </div>
  );
}
