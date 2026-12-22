"use client";

import { useEffect } from "react";
import { useRouter } from "next/navigation";
import { APP_CONFIG } from "../../app.config";
import { homeSlug } from "../lib/navPages";
import { firstViewableSlug, useAppAccessInfo } from "../lib/appAccess";

// App home: the first page this person may view — the home page when their
// grants reach it (platform REQ-005 D202). Under the shell, which gives the
// access, the shell itself jumps there once the access check answers
// (app/app/layout.tsx): this page mounts only after the connection opens, and a
// jump from here then undid a page picked in the menu meanwhile. The shell has
// already said so when the person holds nothing here. Under a host that gives no
// access (the console's preview) this page jumps to the app's own home, as
// homeSlug() picks it: a real (non-Welcome) content page once one exists, never
// chrome (the menu layout).
export default function AppHome() {
  const router = useRouter();
  const access = useAppAccessInfo();
  const home = access ? firstViewableSlug(access.grants) : homeSlug();

  useEffect(() => {
    if (!access && home) router.replace(`/app/${home}`);
  }, [router, access, home]);

  if (home) return null;
  return (
    <main style={{ padding: 32 }}>
      <h1 style={{ fontSize: 22 }}>{APP_CONFIG.appName || "App"}</h1>
      <p style={{ opacity: 0.7 }}>
        No pages yet. Author a page (UI or MCP) and it will appear here.
      </p>
    </main>
  );
}
