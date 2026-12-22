// App identity + page registry for this generated Next.js project.
// Metadata lives in the platform (Dgraph); these files are the local mirror the
// dev app reads to connect and route. The scaffolder fills in the identity;
// `app.pages.json` is the page registry, updated by the platform as pages are
// authored (UI or MCP) — each page's source lands under pagesrc/<slug>/ with a
// route at app/app/<slug>/.
import registry from "./app.pages.json";

type RegistryEntry = {
  slug: string;
  name: string;
  pageXUID: string;
  isHome?: boolean;
  homeChosen?: boolean;
  pageType?: string;
  hiddenFromMenu?: boolean;
};

// The Welcome page's row is "app-1779375449192679936-welcome" (the platform's AppNode.Init).
// The registry of an app made before 2026-12-12 names it "welcome"; that file is
// the app's, so it is read here, never rewritten (platform REQ-002 APP-151).
// Every other entry is read as it is.
const pages: RegistryEntry[] = (registry as RegistryEntry[]).map((p) =>
  p.slug === "welcome" && p.pageXUID === "welcome" ? { ...p, pageXUID: "app-1779375449192679936-welcome" } : p,
);

export const APP_CONFIG = {
  // The edge this build talks to. The scaffolder bakes in the edge that
  // created the app; the platform overrides it per build/dev server
  // (DATUM_EDGE_XUID → NEXT_PUBLIC_DATUM_EDGE_XUID in next.config.mjs) so the
  // same repo runs on every edge it is imported into.
  edgeXUID: process.env.NEXT_PUBLIC_DATUM_EDGE_XUID || "coreedge-xuid",
  appXUID: "app-1779375449192679936",
  appName: "CRACY SBOM",
  // `pageType`/`hiddenFromMenu` mirror the platform Page metadata (written by the
  // edge into app.pages.json) so the nav can exclude chrome pages (the menu
  // layout) and honor configure_menu. Absent on older registries → the page is
  // treated as a visible content page, as before.
  pages,
  // Show the top-right account menu (name and organisation; Users and App roles
  // for the app's Admins; Sign out). ON by default; an app may turn it off.
  showUserInfo: true,
};
