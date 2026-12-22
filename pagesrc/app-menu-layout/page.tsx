// App navigation menu — customize freely.
//
// CHANGE MENU POSITION: edit config.position below.
//   "left" | "right"  → vertical sidebar
//   "top"             → horizontal bar
//   "none"            → menu hidden
// This is the single source of truth — no MCP / no UI dropdown needed.
//
// Props passed to the component:
//   pages            — array of { xuid, name, route, order, hidden_from_menu, page_type }
//   currentPageXuid  — string or null, the page currently being viewed
//   onNavigate       — function(page) => void, call to navigate to a page
//   position         — same value as config.position below (passed for convenience)
//   appXUID/edgeXUID — this app's ids, forwarded to the built-in app-user menu
//
// STYLING: uses theme tokens (var(--bg-sidebar), var(--text-primary), …) so the
// menu adapts to light/dark automatically. Do NOT hardcode hex colors. For a
// fixed-dark menu, replace the token values below with your own hex.
//
// ICONS: pages carry no icon field, so map page name → MUI icon in MENU_ICONS.
// Import the icon from "@mui/icons-material/<Name>" and add an entry; unlisted
// pages fall back to FallbackIcon.

import React from "react";
import DescriptionIcon from "@mui/icons-material/Description";
import DashboardIcon from "@mui/icons-material/SpaceDashboard";
import Inventory2Icon from "@mui/icons-material/Inventory2";
import FolderIcon from "@mui/icons-material/Folder";
import ShieldIcon from "@mui/icons-material/Shield";
import LocalFireDepartmentIcon from "@mui/icons-material/LocalFireDepartment";
import TaskAltIcon from "@mui/icons-material/TaskAlt";
import RssFeedIcon from "@mui/icons-material/RssFeed";
import FileDownloadIcon from "@mui/icons-material/FileDownload";
import SearchIcon from "@mui/icons-material/Search";
import StorageIcon from "@mui/icons-material/Storage";
import CableIcon from "@mui/icons-material/Cable";
import SmartToyIcon from "@mui/icons-material/SmartToy";
import AddCircleOutlineIcon from "@mui/icons-material/AddCircleOutline";
import UploadFileIcon from "@mui/icons-material/UploadFile";
// Built-in app-user menu (avatar → Profile / Manage access / Sign out). Ships in
// every app's menu — the app-user session lives here, not in separate chrome.
import { AppUserMenu } from "@datumspace/components";
// Only the items this person may open: the shell passes only the pages they may view.
import { offeredItems } from "@/app/lib/menuItems";


const FallbackIcon = DescriptionIcon;

// SBOM app is single-page; these items deep-link into it via ?nav=, grouped like SmartMES.
// Items with a `route` are separate pages instead: the platform's Data Model and
// Connections pages, scaffolded into every app.
// An item is a ?nav= section of the home page (navId) or a page of its own (route), never both.
type NavItem = { name: string; group: string; Icon: React.ElementType; xuid: string } &
  ({ navId: string; route?: undefined } | { route: string; navId?: undefined });
const NAV_ITEMS: NavItem[] = [
  { navId: "dashboard", name: "Dashboard", group: "Overview", Icon: DashboardIcon, xuid: "nav-dashboard" },
  { navId: "products", name: "Products", group: "Inventory", Icon: Inventory2Icon, xuid: "nav-products" },
  { navId: "repos", name: "Sources", group: "Inventory", Icon: FolderIcon, xuid: "nav-repos" },
  { navId: "addrepo", name: "Add Repo", group: "Inventory", Icon: AddCircleOutlineIcon, xuid: "nav-addrepo" },
  { navId: "addsbom", name: "Add SBOM", group: "Inventory", Icon: UploadFileIcon, xuid: "nav-addsbom" },
  { navId: "ai-models", name: "AI Models", group: "Inventory", Icon: SmartToyIcon, xuid: "nav-ai-models" },
  { navId: "vulns", name: "Vulnerabilities", group: "Findings", Icon: ShieldIcon, xuid: "nav-vulns" },
  { navId: "threat", name: "Threat Intel", group: "Findings", Icon: LocalFireDepartmentIcon, xuid: "nav-threat" },
  { navId: "remediation", name: "Remediation", group: "Findings", Icon: TaskAltIcon, xuid: "nav-remediation" },
  { navId: "feeds", name: "Feeds", group: "Data", Icon: RssFeedIcon, xuid: "nav-feeds" },
  { navId: "export", name: "Export SBOM", group: "Data", Icon: FileDownloadIcon, xuid: "nav-export" },
  { route: "data-model", name: "Data Model", group: "Platform", Icon: StorageIcon, xuid: "nav-data-model" },
  { route: "connections", name: "Connections", group: "Platform", Icon: CableIcon, xuid: "nav-connections" },
];
const NAV_GROUPS = ["Overview", "Inventory", "Findings", "Data", "Platform"];
// The ?nav= sections live on the repos page, which is also the app's home.
const HOME_ROUTE = "repos";
// The app page in the URL: /dev/<app>/app/<route>, or the home page at /app.
function currentRoute() {
  try { return window.location.pathname.split("/app/")[1]?.split("/")[0] || HOME_ROUTE; } catch (e) { return HOME_ROUTE; }
}
// App palette (mirrors the VulnMgt app so the menu blends with the content).
const PAL = { sidebar: "#0a1120", box: "#0f1829", bd: "rgba(148,163,184,0.12)", tp: "#e6edf6", ts: "#93a4bd", tt: "#64748b", acc: "#5b9dff", accBg: "rgba(91,157,255,0.14)", hover: "rgba(148,163,184,0.08)" };
// The home page's ?nav= section as an absolute path: the app's pages end in a slash
// (/app/connections/), so a relative "repos?nav=…" landed under the page left and
// lost its ?nav= (T1860: Sources clicked on Connections opened the Dashboard).
function homeURL(navId: string) {
  const at = window.location.pathname.indexOf("/app/");
  const base = at >= 0 ? window.location.pathname.slice(0, at + 5) : window.location.pathname.replace(/\/?$/, "/");
  return base + HOME_ROUTE + "/?nav=" + encodeURIComponent(navId);
}
function goNav(navId: string) {
  try {
    const u = new URL(window.location.href);
    u.searchParams.set("nav", navId);
    window.history.pushState({}, "", u.toString());
    window.dispatchEvent(new PopStateEvent("popstate"));
  } catch (e) {}
}

// The platform's menu shell draws this menu in its left column and passes
// position "left" whatever config.position says (otdots-ent REQ-002 APP-154);
// "left" here says the same.
export const config = { position: "left" };

// The props the shell passes (the menu-page contract): typed, so the app's tsc checks this page.
type MenuPage = { xuid: string; name: string; route: string; order?: number; hidden_from_menu?: boolean; page_type?: string };
type MenuProps = {
  pages: MenuPage[];
  currentPageXuid?: string | null;
  onNavigate: (page: { route: string }) => void;
  position?: string;
  appXUID: string;
  edgeXUID: string;
};

export default function AppMenuLayout({ pages, currentPageXuid, onNavigate, position, appXUID, edgeXUID }: MenuProps) {
  // The page the highlight follows: set at a Data Model or Connections click (the shell
  // changes the URL only after it renders this menu) and read again on popstate and
  // whenever the shell names another page.
  const [route, setRoute] = React.useState(currentRoute);
  React.useEffect(() => { setRoute(currentRoute()); }, [currentPageXuid]);
  const [activeNav, setActiveNav] = React.useState(() => { try { return new URLSearchParams(window.location.search).get("nav") || "dashboard"; } catch (e) { return "dashboard"; } });
  React.useEffect(() => {
    const f = () => { try { setActiveNav(new URLSearchParams(window.location.search).get("nav") || "dashboard"); } catch (e) {} setRoute(currentRoute()); };
    window.addEventListener("popstate", f);
    window.addEventListener("hashchange", f);
    return () => { window.removeEventListener("popstate", f); window.removeEventListener("hashchange", f); };
  }, []);
  const [query, setQuery] = React.useState("");
  if (position === "none") return null;
  // A section item while the home page is passed, a page item while its route is (the
  // reference maintainer is passed Connections alone, platform REQ-005 D318 (4)).
  const offered = offeredItems(NAV_ITEMS, pages, HOME_ROUTE);

  const isHorizontal = position === "top";

  return (
    <nav
      style={{
        display: "flex",
        flexDirection: isHorizontal ? "row" : "column",
        alignItems: isHorizontal ? "center" : "stretch",
        gap: 2,
        padding: 8,
        background: PAL.sidebar,
        color: PAL.tp,
        height: "100%",
        borderRight: isHorizontal ? "none" : `1px solid ${PAL.bd}`,
        borderBottom: isHorizontal ? `1px solid ${PAL.bd}` : "none",
      }}
    >
      {/* Nav links take the free space so the user menu pins to the far corner. */}
      <div
        style={{
          display: "flex",
          flexDirection: isHorizontal ? "row" : "column",
          flexWrap: isHorizontal ? "wrap" : "nowrap",
          alignItems: isHorizontal ? "center" : "stretch",
          gap: 4,
          flex: 1,
          minWidth: 0,
        }}
      >
        {!isHorizontal && (
          <div style={{ padding: "6px 10px 8px", fontWeight: 500, fontSize: 16, color: PAL.tp }}>
            SBOM Tool
          </div>
        )}
        {!isHorizontal && (
          <div style={{ position: "relative", padding: "0 6px 8px" }}>
            <SearchIcon style={{ position: "absolute", left: 16, top: "42%", transform: "translateY(-50%)", fontSize: 15, color: PAL.tt, pointerEvents: "none" }} />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search menu..."
              style={{ width: "100%", boxSizing: "border-box", height: 34, padding: "0 10px 0 32px", borderRadius: 8, border: `1px solid ${PAL.bd}`, background: PAL.box, color: PAL.tp, outline: "none", fontSize: 13 }}
            />
          </div>
        )}
        {(isHorizontal ? ["__all__"] : NAV_GROUPS).map((grp) => {
          const q = query.trim().toLowerCase();
          const items = offered.filter((it) => (isHorizontal || it.group === grp) && (!q || it.name.toLowerCase().includes(q)));
          if (items.length === 0) return null;
          const boxed = !isHorizontal && grp !== "Overview";
          return (
            <div key={grp} style={boxed ? { background: PAL.box, border: `1px solid ${PAL.bd}`, borderRadius: 10, padding: 5, marginBottom: 2 } : { display: "flex", flexDirection: "column" }}>
              {!isHorizontal && (
                <div style={{ padding: "6px 9px 4px", fontSize: 10, fontWeight: 600, letterSpacing: "0.08em", textTransform: "uppercase", color: PAL.tt }}>{grp}</div>
              )}
              {items.map((page) => {
                const Icon = page.Icon || FallbackIcon;
                const isActive = page.route ? route === page.route : route === HOME_ROUTE && page.navId === activeNav;
                // A section item from another page goes back to the repos page first:
                // setting ?nav= on /app/data-model would change the URL and show nothing.
                // That is a real page load, not onNavigate: on a client-side route change
                // the repos page mounts before the URL carries ?nav=, reads no section,
                // and writes its default (dashboard) back over it.
                // The route is read again at the click: the shell changes the URL after it
                // renders this menu, so the render's route can still name the page left
                // (T1860: Sources clicked on Connections only set ?nav= there).
                const open = () => page.navId === undefined ? (setRoute(page.route), onNavigate({ route: page.route }))
                  : currentRoute() === HOME_ROUTE ? goNav(page.navId)
                  : window.location.assign(homeURL(page.navId));
                return (
                  <button
                    key={page.xuid}
                    onClick={open}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: 10,
                      width: "100%",
                      padding: "8px 10px",
                      borderRadius: 7,
                      border: "none",
                      cursor: "pointer",
                      background: isActive ? PAL.accBg : "transparent",
                      color: isActive ? PAL.acc : PAL.ts,
                      fontSize: 13.5,
                      fontWeight: isActive ? 500 : 400,
                      textAlign: "left",
                      whiteSpace: "nowrap",
                      transition: "background 0.15s ease, color 0.15s ease",
                    }}
                    onMouseEnter={(e) => { if (!isActive) { e.currentTarget.style.background = PAL.hover; e.currentTarget.style.color = PAL.tp; } }}
                    onMouseLeave={(e) => { if (!isActive) { e.currentTarget.style.background = "transparent"; e.currentTarget.style.color = PAL.ts; } }}
                  >
                    <Icon style={{ fontSize: 18, color: isActive ? PAL.acc : PAL.tt }} />
                    <span>{page.name}</span>
                  </button>
                );
              })}
            </div>
          );
        })}
      </div>

      {/* App-user menu — corner-pinned: far right (top) / bottom (left/right). */}
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: isHorizontal ? "flex-end" : "center",
          flexShrink: 0,
          paddingTop: isHorizontal ? 0 : 8,
          marginTop: isHorizontal ? 0 : 4,
          borderTop: isHorizontal ? "none" : `1px solid ${PAL.bd}`,
        }}
      >
        <AppUserMenu appXUID={appXUID} edgeXUID={edgeXUID} />
      </div>
    </nav>
  );
}
