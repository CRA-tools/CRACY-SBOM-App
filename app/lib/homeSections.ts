// The home page's sections (pagesrc/repos/page.tsx, ?nav=<id>): its own section list, in order,
// and the one reader of a ?nav= value. Kept here, with no imports, so a unit test reads the list
// and the reader as the page does (scripts/unit/sbomTargets.test.mjs, T2036). The app menu's own
// list is pagesrc/app-menu-layout/page.tsx's NAV_ITEMS (docs/03_feature_design/AppShell.md).

export type NavPage = "dashboard" | "products" | "repos" | "addrepo" | "addsbom" | "vulns" | "threat" | "feeds" | "export" | "settings" | "remediation" | "ai-models";

/** The sections in the page's own list; the last (Settings) sits apart at the bottom. */
export const NAV_ITEMS: { id: NavPage; label: string; icon: string; group: string }[] = [
  { id: "dashboard", label: "Dashboard", icon: "grid", group: "Overview" },
  { id: "products", label: "Products", icon: "box", group: "Inventory" },
  { id: "repos", label: "Sources", icon: "repo", group: "Inventory" },
  { id: "addrepo", label: "Add Repo", icon: "repo", group: "Inventory" },
  { id: "addsbom", label: "Add SBOM", icon: "box", group: "Inventory" },
  { id: "ai-models", label: "AI Models", icon: "box", group: "Inventory" },
  { id: "vulns", label: "Vulnerabilities", icon: "shield", group: "Findings" },
  { id: "threat", label: "Threat Intel", icon: "flame", group: "Findings" },
  { id: "remediation", label: "Remediation", icon: "check", group: "Findings" },
  { id: "feeds", label: "Feeds", icon: "rss", group: "Data" },
  { id: "export", label: "Export SBOM", icon: "download", group: "Data" },
  { id: "settings", label: "Settings", icon: "settings", group: "Settings" },
];

/** The section a ?nav= value (or #hash) names, trimmed; "" when it names none, so the caller keeps
 *  its page (or opens the Dashboard on the first render). */
export function homeSection(raw: string | null | undefined): NavPage | "" {
  const v = String(raw ?? "").trim();
  return NAV_ITEMS.some((n) => n.id === v) ? (v as NavPage) : "";
}
