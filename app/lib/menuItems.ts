// The SBOM menu's items that this person may open (platform REQ-005 D318 (4), otdots-ent T2135).
// The shell passes the menu only the pages the person may view (`canViewPage` on core's
// grants), so a section item (?nav=) is offered while the home page that holds the sections
// is among them, and a page item while its own route is. The reference organisation's
// Reference data maintainer is given the `connections` page alone: the menu then lists
// Connections alone, never sections and pages the edge would refuse.

/** The page names the menu-page contract passes (route = the page's slug). */
export type OfferedPage = { route: string };

/** items, keeping a section item (navId) only when homeRoute is passed, and a page item
 * (route) only when its route is. */
export function offeredItems<T extends { navId?: string; route?: string }>(items: T[], pages: OfferedPage[] | undefined, homeRoute: string): T[] {
  const routes = new Set((pages || []).map((p) => p.route));
  return items.filter((it) => routes.has(it.route ?? homeRoute));
}
