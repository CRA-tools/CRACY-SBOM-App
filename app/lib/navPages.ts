// navPages — the SINGLE source of truth for which registry pages are navigation
// items, and which page the app lands on (its effective "home"). Every nav
// surface (the flat fallback nav, the wired menu-page shell, the AppShell
// abstraction) and the /app landing route derive from here so they can never
// disagree. Applies to the standalone app (dev server at /dev/<app_xuid>/ and
// static deploy at /apps/<slug>/).
//
// Two concepts:
//
//   NAV ITEMS (navRegistryPages / navMenuItems) — what shows in the menu:
//     1. CHROME never appears — the menu layout (page_type "layout") and the
//        login screen (page_type "login-layout").
//     2. Pages hidden via configure_menu (hiddenFromMenu) drop out.
//     3. The excluded slug (the menu page importing this list) drops out.
//     4. The WELCOME starter page drops out ONCE any other content page exists.
//        A brand-new app shows Welcome until real pages are added; after that it
//        is reachable via the header "Home" crumb / landing, not the nav.
//
//   HOME (homePage / homeSlug) — where the app lands (/app), REQ-002 APP-109 (4):
//     The page marked isHome, unless that is the starter Welcome without
//     homeChosen and the app has a page of its own (not a starter, not chrome,
//     not hidden, not the Admin pages) — then its first own page. The edge
//     applies the same rule (appscaffold.RegistryHomeSlug), so the app and its
//     Apps card name the same page.
//
// pageType/hiddenFromMenu/isHome are absent on registries written before those
// fields existed → such a page is treated as a visible content page (prior
// behavior). Chrome pages are then still caught by their well-known slugs
// ("app-menu-layout", "login-page") so old apps degrade safely.

import { APP_CONFIG } from "../../app.config";

export type RegistryPage = {
  slug: string;
  name: string;
  pageXUID: string;
  isHome?: boolean;
  homeChosen?: boolean;
  pageType?: string;
  hiddenFromMenu?: boolean;
};

// The seeded starter page's slug (see the scaffold template + AppNode.Init).
const STARTER_SLUG = "welcome";
// The platform's starter pages: the template's pagesrc/ folders and the Default
// page. The Go copy is appscaffold.StarterSlugs (a test holds the two together).
export const STARTER_SLUGS = ["welcome", "default", "data-model", "connections"];
const CHROME_TYPES = new Set(["layout", "login-layout"]);
// Well-known chrome slugs — a fallback for registries that predate `pageType`.
const CHROME_SLUGS = new Set(["app-menu-layout", "login-page"]);

function isChrome(p: RegistryPage): boolean {
  return CHROME_TYPES.has(p.pageType || "") || CHROME_SLUGS.has(p.slug);
}

/** Content pages (chrome excluded), in registry order. */
export function contentPages(): RegistryPage[] {
  return APP_CONFIG.pages.filter((p) => !isChrome(p));
}

/** Registry pages that should appear as nav items, in registry order. */
export function navRegistryPages(excludeSlug?: string): RegistryPage[] {
  const eligible = APP_CONFIG.pages.filter(
    (p) => !isChrome(p) && !p.hiddenFromMenu && p.slug !== excludeSlug,
  );
  const hasOtherContent = eligible.some((p) => p.slug !== STARTER_SLUG);
  return eligible.filter((p) => !(p.slug === STARTER_SLUG && hasOtherContent));
}

/** The nav list mapped into the menu-component prop shape (`page_type`/`hidden_from_menu`). */
export function navMenuItems(excludeSlug?: string) {
  return navRegistryPages(excludeSlug).map((p) => ({
    xuid: p.pageXUID,
    name: p.name,
    route: p.slug,
    page_type: p.pageType || "source",
    hidden_from_menu: false,
  }));
}

function isOwnPage(p: RegistryPage): boolean {
  return !isChrome(p) && !p.hiddenFromMenu && p.slug !== "access" && !STARTER_SLUGS.includes(p.slug);
}

/** The app's effective home page in a registry (the rule above); undefined when
 * no page is marked isHome. */
export function homePage(registry: RegistryPage[] = APP_CONFIG.pages): RegistryPage | undefined {
  const marked = registry.find((p) => p.isHome);
  if (!marked || marked.slug !== STARTER_SLUG || marked.homeChosen) return marked;
  return registry.find(isOwnPage) ?? marked;
}

/** The page to land on among `pages` (content pages, or the ones a person may
 * view): the home when it is among them, else the first non-Welcome page, else
 * the first. */
export function landingPage(pages: RegistryPage[], registry: RegistryPage[] = APP_CONFIG.pages): RegistryPage | undefined {
  const home = homePage(registry);
  return (
    (home && pages.find((p) => p.slug === home.slug)) ?? pages.find((p) => p.slug !== STARTER_SLUG) ?? pages[0]
  );
}

/** Slug of the page the app should land on (its effective home). "" when no pages. */
export function homeSlug(): string {
  return landingPage(contentPages())?.slug ?? "";
}
