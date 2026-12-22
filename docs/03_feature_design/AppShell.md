---
entity: AppShell
module: Navigation
status: built
requirements: [R-206]
sources:
  - pagesrc/app-menu-layout/page.tsx
  - pagesrc/repos/page.tsx
  - pagesrc/connections/page.tsx
  - pagesrc/data-model/page.tsx
  - pagesrc/login-page/page.tsx
  - pagesrc/welcome/page.tsx
  - app.pages.json
  - app/lib/menuItems.ts
depends_on: []
decisions: []
updated: 2026-12-18
---

# AppShell

The menu and page routing: every app section except Data Model and Connections is
one page (`repos`, the home page) switched by a `?nav=` query parameter.

## Fields

Menu entries (`pagesrc/app-menu-layout/page.tsx:52-65`), grouped Overview,
Inventory, Findings, Data, Platform:

| Group | Entry | Target |
|---|---|---|
| Overview | Dashboard | `repos?nav=dashboard` |
| Inventory | Products, Sources, Add Repo, Add SBOM, AI Models | `nav=products`, `repos`, `addrepo`, `addsbom`, `ai-models` |
| Findings | Vulnerabilities, Threat Intel, Remediation | `nav=vulns`, `threat`, `remediation` |
| Data | Feeds, Export SBOM | `nav=feeds`, `export` |
| Platform | Data Model, Connections | the `data-model` and `connections` pages |

## Rules

- `goNav` pushes `?nav=<id>` and fires `popstate` (menu, `:83-90`); the repos page
  listens and switches section (`pagesrc/repos/page.tsx`, the home page's `popstate` effect). Valid ids are
  the home page's sections, `NAV_ITEMS` in `app/lib/homeSections.ts`; `homeSection` reads one, and anything
  else opens the Dashboard.
- The page reads `?nav=` on first render rather than defaulting to the Dashboard, so
  deep links survive React's double effect run in development.
- The menu is a left sidebar (`config = { position: "left" }`). The platform's menu
  shell passes it `pages`, `currentPageXuid`, `onNavigate`, `position` (always
  `"left"`, the column it draws the menu in; otdots-ent REQ-002 APP-154), `appXUID`
  and `edgeXUID`; the page types them (`MenuProps`, `position` optional, so the
  shell type-checks against it with or without `position`) and its items
  (`NavItem`: a `navId` section of the repos page, or a `route` of its own), so
  `tsc --noEmit` reads no error in the page or in the shell it is rendered by
 .
- `connections` and `data-model` render the platform's own Connections tool and
  TagSpace editor, scoped to this app. `login-page` is the app's old sign-in page
  (`config = { role: "login" }`): the platform retired it
  and routes it nowhere, but it is still type-checked, so its props, submit handler
  and style objects are typed; removing it is the app owner's choice. `welcome` is
  the scaffold's default page; the app's home is `repos` (`app.pages.json`).
- The platform files (`app/lib/*` and the shell) are committed as the OtDots
  scaffolder writes them (last refreshed 2026-12-18); the app never edits them by hand.
  The edge rewrites them in the building organisation's checkout at every start, but
  an organisation that only enabled the app builds the committed files, so a platform
  change to the shell reaches it only with a version holding such a commit. With it
  `tsc --noEmit` no longer reads the `app/lib/nats.ts` error.
- **The reference organisation's maintainer lands on Connections** (a platform rule
  the app carries: otdots-ent REQ-005 D318 (4), T2129; no sbom requirement of its own):
  a person holding the *Reference data maintainer* role there is given view of the
  `connections` page alone (what they may do on it follows the role's Connections and
  values · Change: edit, start and stop the feed connections). The shell
  (`app/lib/appAccess.tsx`, `connections_page`) opens the app on it. Before the refresh
  the shell said *Nothing in CRACY SBOM is given to you yet* to that person.
- **The menu offers only what the person may open**: the shell passes
  the menu only the pages the person may view, and `offeredItems`
  (`app/lib/menuItems.ts`) keeps a section item (`?nav=`) while the home page `repos` is
  among them and a page item (Data Model, Connections) while its own route is. So the
  reference maintainer's menu lists Connections alone; a person given every page sees
  every item, as before. Until T2135 the menu listed all thirteen items to everyone and
  the edge refused the pages not given (*not authorized for this page*). Hiding `repos`
  from the menu would now hide its sections too. Proof: `scripts/unit/menuItems.test.mjs`;
  in a browser SB18's setup (the maintainer's Connections page).

## Relationships

- All sections share one `useSbomData` hook, so moving between them does not reload
  the scan data (`pagesrc/repos/page.tsx:1780`).
