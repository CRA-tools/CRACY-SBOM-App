// The connections feeding this app — the same Connections tool the console
// uses, not a smaller copy of it.
//
// This page is YOURS: it lives in pagesrc/ and is preserved across re-scaffolds,
// so restyle it, move it, or delete it. The surface it renders is a PLATFORM
// artifact (app/lib/datumspace-components.js) and IS refreshed on every edge
// start — so fixes and new protocols arrive without you doing anything.
//
// It is the whole surface: the list, the "New Connection" protocol picker, and
// every per-protocol wizard. Those are three separate ROUTES in the console;
// here they are one component that moves between them on this page's own query
// string (?conn=…). Nothing to wire — but it is why this page must stay a real
// route rather than being rendered inside a modal.
//
// SCOPE. This one really is limited to the app: the listing sends the app's
// XUID and the edge filters on owner_app_folder, so it shows the connections
// THIS app owns, not every connection on the edge.

import { ConnectionsPage } from "@datumspace/components";
import { THEME_ROOT_CSS, THEME_UI_CSS } from "@datumspace/theme";
import type { SourceClient } from "@/app/lib/sourceClient";

export const config = { position: 91 };

export default function AppConnectionsPage({}: {
  // The generated route wrapper passes natsClient to every page, so it is part
  // of the contract even though the surface does not use it — it takes its
  // transport from DataRequestContext instead.
  natsClient?: SourceClient;
  appXUID?: string;
  edgeXUID?: string;
  pageXUID?: string;
  isEditing?: boolean;
}) {
  return (
    <div className="sm-page">
      <style>{THEME_ROOT_CSS}</style>
      <style>{THEME_UI_CSS}</style>

      <div className="sm-head">
        <div className="sm-headtext">
          <h1>Connections</h1>
          <p>
            The data sources this app owns on this edge — add them, edit them,
            and see whether they are up.
          </p>
        </div>
      </div>

      {/* Takes its edge, its app and its transport from the app shell
          (DataRequestContext + HostIdentityContext in app/app/layout.tsx), so
          it needs no props. */}
      <ConnectionsPage />
    </div>
  );
}
