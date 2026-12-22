// The app's data model — the full TagSpace editor, the same one the console uses.
//
// This page is YOURS: it lives in pagesrc/ and is preserved across re-scaffolds,
// so restyle it, move it, or delete it. The editor it renders is a PLATFORM
// artifact (app/lib/datumspace-components.js) and IS refreshed on every edge
// start — so fixes and new features arrive without you doing anything.
//
// It is the editor itself, not a copy of it. The components are compiled once in
// the platform repo and shipped here as a bundle, which is why there is no
// second, smaller tag editor to drift out of step with the console's.
//
// SCOPE. The tree IS this app's folder: its contents are the top-level rows,
// and everything listed can be changed. Nothing else is shown — not shared
// (non-app) tags, not other apps' folders, not tags this app borrows; the
// platform TagSpace is where those are seen. Search finds this app's tags only.
// The folder itself is named after the app and is changed only by renaming the
// app. Every change is sent on this
// app's own subjects (app/lib/appRoute.ts), so the edge checks the signed-in app
// user and that what is being changed belongs to this app. The platform console
// shows the same editor read-only: the data model is edited here.

import { TagSpacePage } from "@datumspace/components";
import { THEME_ROOT_CSS, THEME_UI_CSS } from "@datumspace/theme";
import type { SourceClient } from "@/app/lib/sourceClient";

export const config = { position: 90 };

export default function DataModelPage({
  isEditing,
}: {
  // The generated route wrapper passes natsClient to every page, so it is part
  // of the contract even though the editor does not use it — it takes its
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
          <h1>Data model</h1>
          <p>
            The TableSpaces this app owns — create them, add columns, and edit
            scripts. Changes here are live; author them in <code>datum/</code> and
            apply with <code>node scripts/otdots/datum.mjs apply</code> when you want them in git.
          </p>
        </div>
      </div>

      {/* The editor takes its transport and its edge from the app shell
          (DataRequestContext + HostIdentityContext in app/app/layout.tsx), so it
          needs no props for either. isEditable mirrors the page's own edit mode. */}
      <TagSpacePage isEditable={isEditing !== false} />
    </div>
  );
}
