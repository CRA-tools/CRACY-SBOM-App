"use client";

// Generated route for "Repos". Mounts the page from pagesrc/repos/ with the live
// client from the app shell. Regenerated on each save.
import Page from "@pagesrc/repos/page";
import { useSourceClient } from "@/app/lib/clientContext";
import { APP_CONFIG } from "@/app.config";

export default function PageRoute() {
  const client = useSourceClient();
  return (
    <Page
      natsClient={client}
      edgeXUID={APP_CONFIG.edgeXUID}
      appXUID={APP_CONFIG.appXUID}
      pageXUID="app-1779375449192679936-repos"
      isEditing={false}
    />
  );
}
