"use client";

// Generated route for "Connections". Mounts the page from pagesrc/connections/ with the live
// client from the app shell. Regenerated on each save.
import Page from "@pagesrc/connections/page";
import { useSourceClient } from "@/app/lib/clientContext";
import { APP_CONFIG } from "@/app.config";

export default function PageRoute() {
  const client = useSourceClient();
  return (
    <Page
      natsClient={client}
      edgeXUID={APP_CONFIG.edgeXUID}
      appXUID={APP_CONFIG.appXUID}
      pageXUID="tc3e3555893094c12bdb9375386225f9c"
      isEditing={false}
    />
  );
}
