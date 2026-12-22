"use client";

// Generated route for "Data Model". Mounts the page from pagesrc/data-model/ with the live
// client from the app shell. Regenerated on each save.
import Page from "@pagesrc/data-model/page";
import { useSourceClient } from "@/app/lib/clientContext";
import { APP_CONFIG } from "@/app.config";

export default function PageRoute() {
  const client = useSourceClient();
  return (
    <Page
      natsClient={client}
      edgeXUID={APP_CONFIG.edgeXUID}
      appXUID={APP_CONFIG.appXUID}
      pageXUID="t29e8f63c18e04e429c264735d52f7522"
      isEditing={false}
    />
  );
}
