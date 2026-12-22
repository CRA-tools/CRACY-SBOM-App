"use client";

// Next route for the welcome page. Reads the live client from the app shell and
// mounts the page component from pagesrc/welcome/. Authored pages get the same
// wrapper shape under app/app/<slug>/.
import Page from "@pagesrc/welcome/page";
import { useSourceClient } from "@/app/lib/clientContext";
import { APP_CONFIG } from "@/app.config";

export default function WelcomeRoute() {
  const client = useSourceClient();
  return (
    <Page
      natsClient={client}
      edgeXUID={APP_CONFIG.edgeXUID}
      appXUID={APP_CONFIG.appXUID}
      pageXUID="welcome"
      isEditing={false}
    />
  );
}
