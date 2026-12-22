"use client";

// App roles — the roles this app's Admins make, and what each gives (platform
// REQ-005 D202, D203). For the app's Admins only: the shell answers anyone
// else with "Not available for your role", and core refuses every request of
// theirs anyway. Admin or User itself is given in the console's Settings, never
// here. Platform runtime, REGENERATED: the screen is the bundled
// AppAccessManager, compiled in the platform repository.
import { AppAccessManager } from "@datumspace/components";
import { APP_CONFIG } from "@/app.config";
import { ensureAppSession, renewAppSession } from "@/app/lib/session";
import { useAppAccessInfo } from "@/app/lib/appAccess";

const appToken = (opts?: { fresh?: boolean }) =>
  opts?.fresh ? renewAppSession(APP_CONFIG.appXUID) : ensureAppSession(APP_CONFIG.appXUID);

export default function AppRolesPage() {
  const access = useAppAccessInfo();
  return (
    <AppAccessManager
      appXUID={APP_CONFIG.appXUID}
      edgeXUID={APP_CONFIG.edgeXUID}
      view="roles"
      getToken={appToken}
      appName={APP_CONFIG.appName}
      orgName={access?.org}
    />
  );
}
