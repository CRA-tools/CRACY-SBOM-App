"use client";

// Data-client seam for the prebuilt @datumspace components (DataTable,
// ChartView). The bundle imports useDataRequest from THIS path (it externalizes
// it), so the components share the app's DataRequestContext instance — that's
// what lets them fetch through this app's own NATS connection instead of the
// platform's provider tree. The app shell (app/app/layout.tsx) provides the
// value; this path mirrors the frontend's so the bundle resolves with no
// rewriting.

import { createContext, useContext } from "react";
import type { NatsConnection } from "nats.ws";

export interface DataResponse<T = unknown> {
  status: string;
  msg: string;
  data: T | null;
  error: string | null;
}

export type DataRequestFn = (
  subject: string,
  payload: Record<string, unknown>,
  options?: { stream?: boolean; headers?: unknown }
) => Promise<DataResponse>;

export const DataRequestContext = createContext<DataRequestFn | null>(null);

export function useDataRequest(): DataRequestFn {
  const injected = useContext(DataRequestContext);
  if (!injected) {
    throw new Error(
      "useDataRequest: no DataRequestContext provider — the app shell (app/app/layout.tsx) must wrap routes in <DataRequestContext.Provider>"
    );
  }
  return injected;
}

// ---------------------------------------------------------------------------
// Host identity — the edge these pages work against
// ---------------------------------------------------------------------------
//
// The prebuilt TagSpace editor was written for the console route
// /namespace/<edge>/<xuid>/..., and reads the edge from it. This app has no such
// URL: its page is /app/data-model and the edge comes from APP_CONFIG.
//
// It lives in THIS module because the bundle externalizes this path — so the
// context object the app shell provides is the very one the bundle reads. A
// context compiled into the bundle would be a different object, the provider
// would silently do nothing, and the editor would look like it had simply
// failed to load its data.
//
// Mirrors frontend/app/(main)/app/components/dataRequest.tsx. The console's
// useEdgeXuid falls back to the route param; here there is no route to fall back
// to, so a missing provider yields "" and the editor shows nothing rather than
// guessing at an edge.

export interface HostIdentity {
  /** The edge whose tags are being edited. */
  edgeXuid: string;
  /**
   * This app. It is what narrows an edge-wide listing to the app's own objects
   * — `edge_list_connections` takes an `app_xuid` and filters on
   * `owner_app_folder`. A surface that forgets to send it does not fail; it
   * quietly lists the whole edge.
   */
  appXuid?: string;
  /**
   * May this viewer manage the app's connections? The console answers from the
   * platform user; the app shell resolves it from what the person holds in
   * the app (/auth/me: an Admin, or Development: control — the edge's gate
   * for a connection write) and states it here.
   */
  canManageConnections?: boolean;
  /**
   * May this viewer change the app's data model — the edge's `buildsModel`
   * (gateModelWrite: an Admin, or Development: control)? Its own field so it
   * cannot drift with the connection rule. Only `true` offers a copy's Set
   * value and Reset to default (platform REQ-005 D235); undefined is not yet
   * known.
   */
  canWriteModel?: boolean;
  /**
   * This app's own folder — what tells the editor which rows this app may
   * change and which it only borrows. null/absent means not loaded yet: every
   * row stays read-only until the shell has it.
   */
  appFolderXuid?: string | null;
  /**
   * This organisation holds the app but did not build it (its App row names a
   * template_org). With per-org copies removed (REQ-005 D195 (9)) the app's
   * data model is its builder's and the org's connections are its own: the
   * editor then offers binding a connection to the app's existing tags, and no
   * creating, renaming, moving or deleting a tag. Absent = the org builds it.
   */
  appIsCopy?: boolean;
  /**
   * This existing app has no checkout on the edge (app_get_metadata's
   * checkout_missing, REQ-002 APP-133): a Data Model change is saved live but
   * reaches no datum/ file, and the page's note says so. Absent = it has one.
   */
  checkoutMissing?: boolean;
  /**
   * The host asked for the folder and was not told. Distinguishes "could not
   * load" from "loading", so the editor can say which — and retryAppFolder asks
   * again.
   */
  appFolderFailed?: boolean;
  retryAppFolder?: () => void;
  /**
   * The app shell's own bus connection (org-scoped, the app user's session),
   * lent to the bundled editors for SUBSCRIBING ONLY: a connection wizard's
   * browse session shows its live values through it (REQ-005 D170,
   * 2026-10-06). Requests never use it — they keep going through
   * DataRequestContext, which routes them through the app. Absent in the
   * console, whose own NatsProvider connection is used.
   */
  liveConnection?: NatsConnection | null;
  /**
   * The signed-in member's membership XUID (the app-user token's `sub`). It
   * names the subject the app relays this member's browse sessions on
   * (`livedata.edge.<e>.node.<app>.member.<member>.<handle>.v`), the one
   * livedata subject the member's session may subscribe.
   */
  memberXuid?: string;
  /**
   * The shell's own live-value subscription (its SourceClient's `subscribe`),
   * lent to the bundled TagSpace view's live reader (REQ-005 D317, 2026-12-13):
   * the leased `app_live_watch` with `relay: true`, the member's relay
   * subjects, renewal and the legacy fallback, all kept in the shell. It
   * returns the function that stops the watch. Absent in the console and
   * until the shell has connected; the reader then shows no live value.
   */
  liveSubscribe?: HostLiveSubscribe;
}

export const HostIdentityContext = createContext<HostIdentity | null>(null);

export function useEdgeXuid(): string {
  return useContext(HostIdentityContext)?.edgeXuid ?? "";
}

export function useAppXuid(): string {
  return useContext(HostIdentityContext)?.appXuid ?? "";
}

export function useCanManageConnections(): boolean | undefined {
  return useContext(HostIdentityContext)?.canManageConnections;
}

export function useCanWriteModel(): boolean | undefined {
  return useContext(HostIdentityContext)?.canWriteModel;
}

/**
 * Always true here: this module is only ever the APP's copy of the seam. The
 * console's copy answers from whether a host injected an app identity. Mirrors
 * frontend/app/(main)/app/components/dataRequest.tsx — the bundle imports these
 * names from this path, so every export there must exist here.
 */
export function useIsAppHost(): boolean {
  return !!useContext(HostIdentityContext)?.appXuid;
}

/** See HostIdentity.appIsCopy. */
export function useAppIsCopy(): boolean {
  return !!useContext(HostIdentityContext)?.appIsCopy;
}

/** See HostIdentity.checkoutMissing. */
export function useAppCheckoutMissing(): boolean {
  return !!useContext(HostIdentityContext)?.checkoutMissing;
}

export function useAppFolderXuid(): string | null {
  return useContext(HostIdentityContext)?.appFolderXuid || null;
}

/** See HostIdentity.appFolderFailed — whether the folder could not be loaded, and how to ask again. */
export function useAppFolderLoad(): { failed: boolean; retry?: () => void } {
  const host = useContext(HostIdentityContext);
  return { failed: !!host?.appFolderFailed, retry: host?.retryAppFolder };
}

/**
 * What a browse session's live values need from an app host: the connection
 * to subscribe on and who is subscribing. null in the console (no app host), or
 * while the shell has not connected yet.
 */
export interface HostLive {
  connection: NatsConnection | null;
  appXuid: string;
  memberXuid: string;
}

/** See HostIdentity.liveConnection / memberXuid. */
export function useHostLive(): HostLive | null {
  const host = useContext(HostIdentityContext);
  if (!host?.appXuid) return null;
  return {
    connection: host.liveConnection ?? null,
    appXuid: host.appXuid,
    memberXuid: host.memberXuid ?? "",
  };
}

/** One live value the shell's subscription hands the reader (REQ-005 D317). */
export interface HostLiveUpdate {
  tagXUID: string;
  value: unknown;
  timestamp?: number;
  tablespaceXUID?: string;
}

/** See HostIdentity.liveSubscribe. */
export type HostLiveSubscribe = (
  tablespaceXUIDs: string[],
  onUpdates: (updates: HostLiveUpdate[]) => void,
) => () => void;

/** See HostIdentity.liveSubscribe — undefined in the console and until the shell connects. */
export function useHostLiveSubscribe(): HostLiveSubscribe | undefined {
  return useContext(HostIdentityContext)?.liveSubscribe;
}
