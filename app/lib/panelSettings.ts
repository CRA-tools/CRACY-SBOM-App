"use client";

// Panel settings — per-user chart configuration, Grafana style.
//
// A page author's props are DEFAULTS, not the final word: when a chart carries
// a `panelId`, the end user can open the panel editor and change visualization,
// axes, series styling, thresholds and which tags are plotted. Their choices
// persist in an app-owned `Panel Settings` TableSpace (wide_transactional) and
// resolve as a three-layer merge:
//
//     code props  →  shared default (username = "")  →  this user's override
//
// Nothing a user does edits page source; "reset" deletes their row; a page
// without `panelId` (or an app without the TableSpace) renders exactly as
// before — the feature is purely additive.
//
// Storage rides the existing record-CRUD path (`ts_record_*` via the AppNode),
// so reads and writes inherit the app's grant gating — no new authorization
// surface. Rows: { panel_key: "<page_xuid>:<panel_id>", username, settings_json,
// updated_at, updated_by }.

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { SourceClient } from "./sourceClient";
import { sessionUser } from "./session";
import { APP_CONFIG } from "../../app.config";

/** Per-series styling override, keyed by the series key (tagXUID || tagName). */
export interface SeriesOverride {
  color?: string;
  kind?: "line" | "area" | "bar" | "stacked-bar" | "scatter";
  step?: boolean;
  axis?: "left" | "right";
}

export interface PanelThreshold {
  from?: number;
  to?: number;
  color: string;
  label?: string;
}

/** The persistable subset of chart configuration. Every field is optional —
 *  an absent field falls through to the layer below (shared default, then
 *  the page's props). */
export interface PanelSettings {
  title?: string;
  unit?: string;
  unitRight?: string;
  kind?: "line" | "area" | "bar" | "stacked-bar" | "scatter";
  /** number pins the axis; null explicitly RESTORES auto (clearing a
   *  prop-set bound — undefined would be dropped by JSON). */
  yMin?: number | null;
  yMax?: number | null;
  yScale?: "linear" | "log";
  /** Fixed places on the readout; null explicitly restores auto (the rule). */
  digits?: number | null;
  hideLegend?: boolean;
  thresholds?: PanelThreshold[];
  seriesOverrides?: Record<string, SeriesOverride>;
  /** Tags the user ADDED to the panel (by name, resolved per machine). */
  extraSeries?: { tagName: string; color?: string; axis?: "left" | "right" }[];
  /** Keys of prop-defined series the user removed. */
  removedSeries?: string[];
  /** SQL-like text (see queryText.ts) replacing the chart's auto-built
   *  fetchRaw/fetchAgg query verbatim. null explicitly clears an override
   *  (restores auto), same convention as yMin/yMax. */
  queryOverride?: string | null;
  /** PanelGrid layout: grid position per panelId (12-col units). Stored in a
   *  dedicated `<page-scope>:__layout.<gridId>` row, not on chart rows. */
  layout?: Record<string, { x: number; y: number; w: number; h: number }>;
}

/** Layered merge: `over` wins field-by-field; seriesOverrides merge per key. */
export function mergePanelSettings(
  base: PanelSettings | null,
  over: PanelSettings | null,
): PanelSettings | null {
  if (!base) return over;
  if (!over) return base;
  const out: PanelSettings = { ...base, ...over };
  if (base.seriesOverrides || over.seriesOverrides) {
    out.seriesOverrides = { ...base.seriesOverrides };
    for (const [k, v] of Object.entries(over.seriesOverrides ?? {})) {
      out.seriesOverrides[k] = { ...out.seriesOverrides[k], ...v };
    }
  }
  return out;
}

/** The signed-in person, as this app's session names them (lib/session.ts).
 *  Null when there is no app session (e.g. the console's own render path). */
export function currentAppUsername(): string | null {
  return sessionUser(APP_CONFIG.appXUID)?.username || null;
}

/** Name of the app-owned settings TableSpace. Provisioned once per app (see
 *  the OtDots app guide); when absent the whole feature degrades to
 *  props-only rendering and the editor stays hidden. */
export const PANEL_SETTINGS_TS_NAME = "Panel Settings";

/** Row identity for edit/delete: wide_transactional rows are located by the
 *  surrogate `_seq` PK; graph rows by `xuid`. Capture whichever the reply has. */
type RowID = { key: "_seq" | "xuid"; value: unknown };
type SettingsRow = { id?: RowID; username: string; settings: PanelSettings };

// The settings TableSpace lookup is one catalog call per page load, not one
// per chart — memoize per client.
const tsLookup = new WeakMap<object, Promise<string | null>>();

function findSettingsTS(client: SourceClient): Promise<string | null> {
  let p = tsLookup.get(client as unknown as object);
  if (!p) {
    p = client
      .tagCatalog()
      .then((cat) => cat.find((ts) => ts.name.toLowerCase() === PANEL_SETTINGS_TS_NAME.toLowerCase())?.xuid ?? null)
      .catch(() => null);
    tsLookup.set(client as unknown as object, p);
  }
  return p;
}

export interface PanelSettingsAPI {
  /** shared default ⊕ user override (props are merged by the chart itself). */
  settings: PanelSettings | null;
  /** The settings TableSpace exists and is readable — the editor may show. */
  available: boolean;
  /** Persist for THIS user only. */
  save(s: PanelSettings): Promise<void>;
  /** Persist as the shared default (username = "") — needs edit rights. */
  saveAsDefault(s: PanelSettings): Promise<void>;
  /** Delete this user's override (falls back to shared default / props). */
  reset(): Promise<void>;
  error: string | null;
}

/** Stable page identity for the panel key. The shell's SourceClient is shared
 *  app-wide, so its pageXUID is often empty — fall back to the route's
 *  `/app/<slug>` segment, which is identical across serving modes (dev
 *  container `/dev/<app>/app/fleet`, static `/apps/<slug>/app/fleet`). */
function pageScope(pageXUID: string | undefined): string | null {
  if (pageXUID) return pageXUID;
  if (typeof window === "undefined") return null;
  const m = window.location.pathname.match(/\/app\/([^/?#]+)/);
  return m ? `app/${m[1]}` : window.location.pathname || null;
}

const NOOP: PanelSettingsAPI = {
  settings: null,
  available: false,
  save: () => Promise.reject(new Error("panel settings unavailable")),
  saveAsDefault: () => Promise.reject(new Error("panel settings unavailable")),
  reset: () => Promise.resolve(),
  error: null,
};

export function usePanelSettings(
  client: SourceClient | null,
  pageXUID: string | undefined,
  panelId: string | undefined,
): PanelSettingsAPI {
  const [tsXUID, setTsXUID] = useState<string | null>(null);
  const [shared, setShared] = useState<SettingsRow | null>(null);
  const [mine, setMine] = useState<SettingsRow | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [reloadTick, setReloadTick] = useState(0);
  const username = useMemo(() => currentAppUsername(), []);
  const scope = pageScope(pageXUID);
  const panelKey = panelId && scope ? `${scope}:${panelId}` : null;
  const seq = useRef(0);

  useEffect(() => {
    if (!client || !panelKey) return;
    const mySeq = ++seq.current;
    (async () => {
      try {
        const ts = await findSettingsTS(client);
        if (seq.current !== mySeq) return;
        setTsXUID(ts);
        if (!ts) return;
        const res = await client.queryRecords({ tablespaceXUID: ts, query: { first: 500 } });
        if (seq.current !== mySeq) return;
        let sh: SettingsRow | null = null;
        let me: SettingsRow | null = null;
        for (const r of (res.rows ?? []) as Record<string, unknown>[]) {
          if (String(r["panel_key"] ?? "") !== panelKey) continue;
          const rowUser = String(r["username"] ?? "");
          let parsed: PanelSettings;
          try {
            parsed = JSON.parse(String(r["settings_json"] ?? "{}")) as PanelSettings;
          } catch {
            continue; // a corrupt row must not take the chart down
          }
          const id: RowID | undefined =
            r["_seq"] != null ? { key: "_seq", value: r["_seq"] } : r["xuid"] ? { key: "xuid", value: r["xuid"] } : undefined;
          const row: SettingsRow = { id, username: rowUser, settings: parsed };
          if (rowUser === "") sh = row;
          else if (username && rowUser === username) me = row;
        }
        setShared(sh);
        setMine(me);
        setError(null);
      } catch (e) {
        if (seq.current === mySeq) setError(e instanceof Error ? e.message : String(e));
      }
    })();
  }, [client, panelKey, username, reloadTick]);

  const writeRow = useCallback(
    async (s: PanelSettings, asUser: string, existing: SettingsRow | null) => {
      if (!client || !tsXUID || !panelKey) throw new Error("panel settings unavailable");
      const row: Record<string, unknown> = {
        panel_key: panelKey,
        username: asUser,
        settings_json: JSON.stringify(s),
        updated_at: new Date().toISOString(),
        updated_by: username ?? "",
      };
      const res = existing?.id
        ? await client.editRecord({ tablespaceXUID: tsXUID, row: { ...row, [existing.id.key]: existing.id.value } })
        : await client.createRecord({ tablespaceXUID: tsXUID, row });
      if (res.status !== "success") throw new Error(res.message || "save failed");
      setReloadTick((n) => n + 1);
    },
    [client, tsXUID, panelKey, username],
  );

  const save = useCallback(
    async (s: PanelSettings) => {
      if (!username) throw new Error("no app session — use 'Save as default'");
      await writeRow(s, username, mine);
    },
    [writeRow, username, mine],
  );

  const saveAsDefault = useCallback(async (s: PanelSettings) => writeRow(s, "", shared), [writeRow, shared]);

  const reset = useCallback(async () => {
    if (!client || !tsXUID || !mine?.id) return;
    const res = await client.deleteRecord({ tablespaceXUID: tsXUID, row: { [mine.id.key]: mine.id.value } });
    if (res.status !== "success") throw new Error(res.message || "reset failed");
    setReloadTick((n) => n + 1);
  }, [client, tsXUID, mine]);

  // mergePanelSettings spreads into a fresh object on every call — memoized
  // so `settings` only gets a new reference when `shared`/`mine` (real
  // state, stable across unrelated re-renders) actually change. Consumers
  // downstream (TrendChart's own series/keys memoization) rely on that
  // reference staying stable to avoid re-firing their fetch effect on every
  // render regardless of whether anything about the panel actually changed.
  const settings = useMemo(() => mergePanelSettings(shared?.settings ?? null, mine?.settings ?? null), [shared, mine]);

  if (!client || !panelKey) return NOOP;
  return {
    settings,
    available: !!tsXUID,
    save,
    saveAsDefault,
    reset,
    error,
  };
}
