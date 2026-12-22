"use client";

// TrendChart — the app-native history chart for source pages.
//
// Rendering is ECharts (see ./echartsBase). Everything else — the data plane —
// rides the app's own SourceClient (`page_query_data` via the AppNode), so it
// works under the app-user NATS allow-list: no console subjects, no route
// params.
//
// THE DIVISION OF LABOUR (the thing to preserve when editing this file):
//
//   • ClickHouse does the arithmetic. Bucketing, per-series statistics and
//     group-by are aggregate queries; the browser never loops over raw rows to
//     produce a number.
//   • The browser does layout only — scales, ticks, marks.
//
// Capabilities:
//   • TIME-DOMAIN window — pan/zoom operate on a {from,to} range, not row
//     indices (change events are irregularly spaced, so a row window distorts
//     the x-axis). Wheel-zoom and drag-pan are handled natively and SET the
//     shared range, which re-queries the server — a client-side buffer filter
//     would mean more client work and no bucketed zoom-out. (The dataZoom
//     minimap/brush strip was removed 2026-08-04 — see datumedge/internal/appscaffold/template/app/lib/trendChart.tsx.)
//   • Raw/aggregated is always automatic, no manual toggle: the fetch effect
//     checks the visible window's real row count via sharedCount before each
//     fetch and picks raw when it fits under maxPoints, aggregated
//     (toStartOfInterval + avg/min/max, average line + shaded min/max band)
//     when it doesn't — re-evaluated on every zoom/pan.
//   • Dual Y axis (`series[].axis`), log scale (`yScale`), mark kinds
//     (line/area/bar/stacked-bar/scatter), group-by fan-out, thresholds.
//   • xuid → row-key resolution (rows are keyed by tag NAME; the reply's
//     `columns` map bridges) — done internally so pages can pass tag XUIDs.
//
// Usage (source page):
//   import { TrendChart } from "@datumspace/widgets";
//   <TrendChart tablespaceXUID={TS} title="Spindle Speed" unit="rpm"
//     series={[{ tagXUID: SPINDLE_RPM, name: "RPM" }]} yMin={0} />

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useSourceClient } from "./clientContext";
import type { SourceClient } from "./sourceClient";
import { fmtNum, fmtSI, fmtSIRes, fmtValue, snapIntervalSec } from "./format";
import { isRelativeRange, resolveRange, useTimeRange, type TimeRange } from "./timeRange";
import { CHART_FONT, EChart, downloadChartPng, themeColors, type EChartHandle } from "./echartsBase";
import { astQueryToSql, simpleSelectFields, sqlToAstQuery, withLiveTimeWindow, type AstQuery } from "./queryText";
import { usePanelSettings, type PanelSettings } from "./panelSettings";
import { PanelEditor, type EditorSeriesRow, type PanelDefaults } from "./panelEditor";

/** Mark type. Mirrors the console tagspace chart, minus pie (a categorical
 *  aggregation, not a time series — use CategoryChart for that). */
export type TrendKind = "line" | "area" | "bar" | "stacked-bar" | "scatter";

export interface TrendSeries {
  /** Tag XUID (from the data model / subscribe results). Resolved to the
   *  reply's row key internally. */
  tagXUID?: string;
  /** Tag NAME (query-reply column name, e.g. "Spindle Speed"). Use this for
   *  fleet pages where the same signal has a different xuid per machine but a
   *  consistent name — pair with VariablePicker swapping tablespaceXUID. */
  tagName?: string;
  /** Legend label; defaults to tagName, then tagXUID. */
  name?: string;
  color?: string;
  /** Step (staircase) interpolation — use for counters and discrete-ish
   *  numerics; smooth lines imply values that never existed. */
  step?: boolean;
  /** Per-series mark override (defaults to the chart's `kind`). */
  kind?: TrendKind;
  /** Bind to the left (default) or right Y axis — for mixing units, e.g.
   *  spindle speed in rpm against load in %. */
  axis?: "left" | "right";
}

/** Coloured band drawn behind the series, e.g. load > 80% is trouble. */
export interface TrendThreshold {
  from?: number;
  to?: number;
  color: string;
  label?: string;
}

/** Stable identity for a series (xuid wins; name otherwise). */
function seriesKey(s: TrendSeries): string {
  return s.tagXUID || s.tagName || "";
}

/** Exposed to PanelEditor's Run button: `run` executes arbitrary query text
 *  against the LIVE time window and, only on success, replaces the chart's
 *  plotted data — a parse or backend failure leaves whatever was already
 *  rendered untouched and just reports the error back to the caller, so a
 *  bad draft never blanks a working chart. Nothing here touches persisted
 *  settings; `revert` drops back to whatever the saved/default config would
 *  render (used when the editor closes without saving). */
export interface RunQueryAPI {
  run: (sqlText: string) => Promise<{ ok: true } | { ok: false; error: string }>;
  revert: () => void;
}

export interface TrendChartProps {
  tablespaceXUID: string;
  series: TrendSeries[];
  /** Pass the page's natsClient explicitly, or omit to use the shared context. */
  natsClient?: SourceClient | null;
  title?: string;
  unit?: string;
  /** Right-axis unit label, when `series[].axis: "right"` is used. */
  unitRight?: string;
  /** Plot height in px (default 220). */
  height?: number;
  yMin?: number;
  yMax?: number;
  /** Linear (default) or logarithmic value axis. */
  yScale?: "linear" | "log";
  /** Fixed decimal places on the last-value readout. Unset (the default):
   *  the display rule, up to 6 places, trailing zeros dropped (DATA-109). */
  digits?: number;
  /** Time column. Omit for AUTO: ingest time (`_system_ts`, the indexed
   *  column) with a ONE-TIME fallback to event time (`_timestamp`) if the
   *  first load finds nothing — which is what imported history needs. Set it
   *  explicitly to pin the axis and disable the fallback. */
  timeField?: string;
  /** Standalone auto-refresh, ms — used only OUTSIDE a TimeRangeProvider. */
  refreshMs?: number;
  /** Optional AST filter AND-merged with the window filter. */
  filter?: unknown;
  /** Fixed range for this chart (otherwise: provider range, else "last 1h"). */
  timeRange?: TimeRange;
  /** Inside a provider, write pan/zoom back to the shared range (default true). */
  syncRange?: boolean;
  /** Raw-row cap per window (default 24,000; single request, no pagination).
   *  Also the raw/aggregated cutover threshold: the chart fetches raw when
   *  the visible window's real row count is at or under this, aggregated
   *  (bucketed avg/min/max) otherwise — re-checked on every zoom/pan, always
   *  automatic, no manual toggle. */
  maxPoints?: number;
  /** Hide the legend row (default false). */
  hideLegend?: boolean;
  /** Mark type for every series (default "line"); override per series. */
  kind?: TrendKind;
  /** Tag NAME to split by: one series per distinct value (console "Group By").
   *  Computed server-side. */
  groupBy?: string;
  /** Hide the toolbar (point count, refresh, PNG, fullscreen). */
  hideToolbar?: boolean;
  /** Coloured threshold bands. */
  thresholds?: TrendThreshold[];
  /** Stretch the card to its parent's height (flex column, plot flexes) —
   *  set by PanelGrid so a panel fills its grid cell exactly. */
  fillHeight?: boolean;
  /** Stable panel identity (unique within the page). Setting it makes the
   *  panel USER-CONFIGURABLE: a gear button opens the panel editor, and
   *  per-user settings persist in the app's "Panel Settings" TableSpace,
   *  merged code props → shared default → user override. Without it (or
   *  without that TableSpace) the chart renders from props exactly as
   *  before. */
  panelId?: string;
  /** PanelGrid hint: default grid slot {x,y,w,h} in 12-col units. Read by
   *  the surrounding <PanelGrid>, unused by the chart itself. */
  gridPos?: { x?: number; y?: number; w?: number; h?: number };
  /** SQL-like text (see queryText.ts) that replaces the auto-built
   *  fetchRaw/fetchAgg query verbatim, editable from the panel editor's
   *  Query section. Rows come back keyed like fetchRaw's (flat {t, v} per
   *  series) regardless of whether the override query itself aggregates —
   *  overridden queries never render a min/max band. A parse or backend
   *  error surfaces through the chart's normal error banner. */
  queryOverride?: string;
}

type RawRow = { t: number; v: Record<string, number>; g?: string };
type AggRow = { t: number; v: Record<string, { avg: number; min: number; max: number }> };
type SeriesStats = { min: number; max: number; avg: number; last: number };

const DEF_COLORS = ["#2563eb", "#f59e0b", "#059669", "#db2777", "#7c3aed", "#0891b2"];
const MIN_SPAN_MS = 10_000;
const MAX_SPAN_MS = 90 * 86_400_000;

/** Build the reply-key resolver: rows are keyed by TAG NAME; a tagXUID series
 *  maps through the reply's `columns` bridge (keyResolver pattern). */
function buildRowKeys(
  columns: Record<string, { xuid?: string }> | undefined,
  keys: string[],
  namesOnly: string[],
): Record<string, string> {
  const cols = columns ?? {};
  const keyOf: Record<string, string> = {};
  for (const [name, meta] of Object.entries(cols)) {
    if (meta?.xuid) keyOf[meta.xuid] = name;
  }
  // Case-insensitive index over column names: a page that says "spindle load"
  // must not silently plot nothing because the tag is "Spindle Load".
  const ci: Record<string, string> = {};
  for (const name of Object.keys(cols)) ci[name.toLowerCase()] = name;

  const rowKeyFor: Record<string, string> = {};
  for (const k of keys) {
    if (namesOnly.includes(k)) rowKeyFor[k] = k in cols ? k : (ci[k.toLowerCase()] ?? k);
    else rowKeyFor[k] = keyOf[k] ?? k;
  }
  return rowKeyFor;
}

/** Turns ast_rows results into RawRow[] (DESC-fetch order, caller reverses to
 *  oldest-first). Shared by fetchRaw's paginated loop and the single-shot
 *  query-override path — both hand back rows in the same {t, v} shape
 *  regardless of how they were fetched. */
function parseAstRows(
  rows: Record<string, unknown>[],
  rowKeys: Record<string, string>,
  tf: string,
  keys: string[],
  groupBy?: string,
): RawRow[] {
  const parsed: RawRow[] = [];
  for (const r of rows) {
    const ts = (r[tf] ?? r["_timestamp"] ?? r["_system_ts"]) as string | number | undefined;
    const t = ts != null ? new Date(ts).getTime() : NaN;
    if (Number.isNaN(t)) continue;
    const v: Record<string, number> = {};
    for (const k of keys) {
      const y = parseFloat(String(r[rowKeys[k]]));
      if (!Number.isNaN(y)) v[k] = y;
    }
    const row: RawRow = { t, v };
    if (groupBy) {
      const gv = r[groupBy];
      if (gv != null && gv !== "") row.g = String(gv);
    }
    parsed.push(row);
  }
  return parsed;
}

const AGG_FN_NAMES = new Set(["avg", "min", "max"]);

/** True when a query's own SELECT shape is bucketed avg/min/max(tag) — the
 *  same shape fetchAgg builds — rather than a flat per-tag column list. Used
 *  to route a hand-written query OVERRIDE to the matching row parser: a
 *  raw-shaped override parses like fetchRaw's rows, an aggregated-shaped one
 *  like fetchAgg's, purely from what the query itself asks for. */
function isAggregatedSelect(q: AstQuery): boolean {
  return (q.select ?? []).slice(1).some((item) => item.op === "func" && AGG_FN_NAMES.has(item.name));
}

/** Parses a bucketed avg/min/max(tag) override's rows into fetchAgg's AggRow
 *  shape. Reads which TAG each avg/min/max column belongs to from the
 *  query's own function-call argument (`avg(spindle_speed)` → key
 *  "spindle_speed") rather than assuming the auto-builder's positional
 *  `s{i}__avg` alias convention — so a hand-written override can name its
 *  aliases however it likes, reorder columns, or aggregate a subset of
 *  `keys`, as long as each avg/min/max call takes exactly one plain field. A
 *  tag with only some of avg/min/max present falls back to whichever it has,
 *  same as fetchAgg. */
function parseAstAggRows(rows: Record<string, unknown>[], query: AstQuery): AggRow[] {
  const items = query.select ?? [];
  const timeCol = items[0]?.op === "field" ? items[0].alias ?? items[0].field : items[0]?.alias;
  if (!timeCol) return [];
  const colsByKey: { key: string; fn: "avg" | "min" | "max"; col: string }[] = [];
  for (const item of items.slice(1)) {
    if (item.op !== "func" || !AGG_FN_NAMES.has(item.name)) continue;
    const arg = item.args[0];
    // Any plain-field arg is accepted — NOT filtered against the panel's
    // persisted Series list. A query that aggregates a tag the panel
    // doesn't currently plot is exactly the "Run a different tag" case
    // this whole override path exists for; restricting to already-known
    // keys silently dropped that tag's data instead of plotting it.
    if (!arg || arg.op !== "field") continue;
    colsByKey.push({ key: arg.field, fn: item.name as "avg" | "min" | "max", col: item.alias ?? `${item.name}(${arg.field})` });
  }
  const parsed: AggRow[] = [];
  for (const r of rows) {
    const ts = r[timeCol] as string | number | undefined;
    const t = ts != null ? new Date(ts).getTime() : NaN;
    if (Number.isNaN(t)) continue;
    const raw: Record<string, Partial<Record<"avg" | "min" | "max", number>>> = {};
    for (const { key, fn, col } of colsByKey) {
      const y = parseFloat(String(r[col]));
      if (Number.isNaN(y)) continue;
      (raw[key] ??= {})[fn] = y;
    }
    const v: AggRow["v"] = {};
    for (const [key, byFn] of Object.entries(raw)) {
      const avg = byFn.avg ?? byFn.min ?? byFn.max;
      if (avg == null) continue;
      v[key] = { avg, min: byFn.min ?? avg, max: byFn.max ?? avg };
    }
    parsed.push({ t, v });
  }
  return parsed;
}

// Every panel sharing a tablespace and time window asks the EXACT same
// question here — "how many rows match this window" doesn't depend on which
// tag a panel plots, unlike the data/stats queries. Machine Detail's 4
// panels were each firing this identical count(*) independently, 4x
// redundant work for the same single number. This cache dedupes by
// (tablespaceXUID, from, to, filter): the first caller in a burst fires the
// real request, every other caller within COUNT_CACHE_TTL_MS gets the same
// in-flight/just-resolved promise instead of making its own round trip.
// Entries are swept a short grace period after resolving so the map doesn't
// grow unbounded, and a shifted window (the normal case between refreshes)
// naturally gets a fresh key rather than stale data.
const COUNT_CACHE_TTL_MS = 2000;
const countCache = new Map<string, { promise: Promise<number | null>; ts: number }>();

function sharedCount(
  client: SourceClient,
  tablespaceXUID: string,
  from: number,
  to: number,
  filter: unknown,
): Promise<number | null> {
  const key = `${tablespaceXUID}|${from}|${to}|${JSON.stringify(filter ?? null)}`;
  const now = Date.now();
  const existing = countCache.get(key);
  if (existing && now - existing.ts < COUNT_CACHE_TTL_MS) return existing.promise;

  const promise = client
    .queryData({ tablespaceXUID, queryType: "ast_count", query: { table: tablespaceXUID, filter } })
    .then((c) => (typeof c?.count === "number" ? c.count : null))
    .catch(() => null);
  countCache.set(key, { promise, ts: now });
  promise.finally(() => {
    setTimeout(() => {
      const cur = countCache.get(key);
      if (cur && cur.promise === promise) countCache.delete(key);
    }, COUNT_CACHE_TTL_MS);
  });
  return promise;
}

/** A single-group GROUP BY.
 *
 *  The edge only treats a query as aggregate-shaped when it carries a GROUP BY
 *  (otherwise it injects the raw baseline columns, which makes ClickHouse
 *  reject the aggregate with NOT_AN_AGGREGATE). A stats query has no natural
 *  key, so group by a constant to fold everything into one row. */
const SINGLE_GROUP = { op: "func", name: "toUInt8", args: [{ op: "literal", value: 0 }] };

type Pt = [number, number | null];

/** Insert a null break wherever consecutive points are further apart than
 *  `thresholdMs`. A line bridging a shift gap or an outage implies data that
 *  never existed — Grafana breaks the line there, and so do we. */
function withGapBreaks(pts: Pt[], thresholdMs: number): Pt[] {
  if (!(thresholdMs > 0) || pts.length < 3) return pts;
  const out: Pt[] = [];
  for (let i = 0; i < pts.length; i++) {
    const t = pts[i][0];
    if (i > 0 && t - pts[i - 1][0] > thresholdMs) out.push([pts[i - 1][0] + 1, null]);
    out.push(pts[i]);
  }
  return out;
}

/** Gap threshold for RAW rows: 4× the median sample spacing (the median is
 *  robust against the gaps themselves), floored so jittery sub-second feeds
 *  don't shred into fragments. */
function rawGapThreshold(pts: Pt[]): number {
  if (pts.length < 8) return 0;
  const dts: number[] = [];
  for (let i = 1; i < pts.length; i++) dts.push(pts[i][0] - pts[i - 1][0]);
  dts.sort((a, b) => a - b);
  const median = dts[Math.floor(dts.length / 2)];
  return Math.max(4 * median, 30_000);
}

function TrendChartInner({
  tablespaceXUID,
  series,
  natsClient,
  title,
  unit = "",
  unitRight = "",
  height = 220,
  yMin,
  yMax,
  yScale = "linear",
  digits,
  timeField,
  refreshMs,
  filter = null,
  timeRange,
  syncRange = true,
  maxPoints = 24_000,
  hideLegend = false,
  kind = "line",
  groupBy,
  hideToolbar = false,
  thresholds,
  fillHeight = false,
  queryOverride,
  onEditPanel,
  onQueryTextChange,
  onLiveQueryTextChange,
  onRunQueryReady,
  titleIsCustom = false,
}: TrendChartProps & {
  /** False when `title` is just the page's default prop, never explicitly
   *  set by the user through the panel editor. Lets the header fall back to
   *  naming whatever tag is actually plotted (see `displayTitle` below)
   *  instead of showing a stale name after an override/preview switches to
   *  a different tag — an explicit custom title always wins. */
  titleIsCustom?: boolean;
  onEditPanel?: () => void;
  onQueryTextChange?: (autoText: string) => void;
  /** Fires whenever the text that SHOULD show in the editor's Query box
   *  right now changes — the auto-built query when there's no override, or
   *  the saved override with its WHERE bounds refreshed to the live from/to
   *  when there is one. Purely a display concern: the box always showed a
   *  saved override's literal saved timestamps before, which looked frozen
   *  even though the underlying fetch was already following the live
   *  window via withLiveTimeWindow. */
  onLiveQueryTextChange?: (text: string | null) => void;
  /** Hands the caller a one-shot, unsaved query-preview function (Run button
   *  in PanelEditor) plus a way to drop back to the canonical fetch. Called
   *  whenever the underlying callbacks change identity, same pattern as a
   *  ref callback. */
  onRunQueryReady?: (api: RunQueryAPI) => void;
}) {
  const ctxClient = useSourceClient();
  const client = natsClient ?? ctxClient;
  const rangeCtx = useTimeRange();
  const useShared = !!rangeCtx && syncRange && !timeRange;

  // ---- range state -----------------------------------------------------------
  const [localRange] = useState<TimeRange>(timeRange ?? { from: "now-1h", to: "now" });
  const baseRange: TimeRange = useShared ? rangeCtx!.range : localRange;
  // Scroll-zoom, drag-pan and "jump to latest" are per-chart gestures — they
  // used to write straight into the shared TimeRangeProvider range, which
  // meant zooming ANY one panel re-triggered a full refetch burst on every
  // other panel + the state timeline (they all read the same shared range).
  // Kept purely local instead: only this chart's own fetch effect reacts to
  // it. Cleared whenever the upstream range changes for a reason OTHER than
  // this chart's own gesture — i.e. the TimeRangePicker (or a parent passing
  // a new `timeRange`) — so picking a new preset resyncs every panel again.
  const [zoomOverride, setZoomOverride] = useState<TimeRange | null>(null);
  const range: TimeRange = zoomOverride ?? baseRange;
  const setRange = useCallback((r: TimeRange) => setZoomOverride(r), []);
  useEffect(() => {
    setZoomOverride(null);
  }, [baseRange]);

  // Standalone refresh tick (provider owns ticks when shared).
  const [localTick, setLocalTick] = useState(0);
  const relative = isRelativeRange(range);
  useEffect(() => {
    if (useShared || !refreshMs || refreshMs <= 0 || !relative) return;
    const id = setInterval(() => setLocalTick((n) => n + 1), refreshMs);
    return () => clearInterval(id);
  }, [useShared, refreshMs, relative]);
  const tick = useShared ? rangeCtx!.nowTick : localTick;

  const resolved = useMemo(() => resolveRange(range), [range, tick]); // eslint-disable-line react-hooks/exhaustive-deps
  const { from, to } = resolved;
  const spanMs = to - from;

  // ---- data state ------------------------------------------------------------
  const [raw, setRaw] = useState<RawRow[]>([]);
  const [agg, setAgg] = useState<AggRow[] | null>(null); // null = raw mode
  const [stats, setStats] = useState<Record<string, SeriesStats>>({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [reloadTick, setReloadTick] = useState(0); // manual refresh
  const [totalRows, setTotalRows] = useState<number | null>(null);
  const [fullscreen, setFullscreen] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false); // "?" gesture cheat-sheet
  // Which per-bucket value the solid line plots in aggregated mode. "minmax"
  // (the default) draws two real lines — dashed min, solid max — instead of
  // one overlaid line; avg/min/max still exist for a single-line view. The
  // shaded band always spans the bucket's full min–max regardless of choice.
  const [aggMetric, setAggMetric] = useState<"avg" | "min" | "max" | "minmax">("minmax");
  // Always auto: the fetch effect checks the CURRENT window's real row count
  // (via sharedCount, already deduped/cached) before every fetch and picks
  // raw when it fits under maxPoints, aggregated when it doesn't —
  // re-evaluated on every zoom/pan, so zooming into a dense window switches
  // to raw and zooming back out switches back. No manual toggle. Ignored
  // entirely when a query override is set (the override already dictates
  // exactly what runs).
  // effectiveMode reflects what that resolved to for the data on screen —
  // drives the toolbar's bucket-size label / avg-min-max selector, and is
  // shown next to the point count so it's never ambiguous what's displayed.
  const [effectiveMode, setEffectiveMode] = useState<"raw" | "agg">("raw");
  const fetchSeq = useRef(0);
  // Resolved time column: pinned when the caller passes `timeField`, otherwise
  // ingest time with ONE fallback to event time.
  const timeFieldRef = useRef(timeField ?? "_system_ts");
  const timeFieldSettled = useRef(!!timeField);
  const cardRef = useRef<HTMLDivElement>(null);
  const chartRef = useRef<EChartHandle | null>(null);

  const keys = useMemo(() => series.map(seriesKey).filter(Boolean), [series]);
  const namesOnly = useMemo(
    () => series.filter((s) => !s.tagXUID && s.tagName).map((s) => s.tagName as string),
    [series],
  );

  const intervalSec = snapIntervalSec(spanMs / 1000 / 350);

  // ---- fetching ----------------------------------------------------------------
  const windowFilter = useCallback(
    (fromMs: number, toMs: number, tf: string): unknown => {
      const win = [
        { field: tf, op: ">=", value: new Date(fromMs).toISOString() },
        { field: tf, op: "<", value: new Date(toMs).toISOString() },
      ];
      return filter ? { and: [...win, filter] } : { and: win };
    },
    [filter],
  );

  // Single bounded query, no OFFSET pagination loop. Requesting maxPoints + 1
  // (one row past the cap) is how the caller detects truncation without a
  // separate COUNT(*) round trip: getting back the full maxPoints + 1 means
  // there's more data in the window than the cap allows, and the caller
  // truncates to the most recent maxPoints. Paginating in pageSize-sized
  // pages was the original design, but multiple sequential round trips gave
  // a newer fetch time to start and invalidate this one before it could ever
  // finish (see fetchSeq below) — a single request is both simpler and the
  // fix for that.
  const fetchRaw = useCallback(
    async (fromMs: number, toMs: number, tf: string): Promise<RawRow[]> => {
      // Explicit column list, not SELECT * — this table is column-store
      // (ClickHouse), so pulling all ~45 tag columns for a panel that only
      // plots 1-2 of them means reading and decompressing ~20-40x more data
      // than necessary on every fetch. fetchAgg already does this (its own
      // `select` array below); fetchRaw just never had the same treatment.
      // tf and groupBy must be included even though they're not "series" —
      // parseAstRows reads the row's tf column for the timestamp, and the
      // GROUP BY tag's column for per-group series splitting.
      const select: unknown[] = [{ op: "field", field: tf }];
      for (const k of keys) select.push({ op: "field", field: k });
      if (groupBy && groupBy !== tf && !keys.includes(groupBy)) {
        select.push({ op: "field", field: groupBy });
      }
      const req = {
        tablespaceXUID,
        queryType: "ast_rows" as const,
        query: {
          table: tablespaceXUID,
          select,
          filter: windowFilter(fromMs, toMs, tf),
          order_by: [{ target: { field: tf }, direction: "DESC" as const }],
          limit: maxPoints + 1,
        },
      };
      console.log(`[TrendChart:fetchRaw] REQUEST ${tablespaceXUID}`, req);
      const res = await client!.queryData(req);
      console.log(
        `[TrendChart:fetchRaw] RESPONSE ${tablespaceXUID} rows=${(res.rows ?? []).length} ` +
        `truncated=${(res.rows ?? []).length > maxPoints}`,
        res,
      );
      const rowKeys = buildRowKeys(res.columns as unknown as Record<string, { xuid?: string }>, keys, namesOnly);
      const parsed = parseAstRows((res.rows ?? []) as Record<string, unknown>[], rowKeys, tf, keys, groupBy);
      parsed.reverse(); // DESC fetch → oldest-first buffer
      return parsed;
    },
    [client, tablespaceXUID, windowFilter, maxPoints, keys, namesOnly, groupBy],
  );

  const fetchAgg = useCallback(
    async (fromMs: number, toMs: number, ivalSec: number, tf: string): Promise<AggRow[]> => {
      const bucketExpr = {
        op: "func",
        name: "toStartOfInterval",
        args: [
          { op: "field", field: tf },
          { op: "func", name: "toIntervalSecond", args: [{ op: "literal", value: ivalSec }] },
        ],
      };
      const select: unknown[] = [{ ...bucketExpr, alias: "bucket" }];
      keys.forEach((k, i) => {
        for (const fn of ["avg", "min", "max"] as const) {
          select.push({ op: "func", name: fn, args: [{ op: "field", field: k }], alias: `s${i}__${fn}` });
        }
      });
      const req = {
        tablespaceXUID,
        queryType: "ast_rows" as const,
        query: {
          table: tablespaceXUID,
          select,
          filter: windowFilter(fromMs, toMs, tf),
          group_by: [bucketExpr],
          order_by: [{ target: { field: "bucket" }, direction: "ASC" as const }],
          limit: maxPoints,
        },
      };
      console.log(`[TrendChart:fetchAgg] REQUEST ${tablespaceXUID}`, req);
      const res = await client!.queryData(req);
      console.log(`[TrendChart:fetchAgg] RESPONSE ${tablespaceXUID} rows=${(res.rows ?? []).length}`, res);
      const parsed: AggRow[] = [];
      for (const r of (res.rows ?? []) as Record<string, unknown>[]) {
        const t = r["bucket"] != null ? new Date(r["bucket"] as string).getTime() : NaN;
        if (Number.isNaN(t)) continue;
        const v: AggRow["v"] = {};
        keys.forEach((k, i) => {
          const avg = parseFloat(String(r[`s${i}__avg`]));
          const min = parseFloat(String(r[`s${i}__min`]));
          const max = parseFloat(String(r[`s${i}__max`]));
          if (!Number.isNaN(avg)) v[k] = { avg, min: Number.isNaN(min) ? avg : min, max: Number.isNaN(max) ? avg : max };
        });
        parsed.push({ t, v });
      }
      return parsed;
    },
    [client, tablespaceXUID, windowFilter, maxPoints, keys],
  );

  /** Runs the user's edited query text verbatim, single-shot (no OFFSET
   *  pagination loop — that round-trip cost is exactly what made fetchRaw
   *  slow enough to lose the fetchSeq race). Always parses the result as
   *  flat {t, v} rows like fetchRaw, never as an avg/min/max band, since an
   *  override's SELECT list is arbitrary hand-written text, not the
   *  positional s{i}__avg/min/max contract fetchAgg relies on. A parse
   *  failure throws before any network call; a backend error throws from
   *  queryData itself — both are caught by the fetch effect's try/catch and
   *  land in the same error banner as any other fetch failure. */
  const fetchOverride = useCallback(
    async (
      sqlText: string,
      tf: string,
      fromMs: number,
      toMs: number,
    ): Promise<{ kind: "raw"; rows: RawRow[] } | { kind: "agg"; rows: AggRow[] }> => {
      const parsed = sqlToAstQuery(sqlText);
      if ("error" in parsed) throw new Error(`Query error: ${parsed.error}`);
      // The saved text carries whatever WHERE bounds were live at save time.
      // Re-inject the CURRENT window so an override keeps following the
      // chart's time range/zoom/pan/refresh instead of freezing forever —
      // every other condition, column, GROUP BY, ORDER BY and LIMIT the user
      // wrote is passed through untouched.
      const query = withLiveTimeWindow(parsed.query, tf, fromMs, toMs);
      const req = { tablespaceXUID, queryType: "ast_rows" as const, query };
      console.log(`[TrendChart:fetchOverride] REQUEST ${tablespaceXUID}`, req);
      const res = await client!.queryData(req);
      console.log(`[TrendChart:fetchOverride] RESPONSE ${tablespaceXUID} rows=${(res.rows ?? []).length}`, res);
      const rawRows = (res.rows ?? []) as Record<string, unknown>[];
      // A bucketed avg/min/max(tag) select renders like fetchAgg's band, not
      // fetchRaw's flat line — detected from the query's own shape, not the
      // panel's current mode, so a hand-written aggregated override works
      // whether or not the panel happened to already be in Aggregated mode.
      if (isAggregatedSelect(query)) {
        return { kind: "agg", rows: parseAstAggRows(rawRows, query) };
      }
      // Which tags to read out of the response comes from the query's OWN
      // select list when it's a plain column list — not the panel's
      // persisted `keys` — so editing which tag(s) a raw override selects
      // actually changes what gets plotted. Falling back to `keys` only
      // covers a select this app never actually builds (non-field, non-agg
      // items); some backends also widen the reply to every physical
      // column regardless of what was asked for, which is exactly why
      // trusting a stale `keys` list here previously kept silently
      // re-reading whatever tag used to be selected instead of the new one.
      const overrideKeys = simpleSelectFields(query) ?? keys;
      const rowKeys = buildRowKeys(res.columns as unknown as Record<string, { xuid?: string }>, overrideKeys, overrideKeys);
      const out = parseAstRows(rawRows, rowKeys, tf, overrideKeys, groupBy);
      out.reverse(); // matches the seeded template's ORDER BY ... DESC
      return { kind: "raw", rows: out };
    },
    [client, tablespaceXUID, keys, groupBy],
  );

  // ---- unsaved query preview (PanelEditor's Run button) ------------------------
  // Deliberately NOT wired into the main fetch effect's error/override
  // handling below: that path shows a bad query's error BY REPLACING the
  // chart (see the `error` render branch), which is exactly what a Run
  // preview must not do — a broken draft should report its error back to the
  // editor and leave whatever was already plotted alone.
  //
  // A preview is more than a one-shot snapshot, though: once Run succeeds,
  // it should keep following zoom/pan/interval/refresh the same way a real
  // saved override does (see the re-follow effect below) — otherwise every
  // window change (or the next auto-refresh tick) would either freeze the
  // preview forever or need to fall back to the destructive error path to
  // refetch it. previewTextRef is the source of truth the re-follow effect
  // reads; previewText is the same value mirrored into state purely to
  // drive the "Preview (unsaved)" badge's re-render.
  const [previewText, setPreviewText] = useState<string | null>(null);
  const previewTextRef = useRef<string | null>(null);

  // Which tags an active override/preview actually plots comes from the
  // query's OWN select list — not the panel's persisted Series list — for
  // the same reason fetchOverride's raw path now reads keys from the query
  // text: a query can select/aggregate a tag the Series list doesn't know
  // about yet (that's the whole point of "Run a different tag"), and
  // Series only gets reconciled to match on SAVE, not on every keystroke
  // or Run. null means "not a simple/aggregated-simple select" — falls
  // back to the persisted series everywhere below, same as before this
  // existed.
  const overridePlotKeys = useMemo(() => {
    const text = previewText ?? queryOverride;
    if (!text) return null;
    const parsed = sqlToAstQuery(text);
    if ("error" in parsed) return null;
    if (isAggregatedSelect(parsed.query)) {
      const out: string[] = [];
      for (const item of (parsed.query.select ?? []).slice(1)) {
        if (item.op !== "func" || !AGG_FN_NAMES.has(item.name)) continue;
        const arg = item.args[0];
        if (arg && arg.op === "field" && !out.includes(arg.field)) out.push(arg.field);
      }
      return out.length ? out : null;
    }
    return simpleSelectFields(parsed.query);
  }, [previewText, queryOverride]);
  // Reuses a matching persisted series' styling (color/kind/axis/step) when
  // one already exists for that key, so a tag the query names that's ALSO
  // already in Series keeps its configured look; a genuinely new tag falls
  // back to a default color by position.
  const overrideSeriesForViews = useMemo(() => {
    if (!overridePlotKeys) return null;
    return overridePlotKeys.map((k, i) => series.find((s) => seriesKey(s) === k) ?? { tagName: k, color: DEF_COLORS[i % DEF_COLORS.length] });
  }, [overridePlotKeys, series]);
  // Falls back to naming whatever's actually plotted when the panel has no
  // explicit user-set title AND it's showing exactly one series — a
  // multi-series panel keeps the static title (there's no single tag name
  // to fall back to), and an explicit title always wins outright.
  const displayTitle =
    !titleIsCustom && overrideSeriesForViews?.length === 1
      ? overrideSeriesForViews[0].name || overrideSeriesForViews[0].tagName || overrideSeriesForViews[0].tagXUID || title
      : title;

  // A saved query override's bucket width is FROZEN in its own SQL text
  // (toStartOfInterval(..., toIntervalSecond(N))) — independent of
  // `intervalSec` above, which recalculates live from the visible span for
  // the auto-built fetchAgg path. Reusing `intervalSec` as the gap-break
  // threshold for an override's points is wrong whenever the two diverge
  // (e.g. zooming into a narrow window shrinks intervalSec well below the
  // override's real, larger bucket width): every real bucket-to-bucket
  // step then looks "too far apart", a break gets inserted between EVERY
  // point, and a line series with no connecting segments and no symbols
  // renders as nothing — while the point COUNT stays correct, since gap
  // markers don't count, which is why the number looked fine while the
  // chart was blank. Parsed straight from whichever override text is
  // actually driving the current render (an active Run preview wins over
  // the saved one) so the gap threshold always matches what the query
  // actually buckets by.
  const overrideBucketSec = useMemo(() => {
    const text = previewText ?? queryOverride;
    if (!text) return null;
    const parsed = sqlToAstQuery(text);
    if ("error" in parsed) return null;
    const gb = parsed.query.group_by?.[0];
    if (!gb || gb.op !== "func" || gb.name !== "toStartOfInterval") return null;
    const ivalArg = gb.args[1];
    if (!ivalArg || ivalArg.op !== "func" || ivalArg.name !== "toIntervalSecond") return null;
    const lit = ivalArg.args[0];
    if (!lit || lit.op !== "literal" || typeof lit.value !== "number") return null;
    return lit.value;
  }, [previewText, queryOverride]);

  const applyPreview = useCallback(
    async (sqlText: string): Promise<{ ok: true } | { ok: false; error: string }> => {
      try {
        const result = await fetchOverride(sqlText, timeFieldRef.current, from, to);
        if (result.kind === "agg") {
          setAgg(result.rows);
          setRaw([]);
          setEffectiveMode("agg");
        } else {
          setRaw(result.rows);
          setAgg(null);
          setEffectiveMode("raw");
        }
        setError(null);
        return { ok: true };
      } catch (e) {
        return { ok: false, error: e instanceof Error ? e.message : String(e) };
      }
    },
    [fetchOverride, from, to],
  );
  const runPreviewQuery = useCallback(
    async (sqlText: string): Promise<{ ok: true } | { ok: false; error: string }> => {
      const res = await applyPreview(sqlText);
      // On failure, leave whatever preview (or none) was active before —
      // a bad edit must not clobber the last-known-good preview text, so
      // the re-follow effect keeps re-running THAT on the next window
      // change instead of giving up.
      if (res.ok) {
        previewTextRef.current = sqlText;
        setPreviewText(sqlText);
      }
      return res;
    },
    [applyPreview],
  );
  // Keeps an active preview alive across zoom/pan/interval changes and
  // auto-refresh ticks — same live-following behavior a saved override
  // gets, just never touching the destructive error/override path in the
  // main effect below. Deliberately keyed on [from, to] only (NOT
  // previewText) so calling runPreviewQuery doesn't also trigger a
  // redundant duplicate fetch here on top of its own.
  useEffect(() => {
    if (!previewTextRef.current) return;
    void applyPreview(previewTextRef.current);
    // A failure here is silently ignored — best-effort re-follow, same
    // "leave the chart alone" contract as the initial Run.
  }, [from, to, applyPreview]);
  // Drops any unsaved preview and forces the main effect to refetch from
  // whatever settings are actually in effect — used when the editor closes
  // without saving, and cheap to call even when nothing was ever previewed.
  const revertPreview = useCallback(() => {
    previewTextRef.current = null;
    setPreviewText(null);
    setReloadTick((n) => n + 1);
  }, []);
  useEffect(() => {
    onRunQueryReady?.({ run: runPreviewQuery, revert: revertPreview });
  }, [onRunQueryReady, runPreviewQuery, revertPreview]);

  /** Legend statistics, computed in ClickHouse over the WHOLE window — not
   *  over the plotted points, which are truncated by maxPoints and folded by
   *  bucketing. */
  const fetchStats = useCallback(
    async (fromMs: number, toMs: number, tf: string): Promise<Record<string, SeriesStats>> => {
      // Matches whatever the chart is ACTUALLY plotting right now (see
      // overridePlotKeys) rather than always the persisted Series list, so
      // the legend's min/max/avg/last don't show stats for a different tag
      // than the line on screen.
      const statKeys = overridePlotKeys ?? keys;
      const select: unknown[] = [];
      statKeys.forEach((k, i) => {
        select.push({ op: "func", name: "min", args: [{ op: "field", field: k }], alias: `t${i}__min` });
        select.push({ op: "func", name: "max", args: [{ op: "field", field: k }], alias: `t${i}__max` });
        select.push({ op: "func", name: "avg", args: [{ op: "field", field: k }], alias: `t${i}__avg` });
        select.push({
          op: "func",
          name: "argMax",
          args: [{ op: "field", field: k }, { op: "field", field: tf }],
          alias: `t${i}__last`,
        });
      });
      const res = await client!.queryData({
        tablespaceXUID,
        queryType: "ast_rows",
        query: {
          table: tablespaceXUID,
          select,
          filter: windowFilter(fromMs, toMs, tf),
          group_by: [SINGLE_GROUP],
          limit: 1,
        },
      });
      const row = ((res.rows ?? [])[0] ?? {}) as Record<string, unknown>;
      const out: Record<string, SeriesStats> = {};
      statKeys.forEach((k, i) => {
        const num = (suffix: string) => parseFloat(String(row[`t${i}__${suffix}`]));
        const min = num("min"), max = num("max"), avg = num("avg"), last = num("last");
        if (![min, max, avg, last].every(Number.isNaN)) out[k] = { min, max, avg, last };
      });
      return out;
    },
    [client, tablespaceXUID, windowFilter, keys, overridePlotKeys],
  );

  // The query an unmodified panel would run right now — computed purely for
  // display (the panel editor's "Query" section) and as the seed text a user
  // starts editing from. Kept separate from the actual fetchRaw/fetchAgg
  // calls below so this text always reflects reality even while a fetch is
  // mid-debounce, and so it's available whether or not an override is set.
  useEffect(() => {
    if (!onQueryTextChange) return;
    const tf = timeFieldRef.current;
    const autoQuery: AstQuery = effectiveMode === "agg"
      ? {
          table: tablespaceXUID,
          select: [
            {
              op: "func",
              name: "toStartOfInterval",
              args: [
                { op: "field", field: tf },
                { op: "func", name: "toIntervalSecond", args: [{ op: "literal", value: intervalSec }] },
              ],
              alias: "bucket",
            },
            ...keys.flatMap((k, i) =>
              (["avg", "min", "max"] as const).map((fn) => ({
                op: "func" as const,
                name: fn,
                args: [{ op: "field" as const, field: k }],
                alias: `s${i}__${fn}`,
              })),
            ),
          ],
          filter: windowFilter(from, to, tf) as AstQuery["filter"],
          group_by: [
            {
              op: "func",
              name: "toStartOfInterval",
              args: [
                { op: "field", field: tf },
                { op: "func", name: "toIntervalSecond", args: [{ op: "literal", value: intervalSec }] },
              ],
            },
          ],
          order_by: [{ target: { field: "bucket" }, direction: "ASC" }],
          limit: maxPoints,
        }
      : {
          table: tablespaceXUID,
          select: [{ op: "field" as const, field: tf }, ...keys.map((k) => ({ op: "field" as const, field: k }))],
          filter: windowFilter(from, to, tf) as AstQuery["filter"],
          order_by: [{ target: { field: tf }, direction: "DESC" }],
          limit: maxPoints,
        };
    onQueryTextChange(astQueryToSql(autoQuery));
  }, [onQueryTextChange, effectiveMode, tablespaceXUID, keys, from, to, intervalSec, maxPoints, windowFilter]);

  // Same live from/to dependency as above, but reports whatever text should
  // actually show in the editor's Query box right now: the saved override
  // with its time bounds refreshed to the CURRENT window (so it doesn't
  // look frozen even though the fetch itself already follows live from/to),
  // or the auto-built query when there's no override.
  useEffect(() => {
    if (!onLiveQueryTextChange) return;
    if (!queryOverride) {
      onLiveQueryTextChange(null); // no override — caller falls back to the auto-built text
      return;
    }
    const parsed = sqlToAstQuery(queryOverride);
    if ("error" in parsed) {
      onLiveQueryTextChange(queryOverride); // unparseable — show it verbatim, nothing to refresh
      return;
    }
    const live = withLiveTimeWindow(parsed.query, timeFieldRef.current, from, to);
    onLiveQueryTextChange(astQueryToSql(live));
  }, [onLiveQueryTextChange, queryOverride, from, to]);

  // Debounced window fetch — stale-while-revalidate (old data stays rendered
  // until the fresh reply lands).
  useEffect(() => {
    if (!client || !keys.length) return;
    // An active, unsaved Run preview is kept alive by its OWN re-follow
    // effect above (which reads live from/to the same way this effect
    // does, just through the preview text instead of the canonical
    // queryOverride) — this effect bails so it doesn't fight that one by
    // re-running the canonical query over top of the preview on every
    // zoom/pan/interval change or auto-refresh tick.
    if (previewText != null) return;
    const seq = ++fetchSeq.current;
    const override = queryOverride?.trim();
    const timer = setTimeout(async () => {
      try {
        // Time-column resolution. Ingest time is the indexed default, but bulk
        // imports and backfills carry their real time only in _timestamp.
        //
        // The retry happens AT MOST ONCE, before any window has produced data.
        // An empty window is otherwise a legitimate answer — you panned into a
        // night, a weekend or a maintenance outage — and silently swapping the
        // x-axis there is far worse than showing the gap: on an imported series
        // every row shares one ingest instant, so the whole history collapses
        // into a single bucket.
        //
        // Skipped entirely when a query override is set: the override's WHERE
        // clause already names whatever time column the user wrote, and
        // silently retrying against a DIFFERENT column than the one in their
        // own query text would be more confusing than an honest empty result.
        //
        // fetchRaw asks for maxPoints + 1 so a full window truncates to the
        // most recent maxPoints rows (oldest-first order means the extra one
        // to drop sits at the front) rather than silently paginating or
        // blowing up.
        const run = async (tf: string) => await fetchRaw(from, to, tf);
        const usingOverride = !!override;

        // Auto, always: ask ClickHouse how many rows are ACTUALLY in this
        // window before deciding how to fetch it — re-checked on every
        // zoom/pan, so zooming into a dense window naturally flips to raw
        // and zooming back out flips back, driven by the real row count
        // rather than a guessed span/duration threshold. sharedCount is
        // already deduped per window (~2s TTL), so this doesn't add a
        // second network round trip beyond what the totalRows badge already
        // pays for below — its result is reused there instead of querying
        // twice.
        let autoCount: number | null = null;
        if (!usingOverride) {
          autoCount = await sharedCount(client, tablespaceXUID, from, to, windowFilter(from, to, timeFieldRef.current)).catch(() => null);
        }
        const usingAgg = !usingOverride && autoCount != null && autoCount > maxPoints;

        let rows: RawRow[] | AggRow[];
        let overrideIsAgg = false;
        if (usingOverride) {
          const result = await fetchOverride(override, timeFieldRef.current, from, to);
          overrideIsAgg = result.kind === "agg";
          rows = result.rows;
          timeFieldSettled.current = true;
        } else if (usingAgg) {
          rows = await fetchAgg(from, to, intervalSec, timeFieldRef.current);
          timeFieldSettled.current = true;
        } else {
          rows = await run(timeFieldRef.current);
          if (!rows.length && !timeFieldSettled.current) {
            const alt = timeFieldRef.current === "_system_ts" ? "_timestamp" : "_system_ts";
            const retry = await run(alt);
            if (retry.length) {
              rows = retry;
              timeFieldRef.current = alt;
            }
            timeFieldSettled.current = true; // one shot, either way
          } else if (rows.length) {
            timeFieldSettled.current = true;
          }
          if (rows.length > maxPoints) {
            rows = (rows as RawRow[]).slice(rows.length - maxPoints);
          }
        }

        const rendersAsAgg = overrideIsAgg || (usingAgg && !usingOverride);
        console.log(
          `[TrendChart] mode=${override ? (overrideIsAgg ? "override-agg" : "override-raw") : usingAgg ? "agg" : "raw"} ` +
          `autoCount=${autoCount ?? "n/a"} spanMs=${to - from} maxPoints=${maxPoints} intervalSec=${intervalSec}`,
        );

        if (fetchSeq.current !== seq) return;
        if (rendersAsAgg) setAgg(rows as AggRow[]);
        else {
          setRaw(rows as RawRow[]);
          setAgg(null);
        }
        setEffectiveMode(rendersAsAgg ? "agg" : "raw");
        setError(null);

        // Row count and legend statistics: both server-side, both best-effort
        // — neither may blank a chart that already rendered. Auto mode
        // already paid for this count above (autoCount) — reuse it instead
        // of firing a second request for the same window.
        const tf = timeFieldRef.current;
        (autoCount != null
          ? Promise.resolve(autoCount)
          : sharedCount(client, tablespaceXUID, from, to, windowFilter(from, to, tf)))
          .then((count) => {
            if (fetchSeq.current === seq) setTotalRows(count);
          })
          .catch(() => {
            if (fetchSeq.current === seq) setTotalRows(null);
          });
        fetchStats(from, to, tf)
          .then((s) => {
            if (fetchSeq.current === seq) setStats(s);
          })
          .catch(() => {
            if (fetchSeq.current === seq) setStats({});
          });
      } catch (e) {
        if (fetchSeq.current === seq) setError(e instanceof Error ? e.message : String(e));
      } finally {
        if (fetchSeq.current === seq) setLoading(false);
      }
    }, 250);
    return () => clearTimeout(timer);
  }, [
    client, keys.length, from, to, maxPoints, intervalSec, fetchAgg, fetchRaw, fetchOverride, fetchStats,
    timeField, reloadTick, tablespaceXUID, windowFilter, queryOverride,
  ]);

  // ---- projection ----------------------------------------------------------------
  type SeriesView = {
    key: string;
    label: string;
    color: string;
    step: boolean;
    kind: TrendKind;
    axisIndex: number;
    pts: Pt[];
    band?: { lo: Pt[]; span: Pt[] };
    dashed?: boolean;
  };

  const views: SeriesView[] = useMemo(() => {
    // While an override/preview names its own tags, those — not the
    // persisted Series list — decide what actually gets plotted (see
    // overridePlotKeys above). GroupBy fan-out below is left on the real
    // `series` since group-by + override isn't a supported combination.
    const plotSeries = overrideSeriesForViews ?? series;
    const hasRight = plotSeries.some((s) => s.axis === "right");
    const axisOf = (s: TrendSeries) => (hasRight && s.axis === "right" ? 1 : 0);
    // Bucketed rows have a known cadence; raw rows get a median-based one.
    const aggGapMs = 2.5 * (overrideBucketSec ?? intervalSec) * 1000;

    // GROUP BY: one line per distinct value of the grouping tag.
    if (groupBy && !agg) {
      const out: SeriesView[] = [];
      let ci = 0;
      const groups = Array.from(new Set(raw.map((r) => r.g).filter((g): g is string => !!g))).sort();
      for (const s of series) {
        const k = seriesKey(s);
        for (const g of groups) {
          const pts: Pt[] = raw.filter((r) => r.g === g && k in r.v).map((r) => [r.t, r.v[k]]);
          out.push({
            key: `${k}::${g}`,
            label: series.length > 1 ? `${g} (${s.name || s.tagName || k})` : g,
            color: DEF_COLORS[ci++ % DEF_COLORS.length],
            step: !!s.step,
            kind: s.kind ?? kind,
            axisIndex: axisOf(s),
            pts: withGapBreaks(pts, rawGapThreshold(pts)),
          });
        }
      }
      return out;
    }

    return plotSeries.flatMap((s, i) => {
      const k = seriesKey(s);
      const base = {
        key: k,
        label: s.name || s.tagName || s.tagXUID || `series ${i + 1}`,
        color: s.color || DEF_COLORS[i % DEF_COLORS.length],
        step: !!s.step,
        kind: s.kind ?? kind,
        axisIndex: axisOf(s),
      };
      if (agg) {
        const rows = agg.filter((r) => k in r.v);
        const lo: Pt[] = rows.map((r) => [r.t, r.v[k].min]);
        const span: Pt[] = rows.map((r) => [r.t, r.v[k].max - r.v[k].min]);
        const band = { lo: withGapBreaks(lo, aggGapMs), span: withGapBreaks(span, aggGapMs) };
        if (aggMetric === "minmax") {
          // Two real lines (min, max) instead of one avg/min/max overlay —
          // the shaded band still fills between them, attached to the max
          // line only so it isn't drawn twice. Keys use the same "tag::sub"
          // shape groupBy views already use, so the legend's stats lookup
          // (which strips everything after "::") resolves both lines back
          // to this one tag's stats; each line still toggles independently
          // via its own key, same as a groupBy fan-out would.
          const minLine: Pt[] = rows.map((r) => [r.t, r.v[k].min]);
          const maxLine: Pt[] = rows.map((r) => [r.t, r.v[k].max]);
          return [
            {
              ...base,
              key: `${k}::min`,
              label: `${base.label} (min)`,
              pts: withGapBreaks(minLine, aggGapMs),
              dashed: true,
            },
            {
              ...base,
              key: `${k}::max`,
              label: `${base.label} (max)`,
              pts: withGapBreaks(maxLine, aggGapMs),
              band,
            },
          ];
        }
        const line: Pt[] = rows.map((r) => [r.t, r.v[k][aggMetric]]);
        return [
          {
            ...base,
            pts: withGapBreaks(line, aggGapMs),
            // The band is drawn as two stacked series: an invisible floor at
            // the minimum, then the min→max span filled. ECharts has no
            // native range-area, and stacking is the standard way to
            // express one.
            band,
          },
        ];
      }
      const pts: Pt[] = raw.filter((r) => k in r.v).map((r) => [r.t, r.v[k]]);
      return [{ ...base, pts: withGapBreaks(pts, rawGapThreshold(pts)) }];
    });
  }, [series, raw, agg, groupBy, kind, intervalSec, aggMetric, overrideBucketSec, overrideSeriesForViews]);

  // Gap breaks are [t, null] markers, not data — don't count them.
  const pointCount = views.reduce((n, v) => n + v.pts.filter((p) => p[1] != null).length, 0);
  const hasRightAxis = series.some((s) => s.axis === "right");

  // Legend click-to-hide. Hidden series stay in the option with empty data so
  // colors/axes stay stable; React state survives every re-query (an ECharts
  // legend selection would reset on each notMerge option apply).
  const [hiddenKeys, setHiddenKeys] = useState<Set<string>>(new Set());
  const toggleSeries = useCallback((key: string) => {
    setHiddenKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }, []);

  // ---- empty-window escape hatch -------------------------------------------
  // "Pan or widen" without a direction is a dead end. When the window is
  // empty, one cheap limit-1 probe finds the newest row for this series so
  // the empty state can offer "Jump to latest data" instead of blind panning.
  const [lastDataTs, setLastDataTs] = useState<number | null>(null);
  useEffect(() => {
    if (loading || error || pointCount > 0 || !client || !keys.length) return;
    let cancelled = false;
    (async () => {
      try {
        const tf = timeFieldRef.current;
        const res = await client.queryData({
          tablespaceXUID,
          queryType: "ast_rows",
          query: {
            table: tablespaceXUID,
            filter: null,
            order_by: [{ target: { field: tf }, direction: "DESC" }],
            limit: 1,
            offset: 0,
          },
        });
        const row = (res.rows ?? [])[0] as Record<string, unknown> | undefined;
        const ts = row ? row[tf] ?? row["_timestamp"] ?? row["_system_ts"] : undefined;
        const t = ts != null ? new Date(ts as string | number).getTime() : NaN;
        if (!cancelled) setLastDataTs(Number.isNaN(t) ? null : t);
      } catch {
        if (!cancelled) setLastDataTs(null);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [loading, error, pointCount, client, tablespaceXUID, keys.length, from, to]);

  // ---- ECharts option ---------------------------------------------------------
  const colors = themeColors(cardRef.current);

  const option = useMemo(() => {
    // Tick resolution per axis: enough decimals that adjacent ticks stay
    // distinct (a 1,050–1,134 axis must not read "1.1k" nine times).
    const axisRes: number[] = [0, 0];
    for (const v of views) {
      let lo = Infinity, hi = -Infinity;
      for (const p of v.pts) {
        if (p[1] == null) continue;
        if (p[1] < lo) lo = p[1];
        if (p[1] > hi) hi = p[1];
      }
      if (hi > lo) axisRes[v.axisIndex] = Math.max(axisRes[v.axisIndex], (hi - lo) / 5);
      else if (Number.isFinite(hi)) axisRes[v.axisIndex] = Math.max(axisRes[v.axisIndex], Math.abs(hi) / 100 || 1);
    }

    const axisCommon = (axisIndex: number) => ({
      type: yScale === "log" ? "log" : "value",
      // Dynamic by default: fit the axis to the data instead of forcing zero
      // (a 45–55% signal reads as a flat line on a 0–100 axis). Explicit
      // yMin/yMax still pin it for signals with a meaningful fixed domain.
      scale: true,
      min: yMin,
      max: yMax,
      axisLine: { show: false },
      axisTick: { show: false },
      splitLine: { lineStyle: { color: colors.border, opacity: 0.6 } },
      axisLabel: { color: colors.ink2, fontSize: 10, formatter: (v: number) => fmtSIRes(v, axisRes[axisIndex]) },
    });

    const echartsSeries: unknown[] = [];
    const visible = views.filter((v) => !hiddenKeys.has(v.key));

    for (const v of views) {
      const hidden = hiddenKeys.has(v.key);
      const vUnit = v.axisIndex === 1 ? unitRight : unit;
      if (v.band) {
        echartsSeries.push({
          name: `${v.label} __lo`,
          type: "line",
          data: hidden ? [] : v.band.lo,
          yAxisIndex: v.axisIndex,
          stack: `band-${v.key}`,
          lineStyle: { opacity: 0 },
          symbol: "none",
          silent: true,
          tooltip: { show: false },
          legendHoverLink: false,
        });
        echartsSeries.push({
          name: `${v.label} __band`,
          type: "line",
          data: hidden ? [] : v.band.span,
          yAxisIndex: v.axisIndex,
          stack: `band-${v.key}`,
          lineStyle: { opacity: 0 },
          areaStyle: { color: v.color, opacity: 0.16 },
          symbol: "none",
          silent: true,
          tooltip: { show: false },
          legendHoverLink: false,
        });
      }
      const isBar = v.kind === "bar" || v.kind === "stacked-bar";
      echartsSeries.push({
        name: v.label,
        type: isBar ? "bar" : v.kind === "scatter" ? "scatter" : "line",
        data: hidden ? [] : v.pts,
        yAxisIndex: v.axisIndex,
        tooltip: { valueFormatter: (val: unknown) => (val == null ? "—" : fmtValue(Number(val)) + (vUnit ? ` ${vUnit}` : "")) },
        ...(v.kind === "stacked-bar" ? { stack: "total" } : {}),
        // Grafana-style vertical gradient fill instead of a flat wash.
        ...(v.kind === "area"
          ? {
              areaStyle: {
                color: {
                  type: "linear", x: 0, y: 0, x2: 0, y2: 1,
                  colorStops: [
                    { offset: 0, color: `${v.color}4d` },
                    { offset: 1, color: `${v.color}08` },
                  ],
                },
              },
            }
          : {}),
        ...(v.step && !isBar ? { step: "end" } : {}),
        showSymbol: v.kind === "scatter",
        symbolSize: 5,
        lineStyle: { width: 1.8, color: v.color, ...(v.dashed ? { type: "dashed" } : {}) },
        itemStyle: { color: v.color },
        // Threshold bands live on the first VISIBLE series so they paint once
        // (and survive the first series being legend-hidden).
        ...(thresholds?.length && v === visible[0]
          ? {
              markArea: {
                silent: true,
                data: thresholds.map((th) => [
                  { yAxis: th.from, itemStyle: { color: th.color, opacity: 0.12 }, name: th.label },
                  { yAxis: th.to },
                ]),
              },
            }
          : {}),
      });
    }

    return {
      backgroundColor: "transparent",
      animation: false, // re-queries replace the dataset wholesale; tweening lies
      textStyle: { fontFamily: CHART_FONT },
      // Bottom stack: plot then axis labels. The zoom slider/minimap was
      // REMOVED (2026-08-04, user: confusing — its shadow is index-stretched
      // and the per-gesture range reset reduces it to a one-shot brush; see
      // datumedge/internal/appscaffold/template/app/lib/trendChart.tsx). Wheel-zoom + drag-pan are the narrowing gestures.
      // The legend is an HTML table BELOW the chart (see the card render).
      grid: { left: 52, right: hasRightAxis ? 52 : 14, top: 12, bottom: 28 },
      tooltip: {
        trigger: "axis",
        confine: true,
        // Stable hook for tests/styling — ECharts' tooltip is an inline-styled
        // div with no class of its own.
        className: "trend-tooltip",
        backgroundColor: colors.bg,
        borderColor: colors.border,
        padding: [8, 12],
        extraCssText: "border-radius:8px;box-shadow:0 6px 18px rgba(0,0,0,.35);",
        textStyle: { color: colors.ink, fontSize: 12 },
        axisPointer: { type: "line", lineStyle: { color: colors.ink2, type: "dashed" } },
      },
      legend: { show: false }, // replaced by the HTML legend table below the chart
      xAxis: {
        type: "time",
        min: from,
        max: to,
        axisLine: { lineStyle: { color: colors.border } },
        axisLabel: { color: colors.ink2, fontSize: 10, hideOverlap: true },
        splitLine: { show: false },
      },
      yAxis: hasRightAxis
        ? [
            { ...axisCommon(0), name: unit || undefined, nameTextStyle: { color: colors.ink2, fontSize: 10 } },
            {
              ...axisCommon(1),
              name: unitRight || undefined,
              nameTextStyle: { color: colors.ink2, fontSize: 10 },
              splitLine: { show: false },
            },
          ]
        : [{ ...axisCommon(0), name: unit || undefined, nameTextStyle: { color: colors.ink2, fontSize: 10 } }],
      series: echartsSeries,
    };
  }, [views, colors, from, to, unit, unitRight, yMin, yMax, yScale, hasRightAxis, thresholds, pointCount, hiddenKeys]);

  // ---- gestures → server-queried range ------------------------------------------
  // Symmetric wheel zoom, anchored at the cursor, re-querying each time.
  // MUST be a native non-passive listener: React attaches `wheel` passively at
  // the root, so preventDefault() from an onWheel prop is ignored and the page
  // scrolls out from under the cursor instead of zooming.
  const plotWrapRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const el = plotWrapRef.current;
    if (!el) return;
    const handler = (ev: WheelEvent) => {
      ev.preventDefault();
      const rect = el.getBoundingClientRect();
      const frac = Math.min(1, Math.max(0, (ev.clientX - rect.left) / rect.width));
      const factor = ev.deltaY < 0 ? 0.8 : 1.25;
      const newSpan = Math.min(MAX_SPAN_MS, Math.max(MIN_SPAN_MS, Math.round(spanMs * factor)));
      const anchor = from + frac * spanMs; // time under the cursor stays put
      const nf = anchor - frac * newSpan;
      setRange({ from: Math.round(nf), to: Math.round(nf) + newSpan });
    };
    // CAPTURE phase: zrender installs its own wheel handler on the chart's
    // inner element and stops propagation, so a bubble-phase listener on this
    // wrapper would never fire.
    el.addEventListener("wheel", handler, { passive: false, capture: true });
    return () => el.removeEventListener("wheel", handler, { capture: true });
  }, [from, spanMs, setRange]);

  // Drag-to-pan, also native and also capture-phase. Committed once on
  // pointer-up rather than continuously: re-querying on every pointermove
  // would reset the chart under the user's finger mid-gesture.
  useEffect(() => {
    const el = plotWrapRef.current;
    if (!el) return;
    let startX: number | null = null;

    const down = (ev: PointerEvent) => {
      startX = ev.clientX;
    };
    const up = (ev: PointerEvent) => {
      if (startX == null) return;
      const dx = ev.clientX - startX;
      startX = null;
      if (Math.abs(dx) < 3) return; // a click, not a drag
      const rect = el.getBoundingClientRect();
      const dt = (dx / Math.max(1, rect.width)) * spanMs;
      setRange({ from: Math.round(from - dt), to: Math.round(to - dt) }); // drag right → older
    };

    el.addEventListener("pointerdown", down, { capture: true });
    window.addEventListener("pointerup", up, { capture: true });
    return () => {
      el.removeEventListener("pointerdown", down, { capture: true });
      window.removeEventListener("pointerup", up, { capture: true });
    };
  }, [from, to, spanMs, setRange]);

  // ---- toolbar ------------------------------------------------------------------
  const toggleFullscreen = useCallback(() => {
    const el = cardRef.current;
    if (!el) return;
    if (document.fullscreenElement) void document.exitFullscreen();
    else void el.requestFullscreen?.();
  }, []);

  useEffect(() => {
    const onFs = () => setFullscreen(!!document.fullscreenElement);
    document.addEventListener("fullscreenchange", onFs);
    return () => document.removeEventListener("fullscreenchange", onFs);
  }, []);

  const toolBtn: React.CSSProperties = {
    background: "none",
    border: "none",
    color: "var(--ink-2)",
    cursor: "pointer",
    fontSize: 12,
    padding: "2px 4px",
    lineHeight: 1,
    flex: "0 0 auto",
  };

  const selectStyle: React.CSSProperties = {
    fontSize: 11,
    color: "var(--ink-2)",
    background: "var(--bg)",
    border: "1px solid var(--border)",
    borderRadius: 4,
    padding: "1px 4px",
    flex: "0 0 auto",
  };

  // Exactly one logical series, no groupBy fan-out — independent of how many
  // view ROWS it renders as (minmax mode draws one series as two lines).
  const singleSeriesList = overrideSeriesForViews ?? series;
  const single = singleSeriesList.length === 1 && !groupBy ? stats[seriesKey(singleSeriesList[0])] : undefined;

  return (
    <div
      ref={cardRef}
      data-testid="trend-card"
      data-from={from}
      data-to={to}
      data-mode={agg ? "agg" : "raw"}
      style={{
        border: "1px solid var(--border)",
        borderRadius: 12,
        background: "var(--bg)",
        padding: "12px 14px",
        // Fullscreen/grid cells must be FILLED: the card becomes a column and
        // the plot flexes (the fixed `height` otherwise leaves a 220px chart
        // adrift in the space).
        ...(fullscreen || fillHeight ? { display: "flex", flexDirection: "column", height: "100%" } : {}),
      }}
    >
      <div style={{ display: "flex", alignItems: "baseline", justifyContent: "space-between", gap: 8, marginBottom: 4 }}>
        {displayTitle && (
          // Grafana-style panel title: sentence case, primary ink — uppercase
          // + letterspacing read as decoration, not as a title.
          <div style={{ fontSize: 13, fontWeight: 600, color: "var(--ink)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
            {displayTitle}
            {unit ? <span style={{ fontWeight: 400, color: "var(--ink-2)" }}> ({unit})</span> : null}
          </div>
        )}
        {single && Number.isFinite(single.last) && (
          <span style={{ fontSize: 13, fontWeight: 600, color: "var(--ink)", fontVariantNumeric: "tabular-nums", flex: "0 0 auto" }}>
            {digits != null ? fmtNum(single.last, digits) : fmtValue(single.last, { grouping: true })}
            {unit ? ` ${unit}` : ""}
          </span>
        )}
      </div>

      {/* Controls strip — deliberately non-wrapping (overflow-x scrolls on a
       *  very narrow panel) so this row is the SAME HEIGHT on every panel in
       *  a grid regardless of how much content it holds; letting it wrap put
       *  a different number of lines in each panel and staggered the whole
       *  row of charts below it. */}
      <div style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 8 }}>
        {/* Informational cluster — allowed to scroll/get squeezed on a narrow
         *  panel, since none of it is a control the user needs to reach. */}
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: 6,
            flex: "1 1 auto",
            minWidth: 0,
            overflowX: "auto",
            overflowY: "hidden",
            whiteSpace: "nowrap",
            scrollbarWidth: "none",
          }}
        >
          {previewText != null && (
            <span
              data-testid="trend-preview-indicator"
              style={{ fontSize: 11, color: "var(--brand)", flex: "0 0 auto", fontWeight: 600 }}
              title="Showing an unsaved query run from the panel editor — click Save for me to keep it, or Reset to auto-built query to discard it"
            >
              Preview (unsaved)
            </span>
          )}
          {agg && pointCount > 0 && (
            <>
              <span
                data-testid="trend-agg-indicator"
                style={{ fontSize: 11, color: "var(--ink-2)", flex: "0 0 auto" }}
                title="This window has more rows than fit in Raw mode, so it's showing the bucketed avg/min/max query instead"
              >
                Aggregated
              </span>
              <select
                data-testid="trend-agg-metric"
                aria-label="Value plotted per bucket"
                title="Which per-bucket value the line plots — the shaded band always shows the full min–max range regardless"
                value={aggMetric}
                onChange={(e) => setAggMetric(e.target.value as "avg" | "min" | "max" | "minmax")}
                style={selectStyle}
              >
                <option value="minmax">min/max</option>
                <option value="avg">avg</option>
                <option value="min">min</option>
                <option value="max">max</option>
              </select>
            </>
          )}
          {!hideToolbar && (
            <span
              data-testid="trend-count"
              title={totalRows != null ? `${totalRows.toLocaleString()} rows match this window` : undefined}
              style={{ fontSize: 11, color: "var(--ink-2)", fontVariantNumeric: "tabular-nums", flex: "0 0 auto" }}
            >
              {fmtSI(pointCount)} pts
              {totalRows != null && totalRows !== pointCount && ` · ${fmtSI(totalRows)} rows`}
            </span>
          )}
          {zoomOverride && (
            <button
              type="button"
              title="This chart has zoomed/panned away from the shared time window — reset to resync with the other charts"
              data-testid="trend-reset-zoom"
              style={{ ...toolBtn, width: "auto", padding: "0 6px", fontSize: 11 }}
              onClick={() => setZoomOverride(null)}
            >
              Reset zoom
            </button>
          )}
        </div>

        {/* Icon controls — pinned, never scrolled or squeezed out: these are
         *  the actual actions (refresh, PNG, fullscreen, settings), so they
         *  stay reachable regardless of how little room the panel has. */}
        {!hideToolbar && (
          <span data-testid="trend-toolbar" style={{ display: "inline-flex", alignItems: "center", gap: 4, position: "relative", flex: "0 0 auto" }}>
            <button type="button" title="How to use this chart" aria-label="Chart help"
              data-testid="trend-help" style={toolBtn} onClick={() => setHelpOpen((v) => !v)}>?</button>
            {helpOpen && (
              <div
                data-testid="trend-help-pop"
                style={{
                  position: "absolute",
                  top: 22,
                  right: 0,
                  zIndex: 20,
                  width: 270,
                  background: "var(--bg)",
                  border: "1px solid var(--border)",
                  borderRadius: 10,
                  boxShadow: "0 8px 24px rgba(0,0,0,.45)",
                  padding: "10px 12px",
                  fontSize: 11.5,
                  lineHeight: 1.5,
                  color: "var(--ink)",
                  textAlign: "left",
                  fontWeight: 400,
                  cursor: "default",
                  whiteSpace: "normal",
                }}
                onClick={(e) => e.stopPropagation()}
              >
                <div style={{ fontWeight: 600, marginBottom: 6 }}>Chart controls</div>
                <div><b>Scroll</b> on the plot — zoom in/out at the cursor</div>
                <div><b>Drag</b> the plot — pan through time (right = older)</div>
                <div><b>Click</b> a legend row — hide/show that series</div>
                <div><b>⤢</b> — fullscreen; <b>⟳</b> — refresh; <b>⭳</b> — PNG</div>
                <div style={{ color: "var(--ink-2)", marginTop: 6 }}>
                  Zooming or panning only affects this chart. Pick a new time range above to resync
                  every chart, or use "Reset zoom" once this chart has diverged.
                </div>
                <div style={{ color: "var(--ink-2)", marginTop: 4 }}>
                  Raw/aggregated switches automatically: raw when the zoomed-in window is small
                  enough, aggregated once it's too dense — zoom in for detail, zoom out for an
                  overview.
                </div>
              </div>
            )}
            <button type="button" title="Refresh" aria-label="Refresh" data-testid="trend-refresh"
              style={toolBtn} onClick={() => setReloadTick((n) => n + 1)}>⟳</button>
            <button type="button" title="Download PNG" aria-label="Download PNG" data-testid="trend-download"
              style={toolBtn} onClick={() => downloadChartPng(chartRef.current, displayTitle || "chart", colors.bg)}>⭳</button>
            <button type="button" title={fullscreen ? "Exit fullscreen" : "Fullscreen"} aria-label="Fullscreen"
              data-testid="trend-fullscreen" style={toolBtn} onClick={toggleFullscreen}>{fullscreen ? "⤡" : "⤢"}</button>
            {onEditPanel && (
              <button type="button" title="Edit panel" aria-label="Edit panel"
                data-testid="trend-edit-panel" style={toolBtn} onClick={onEditPanel}>⚙</button>
            )}
          </span>
        )}
      </div>

      {error ? (
        <div
          data-testid="trend-error"
          style={{ height, display: "flex", flexDirection: "column", gap: 6, alignItems: "center", justifyContent: "center", color: "#ff9aa8", fontSize: 13 }}
        >
          <div style={{ fontWeight: 600 }}>Query failed</div>
          <div style={{ fontSize: 12, opacity: 0.9, maxWidth: "80%", textAlign: "center" }}>{error}</div>
        </div>
      ) : (
        <div ref={plotWrapRef} style={{ position: "relative", ...(fullscreen || fillHeight ? { flex: 1, minHeight: 0 } : {}) }}>
          <EChart
            data-testid="trend-plot"
            option={option}
            height={height}
            // style.height wins over the height prop (spread order in EChart);
            // the wrapper's ResizeObserver re-lays the chart out on the jump.
            style={fullscreen || fillHeight ? { height: "100%" } : undefined}
            onReady={(c) => {
              chartRef.current = c;
            }}
          />
          {(loading || (!pointCount && !loading)) && (
            <div
              style={{
                position: "absolute",
                inset: 0,
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                pointerEvents: "none",
                color: "var(--ink-2)",
                fontSize: 12,
              }}
            >
              {loading ? (
                "Loading…"
              ) : (
                <div style={{ textAlign: "center" }}>
                  <div>No data in this time range</div>
                  {lastDataTs != null ? (
                    <button
                      type="button"
                      data-testid="trend-jump-last"
                      style={{
                        marginTop: 8,
                        pointerEvents: "auto",
                        background: "transparent",
                        border: "1px solid var(--border)",
                        borderRadius: 6,
                        padding: "4px 10px",
                        color: "var(--brand)",
                        fontSize: 12,
                        cursor: "pointer",
                      }}
                      onClick={() =>
                        setRange({
                          from: lastDataTs - spanMs,
                          to: lastDataTs + Math.max(60_000, Math.round(spanMs * 0.05)),
                        })
                      }
                    >
                      Jump to latest data — {new Date(lastDataTs).toLocaleString()}
                    </button>
                  ) : (
                    <div style={{ marginTop: 6, fontSize: 11, opacity: 0.8 }}>
                      This series has no rows yet
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Legend table (Grafana "Table" mode): chip · name · min/max/avg/last.
          HTML rather than the ECharts legend — long stat lines wrapped INTO
          the slider strip inside the SVG, and a table keeps the numbers
          scannable in columns. Click a row to hide/show its series. */}
      {!hideLegend && !error && views.length > 0 && pointCount > 0 && (
        <div data-testid="trend-legend" style={{ marginTop: 4, fontSize: 11.5 }}>
          {(() => {
            const hasStats = views.some((v) => stats[v.key.split("::")[0]]);
            const cols = hasStats ? "minmax(0,1fr) repeat(4, 76px)" : "minmax(0,1fr)";
            const cell: React.CSSProperties = {
              textAlign: "right",
              fontVariantNumeric: "tabular-nums",
              color: "var(--ink)",
            };
            return (
              <div style={{ display: "grid", gridTemplateColumns: cols, columnGap: 8, rowGap: 2 }}>
                {hasStats && (
                  <>
                    <span />
                    {["min", "max", "avg", "last"].map((h) => (
                      <span key={h} style={{ ...cell, color: "var(--ink-2)", fontSize: 10.5 }}>
                        {h}
                      </span>
                    ))}
                  </>
                )}
                {views.map((v) => {
                  const st = stats[v.key.split("::")[0]];
                  const off = hiddenKeys.has(v.key);
                  const vUnit = v.axisIndex === 1 ? unitRight : unit;
                  // min/max/avg/last are values a person reads off: the
                  // display rule, not the axis's compact SI (DATA-109 (2)).
                  const val = (n?: number) =>
                    n == null || Number.isNaN(n)
                      ? "—"
                      : fmtValue(n) + (vUnit && vUnit.length <= 6 ? ` ${vUnit}` : "");
                  return (
                    <React.Fragment key={v.key}>
                      <button
                        type="button"
                        onClick={() => toggleSeries(v.key)}
                        title={off ? "Show series" : "Hide series"}
                        style={{
                          display: "inline-flex",
                          alignItems: "center",
                          gap: 7,
                          minWidth: 0,
                          background: "none",
                          border: "none",
                          padding: 0,
                          cursor: "pointer",
                          font: "inherit",
                          color: "var(--ink-2)",
                          opacity: off ? 0.45 : 1,
                          textAlign: "left",
                        }}
                      >
                        <span
                          style={{
                            width: 14,
                            height: 3,
                            borderRadius: 2,
                            background: off ? "var(--border)" : v.color,
                            flex: "0 0 auto",
                          }}
                        />
                        <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                          {v.label}
                        </span>
                      </button>
                      {hasStats &&
                        (st ? (
                          <>
                            <span style={{ ...cell, opacity: off ? 0.45 : 1 }}>{val(st.min)}</span>
                            <span style={{ ...cell, opacity: off ? 0.45 : 1 }}>{val(st.max)}</span>
                            <span style={{ ...cell, opacity: off ? 0.45 : 1 }}>{val(st.avg)}</span>
                            <span style={{ ...cell, opacity: off ? 0.45 : 1 }}>{val(st.last)}</span>
                          </>
                        ) : (
                          <>
                            <span /><span /><span /><span />
                          </>
                        ))}
                    </React.Fragment>
                  );
                })}
              </div>
            );
          })()}
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// User-configurable wrapper (Stage 2)
//
// TrendChart = props → (⊕ shared default ⊕ user override) → TrendChartInner.
// The merge happens OUTSIDE the inner chart so its data/render pipeline never
// learns about settings; a chart without `panelId` (or an app without the
// "Panel Settings" TableSpace) takes the `if (!s) return props` path and
// renders byte-identically to Stage 1.
// ---------------------------------------------------------------------------

/** `series` keeps props.series's own reference whenever there's nothing to
 *  remove/override/add — filter()/map()/spread always allocate a fresh
 *  array, and TrendChart reruns this on every parent re-render (props is a
 *  brand-new object each time), so an unconditional rebuild here handed the
 *  fetch effect a "changed" series/keys array on every render even when
 *  nothing about the panel actually changed, re-firing its debounced fetch
 *  continuously instead of settling — the same instability the page-level
 *  series constants were hoisted to fix, reintroduced one layer down. THIS
 *  function is still pure/reference-stable-when-equal-inputs (returns
 *  `propsSeries` untouched when there's truly nothing to do); the part that
 *  actually needs a memo is the EXTRA-series branch below, which always
 *  allocates via spread whenever `extraSeries` is non-empty — wrapped by
 *  `useStableSeries` at the call site so equal (propsSeries, s) inputs
 *  reuse the same array reference across renders, not just equal content. */
function computeSeriesFromSettings(propsSeries: TrendSeries[], s: PanelSettings | null): TrendSeries[] {
  if (!s) return propsSeries;
  const removed = new Set(s.removedSeries ?? []);
  let series: TrendSeries[] = propsSeries;
  if (removed.size || s.seriesOverrides) {
    series = propsSeries
      .filter((sr) => !removed.has(seriesKey(sr)))
      .map((sr) => {
        const o = s.seriesOverrides?.[seriesKey(sr)];
        if (!o) return sr;
        return {
          ...sr,
          ...(o.color !== undefined ? { color: o.color } : {}),
          ...(o.kind !== undefined ? { kind: o.kind } : {}),
          ...(o.step !== undefined ? { step: o.step } : {}),
          ...(o.axis !== undefined ? { axis: o.axis } : {}),
        };
      });
  }
  for (const ex of s.extraSeries ?? []) {
    const o = s.seriesOverrides?.[ex.tagName];
    series = [
      ...series,
      {
        tagName: ex.tagName,
        ...(ex.color ? { color: ex.color } : {}),
        ...(ex.axis ? { axis: ex.axis } : {}),
        ...(o?.kind !== undefined ? { kind: o.kind } : {}),
        ...(o?.step !== undefined ? { step: o.step } : {}),
      },
    ];
  }
  return series;
}

/** Apply persisted settings over the page's props. `stableSeries`, when
 *  given, wins over recomputing — see computeSeriesFromSettings's doc. */
function applyPanelSettings(props: TrendChartProps, s: PanelSettings | null, stableSeries?: TrendSeries[]): TrendChartProps {
  if (!s) return props;
  return {
    ...props,
    series: stableSeries ?? computeSeriesFromSettings(props.series, s),
    ...(s.title !== undefined ? { title: s.title } : {}),
    ...(s.unit !== undefined ? { unit: s.unit } : {}),
    ...(s.unitRight !== undefined ? { unitRight: s.unitRight } : {}),
    ...(s.kind !== undefined ? { kind: s.kind } : {}),
    // null = "explicitly auto" (clears a prop-pinned bound).
    ...(s.yMin !== undefined ? { yMin: s.yMin ?? undefined } : {}),
    ...(s.yMax !== undefined ? { yMax: s.yMax ?? undefined } : {}),
    ...(s.yScale !== undefined ? { yScale: s.yScale } : {}),
    // null = "explicitly auto" (clears a prop-pinned digits), as for yMin.
    ...(s.digits !== undefined ? { digits: s.digits ?? undefined } : {}),
    ...(s.hideLegend !== undefined ? { hideLegend: s.hideLegend } : {}),
    ...(s.thresholds !== undefined ? { thresholds: s.thresholds } : {}),
    // null = "explicitly cleared" (back to the auto-built query).
    ...(s.queryOverride !== undefined ? { queryOverride: s.queryOverride ?? undefined } : {}),
  };
}

/** Editor baseline/state view of a props object. `baseKeys` marks which rows
 *  came from page props (everything else is user-added). */
function toPanelDefaults(p: TrendChartProps, baseKeys?: Set<string>): PanelDefaults {
  return {
    title: p.title,
    unit: p.unit,
    unitRight: p.unitRight,
    kind: p.kind ?? "line",
    yMin: p.yMin,
    yMax: p.yMax,
    yScale: p.yScale ?? "linear",
    digits: p.digits,
    hideLegend: !!p.hideLegend,
    thresholds: p.thresholds,
    series: p.series.map((sr, i) => ({
      key: seriesKey(sr),
      label: sr.name || sr.tagName || sr.tagXUID || `series ${i + 1}`,
      color: sr.color || DEF_COLORS[i % DEF_COLORS.length],
      kind: sr.kind,
      step: sr.step,
      axis: sr.axis,
      extra: baseKeys ? !baseKeys.has(seriesKey(sr)) : false,
    })),
  };
}

// Content-based (not just reference-based) memo for the merged series array:
// `ps.settings` can itself get a fresh object reference on renders where its
// actual removedSeries/seriesOverrides/extraSeries content hasn't changed
// (mergePanelSettings and the settings-fetch hook don't guarantee referential
// stability the way page-level hoisted series constants do) — a plain
// useMemo keyed on object references would recompute (and reallocate) every
// time regardless. Comparing the serialized settings content plus
// `propsSeries`'s own reference (that one IS stable — hoisted at the page)
// catches the common case a reference-only memo misses: same panel,
// unrelated re-render, settings logically unchanged.
function useStableSeries(propsSeries: TrendSeries[], s: PanelSettings | null): TrendSeries[] {
  const key = JSON.stringify(s ? { r: s.removedSeries, o: s.seriesOverrides, e: s.extraSeries } : null);
  const cacheRef = useRef<{ propsSeries: TrendSeries[]; key: string; series: TrendSeries[] } | null>(null);
  const cache = cacheRef.current;
  if (cache && cache.propsSeries === propsSeries && cache.key === key) return cache.series;
  const series = computeSeriesFromSettings(propsSeries, s);
  cacheRef.current = { propsSeries, key, series };
  return series;
}

export function TrendChart(props: TrendChartProps) {
  const ctxClient = useSourceClient();
  const client = props.natsClient ?? ctxClient;
  const ps = usePanelSettings(client, client?.pageXUID, props.panelId);
  const stableSeries = useStableSeries(props.series, ps.settings);
  const effective = useMemo(() => applyPanelSettings(props, ps.settings, stableSeries), [props, ps.settings, stableSeries]);
  const [editing, setEditing] = useState(false);
  // The query TrendChartInner would auto-build right now (see the dedicated
  // effect near the top of its fetch logic) — kept here so the editor's
  // Query section has a live "what would run without an override" reference
  // to seed from and diff against, even when an override is already active.
  const [autoQueryText, setAutoQueryText] = useState("");
  // Refreshed live as from/to change — an active override's WHERE bounds
  // updated to the current window (display only; the fetch itself already
  // follows live from/to via withLiveTimeWindow regardless of this). null
  // means "no override — use autoQueryText".
  const [liveQueryText, setLiveQueryText] = useState<string | null>(null);
  // Handed up by TrendChartInner's onRunQueryReady — a ref, not state, since
  // it's an imperative capability (not something a re-render should react
  // to) and its identity churns with every from/to change.
  const runApiRef = useRef<RunQueryAPI | null>(null);
  const handleRunQueryReady = useCallback((api: RunQueryAPI) => {
    runApiRef.current = api;
  }, []);
  // Live preview for Series edits (color/mark/axis/step) — same "try before
  // you save" spirit as the query's Run button, just applied instantly
  // since no network round trip is needed. null = no active preview, use
  // the real persisted series untouched.
  const [seriesPreview, setSeriesPreview] = useState<EditorSeriesRow[] | null>(null);
  // Overlays a previewed row's color/mark/axis/step onto the matching
  // persisted series entry (matched by key) — a row the preview doesn't
  // recognize (nothing added/removed live, only edited) never applies;
  // adding/removing series still requires Save, same as before.
  const previewedSeries = useMemo(() => {
    if (!seriesPreview) return effective.series;
    return effective.series.map((sr) => {
      const r = seriesPreview.find((x) => x.key === seriesKey(sr));
      if (!r) return sr;
      return { ...sr, color: r.color, kind: r.kind, step: r.step, axis: r.axis };
    });
  }, [effective.series, seriesPreview]);
  // Same live-preview treatment for threshold band edits.
  const [thresholdsPreview, setThresholdsPreview] = useState<TrendThreshold[] | null>(null);

  // Only one panel editor open at a time across the whole page — every
  // TrendChart instance is an independent component with its own local
  // `editing` state, so nothing stopped two panels' editor drawers (both
  // fixed-position, same size, same top-right corner) from being open
  // simultaneously: opening a second one didn't close the first, and which
  // one actually painted on top came down to DOM order, not click order —
  // so clicking an already-open panel's own gear again could look like it
  // silently did nothing. Broadcasting on open and closing on any OTHER
  // panel's broadcast keeps exactly one open regardless of DOM position.
  useEffect(() => {
    if (!editing) return;
    const onOtherOpen = (e: Event) => {
      const detail = (e as CustomEvent<{ panelId?: string }>).detail;
      if (detail?.panelId !== props.panelId) setEditing(false);
    };
    window.addEventListener("trendchart:editor-open", onOtherOpen);
    return () => window.removeEventListener("trendchart:editor-open", onOtherOpen);
  }, [editing, props.panelId]);

  if (!props.panelId || !ps.available) return <TrendChartInner {...effective} />;

  const baseKeys = new Set(props.series.map(seriesKey));
  const openEditor = () => {
    window.dispatchEvent(new CustomEvent("trendchart:editor-open", { detail: { panelId: props.panelId } }));
    setEditing(true);
  };
  const closeEditor = () => {
    // Drop any unsaved Run preview so the chart reflects real settings again
    // — covers both Cancel and post-Save (harmless there: the props change
    // from the save already triggers the same refetch).
    runApiRef.current?.revert();
    setSeriesPreview(null);
    setThresholdsPreview(null);
    setEditing(false);
  };
  return (
    <>
      <TrendChartInner
        {...effective}
        series={previewedSeries}
        thresholds={thresholdsPreview ?? effective.thresholds}
        titleIsCustom={ps.settings?.title !== undefined}
        onEditPanel={openEditor}
        onQueryTextChange={setAutoQueryText}
        onLiveQueryTextChange={setLiveQueryText}
        onRunQueryReady={handleRunQueryReady}
      />
      {editing && (
        <PanelEditor
          client={client}
          tablespaceXUID={props.tablespaceXUID}
          defaults={toPanelDefaults(props)}
          current={toPanelDefaults(effective, baseKeys)}
          queryText={liveQueryText ?? autoQueryText}
          defaultQueryText={autoQueryText}
          error={ps.error}
          onSave={ps.save}
          onSaveDefault={ps.saveAsDefault}
          onReset={ps.reset}
          onClose={closeEditor}
          onRun={(sql) => (runApiRef.current ? runApiRef.current.run(sql) : Promise.resolve({ ok: false, error: "Chart isn't ready yet — try again." }))}
          onSeriesPreview={setSeriesPreview}
          onThresholdsPreview={setThresholdsPreview}
        />
      )}
    </>
  );
}
