"use client";

// StateTimeline — discrete-value lanes over time (Grafana's "State timeline").
//
// The right way to visualize signals like FOCAS Run State ("START" / "STOP" /
// "HOLD" / …): each series is a horizontal lane of colored segments, one
// segment per contiguous state. A line chart over such values is misleading —
// interpolation implies states that never existed.
//
// Segments are computed IN CLICKHOUSE, not by scanning rows in the browser:
// a window-function query (lagInFrame to find changes, leadInFrame to close
// each run) returns one row per contiguous state, so a six-month window costs
// ~1.5k segment rows instead of ~50k samples. Duplicate ingests and conflicting
// values at the same timestamp are collapsed first (argMax by _seq — the last
// write wins), and one extra change BEFORE the window pins the state at the
// left edge. Rendering is an ECharts `custom` series via the shared EChart
// wrapper (SVG renderer — the segments are real DOM rects).
//
// Rides the same SourceClient/page_query_data path as TrendChart and follows
// the page's <TimeRangeProvider> range when present (no own pan/zoom — drive
// it from the TimeRangePicker).
//
// Usage:
//   import { StateTimeline } from "@datumspace/widgets";
//   <StateTimeline
//     tablespaceXUID={TS}
//     series={[{ tagName: "Run State" }]}
//     title="Run State"
//   />

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useSourceClient } from "./clientContext";
import type { SourceClient } from "./sourceClient";
import { CHART_FONT, EChart, themeColors } from "./echartsBase";
import { fmtDuration, fmtTooltipTime, fmtValue } from "./format";
import { isRelativeRange, resolveRange, useTimeRange, type TimeRange } from "./timeRange";

export interface StateTimelineSeries {
  tagXUID?: string;
  tagName?: string;
  /** Lane label; defaults to tagName, then tagXUID. */
  name?: string;
}

export interface StateTimelineProps {
  tablespaceXUID: string;
  series: StateTimelineSeries[];
  natsClient?: SourceClient | null;
  title?: string;
  /** Lane height in px (default 26). */
  laneHeight?: number;
  /** state value → color; unknown values get a stable palette color.
   *  Common machine states have sensible defaults (START green, HOLD amber…). */
  colorMap?: Record<string, string>;
  timeField?: string;
  /** Fixed range for this panel (otherwise: provider range, else "last 1h"). */
  timeRange?: TimeRange;
  /** Standalone auto-refresh, ms — used only OUTSIDE a TimeRangeProvider. */
  refreshMs?: number;
  /** Segment cap per lane per window (default 2000). Segments beyond the cap
   *  are dropped from the RIGHT (the query is ordered oldest-first). */
  maxPoints?: number;
  /** Stretch the card to its parent's height (set by PanelGrid). */
  fillHeight?: boolean;
  /** Stable panel identity for PanelGrid (and future panel settings). */
  panelId?: string;
  /** PanelGrid hint: default grid slot {x,y,w,h} in 12-col units. Read by
   *  the surrounding <PanelGrid>, unused by the chart itself. */
  gridPos?: { x?: number; y?: number; w?: number; h?: number };
}

type Segment = { value: string; start: number; end: number };
type Lane = { key: string; label: string; segs: Segment[] };

const DEFAULT_STATE_COLORS: Record<string, string> = {
  START: "#059669",
  RUN: "#059669",
  RUNNING: "#059669",
  STOP: "#6b7280",
  STOPPED: "#6b7280",
  IDLE: "#6b7280",
  HOLD: "#f59e0b",
  PAUSED: "#f59e0b",
  RESET: "#64748b",
  ALARM: "#dc2626",
  FAULT: "#dc2626",
  ERROR: "#dc2626",
};
const PALETTE = ["#2563eb", "#db2777", "#7c3aed", "#0891b2", "#ca8a04", "#4d7c0f", "#9f1239", "#155e75"];

function hashColor(value: string): string {
  let h = 0;
  for (let i = 0; i < value.length; i++) h = (h * 31 + value.charCodeAt(i)) | 0;
  return PALETTE[Math.abs(h) % PALETTE.length];
}

function keyOfSeries(s: StateTimelineSeries): string {
  return s.tagXUID || s.tagName || "";
}

/** ClickHouse identifiers we interpolate (table/column XUIDs, time field).
 *  Everything else that varies — the window bounds — is emitted as an ISO
 *  literal from a Number timestamp, so no caller text ever reaches the SQL. */
function safeIdent(id: string): string {
  if (!/^[A-Za-z0-9_-]+$/.test(id)) throw new Error(`invalid identifier: ${id}`);
  return id;
}

/** Run-length segments for one state column, computed server-side.
 *
 *  Inside-out: (1) collapse duplicate/conflicting rows at the same timestamp
 *  (argMax by _seq — last write wins; replayed ingests otherwise read as
 *  state flapping), (2) mark change rows with lagInFrame, (3) keep only the
 *  changes, (4) close each run with leadInFrame — the window's right edge
 *  closes the final run. The nesting is deliberate: filtering and window
 *  functions in ONE select is ambiguous about which runs first.
 *
 *  The seed subquery extends the scan to the last change BEFORE the window so
 *  the state at the left edge is known (the client clamps it to the window). */
function segmentsSQL(table: string, col: string, tf: string, fromMs: number, toMs: number, cap: number): string {
  const t = safeIdent(table);
  const c = safeIdent(col);
  const f = safeIdent(tf);
  const fromLit = `parseDateTime64BestEffort('${new Date(fromMs).toISOString()}', 3)`;
  const toLit = `parseDateTime64BestEffort('${new Date(toMs).toISOString()}', 3)`;
  return `
SELECT
  value,
  toUnixTimestamp64Milli(seg_start) AS start_ms,
  toUnixTimestamp64Milli(seg_end)   AS end_ms
FROM (
  SELECT
    value, ts AS seg_start,
    leadInFrame(ts, 1, ${toLit}) OVER (ORDER BY ts ASC ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING) AS seg_end
  FROM (
    SELECT ts, value
    FROM (
      SELECT ts, value,
        lagInFrame(value, 1) OVER (ORDER BY ts ASC ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING) AS prev,
        row_number() OVER (ORDER BY ts ASC) AS rn
      FROM (
        SELECT ts, argMax(value, seq) AS value
        FROM (
          SELECT \`${f}\` AS ts, \`_seq\` AS seq, toString(\`${c}\`) AS value
          FROM \`${t}\`
          WHERE \`${c}\` IS NOT NULL
            AND \`${f}\` < ${toLit}
            AND \`${f}\` >= (
              SELECT coalesce(max(\`${f}\`), ${fromLit})
              FROM \`${t}\`
              WHERE \`${c}\` IS NOT NULL AND \`${f}\` < ${fromLit}
            )
        )
        GROUP BY ts
      )
    )
    WHERE rn = 1 OR value != prev
  )
)
ORDER BY seg_start ASC
LIMIT ${Math.max(1, Math.floor(cap))}`;
}

export function StateTimeline({
  tablespaceXUID,
  series,
  natsClient,
  title,
  laneHeight = 26,
  colorMap,
  timeField,
  timeRange,
  refreshMs,
  maxPoints = 2000,
  fillHeight = false,
}: StateTimelineProps) {
  const ctxClient = useSourceClient();
  const client = natsClient ?? ctxClient;
  const rangeCtx = useTimeRange();

  const [localRange] = useState<TimeRange>(timeRange ?? { from: "now-1h", to: "now" });
  const range = timeRange ?? rangeCtx?.range ?? localRange;

  const [localTick, setLocalTick] = useState(0);
  const relative = isRelativeRange(range);
  useEffect(() => {
    if (rangeCtx || !refreshMs || refreshMs <= 0 || !relative) return;
    const id = setInterval(() => setLocalTick((n) => n + 1), refreshMs);
    return () => clearInterval(id);
  }, [rangeCtx, refreshMs, relative]);
  const tick = rangeCtx ? rangeCtx.nowTick : localTick;

  const resolved = useMemo(() => resolveRange(range), [range, tick]); // eslint-disable-line react-hooks/exhaustive-deps
  const { from, to } = resolved;
  const spanMs = to - from;

  const keys = useMemo(() => series.map(keyOfSeries).filter(Boolean), [series]);

  const [lanesData, setLanesData] = useState<Record<string, Segment[]>>({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const fetchSeq = useRef(0);
  const cardRef = useRef<HTMLDivElement>(null);
  // Resolved once per tablespace: tag NAME → physical column XUID, from the
  // `columns` map of a limit-1 AST probe (SQL needs the physical column;
  // callers usually pass the human name). Invalidated below whenever
  // tablespaceXUID changes — the map is only valid for the tablespace it was
  // resolved against.
  const colMapRef = useRef<Record<string, string> | null>(null);
  useEffect(() => {
    colMapRef.current = null;
  }, [tablespaceXUID]);
  // Time-column resolution, same policy as TrendChart: pinned when the caller
  // passes `timeField`; otherwise ingest time with ONE fallback to event time
  // (bulk imports carry their real time only in _timestamp).
  const timeFieldRef = useRef(timeField ?? "_system_ts");
  const timeFieldSettled = useRef(!!timeField);

  const resolveColumns = useCallback(async (): Promise<Record<string, string>> => {
    if (colMapRef.current) return colMapRef.current;
    const res = await client!.queryData({
      tablespaceXUID,
      queryType: "ast_rows",
      query: { table: tablespaceXUID, filter: null, limit: 1, offset: 0 },
    });
    const byName: Record<string, string> = {};
    for (const [name, meta] of Object.entries((res.columns ?? {}) as Record<string, { xuid?: string }>)) {
      if (meta?.xuid) byName[name] = meta.xuid;
    }
    colMapRef.current = byName;
    return byName;
  }, [client, tablespaceXUID]);

  const fetchLanes = useCallback(
    async (tf: string): Promise<Record<string, Segment[]>> => {
      const byName = series.some((s) => !s.tagXUID && s.tagName) ? await resolveColumns() : {};
      const out: Record<string, Segment[]> = {};
      await Promise.all(
        series.map(async (s) => {
          const k = keyOfSeries(s);
          if (!k) return;
          const col = s.tagXUID ?? byName[s.tagName ?? ""];
          if (!col) {
            out[k] = []; // unknown tag → empty lane, same as the pre-SQL behavior
            return;
          }
          const res = await client!.queryData({
            tablespaceXUID,
            queryType: "sql_rows",
            query: { sql: segmentsSQL(tablespaceXUID, col, tf, from, to, maxPoints) },
          });
          const segs: Segment[] = [];
          for (const r of (res.rows ?? []) as Record<string, unknown>[]) {
            const start = Number(r["start_ms"]);
            const end = Number(r["end_ms"]);
            const value = r["value"];
            if (!Number.isFinite(start) || !Number.isFinite(end) || value == null || value === "") continue;
            // The seed row may start before the window; leadInFrame already
            // capped ends at the window's right edge.
            // A number names its state by the display rule (DATA-109 (2)).
            const seg = { value: typeof value === "number" ? fmtValue(value) : String(value), start: Math.max(start, from), end: Math.min(end, to) };
            if (seg.end > seg.start) segs.push(seg);
          }
          out[k] = segs;
        }),
      );
      return out;
    },
    [client, tablespaceXUID, series, from, to, maxPoints, resolveColumns],
  );

  useEffect(() => {
    if (!client || !keys.length) return;
    const seq = ++fetchSeq.current;
    const timer = setTimeout(async () => {
      try {
        let data = await fetchLanes(timeFieldRef.current);
        const empty = Object.values(data).every((segs) => !segs.length);
        if (empty && !timeFieldSettled.current) {
          const alt = timeFieldRef.current === "_system_ts" ? "_timestamp" : "_system_ts";
          const retry = await fetchLanes(alt);
          if (Object.values(retry).some((segs) => segs.length)) {
            data = retry;
            timeFieldRef.current = alt;
          }
          timeFieldSettled.current = true; // one shot, either way
        } else if (!empty) {
          timeFieldSettled.current = true;
        }
        if (fetchSeq.current !== seq) return;
        setLanesData(data);
        setError(null);
      } catch (e) {
        if (fetchSeq.current === seq) setError(e instanceof Error ? e.message : String(e));
      } finally {
        if (fetchSeq.current === seq) setLoading(false);
      }
    }, 250);
    return () => clearTimeout(timer);
  }, [client, keys.length, fetchLanes]);

  // ---- lanes ------------------------------------------------------------------
  const lanes: Lane[] = useMemo(
    () =>
      series.map((s, i) => {
        const k = keyOfSeries(s);
        return {
          key: k,
          label: s.name || s.tagName || s.tagXUID || `series ${i + 1}`,
          segs: lanesData[k] ?? [],
        };
      }),
    [series, lanesData],
  );

  const colorFor = useCallback(
    (value: string): string => {
      const up = value.toUpperCase();
      return colorMap?.[value] ?? colorMap?.[up] ?? DEFAULT_STATE_COLORS[up] ?? hashColor(value);
    },
    [colorMap],
  );

  const distinct = useMemo(() => {
    const totals = new Map<string, number>();
    for (const lane of lanes)
      for (const seg of lane.segs) totals.set(seg.value, (totals.get(seg.value) ?? 0) + (seg.end - seg.start));
    return Array.from(totals.entries()).sort((a, b) => b[1] - a[1]);
  }, [lanes]);

  const segCount = lanes.reduce((n, l) => n + l.segs.length, 0);
  const noData = !loading && !error && segCount === 0;

  // ---- ECharts option -----------------------------------------------------------
  const colors = themeColors(cardRef.current);
  const laneGap = 6;
  const chartHeight = lanes.length * (laneHeight + laneGap) + 28; // + time axis row

  const option = useMemo(() => {
    // One data item per segment: [startMs, endMs, laneIndex, stateValue].
    const data = lanes.flatMap((lane, li) =>
      lane.segs.map((seg) => ({
        value: [seg.start, seg.end, li, seg.value],
        itemStyle: { color: colorFor(seg.value) },
      })),
    );

    return {
      backgroundColor: "transparent",
      animation: false,
      textStyle: { fontFamily: CHART_FONT },
      grid: { left: 8, right: 8, top: 4, bottom: 22, containLabel: true },
      xAxis: {
        type: "time",
        min: from,
        max: to,
        axisLine: { lineStyle: { color: colors.border } },
        axisLabel: { color: colors.ink2, fontSize: 10, hideOverlap: true },
        splitLine: { show: false },
      },
      yAxis: {
        type: "category",
        data: lanes.map((l) => l.label),
        inverse: true, // first series = top lane
        axisLine: { show: false },
        axisTick: { show: false },
        // A single unnamed lane needs no label column.
        axisLabel: { show: lanes.length > 1, color: colors.ink2, fontSize: 11 },
        splitLine: { show: false },
      },
      tooltip: {
        trigger: "item",
        confine: true,
        className: "state-tooltip",
        backgroundColor: colors.bg,
        borderColor: colors.border,
        padding: [8, 12],
        extraCssText: "border-radius:8px;box-shadow:0 6px 18px rgba(0,0,0,.35);",
        textStyle: { color: colors.ink, fontSize: 12 },
        formatter: (p: unknown) => {
          const v = (p as { value?: unknown[] }).value;
          if (!v) return "";
          const [s, e, , val] = v as [number, number, number, string];
          const dot = `<span style="display:inline-block;width:8px;height:8px;border-radius:2px;background:${colorFor(val)};margin-right:6px"></span>`;
          return `<div style="font-weight:600">${dot}${val}</div><div style="color:${colors.ink2};margin-top:2px">${fmtTooltipTime(s, spanMs)} · ${fmtDuration(e - s)}</div>`;
        },
      },
      series: [
        {
          type: "custom",
          name: "states",
          data,
          encode: { x: [0, 1], y: 2 },
          clip: true,
          renderItem: (params: unknown, api: { value: (i: number) => unknown; coord: (v: unknown[]) => number[] }) => {
            const start = Number(api.value(0));
            const end = Number(api.value(1));
            const lane = Number(api.value(2));
            const label = String(api.value(3) ?? "");
            const p0 = api.coord([start, lane]);
            const p1 = api.coord([end, lane]);
            const cs = (params as { coordSys: { x: number; width: number } }).coordSys;
            // Manual horizontal clip: the seed segment starts left of the plot.
            const x1 = Math.max(p0[0], cs.x);
            const x2 = Math.min(p1[0], cs.x + cs.width);
            const w = x2 - x1;
            if (!(w > 0)) return null;
            const rect = {
              type: "rect",
              shape: { x: x1, y: p0[1] - laneHeight / 2, width: Math.max(1, w), height: laneHeight, r: 3 },
              style: { fill: colorFor(label), opacity: 0.85 },
            };
            if (w <= 46) return rect as unknown;
            return {
              type: "group",
              children: [
                rect,
                {
                  type: "text",
                  style: {
                    x: x1 + w / 2,
                    y: p0[1],
                    text: label,
                    align: "center",
                    verticalAlign: "middle",
                    fill: "#fff",
                    fontSize: 10,
                    fontWeight: 600,
                  },
                  silent: true,
                },
              ],
            } as unknown;
          },
        },
      ],
    };
  }, [lanes, colorFor, colors, from, to, spanMs, laneHeight]);

  return (
    <div
      ref={cardRef}
      data-testid="state-timeline"
      data-from={from}
      data-to={to}
      style={{
        border: "1px solid var(--border)",
        borderRadius: 12,
        background: "var(--bg)",
        padding: "12px 14px",
        ...(fillHeight ? { height: "100%", boxSizing: "border-box" } : {}),
      }}
    >
      {title && (
        <div style={{ fontSize: 13, fontWeight: 600, color: "var(--ink)", marginBottom: 6 }}>
          {title}
        </div>
      )}

      {error ? (
        <div
          data-testid="state-error"
          style={{ height: chartHeight, display: "flex", flexDirection: "column", gap: 6, alignItems: "center", justifyContent: "center", color: "#ff9aa8", fontSize: 13 }}
        >
          <div style={{ fontWeight: 600 }}>Query failed</div>
          <div style={{ fontSize: 12, opacity: 0.9, maxWidth: "80%", textAlign: "center" }}>{error}</div>
        </div>
      ) : (
        <div style={{ position: "relative" }}>
          <EChart data-testid="state-plot" option={option} height={chartHeight} />
          {(loading || noData) && (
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
              {loading ? "Loading…" : "No data in range"}
            </div>
          )}
        </div>
      )}

      {/* legend: distinct states with total time in window */}
      {distinct.length > 0 && !error && (
        <div data-testid="state-legend" style={{ display: "flex", flexWrap: "wrap", gap: "4px 14px", marginTop: 8 }}>
          {distinct.map(([value, total]) => (
            <span key={value} style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 11.5, color: "var(--ink)" }}>
              <span style={{ width: 10, height: 10, borderRadius: 2, background: colorFor(value), display: "inline-block" }} />
              {value}
              <span style={{ color: "var(--ink-2)" }}>{fmtDuration(total)}</span>
            </span>
          ))}
        </div>
      )}
    </div>
  );
}
