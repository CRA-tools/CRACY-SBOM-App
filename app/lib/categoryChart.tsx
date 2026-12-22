"use client";

// CategoryChart — bar / pie over a CATEGORICAL axis (one slot per machine,
// operator, alarm code…), the non-time companion to TrendChart.
//
// Position on the x-axis means "which thing", not "when" — which is why this
// is a separate component: pan/zoom, downsampling and time buckets are
// meaningless here. The shared TimeRangeProvider still applies, but as a
// FILTER ("parts by machine — last 7 days"), never as the axis.
//
// The rollup is computed IN CLICKHOUSE — `GROUP BY <category>` with the chosen
// aggregate — through the same gated page_query_data path as every other
// widget. The browser receives one row per category and draws it.
//
// Usage (source page):
//   import { CategoryChart } from "@datumspace/widgets";
//   <CategoryChart tablespaceXUID={TS} category="Machine"
//     value={{ tagName: "Parts Produced", agg: "max" }}
//     title="Parts by machine" />
//
//   <CategoryChart kind="pie" tablespaceXUID={TS} category="Run State"
//     value={{ agg: "count" }} title="Time in state (samples)" />

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useSourceClient } from "./clientContext";
import type { SourceClient } from "./sourceClient";
import { fmtSI, fmtValue } from "./format";
import { isRelativeRange, resolveRange, useTimeRange, type TimeRange } from "./timeRange";
import { CHART_FONT, EChart, downloadChartPng, themeColors, type EChartHandle } from "./echartsBase";

export type CategoryAgg = "sum" | "avg" | "min" | "max" | "count";

export interface CategoryValue {
  /** Tag to aggregate (name or xuid). Omit for agg:"count" (row counts). */
  tagName?: string;
  tagXUID?: string;
  agg: CategoryAgg;
}

export interface CategoryChartProps {
  tablespaceXUID: string;
  /** Tag NAME whose distinct values form the categories. */
  category: string;
  value: CategoryValue;
  natsClient?: SourceClient | null;
  kind?: "bar" | "pie";
  title?: string;
  unit?: string;
  height?: number;
  /** Keep the top N categories by value (default 20; server-side ORDER+LIMIT). */
  topN?: number;
  /** Time column the range filters on (same auto-fallback as TrendChart). */
  timeField?: string;
  /** Fixed range (otherwise: provider range, else "last 24h"). */
  timeRange?: TimeRange;
  /** Standalone auto-refresh, ms — used only OUTSIDE a TimeRangeProvider. */
  refreshMs?: number;
  /** Optional AST filter AND-merged with the window filter. */
  filter?: unknown;
  hideToolbar?: boolean;
  /** Stretch the card to its parent's height (set by PanelGrid). */
  fillHeight?: boolean;
  /** Stable panel identity for PanelGrid (and future panel settings). */
  panelId?: string;
  /** PanelGrid hint: default grid slot {x,y,w,h} in 12-col units. Read by
   *  the surrounding <PanelGrid>, unused by the chart itself. */
  gridPos?: { x?: number; y?: number; w?: number; h?: number };
}

const PALETTE = ["#2563eb", "#f59e0b", "#059669", "#db2777", "#7c3aed", "#0891b2", "#ca8a04", "#4d7c0f"];

export function CategoryChart({
  tablespaceXUID,
  category,
  value,
  natsClient,
  kind = "bar",
  title,
  unit = "",
  height = 220,
  topN = 20,
  timeField,
  timeRange,
  refreshMs,
  filter = null,
  hideToolbar = false,
}: CategoryChartProps) {
  const ctxClient = useSourceClient();
  const client = natsClient ?? ctxClient;
  const rangeCtx = useTimeRange();

  const [localRange] = useState<TimeRange>(timeRange ?? { from: "now-24h", to: "now" });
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

  const [rows, setRows] = useState<{ name: string; value: number }[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [reloadTick, setReloadTick] = useState(0);
  const fetchSeq = useRef(0);
  const timeFieldRef = useRef(timeField ?? "_system_ts");
  const timeFieldSettled = useRef(!!timeField);
  const cardRef = useRef<HTMLDivElement>(null);
  const chartRef = useRef<EChartHandle | null>(null);

  const valueField = value.tagXUID || value.tagName || "";

  const fetchRollup = useCallback(
    async (tf: string): Promise<{ name: string; value: number }[]> => {
      // count() needs no value tag; every other aggregate does.
      const aggExpr =
        value.agg === "count"
          ? { op: "func", name: "count", args: [], alias: "v" }
          : { op: "func", name: value.agg, args: [{ op: "field", field: valueField }], alias: "v" };

      const res = await client!.queryData({
        tablespaceXUID,
        queryType: "ast_rows",
        query: {
          table: tablespaceXUID,
          select: [{ op: "field", field: category, alias: "cat" }, aggExpr],
          filter: {
            and: [
              { field: tf, op: ">=", value: new Date(from).toISOString() },
              { field: tf, op: "<", value: new Date(to).toISOString() },
              ...(filter ? [filter] : []),
            ],
          },
          group_by: [{ op: "field", field: category }],
          order_by: [{ target: { field: "v" }, direction: "DESC" }],
          limit: topN,
        },
      });
      const out: { name: string; value: number }[] = [];
      for (const r of (res.rows ?? []) as Record<string, unknown>[]) {
        const name = r["cat"];
        const v = parseFloat(String(r["v"]));
        if (name != null && name !== "" && !Number.isNaN(v)) out.push({ name: String(name), value: v });
      }
      return out;
    },
    [client, tablespaceXUID, category, valueField, value.agg, from, to, filter, topN],
  );

  useEffect(() => {
    if (!client || !category) return;
    const seq = ++fetchSeq.current;
    const timer = setTimeout(async () => {
      try {
        // Same one-shot time-column resolution as TrendChart: retry the other
        // column only before ANY window has produced data.
        let out = await fetchRollup(timeFieldRef.current);
        if (!out.length && !timeFieldSettled.current) {
          const alt = timeFieldRef.current === "_system_ts" ? "_timestamp" : "_system_ts";
          const retry = await fetchRollup(alt);
          if (retry.length) {
            out = retry;
            timeFieldRef.current = alt;
          }
          timeFieldSettled.current = true;
        } else if (out.length) {
          timeFieldSettled.current = true;
        }
        if (fetchSeq.current !== seq) return;
        setRows(out);
        setError(null);
      } catch (e) {
        if (fetchSeq.current === seq) setError(e instanceof Error ? e.message : String(e));
      } finally {
        if (fetchSeq.current === seq) setLoading(false);
      }
    }, 250);
    return () => clearTimeout(timer);
  }, [client, category, fetchRollup, reloadTick]);

  const colors = themeColors(cardRef.current);

  const option = useMemo(() => {
    const common = {
      backgroundColor: "transparent",
      textStyle: { fontFamily: CHART_FONT },
      animation: false,
      tooltip: {
        confine: true,
        className: "category-tooltip",
        backgroundColor: colors.bg,
        borderColor: colors.border,
        textStyle: { color: colors.ink, fontSize: 12 },
        valueFormatter: (v: number) => `${fmtValue(v)}${unit ? ` ${unit}` : ""}`,
      },
    };

    if (kind === "pie") {
      return {
        ...common,
        legend: { bottom: 0, textStyle: { color: colors.ink2, fontSize: 11 } },
        series: [
          {
            type: "pie",
            radius: ["35%", "68%"],
            center: ["50%", "44%"],
            data: rows.map((r, i) => ({ ...r, itemStyle: { color: PALETTE[i % PALETTE.length] } })),
            label: { color: colors.ink2, fontSize: 11, formatter: "{b}: {d}%" },
            labelLine: { lineStyle: { color: colors.border } },
          },
        ],
      };
    }

    return {
      ...common,
      grid: { left: 52, right: 14, top: 12, bottom: 56 },
      tooltip: { ...common.tooltip, trigger: "axis" },
      xAxis: {
        type: "category",
        data: rows.map((r) => r.name),
        axisLine: { lineStyle: { color: colors.border } },
        axisLabel: { color: colors.ink2, fontSize: 10, interval: 0, rotate: rows.length > 8 ? 30 : 0 },
      },
      yAxis: {
        type: "value",
        name: unit || undefined,
        nameTextStyle: { color: colors.ink2, fontSize: 10 },
        axisLabel: { color: colors.ink2, fontSize: 10, formatter: (v: number) => fmtSI(v) },
        splitLine: { lineStyle: { color: colors.border, opacity: 0.6 } },
      },
      series: [
        {
          type: "bar",
          data: rows.map((r, i) => ({ value: r.value, itemStyle: { color: PALETTE[i % PALETTE.length] } })),
          barMaxWidth: 36,
        },
      ],
    };
  }, [rows, kind, colors, unit]);

  const toolBtn: React.CSSProperties = {
    background: "none",
    border: "none",
    color: "var(--ink-2)",
    cursor: "pointer",
    fontSize: 12,
    padding: "2px 4px",
    lineHeight: 1,
  };

  return (
    <div
      ref={cardRef}
      data-testid="category-card"
      data-categories={rows.length}
      style={{ border: "1px solid var(--border)", borderRadius: 12, background: "var(--bg)", padding: "12px 14px" }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 6, flexWrap: "wrap" }}>
        {title && (
          <div style={{ fontSize: 13, fontWeight: 600, color: "var(--ink)" }}>
            {title}
            {unit ? <span style={{ fontWeight: 400, color: "var(--ink-2)" }}> ({unit})</span> : null}
          </div>
        )}
        {!hideToolbar && (
          <span style={{ marginLeft: "auto", display: "inline-flex", alignItems: "center", gap: 6 }}>
            <span style={{ fontSize: 11, color: "var(--ink-2)" }}>{rows.length} categories</span>
            <button type="button" title="Refresh" aria-label="Refresh" style={toolBtn}
              onClick={() => setReloadTick((n) => n + 1)}>⟳</button>
            <button type="button" title="Download PNG" aria-label="Download PNG" style={toolBtn}
              onClick={() => downloadChartPng(chartRef.current, title || "chart", colors.bg)}>⭳</button>
          </span>
        )}
      </div>

      {error ? (
        <div style={{ height, display: "flex", alignItems: "center", justifyContent: "center", color: "#ff9aa8", fontSize: 13 }}>
          {error}
        </div>
      ) : (
        <div style={{ position: "relative" }}>
          <EChart
            data-testid="category-plot"
            option={option}
            height={height}
            onReady={(c) => {
              chartRef.current = c;
            }}
          />
          {(loading || !rows.length) && (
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
    </div>
  );
}
