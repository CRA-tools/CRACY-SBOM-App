"use client";

// Dev-mode @datumspace/* modules for `next dev`. The bodies are placeholders
// (DataTable renders REAL rows via the shared SourceClient; the rest are visual
// stubs), but the EXPORT SURFACE matches what the platform injects at runtime
// (frontend HOST_MODULES + dashboardWidgets exports). Keeping the surface in
// sync means a page that compiles for the platform also type-checks and mounts
// under `next dev` without "X is not exported" crashes. The contract is enforced
// by appscaffold's TestTemplateDatumspaceContract — add a symbol here AND there.

import React, { useEffect, useState } from "react";
import { useSourceClient } from "./clientContext";
import type { QueryDataResult } from "./sourceClient";

// ---------------- @datumspace/components ----------------

type AnyProps = Record<string, unknown>;

function pickTablespace(p: AnyProps): string | undefined {
  return (p.tablespaceXUID || p.tableSpaceXUID || p.tablespace_xuid || p.tablespaceId || p.tsXUID) as string | undefined;
}

/** Self-fetching table: given a tablespace id, queries records and renders them. */
export function DataTable(props: AnyProps) {
  const client = useSourceClient();
  const ts = pickTablespace(props);
  const [res, setRes] = useState<QueryDataResult | null>(null);
  const [err, setErr] = useState<string>("");

  useEffect(() => {
    if (!ts) return;
    let cancelled = false;
    client
      .queryRecords({ tablespaceXUID: ts, query: { first: 100 } })
      .then((r) => !cancelled && setRes(r))
      .catch((e) => !cancelled && setErr(String(e?.message ?? e)));
    return () => {
      cancelled = true;
    };
  }, [ts, client]);

  if (!ts) return <Box note="DataTable (dev): no tablespace prop — pass rows/columns or a tablespace id" />;
  if (err) return <Box note={`DataTable error: ${err}`} danger />;
  if (!res) return <Box note="DataTable: loading…" />;

  const rows = res.rows ?? [];
  const cols = res.column_order ?? res.columns ?? (rows[0] ? Object.keys(rows[0]) : []);

  return (
    <div style={{ overflow: "auto", border: "1px solid #2a2b3a", borderRadius: 8 }}>
      <div style={{ padding: "6px 10px", fontSize: 12, opacity: 0.6 }}>
        DataTable (dev) · {rows.length} rows · ts {ts.slice(0, 10)}…
      </div>
      <table style={{ borderCollapse: "collapse", width: "100%", fontSize: 13 }}>
        <thead>
          <tr>
            {cols.map((c) => (
              <th key={c} style={th}>{c}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}>
              {cols.map((c) => (
                <td key={c} style={td}>{fmt((r as AnyProps)[c])}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function FilterBuilder(props: AnyProps) {
  return <Box note="FilterBuilder (dev placeholder)">{props.children as React.ReactNode}</Box>;
}

export function ChartView(props: AnyProps) {
  const ts = pickTablespace(props);
  return <Box note={`ChartView (dev placeholder)${ts ? ` · ts ${ts.slice(0, 10)}…` : ""}`} />;
}

export function DashboardLink(props: AnyProps) {
  const { pageXuid, children, ...rest } = props as {
    pageXuid?: string;
    children?: React.ReactNode;
    [k: string]: unknown;
  };
  return (
    <a
      href={pageXuid ? `#${pageXuid}` : "#"}
      {...(rest as React.AnchorHTMLAttributes<HTMLAnchorElement>)}
      style={{ color: "#7aa2ff", ...((rest.style as React.CSSProperties) ?? {}) }}
    >
      {children}
    </a>
  );
}

export function useDashboardNavigation() {
  return (to?: string, pageXuid?: string) => {
    window.location.hash = pageXuid || to || "";
  };
}

export function AddConnectionLink(props: AnyProps) {
  const { children, ...rest } = props as { children?: React.ReactNode };
  return (
    <a href="#" {...(rest as React.AnchorHTMLAttributes<HTMLAnchorElement>)} style={{ color: "#7aa2ff" }}>
      {children}
    </a>
  );
}

export function useOpenConnections() {
  return () => {};
}

// ---------------- @datumspace/widgets ----------------
// The drag-and-drop widget canvas was removed; TrendChart is the only widgets
// export — the app-native history chart (server-side paging, pan, zoom).

// TrendChart is REAL (not a stub): the app-native history chart — time-domain
// pan/zoom, hover tooltip, legend stats, server-side downsampling (avg line +
// min/max band). See ./trendChart.tsx.
export { TrendChart } from "./trendChart";
export type { TrendChartProps, TrendSeries } from "./trendChart";

// VariablePicker is REAL: Grafana-style template variable (URL-persisted
// dropdown) fed by the tag catalog, a registry TableSpace, or inline options.
export { VariablePicker } from "./variablePicker";
export type { VariablePickerProps, VariableOption } from "./variablePicker";

// Time-range system: page-level shared range (provider + toolbar picker) that
// every chart on the page follows — Grafana's dashboard time model.
export { TimeRangeProvider, TimeRangePicker, useTimeRange, resolveRange } from "./timeRange";
export type { TimeRange, TimeRangeValue, TimeRangeProviderProps, TimeRangePickerProps } from "./timeRange";

// StateTimeline is REAL: discrete-value lanes over time (colored segments per
// state) — the correct panel for signals like FOCAS Run State.
export { StateTimeline } from "./stateTimeline";
export type { StateTimelineProps, StateTimelineSeries } from "./stateTimeline";

// CategoryChart is REAL: bar/pie over a CATEGORICAL axis (one slot per
// machine/operator/alarm code), rolled up server-side via GROUP BY. The shared
// time range applies as a FILTER, never as the axis.
export { CategoryChart } from "./categoryChart";

// PanelGrid — end-user movable/resizable panels (Grafana "edit layout");
// per-user persistence through the app's Panel Settings TableSpace.
export { PanelGrid } from "./panelGrid";
export type { PanelGridProps, GridPos } from "./panelGrid";
export type { CategoryChartProps, CategoryValue, CategoryAgg } from "./categoryChart";

// ---------------- tiny shared UI ----------------

function Box({ note, danger, children }: { note?: string; danger?: boolean; children?: React.ReactNode }) {
  return (
    <div
      style={{
        padding: 12,
        border: `1px dashed ${danger ? "#5a2630" : "#2a2b3a"}`,
        borderRadius: 8,
        color: danger ? "#ff9aa8" : "#9aa0b4",
        fontSize: 13,
        margin: "6px 0",
      }}
    >
      {note}
      {children}
    </div>
  );
}

function fmt(v: unknown): string {
  if (v == null) return "";
  if (typeof v === "object") return JSON.stringify(v);
  return String(v);
}

const th: React.CSSProperties = {
  textAlign: "left",
  padding: "6px 10px",
  borderBottom: "1px solid #2a2b3a",
  position: "sticky",
  top: 0,
  background: "#15161f",
  whiteSpace: "nowrap",
};
const td: React.CSSProperties = { padding: "6px 10px", borderBottom: "1px solid #1c1d28", whiteSpace: "nowrap" };
