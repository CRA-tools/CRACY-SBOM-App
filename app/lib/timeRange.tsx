"use client";

// Time-range system for chart widgets — Grafana's model:
//
//   • TimeRangeProvider — page-level context holding ONE shared range; every
//     TrendChart / StateTimeline on the page follows it (zooming/panning a
//     chart writes back, so all panels stay in sync).
//   • TimeRangePicker  — the toolbar: quick relative ranges ("last 1h"),
//     custom absolute range, and an auto-refresh interval.
//   • useTimeRange()   — consumed by widgets; null outside a provider (each
//     widget then falls back to its own local range).
//
// Range values are Grafana-style: relative tokens ("now", "now-15m",
// "now-6h", "now-7d") or absolute (unix ms number / ISO string). Relative
// ranges re-resolve on every refresh tick, which is what makes a "last 15
// minutes" dashboard live-follow.
//
// The selection persists in the URL (?from=&to=) so views are shareable —
// same pattern as VariablePicker.
//
// Usage (source page):
//   import { TimeRangeProvider, TimeRangePicker, TrendChart } from "@datumspace/widgets";
//   <TimeRangeProvider defaultRange={{ from: "now-1h", to: "now" }}>
//     <TimeRangePicker />
//     <TrendChart ... />   // no timeRange prop needed — follows the provider
//   </TimeRangeProvider>

import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";

export type TimeRangeValue = string | number; // "now-15m" | "now" | unix-ms | ISO string
export interface TimeRange {
  from: TimeRangeValue;
  to: TimeRangeValue;
}

const REL_RE = /^now(?:-(\d+)([smhdw]))?$/;
const UNIT_MS: Record<string, number> = { s: 1_000, m: 60_000, h: 3_600_000, d: 86_400_000, w: 7 * 86_400_000 };

/** Resolve one range endpoint to unix ms. */
export function resolveTimeValue(v: TimeRangeValue, nowMs: number): number {
  if (typeof v === "number") return v;
  const rel = REL_RE.exec(v.trim());
  if (rel) return rel[1] ? nowMs - parseInt(rel[1], 10) * UNIT_MS[rel[2]] : nowMs;
  const t = new Date(v).getTime();
  return Number.isNaN(t) ? nowMs : t;
}

/** Resolve a range to absolute ms; guarantees from < to. */
export function resolveRange(r: TimeRange, nowMs: number = Date.now()): { from: number; to: number } {
  let from = resolveTimeValue(r.from, nowMs);
  let to = resolveTimeValue(r.to, nowMs);
  if (from > to) [from, to] = [to, from];
  if (from === to) from = to - 60_000;
  return { from, to };
}

/** A range live-follows when its `to` endpoint is relative to now. */
export function isRelativeRange(r: TimeRange): boolean {
  return typeof r.to === "string" && REL_RE.test(r.to.trim());
}

export interface TimeRangeContextValue {
  range: TimeRange;
  setRange: (r: TimeRange) => void;
  /** Bumps on every auto-refresh tick — consumers re-resolve relative ranges. */
  nowTick: number;
  refreshMs: number;
  setRefreshMs: (ms: number) => void;
}

const TimeRangeContext = createContext<TimeRangeContextValue | null>(null);

/** The page's shared time range, or null outside a TimeRangeProvider. */
export function useTimeRange(): TimeRangeContextValue | null {
  return useContext(TimeRangeContext);
}

function readParam(name: string): string | null {
  if (typeof window === "undefined") return null;
  return new URLSearchParams(window.location.search).get(name);
}

function writeParams(entries: Record<string, string | null>) {
  if (typeof window === "undefined") return;
  const url = new URL(window.location.href);
  for (const [k, v] of Object.entries(entries)) {
    if (v == null) url.searchParams.delete(k);
    else url.searchParams.set(k, v);
  }
  window.history.replaceState(window.history.state, "", url.toString());
}

export interface TimeRangeProviderProps {
  /** Initial range when the URL has none (default: last 1 hour). */
  defaultRange?: TimeRange;
  /** Auto-refresh interval for relative ranges, ms (default 30 000; 0 = off). */
  defaultRefreshMs?: number;
  /** Persist the selection to ?from=&to= (default true). */
  urlPersist?: boolean;
  children?: React.ReactNode;
}

export function TimeRangeProvider({
  defaultRange = { from: "now-1h", to: "now" },
  defaultRefreshMs = 30_000,
  urlPersist = true,
  children,
}: TimeRangeProviderProps) {
  const [range, setRangeState] = useState<TimeRange>(() => {
    if (urlPersist) {
      const f = readParam("from");
      const t = readParam("to");
      if (f && t) return { from: coerceParam(f), to: coerceParam(t) };
    }
    return defaultRange;
  });
  const [refreshMs, setRefreshMs] = useState(defaultRefreshMs);
  const [nowTick, setNowTick] = useState(0);

  const setRange = useCallback(
    (r: TimeRange) => {
      setRangeState(r);
      if (urlPersist) writeParams({ from: String(r.from), to: String(r.to) });
    },
    [urlPersist],
  );

  // Auto-refresh: relative ranges re-resolve on each tick (absolute ranges
  // never move, so ticking would only cause pointless refetches).
  const relative = isRelativeRange(range);
  useEffect(() => {
    if (!refreshMs || refreshMs <= 0 || !relative) return;
    const id = setInterval(() => setNowTick((n) => n + 1), refreshMs);
    return () => clearInterval(id);
  }, [refreshMs, relative]);

  const value = useMemo(
    () => ({ range, setRange, nowTick, refreshMs, setRefreshMs }),
    [range, setRange, nowTick, refreshMs],
  );

  return <TimeRangeContext.Provider value={value}>{children}</TimeRangeContext.Provider>;
}

/** URL params store relative tokens verbatim and absolute values as ms. */
function coerceParam(s: string): TimeRangeValue {
  if (REL_RE.test(s.trim())) return s.trim();
  const n = Number(s);
  return Number.isFinite(n) ? n : s;
}

// ---------------------------------------------------------------------------
// TimeRangePicker — the toolbar control
// ---------------------------------------------------------------------------

const QUICK_RANGES: { label: string; from: string }[] = [
  { label: "Last 5 min", from: "now-5m" },
  { label: "Last 15 min", from: "now-15m" },
  { label: "Last 1 hour", from: "now-1h" },
  { label: "Last 6 hours", from: "now-6h" },
  { label: "Last 24 hours", from: "now-24h" },
  { label: "Last 7 days", from: "now-7d" },
];

const REFRESH_OPTIONS: { label: string; ms: number }[] = [
  { label: "Off", ms: 0 },
  { label: "30s", ms: 30_000 },
  { label: "1m", ms: 60_000 },
];

function toLocalInput(ms: number): string {
  const d = new Date(ms - new Date(ms).getTimezoneOffset() * 60_000);
  return d.toISOString().slice(0, 16);
}

const selStyle: React.CSSProperties = {
  background: "var(--bg)",
  color: "var(--ink)",
  border: "1px solid var(--border)",
  borderRadius: "var(--r-md, 8px)",
  padding: "5px 8px",
  fontSize: 13,
};

export interface TimeRangePickerProps {
  /** Hide the refresh-interval selector. */
  hideRefresh?: boolean;
}

export function TimeRangePicker({ hideRefresh }: TimeRangePickerProps) {
  const ctx = useTimeRange();
  const [custom, setCustom] = useState(false);
  const [draftFrom, setDraftFrom] = useState("");
  const [draftTo, setDraftTo] = useState("");

  if (!ctx) {
    return (
      <span style={{ fontSize: 12, color: "var(--ink-2)" }}>
        TimeRangePicker needs a &lt;TimeRangeProvider&gt; around the page
      </span>
    );
  }
  const { range, setRange, refreshMs, setRefreshMs } = ctx;

  const quickValue = QUICK_RANGES.find((q) => q.from === range.from && range.to === "now")?.from ?? "custom";

  const openCustom = () => {
    const abs = resolveRange(range);
    setDraftFrom(toLocalInput(abs.from));
    setDraftTo(toLocalInput(abs.to));
    setCustom(true);
  };

  return (
    <span data-testid="time-range-picker" style={{ display: "inline-flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
      <select
        data-testid="time-range-quick"
        aria-label="Time range"
        style={selStyle}
        value={quickValue}
        onChange={(e) => {
          if (e.target.value === "custom") openCustom();
          else {
            setCustom(false);
            setRange({ from: e.target.value, to: "now" });
          }
        }}
      >
        {QUICK_RANGES.map((q) => (
          <option key={q.from} value={q.from}>
            {q.label}
          </option>
        ))}
        <option value="custom">Custom…</option>
      </select>

      {custom && (
        <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
          <input type="datetime-local" style={selStyle} value={draftFrom} onChange={(e) => setDraftFrom(e.target.value)} />
          <span style={{ color: "var(--ink-2)", fontSize: 12 }}>→</span>
          <input type="datetime-local" style={selStyle} value={draftTo} onChange={(e) => setDraftTo(e.target.value)} />
          <button
            type="button"
            style={{ ...selStyle, cursor: "pointer" }}
            onClick={() => {
              const f = new Date(draftFrom).getTime();
              const t = new Date(draftTo).getTime();
              if (!Number.isNaN(f) && !Number.isNaN(t) && f < t) {
                setRange({ from: f, to: t });
                setCustom(false);
              }
            }}
          >
            Apply
          </button>
        </span>
      )}

      {!hideRefresh && (
        <select
          aria-label="Refresh interval"
          title="Auto-refresh (relative ranges only)"
          style={selStyle}
          value={String(refreshMs)}
          onChange={(e) => setRefreshMs(Number(e.target.value))}
        >
          {REFRESH_OPTIONS.map((o) => (
            <option key={o.ms} value={String(o.ms)}>
              ⟳ {o.label}
            </option>
          ))}
        </select>
      )}
    </span>
  );
}
