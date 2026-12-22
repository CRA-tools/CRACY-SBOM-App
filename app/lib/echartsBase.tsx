"use client";

// The single ECharts integration point for app chart widgets.
//
// Why hand-written instead of echarts-for-react: it is ~80 lines, avoids a
// second dependency, and lets us control three things that matter here —
//
//   1. SSR/prerender safety. The template builds in THREE modes (dev container,
//      `output:"export"` static, and SSR standalone). ECharts is imported
//      LAZILY inside an effect, so it never enters the server bundle and never
//      touches `document` during prerender.
//   2. Tree-shaking. We register only the charts/components actually used;
//      pulling `echarts` whole would roughly triple the added bundle weight.
//   3. Renderer choice. SVG, not canvas: the output is real DOM (so Playwright
//      can assert on it), text stays crisp at any zoom, and our ≤4k-point cap
//      makes canvas's throughput advantage irrelevant.
//
// Theming: the app ships ONE fixed theme (pagesrc/_theme.ts, "Graphite") with
// no light/dark toggle, so the CSS custom properties are read once from the
// mounted element rather than tracked reactively.

import React, { useCallback, useEffect, useRef, useState } from "react";

/** Font stack for chart text. Mirrors globals.css (CORE-38) — declared in the option
 *  too so exported PNGs and any non-cascade consumers match the page. */
export const CHART_FONT =
  '"Red Hat Display", ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif';

/** Resolved palette for ECharts, which cannot read CSS variables itself. */
export interface ThemeColors {
  bg: string;
  ink: string;
  ink2: string;
  border: string;
  brand: string;
}

const FALLBACK: ThemeColors = {
  bg: "#161616",
  ink: "#f4f4f5",
  ink2: "#b6bcc6",
  border: "#303030",
  brand: "#2563eb",
};

/** Read the app's design tokens off a mounted element. */
export function themeColors(el: HTMLElement | null): ThemeColors {
  if (!el || typeof window === "undefined") return FALLBACK;
  const cs = getComputedStyle(el);
  const v = (name: string, fb: string) => cs.getPropertyValue(name).trim() || fb;
  return {
    bg: v("--bg", FALLBACK.bg),
    ink: v("--ink", FALLBACK.ink),
    ink2: v("--ink-2", FALLBACK.ink2),
    border: v("--border", FALLBACK.border),
    brand: v("--brand", FALLBACK.brand),
  };
}

/** Minimal shape of the pieces of the ECharts instance we use. */
export interface EChartHandle {
  setOption: (option: unknown, opts?: unknown) => void;
  resize: () => void;
  dispose: () => void;
  on: (event: string, handler: (params: unknown) => void) => void;
  off: (event: string) => void;
  getDataURL: (opts?: { type?: string; pixelRatio?: number; backgroundColor?: string }) => string;
}

// Registration is global and must happen exactly once per page load.
let registered: Promise<typeof import("echarts/core")> | null = null;

async function loadECharts() {
  if (!registered) {
    registered = (async () => {
      const core = await import("echarts/core");
      const [charts, components, renderers] = await Promise.all([
        import("echarts/charts"),
        import("echarts/components"),
        import("echarts/renderers"),
      ]);
      core.use([
        charts.LineChart,
        charts.BarChart,
        charts.ScatterChart,
        charts.PieChart,
        charts.CustomChart,
        components.GridComponent,
        components.TooltipComponent,
        components.LegendComponent,
        components.DataZoomComponent,
        components.MarkAreaComponent,
        components.MarkLineComponent,
        components.VisualMapComponent,
        components.TitleComponent,
        renderers.SVGRenderer,
      ]);
      return core;
    })();
  }
  return registered;
}

export interface EChartProps {
  /** ECharts option object. Replaced wholesale on change (notMerge). */
  option: unknown;
  height?: number;
  /** Event name → handler, e.g. { datazoom: (p) => ... }. */
  onEvents?: Record<string, (params: unknown) => void>;
  /** Receives the instance so callers can export PNG etc. */
  onReady?: (chart: EChartHandle) => void;
  className?: string;
  style?: React.CSSProperties;
  "data-testid"?: string;
}

export function EChart({ option, height = 220, onEvents, onReady, className, style, ...rest }: EChartProps) {
  const hostRef = useRef<HTMLDivElement>(null);
  const chartRef = useRef<EChartHandle | null>(null);
  const [ready, setReady] = useState(false);

  // Keep the latest handlers without re-initialising the chart.
  const eventsRef = useRef(onEvents);
  eventsRef.current = onEvents;
  const onReadyRef = useRef(onReady);
  onReadyRef.current = onReady;

  useEffect(() => {
    let disposed = false;
    let chart: EChartHandle | null = null;

    loadECharts().then((core) => {
      if (disposed || !hostRef.current) return;
      chart = core.init(hostRef.current, undefined, {
        renderer: "svg",
      }) as unknown as EChartHandle;
      chartRef.current = chart;
      onReadyRef.current?.(chart);
      setReady(true);
    });

    return () => {
      disposed = true;
      chart?.dispose();
      chartRef.current = null;
    };
  }, []);

  // Bind events separately so a changing handler identity never re-inits.
  useEffect(() => {
    const chart = chartRef.current;
    if (!chart || !ready) return;
    const names = Object.keys(eventsRef.current ?? {});
    for (const name of names) {
      chart.off(name);
      chart.on(name, (params: unknown) => eventsRef.current?.[name]?.(params));
    }
    return () => {
      for (const name of names) chart.off(name);
    };
  }, [ready, onEvents]);

  useEffect(() => {
    if (!ready || !chartRef.current || !option) return;
    // notMerge: a removed series/axis must actually disappear, which a merge
    // would silently keep (the console hit exactly this with stale legend
    // anchors).
    chartRef.current.setOption(option, { notMerge: true });
  }, [option, ready]);

  useEffect(() => {
    const host = hostRef.current;
    if (!host || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(() => chartRef.current?.resize());
    ro.observe(host);
    return () => ro.disconnect();
  }, []);

  return (
    <div
      ref={hostRef}
      className={className}
      style={{ width: "100%", height, ...style }}
      {...rest}
    />
  );
}

/** Download the chart as a PNG (2× — parity with the console's export). */
export function downloadChartPng(chart: EChartHandle | null, filename: string, background: string) {
  if (!chart) return;
  const url = chart.getDataURL({ type: "png", pixelRatio: 2, backgroundColor: background });
  const a = document.createElement("a");
  a.download = `${filename.replace(/[^\w.-]+/g, "_")}.png`;
  a.href = url;
  a.click();
}
