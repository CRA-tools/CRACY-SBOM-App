"use client";

// PanelGrid — end-user movable/resizable chart panels (Grafana's "edit
// dashboard layout"), on react-grid-layout.
//
// This is NOT a page-authoring surface (the old widget canvas stays dead):
// the page author's JSX order/gridPos is the DEFAULT layout; end users toggle
// "Edit layout", drag panels by grabbing them and resize by the corner
// handle, then save. Persistence rides the same Panel Settings TableSpace as
// the panel editor — one row per user with
// panel_key = "<page-scope>:__layout.<gridId>" holding {panelId: {x,y,w,h}} —
// resolved author layout → shared default → user override; "Reset" deletes
// the user row. Without the TableSpace the grid renders the authored layout
// and the toggle stays hidden (purely additive, like panelId).
//
// Usage (page):
//   <PanelGrid natsClient={natsClient} gridId="fleet">
//     <StateTimeline panelId="runstate" gridPos={{ w: 12, h: 3 }} ... />
//     <TrendChart   panelId="spindle"  gridPos={{ w: 6, h: 4 }} ... />
//     <TrendChart   panelId="feedrate" gridPos={{ w: 6, h: 4 }} ... />
//   </PanelGrid>
//
// Children MUST carry a `panelId` prop (their stable identity — the same one
// the panel editor uses). `gridPos` is optional; omitted panels auto-flow
// two-per-row at w=6,h=4. In edit mode a transparent overlay captures the
// pointer so chart gestures (wheel-zoom, drag-pan) don't fight panel drags.
//
// Panels FILL their grid cell: `fillHeight` is cloned into each child, so the
// card stretches to the cell (Grafana model — the card IS the cell) and the
// plot flexes inside it. ECharts hosts ResizeObserve, so resizing a panel
// re-lays the chart out live during the drag.

import React, { isValidElement, useEffect, useMemo, useState } from "react";
import RGL, { WidthProvider, type Layout } from "react-grid-layout";
import "react-grid-layout/css/styles.css";
import "react-resizable/css/styles.css";
import { useSourceClient } from "./clientContext";
import type { SourceClient } from "./sourceClient";
import { usePanelSettings } from "./panelSettings";

const Grid = WidthProvider(RGL);

export interface GridPos {
  x?: number;
  y?: number;
  /** Width in 12-col units (default 6). */
  w?: number;
  /** Height in rows (default 4). */
  h?: number;
}

export interface PanelGridProps {
  children: React.ReactNode;
  natsClient?: SourceClient | null;
  /** Stable grid identity within the page (one page can host several grids). */
  gridId?: string;
  /** Row height in px (default 90). A panel of h=4 ≈ 360px card. */
  rowHeight?: number;
}

type Pos = { x: number; y: number; w: number; h: number };

/** Author layout: explicit gridPos wins; the rest auto-flow two per row. */
function authoredLayout(items: { id: string; gridPos?: GridPos }[]): Record<string, Pos> {
  const out: Record<string, Pos> = {};
  let cx = 0;
  let cy = 0;
  let rowH = 0;
  for (const it of items) {
    const w = Math.min(12, Math.max(2, it.gridPos?.w ?? 6));
    const h = Math.max(2, it.gridPos?.h ?? 4);
    if (it.gridPos?.x != null && it.gridPos?.y != null) {
      out[it.id] = { x: it.gridPos.x, y: it.gridPos.y, w, h };
      continue;
    }
    if (cx + w > 12) {
      cx = 0;
      cy += rowH;
      rowH = 0;
    }
    out[it.id] = { x: cx, y: cy, w, h };
    cx += w;
    rowH = Math.max(rowH, h);
  }
  return out;
}

export function PanelGrid({
  children,
  natsClient,
  gridId = "main",
  rowHeight = 90,
}: PanelGridProps) {
  const ctxClient = useSourceClient();
  const client = natsClient ?? ctxClient;
  const ps = usePanelSettings(client, undefined, `__layout.${gridId}`);

  // Panels = children carrying a panelId (anything else renders full-width
  // in authored order but can't be moved — it has no stable identity).
  const items = useMemo(() => {
    const out: { id: string; gridPos?: GridPos; el: React.ReactElement }[] = [];
    React.Children.forEach(children, (child) => {
      if (!isValidElement(child)) return;
      const props = child.props as { panelId?: string; gridPos?: GridPos };
      const id = props.panelId;
      if (id) out.push({ id, gridPos: props.gridPos, el: child });
    });
    return out;
  }, [children]);

  const authored = useMemo(() => authoredLayout(items), [items]);
  const savedLayout = ps.settings?.layout;

  // Effective layout = authored ⊕ saved (saved wins per panel; panels added
  // to the page AFTER a layout was saved keep their authored slot).
  const effective = useMemo(() => {
    const out: Record<string, Pos> = { ...authored };
    for (const [id, p] of Object.entries(savedLayout ?? {})) {
      if (out[id]) out[id] = { x: p.x, y: p.y, w: p.w, h: p.h };
    }
    return out;
  }, [authored, savedLayout]);

  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState<Record<string, Pos> | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const live = draft ?? effective;

  // react-grid-layout measures the DOM — render it only after mount so the
  // three build modes (dev container, static export, SSR standalone) prerender
  // a simple stack without hydration mismatch.
  const [mounted, setMounted] = useState(false);
  useEffect(() => setMounted(true), []);

  // WidthProvider samples the container ONCE at mount and then only on window
  // resize — during hydration the app shell (sidebar, fonts) may not have
  // settled, freezing the grid at a too-narrow width. Nudge it after layout
  // stabilises.
  useEffect(() => {
    if (!mounted) return;
    const kick = () => window.dispatchEvent(new Event("resize"));
    const raf = requestAnimationFrame(kick);
    const t1 = setTimeout(kick, 350);
    const t2 = setTimeout(kick, 1200);
    return () => {
      cancelAnimationFrame(raf);
      clearTimeout(t1);
      clearTimeout(t2);
    };
  }, [mounted]);

  const rglLayout: Layout[] = items.map(({ id }) => ({
    i: id,
    x: live[id]?.x ?? 0,
    y: live[id]?.y ?? 0,
    w: live[id]?.w ?? 6,
    h: live[id]?.h ?? 4,
    static: !editing,
  }));

  const onLayoutChange = (l: Layout[]) => {
    if (!editing) return;
    const next: Record<string, Pos> = {};
    for (const it of l) next[it.i] = { x: it.x, y: it.y, w: it.w, h: it.h };
    setDraft(next);
  };

  const run = (label: string, fn: () => Promise<void>) => {
    setBusy(label);
    setErr(null);
    fn()
      .then(() => {
        setEditing(false);
        setDraft(null);
      })
      .catch((e) => setErr(e instanceof Error ? e.message : String(e)))
      .finally(() => setBusy(null));
  };

  const btn: React.CSSProperties = {
    background: "transparent",
    border: "1px solid var(--border)",
    borderRadius: 6,
    color: "var(--ink)",
    cursor: "pointer",
    padding: "4px 10px",
    fontSize: 12,
  };

  // width:100% matters: react-grid-layout positions items absolutely, so the
  // grid has NO intrinsic width — inside a shrink-to-fit parent (a centering
  // flex column) it would collapse to the width of the page header. The
  // page's wrapper must itself have a definite width (width:100% + max-width).
  if (!mounted) {
    // Pre-mount / prerender: plain stack in authored order.
    return <div data-testid="panel-grid" style={{ width: "100%" }}>{items.map(({ id, el }) => <div key={id}>{el}</div>)}</div>;
  }

  return (
    <div data-testid="panel-grid" data-editing={editing ? "1" : "0"} style={{ width: "100%" }}>
      {ps.available && (
        <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, marginBottom: 6, alignItems: "center" }}>
          {err && <span data-testid="grid-error" style={{ color: "#ff9aa8", fontSize: 12 }}>{err}</span>}
          {!editing ? (
            <button type="button" data-testid="grid-edit" style={{ ...btn, color: "var(--ink-2)" }}
              title="Move and resize the panels" onClick={() => setEditing(true)}>
              ⠿ Edit layout
            </button>
          ) : (
            <>
              <button type="button" data-testid="grid-save" disabled={!!busy}
                style={{ ...btn, background: "var(--brand)", border: "none", color: "#fff", fontWeight: 600 }}
                onClick={() => run("save", () => ps.save({ layout: draft ?? effective }))}>
                {busy === "save" ? "Saving…" : "Save for me"}
              </button>
              <button type="button" data-testid="grid-save-default" disabled={!!busy} style={btn}
                onClick={() => run("default", () => ps.saveAsDefault({ layout: draft ?? effective }))}>
                Save as default
              </button>
              <button type="button" data-testid="grid-reset" disabled={!!busy} style={btn}
                onClick={() => run("reset", ps.reset)}>
                Reset layout
              </button>
              <button type="button" data-testid="grid-cancel" disabled={!!busy}
                style={{ ...btn, color: "var(--ink-2)" }}
                onClick={() => { setEditing(false); setDraft(null); setErr(null); }}>
                Cancel
              </button>
            </>
          )}
        </div>
      )}

      <Grid
        className="panel-grid"
        layout={rglLayout}
        cols={12}
        rowHeight={rowHeight}
        margin={[12, 12]}
        containerPadding={[0, 0]}
        isDraggable={editing}
        isResizable={editing}
        onLayoutChange={onLayoutChange}
        // Wheel/drag inside charts must never start a panel drag outside edit
        // mode; in edit mode the overlay below owns the pointer anyway.
        draggableCancel=".panel-grid-nodrag"
      >
        {items.map(({ id, el }) => {
          const child = isValidElement(el)
            ? React.cloneElement(el as React.ReactElement<{ fillHeight?: boolean }>, { fillHeight: true })
            : el;
          return (
            <div key={id} style={{ position: "relative", height: "100%" }}>
              {child}
              {editing && (
                <div
                  data-testid={`grid-overlay-${id}`}
                  title="Drag to move · corner to resize"
                  style={{
                    position: "absolute",
                    inset: 0,
                    zIndex: 10,
                    cursor: "move",
                    borderRadius: 12,
                    border: "1px dashed var(--brand)",
                    background: "transparent",
                  }}
                />
              )}
            </div>
          );
        })}
      </Grid>

      {/* Token-friendly RGL chrome: brand-tinted placeholder, visible resize
          handle on our dark theme. */}
      <style>{`
        .panel-grid .react-grid-placeholder {
          background: var(--brand) !important;
          opacity: 0.18;
          border-radius: 12px;
        }
        .panel-grid .react-resizable-handle {
          z-index: 11;
        }
        .panel-grid .react-resizable-handle::after {
          border-color: var(--ink-2) !important;
        }
      `}</style>
    </div>
  );
}
