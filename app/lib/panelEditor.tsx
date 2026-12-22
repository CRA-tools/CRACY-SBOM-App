"use client";

// PanelEditor — the drawer behind TrendChart's gear button (Grafana's panel
// editor, scoped to what our charts support). Edits a draft of the panel's
// configuration and persists it through usePanelSettings:
//
//   • Panel        — title, unit(s), visualization, decimals
//   • Axes         — Y min/max (blank = auto), log scale
//   • Series       — per-series color / mark / step / axis / remove, and
//                    "add series" from the tag catalog of THIS TableSpace
//   • Thresholds   — colored bands (from/to/color/label)
//
// Saving writes a DIFF against the page's props (only fields the user actually
// changed), so anything untouched keeps following the page author's defaults.
// "Save for me" → this user's row; "Save as default" → the shared row every
// viewer without an override gets; "Reset" deletes this user's row.

import React, { useEffect, useMemo, useRef, useState } from "react";
import type { SourceClient } from "./sourceClient";
import type { PanelSettings, PanelThreshold, SeriesOverride } from "./panelSettings";
import { astQueryToSql, sqlToAstQuery, type AstQuery } from "./queryText";

// ---- Query ⇄ Series two-way sync --------------------------------------------
// The Series list (color/axis/kind/step, "+ Add series") and the Query box
// used to be two disconnected sources of truth: saving an edited query
// changed what got FETCHED but never what got PLOTTED, because rendering
// always reads the Series list, never the query's own select list. Editing
// or adding a tag through the query text was a silent no-op. These two
// helpers make them the same underlying thing, editable two ways — as long
// as the select list is SIMPLE (plain tag columns, not function calls or an
// aggregated query's bucket expression). A non-simple select can't be
// mapped back to series unambiguously, so it's left as query-only (still
// saved and run, just not reflected in the Series list) rather than guessed.
//
// The first select item is always treated as the time dimension and left
// alone — the auto-builder puts it there (a plain field for raw queries, a
// bucket function for aggregated ones), and it's never a plotted series.

/** Tag keys implied by a query's select list, or null if anything past the
 *  time dimension isn't a plain field reference (a function call, or an
 *  aggregated query's bucket/avg/min/max shape) — i.e. "can't sync this". */
function simpleSelectKeys(q: AstQuery): string[] | null {
  const items = q.select ?? [];
  const rest = items.slice(1); // skip the time dimension
  const keys: string[] = [];
  for (const item of rest) {
    if (item.op !== "field") return null;
    keys.push(item.field);
  }
  return keys;
}

/** Re-renders `sqlText` with its select list replaced by `keys` (keeping
 *  the existing time dimension, filter, order_by, limit untouched) — null
 *  if the current text doesn't parse, or its time dimension isn't a plain
 *  field (an aggregated query), so the edit is silently skipped rather
 *  than mangling text the query-only path still needs to keep working. */
function withReplacedSelectKeys(sqlText: string, keys: string[]): string | null {
  const parsed = sqlToAstQuery(sqlText);
  if ("error" in parsed) return null;
  const timeItem = parsed.query.select?.[0];
  if (!timeItem || timeItem.op !== "field") return null;
  const select = [timeItem, ...keys.map((k) => ({ op: "field" as const, field: k }))];
  return astQueryToSql({ ...parsed.query, select });
}

export interface EditorSeriesRow {
  key: string;
  label: string;
  color: string;
  kind?: "line" | "area" | "bar" | "stacked-bar" | "scatter";
  step?: boolean;
  axis?: "left" | "right";
  /** true when this row came from settings.extraSeries, not page props. */
  extra?: boolean;
}

/** The page-prop baseline the diff is computed against. */
export interface PanelDefaults {
  title?: string;
  unit?: string;
  unitRight?: string;
  kind: "line" | "area" | "bar" | "stacked-bar" | "scatter";
  yMin?: number;
  yMax?: number;
  yScale: "linear" | "log";
  digits?: number;
  hideLegend: boolean;
  thresholds?: PanelThreshold[];
  series: EditorSeriesRow[];
}

export interface PanelEditorProps {
  client: SourceClient | null;
  tablespaceXUID: string;
  /** Baseline from page props (pre-settings). */
  defaults: PanelDefaults;
  /** Currently effective values (props ⊕ shared ⊕ user) to seed the form. */
  current: PanelDefaults;
  /** The query currently in effect — the saved override's text if one is
   *  set, otherwise the live auto-built query (see queryText.ts). Seeds the
   *  Query section's textarea. */
  queryText: string;
  /** The auto-built query with no override applied — the diff baseline (an
   *  unchanged textarea saves no override) and what "Reset to auto" restores. */
  defaultQueryText: string;
  error?: string | null;
  onSave: (s: PanelSettings) => Promise<void>;
  onSaveDefault: (s: PanelSettings) => Promise<void>;
  onReset: () => Promise<void>;
  onClose: () => void;
  /** Executes the CURRENT query draft against the live time window and, on
   *  success, temporarily updates the chart — without persisting anything.
   *  On failure the chart is left exactly as it was; the error comes back
   *  here to show inline instead. */
  onRun: (sqlText: string) => Promise<{ ok: true } | { ok: false; error: string }>;
  /** Fires on every Series-row edit (color/mark/axis/step) so the chart can
   *  preview the change immediately, the same way Run previews a query —
   *  without saving anything. Unlike the query, no network round trip is
   *  needed for this, so it applies live on every change rather than
   *  needing an explicit button. */
  onSeriesPreview?: (rows: EditorSeriesRow[]) => void;
  /** Same live-preview treatment as onSeriesPreview, for threshold band
   *  edits (from/to/color). */
  onThresholdsPreview?: (thresholds: PanelThreshold[]) => void;
}

const KINDS = ["line", "area", "bar", "stacked-bar", "scatter"] as const;

const field: React.CSSProperties = {
  background: "var(--bg)",
  color: "var(--ink)",
  border: "1px solid var(--border)",
  borderRadius: 6,
  padding: "5px 8px",
  fontSize: 12,
  width: "100%",
};

const lbl: React.CSSProperties = { fontSize: 11, color: "var(--ink-2)", display: "block", marginBottom: 3 };

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div style={{ marginBottom: 18 }}>
      <div style={{ fontSize: 11, fontWeight: 700, letterSpacing: ".06em", textTransform: "uppercase", color: "var(--ink-2)", marginBottom: 8 }}>
        {title}
      </div>
      {children}
    </div>
  );
}

export function PanelEditor({
  client,
  tablespaceXUID,
  defaults,
  current,
  queryText,
  defaultQueryText,
  error,
  onSave,
  onSaveDefault,
  onReset,
  onClose,
  onRun,
  onSeriesPreview,
  onThresholdsPreview,
}: PanelEditorProps) {
  // ---- draft state, seeded from the effective config -------------------------
  const [title, setTitle] = useState(current.title ?? "");
  const [unit, setUnit] = useState(current.unit ?? "");
  const [unitRight, setUnitRight] = useState(current.unitRight ?? "");
  const [kind, setKind] = useState(current.kind);
  const [yMin, setYMin] = useState(current.yMin != null ? String(current.yMin) : "");
  const [yMax, setYMax] = useState(current.yMax != null ? String(current.yMax) : "");
  const [logScale, setLogScale] = useState(current.yScale === "log");
  const [digits, setDigits] = useState(current.digits != null ? String(current.digits) : "");
  const [hideLegend, setHideLegend] = useState(current.hideLegend);
  const [rows, setRows] = useState<EditorSeriesRow[]>(current.series.map((s) => ({ ...s })));
  // Series edits (color/mark/axis/step) preview on the chart live, same
  // spirit as Run — no network round trip needed for these, so no button:
  // every change just reports the current rows up, and the chart overlays
  // them on top of whatever's actually plotting. Skips the FIRST render
  // (rows freshly seeded from `current` — nothing has changed yet, so
  // there's nothing to preview) so opening the editor doesn't immediately
  // fire a no-op preview.
  const seriesPreviewMounted = useRef(false);
  useEffect(() => {
    if (!seriesPreviewMounted.current) {
      seriesPreviewMounted.current = true;
      return;
    }
    onSeriesPreview?.(rows);
  }, [rows, onSeriesPreview]);
  const [thresholds, setThresholds] = useState<PanelThreshold[]>((current.thresholds ?? []).map((t) => ({ ...t })));
  // Same live-preview treatment as Series rows, for threshold band edits.
  const thresholdsPreviewMounted = useRef(false);
  useEffect(() => {
    if (!thresholdsPreviewMounted.current) {
      thresholdsPreviewMounted.current = true;
      return;
    }
    onThresholdsPreview?.(thresholds);
  }, [thresholds, onThresholdsPreview]);
  const [queryDraft, setQueryDraft] = useState(queryText);
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  // `queryText` now refreshes live (an active override's WHERE bounds move
  // with the time range picker) instead of being a one-time seed — but
  // queryDraft must NOT get silently overwritten out from under a user
  // who's mid-edit. Only re-sync when the draft still matches the last
  // value we saw from the prop, i.e. nothing has been typed since; once it
  // diverges, external refreshes are tracked here but left unapplied until
  // the user resets or saves.
  const lastSeenQueryText = useRef(queryText);
  useEffect(() => {
    if (queryDraft === lastSeenQueryText.current) setQueryDraft(queryText);
    lastSeenQueryText.current = queryText;
  }, [queryText]);
  const [running, setRunning] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);
  const [runOk, setRunOk] = useState(false);

  const handleRun = async () => {
    setRunning(true);
    setRunError(null);
    setRunOk(false);
    const res = await onRun(queryDraft);
    if (res.ok) setRunOk(true);
    else setRunError(res.error);
    setRunning(false);
  };

  // Validated on every keystroke so a typo shows up before Save, not after —
  // but never blocks Save itself; a genuinely broken query still saves and
  // reports through the chart's own error banner, since that's the same
  // error path a backend-side failure (as opposed to a parse failure) would
  // take regardless of what this box catches client-side.
  const queryParseError = useMemo(() => {
    if (queryDraft.trim() === defaultQueryText.trim()) return null; // unedited — nothing to validate
    const result = sqlToAstQuery(queryDraft);
    return "error" in result ? result.error : null;
  }, [queryDraft, defaultQueryText]);

  // Whether the CURRENT override's select list can sync with the Series
  // list above (see simpleSelectKeys) — false for a function call or an
  // aggregated query's bucket shape. Not an error: the query still saves
  // and runs either way, this only affects whether Save also updates Series.
  const querySelectSyncable = useMemo(() => {
    if (queryDraft.trim() === defaultQueryText.trim()) return true; // not an override, moot
    const result = sqlToAstQuery(queryDraft);
    if ("error" in result) return true; // parse error already shown separately
    return simpleSelectKeys(result.query) != null;
  }, [queryDraft, defaultQueryText]);

  // ---- addable tags from THIS TableSpace's catalog ---------------------------
  const [catalogNames, setCatalogNames] = useState<string[]>([]);
  useEffect(() => {
    if (!client) return;
    let cancelled = false;
    client
      .tagCatalog()
      .then((cat) => {
        if (cancelled) return;
        const ts = cat.find((t) => t.xuid === tablespaceXUID);
        setCatalogNames((ts?.tags ?? []).map((t) => t.name).sort());
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [client, tablespaceXUID]);
  const addable = useMemo(
    () => catalogNames.filter((n) => !rows.some((r) => r.key === n || r.label === n)),
    [catalogNames, rows],
  );

  const setRow = (i: number, patch: Partial<EditorSeriesRow>) =>
    setRows((rs) => rs.map((r, j) => (j === i ? { ...r, ...patch } : r)));

  // Row → query sync: only when an override is ALREADY active (queryDraft
  // differs from the live auto-built text) — otherwise the auto-built query
  // will pick up an added/removed series on its own once saved, and
  // "helpfully" rewriting queryDraft here would make it differ from the
  // (stale, not-yet-regenerated) defaultQueryText and create an unwanted
  // override out of what should stay an unedited, auto-following query.
  const syncQueryToRows = (newRows: EditorSeriesRow[]) => {
    if (queryDraft.trim() === defaultQueryText.trim()) return;
    const rewritten = withReplacedSelectKeys(queryDraft, newRows.map((r) => r.key));
    if (rewritten != null) setQueryDraft(rewritten);
  };

  // ---- diff → PanelSettings ---------------------------------------------------
  const buildSettings = (): PanelSettings => {
    const s: PanelSettings = {};
    if (title !== (defaults.title ?? "")) s.title = title;
    if (unit !== (defaults.unit ?? "")) s.unit = unit;
    if (unitRight !== (defaults.unitRight ?? "")) s.unitRight = unitRight;
    if (kind !== defaults.kind) s.kind = kind;
    // null (not undefined) survives JSON — it means "explicitly auto", which
    // is how a user clears a bound the page props pinned.
    const nMin = yMin.trim() === "" ? undefined : Number(yMin);
    const nMax = yMax.trim() === "" ? undefined : Number(yMax);
    if (nMin !== defaults.yMin) s.yMin = nMin ?? null;
    if (nMax !== defaults.yMax) s.yMax = nMax ?? null;
    if ((logScale ? "log" : "linear") !== defaults.yScale) s.yScale = logScale ? "log" : "linear";
    // Blank = auto (the display rule, DATA-109); a typed 0 stays 0 places.
    const nDig = digits.trim() === "" ? undefined : Number(digits);
    if (nDig !== defaults.digits) s.digits = nDig ?? null;
    if (hideLegend !== defaults.hideLegend) s.hideLegend = hideLegend;
    if (JSON.stringify(thresholds) !== JSON.stringify(defaults.thresholds ?? [])) s.thresholds = thresholds;

    // Query → rows sync: if an override is active and its select list is
    // simple (see simpleSelectKeys), reconcile the Series list to match what
    // the query actually asks for — a tag the query no longer selects drops
    // out (same as removing its row by hand), one the query added that
    // isn't already a row gets added (same as "+ Add series", with the same
    // defaults). A non-simple select (a function call, an aggregated
    // query's bucket shape) is left alone here — it still saves and runs,
    // it just can't be reflected in the Series list unambiguously.
    let effectiveRows = rows;
    if (queryDraft.trim() !== defaultQueryText.trim()) {
      const parsed = sqlToAstQuery(queryDraft);
      if (!("error" in parsed)) {
        const impliedKeys = simpleSelectKeys(parsed.query);
        if (impliedKeys != null) {
          const keep = effectiveRows.filter((r) => impliedKeys.includes(r.key));
          const added = impliedKeys
            .filter((k) => !effectiveRows.some((r) => r.key === k))
            .map((k) => ({ key: k, label: k, color: "#8b5cf6", extra: true }));
          effectiveRows = [...keep, ...added];
        }
      }
    }

    const overrides: Record<string, SeriesOverride> = {};
    const extra: NonNullable<PanelSettings["extraSeries"]> = [];
    const removed: string[] = [];
    // "Is this row one of the page's original series, or extra?" is decided
    // FRESH against `defaults.series`' actual keys here — not by trusting
    // each row's own `extra` flag, which is set once when a row is first
    // created and can go stale: the query→rows sync above creates a row
    // with `extra: true` for any key it doesn't already recognize, but if
    // that key happens to match an ORIGINAL page-series key (e.g. editing
    // the query back to a tag the panel already had), the flag stays true
    // even though it's no longer actually extra — saving it as BOTH a
    // seriesOverride match AND an extraSeries entry, which is what
    // produced the duplicate-key React warning (two rows keyed the same).
    const defaultKeys = new Set(defaults.series.map((d) => d.key));
    for (const d of defaults.series) {
      const r = effectiveRows.find((x) => x.key === d.key);
      if (!r) {
        removed.push(d.key);
        continue;
      }
      const o: SeriesOverride = {};
      if (r.color !== d.color) o.color = r.color;
      if ((r.kind ?? "") !== (d.kind ?? "")) o.kind = r.kind;
      if (!!r.step !== !!d.step) o.step = !!r.step;
      if ((r.axis ?? "left") !== (d.axis ?? "left")) o.axis = r.axis ?? "left";
      if (Object.keys(o).length) overrides[d.key] = o;
    }
    for (const r of effectiveRows.filter((x) => !defaultKeys.has(x.key))) {
      extra.push({ tagName: r.key, color: r.color, axis: r.axis });
      const o: SeriesOverride = {};
      if (r.kind) o.kind = r.kind;
      if (r.step) o.step = true;
      if (Object.keys(o).length) overrides[r.key] = o;
    }
    if (Object.keys(overrides).length) s.seriesOverrides = overrides;
    if (extra.length) s.extraSeries = extra;
    if (removed.length) s.removedSeries = removed;

    // Saved even when it fails to parse/run — the chart's own error banner
    // is where that surfaces (see fetchOverride in trendChart.tsx), not a
    // block here. An unedited box (still equal to the auto-built query)
    // saves no override at all; reverting an edited box back to that exact
    // text explicitly clears a previously-saved override instead of just
    // leaving it untouched.
    const trimmedDraft = queryDraft.trim();
    const hadOverride = queryText.trim() !== defaultQueryText.trim();
    if (trimmedDraft !== defaultQueryText.trim()) s.queryOverride = queryDraft;
    else if (hadOverride) s.queryOverride = null;

    return s;
  };

  const [savedMsg, setSavedMsg] = useState<string | null>(null);
  // Save/reset no longer auto-close the drawer — closing on every save made
  // it impossible to check the result (or make a follow-up tweak) without
  // reopening from scratch. Closing is now purely the ✕ button's job.
  const run = (label: string, successText: string, fn: () => Promise<void>) => {
    setBusy(label);
    setMsg(null);
    setSavedMsg(null);
    fn()
      .then(() => setSavedMsg(successText))
      .catch((e) => setMsg(e instanceof Error ? e.message : String(e)))
      .finally(() => setBusy(null));
  };

  return (
    <div
      data-testid="panel-editor"
      style={{
        position: "fixed",
        top: 0,
        right: 0,
        bottom: 0,
        width: 340,
        zIndex: 1000,
        background: "var(--bg)",
        borderLeft: "1px solid var(--border)",
        boxShadow: "-12px 0 32px rgba(0,0,0,.4)",
        padding: "16px 18px",
        overflowY: "auto",
        color: "var(--ink)",
        fontSize: 12.5,
      }}
    >
      <div style={{ display: "flex", alignItems: "center", marginBottom: 16 }}>
        <div style={{ fontSize: 14, fontWeight: 650 }}>Edit panel</div>
        <button
          type="button"
          aria-label="Close"
          data-testid="panel-editor-close"
          onClick={onClose}
          style={{ marginLeft: "auto", background: "none", border: "none", color: "var(--ink-2)", cursor: "pointer", fontSize: 16 }}
        >
          ✕
        </button>
      </div>

      <Section title="Panel">
        <label style={lbl}>Title</label>
        <input data-testid="pe-title" style={field} value={title} onChange={(e) => setTitle(e.target.value)} />
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8, marginTop: 8 }}>
          <div>
            <label style={lbl}>Unit (left)</label>
            <input style={field} value={unit} onChange={(e) => setUnit(e.target.value)} />
          </div>
          <div>
            <label style={lbl}>Unit (right)</label>
            <input style={field} value={unitRight} onChange={(e) => setUnitRight(e.target.value)} />
          </div>
          <div>
            <label style={lbl}>Visualization</label>
            <select data-testid="pe-kind" style={field} value={kind} onChange={(e) => setKind(e.target.value as typeof kind)}>
              {KINDS.map((k) => (
                <option key={k} value={k}>{k}</option>
              ))}
            </select>
          </div>
          <div>
            <label style={lbl}>Decimals (blank = auto)</label>
            <input style={field} type="number" min={0} max={6} placeholder="auto" value={digits} onChange={(e) => setDigits(e.target.value)} />
          </div>
        </div>
      </Section>

      <Section title="Axes">
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
          <div>
            <label style={lbl}>Y min (blank = auto)</label>
            <input data-testid="pe-ymin" style={field} type="number" value={yMin} onChange={(e) => setYMin(e.target.value)} />
          </div>
          <div>
            <label style={lbl}>Y max (blank = auto)</label>
            <input data-testid="pe-ymax" style={field} type="number" value={yMax} onChange={(e) => setYMax(e.target.value)} />
          </div>
        </div>
        <label style={{ display: "inline-flex", alignItems: "center", gap: 6, marginTop: 8, cursor: "pointer" }}>
          <input type="checkbox" checked={logScale} onChange={(e) => setLogScale(e.target.checked)} />
          Logarithmic scale
        </label>
        <label style={{ display: "inline-flex", alignItems: "center", gap: 6, marginTop: 8, marginLeft: 16, cursor: "pointer" }}>
          <input type="checkbox" checked={hideLegend} onChange={(e) => setHideLegend(e.target.checked)} />
          Hide legend
        </label>
      </Section>

      <Section title="Series">
        {rows.map((r, i) => (
          <div
            key={r.key}
            style={{ border: "1px solid var(--border)", borderRadius: 8, padding: "8px 10px", marginBottom: 8 }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <input
                type="color"
                aria-label={`${r.label} color`}
                value={r.color}
                onChange={(e) => setRow(i, { color: e.target.value })}
                style={{ width: 22, height: 22, padding: 0, border: "none", background: "none", cursor: "pointer" }}
              />
              <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", flex: 1 }}>
                {r.label}
                {r.extra ? <span style={{ color: "var(--ink-2)" }}> (added)</span> : null}
              </span>
              <button
                type="button"
                title="Remove series"
                onClick={() => {
                  const next = rows.filter((_, j) => j !== i);
                  setRows(next);
                  syncQueryToRows(next);
                }}
                style={{ background: "none", border: "none", color: "var(--ink-2)", cursor: "pointer" }}
              >
                ✕
              </button>
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr auto", gap: 8, marginTop: 6 }}>
              <select
                style={field}
                value={r.kind ?? ""}
                onChange={(e) => setRow(i, { kind: (e.target.value || undefined) as EditorSeriesRow["kind"] })}
              >
                <option value="">mark: panel</option>
                {KINDS.map((k) => (
                  <option key={k} value={k}>{k}</option>
                ))}
              </select>
              <select
                style={field}
                value={r.axis ?? "left"}
                onChange={(e) => setRow(i, { axis: e.target.value as "left" | "right" })}
              >
                <option value="left">left axis</option>
                <option value="right">right axis</option>
              </select>
              <label style={{ display: "inline-flex", alignItems: "center", gap: 4, cursor: "pointer", fontSize: 11.5 }}>
                <input type="checkbox" checked={!!r.step} onChange={(e) => setRow(i, { step: e.target.checked })} />
                step
              </label>
            </div>
          </div>
        ))}
        {addable.length > 0 && (
          <select
            data-testid="pe-add-series"
            style={{ ...field, color: "var(--ink-2)" }}
            value=""
            onChange={(e) => {
              const name = e.target.value;
              if (!name) return;
              const next = [...rows, { key: name, label: name, color: "#8b5cf6", extra: true }];
              setRows(next);
              syncQueryToRows(next);
            }}
          >
            <option value="">+ Add series from this TableSpace…</option>
            {addable.map((n) => (
              <option key={n} value={n}>{n}</option>
            ))}
          </select>
        )}
      </Section>

      <Section title="Thresholds">
        {thresholds.map((t, i) => (
          <div key={i} style={{ display: "grid", gridTemplateColumns: "1fr 1fr auto auto", gap: 6, marginBottom: 6, alignItems: "center" }}>
            <input
              style={field}
              type="number"
              placeholder="from"
              value={t.from ?? ""}
              onChange={(e) => setThresholds((th) => th.map((x, j) => (j === i ? { ...x, from: e.target.value === "" ? undefined : Number(e.target.value) } : x)))}
            />
            <input
              style={field}
              type="number"
              placeholder="to"
              value={t.to ?? ""}
              onChange={(e) => setThresholds((th) => th.map((x, j) => (j === i ? { ...x, to: e.target.value === "" ? undefined : Number(e.target.value) } : x)))}
            />
            <input
              type="color"
              aria-label="threshold color"
              value={t.color}
              onChange={(e) => setThresholds((th) => th.map((x, j) => (j === i ? { ...x, color: e.target.value } : x)))}
              style={{ width: 22, height: 22, padding: 0, border: "none", background: "none", cursor: "pointer" }}
            />
            <button
              type="button"
              title="Remove threshold"
              onClick={() => setThresholds((th) => th.filter((_, j) => j !== i))}
              style={{ background: "none", border: "none", color: "var(--ink-2)", cursor: "pointer" }}
            >
              ✕
            </button>
          </div>
        ))}
        <button
          type="button"
          onClick={() => setThresholds((th) => [...th, { color: "#dc2626" }])}
          style={{ background: "none", border: "1px dashed var(--border)", borderRadius: 6, color: "var(--ink-2)", cursor: "pointer", padding: "4px 10px", fontSize: 11.5 }}
        >
          + Add threshold
        </button>
      </Section>

      <Section title="Query">
        <textarea
          data-testid="pe-query"
          value={queryDraft}
          onChange={(e) => {
            setQueryDraft(e.target.value);
            setRunError(null);
            setRunOk(false);
          }}
          spellCheck={false}
          rows={queryDraft.split("\n").length + 1}
          style={{ ...field, fontFamily: "ui-monospace, monospace", fontSize: 11.5, resize: "vertical", minHeight: 90, whiteSpace: "pre" }}
        />
        <div style={{ display: "flex", alignItems: "center", gap: 8, marginTop: 6 }}>
          <button
            type="button"
            data-testid="pe-query-run"
            disabled={running || !!queryParseError}
            onClick={handleRun}
            title="Run this query against the live time window and preview it on the chart — nothing is saved"
            style={{
              background: "transparent",
              border: "1px solid var(--border)",
              borderRadius: 6,
              color: "var(--ink)",
              cursor: queryParseError ? "not-allowed" : "pointer",
              padding: "4px 12px",
              fontSize: 11.5,
              opacity: queryParseError ? 0.5 : 1,
            }}
          >
            {running ? "Running…" : "Run"}
          </button>
          {runOk && (
            <span data-testid="pe-query-run-ok" style={{ color: "var(--ink-2)", fontSize: 11.5 }}>
              Chart updated with this query (unsaved) — Save for me to keep it.
            </span>
          )}
        </div>
        {runError && (
          <div data-testid="pe-query-run-error" style={{ color: "#ff9aa8", fontSize: 11.5, marginTop: 6 }}>
            Run failed: {runError}
          </div>
        )}
        {queryParseError ? (
          <div data-testid="pe-query-error" style={{ color: "#ff9aa8", fontSize: 11.5, marginTop: 6 }}>
            {queryParseError}
          </div>
        ) : (
          <div style={{ color: "var(--ink-2)", fontSize: 11, marginTop: 6 }}>
            Click Run to try this query on the chart without saving — a failed Run leaves the chart
            untouched and just reports the error here. Save applies it even if it's broken — a bad
            saved query shows its error on the chart itself, same as a real backend failure would.
            {querySelectSyncable ? (
              " Adding, removing, or renaming a plain tag column here keeps the Series list above in sync."
            ) : (
              <span data-testid="pe-query-not-syncable">
                {" "}This query's column list is too complex to sync with Series (a function call or
                bucketed query) — it'll still run, but add/remove tags via Series above instead if
                you want them reflected there too.
              </span>
            )}
          </div>
        )}
        {queryDraft.trim() !== defaultQueryText.trim() && (
          <button
            type="button"
            data-testid="pe-query-reset"
            onClick={() => setQueryDraft(defaultQueryText)}
            style={{ background: "none", border: "1px dashed var(--border)", borderRadius: 6, color: "var(--ink-2)", cursor: "pointer", padding: "4px 10px", fontSize: 11.5, marginTop: 8 }}
          >
            Reset to auto-built query
          </button>
        )}
      </Section>

      {(msg || error) && (
        <div data-testid="panel-editor-error" style={{ color: "#ff9aa8", fontSize: 12, marginBottom: 10 }}>
          {msg || error}
        </div>
      )}
      {savedMsg && !msg && !error && (
        <div data-testid="panel-editor-saved" style={{ color: "var(--ink-2)", fontSize: 12, marginBottom: 10 }}>
          {savedMsg}
        </div>
      )}

      <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
        <button
          type="button"
          data-testid="panel-editor-save"
          disabled={!!busy}
          onClick={() => run("save", "Saved for you.", () => onSave(buildSettings()))}
          style={{ background: "var(--brand)", border: "none", borderRadius: 6, color: "#fff", cursor: "pointer", padding: "6px 14px", fontSize: 12.5, fontWeight: 600 }}
        >
          {busy === "save" ? "Saving…" : "Save for me"}
        </button>
        <button
          type="button"
          data-testid="panel-editor-save-default"
          disabled={!!busy}
          onClick={() => run("default", "Saved as the default for everyone.", () => onSaveDefault(buildSettings()))}
          style={{ background: "transparent", border: "1px solid var(--border)", borderRadius: 6, color: "var(--ink)", cursor: "pointer", padding: "6px 12px", fontSize: 12.5 }}
        >
          Save as default
        </button>
        <button
          type="button"
          data-testid="panel-editor-reset"
          disabled={!!busy}
          onClick={() => run("reset", "Reset to default.", onReset)}
          style={{ background: "transparent", border: "1px solid var(--border)", borderRadius: 6, color: "var(--ink-2)", cursor: "pointer", padding: "6px 12px", fontSize: 12.5 }}
        >
          Reset to default
        </button>
      </div>
    </div>
  );
}
