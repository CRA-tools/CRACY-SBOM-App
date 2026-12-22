// ---------------------------------------------------------------------------
// @datumspace/ui — the platform's shared page utilities (FIXED, not themeable).
//
// These are the standard behaviours every app page reuses so that identical
// things behave identically in every app: status→tone mapping, timestamp
// and number formatting, CSV parsing/serialising, file download, search-term
// highlighting, and drag-to-resize table columns. The compiler inlines this
// module into any page bundle that imports it — there is nothing to set up
// per app, and (unlike @datumspace/theme) it can NOT be overridden per app:
// behaviour must never drift between apps.
//
//     import { tone, fmtTs, fmtValue, parseCsv, toCsv, downloadText, Highlight, useColumnResize } from "@datumspace/ui";
//
// Styling contract: these helpers emit CLASS NAMES only (tone-good, sm-mark);
// the colours come from the app's THEME_UI_CSS. They work under Graphite and
// under any custom theme that keeps the class names (which themes must).
// ---------------------------------------------------------------------------
import { useState, useRef, useCallback, useEffect } from "react";

// fmtValue shows a stored number as every screen does (platform REQ-003
// DATA-109 (2)): up to 6 decimals, trailing zeros dropped, a tiny value to
// its first significant digit, never e-notation — 0.0002 stays 0.0002.
// `{ grouping: true }` adds the locale's group and decimal marks. Edit
// fields and CSV keep String(v), the full value.
export { fmtValue } from "./format";

// tone maps a status string to its status-pill tone class. Render as:
//   <span className={"sm-status " + tone(value)}>{value}</span>
export function tone(v: string): string {
  const s = (v || "").toLowerCase();
  if (["active", "available", "in service", "operational", "ok", "running", "online", "enabled", "open", "yes", "true"].includes(s)) return "tone-good";
  if (["under repair", "in repair", "maintenance", "calibration due", "pending"].includes(s)) return "tone-warn";
  if (["down", "offline", "fault", "error", "disabled", "closed"].includes(s)) return "tone-bad";
  return "tone-neutral";
}

// fmtTs formats an ISO timestamp as "6 Jul 2026 2:45 PM" (the platform's
// standard date style). Empty → "—"; unparseable input is returned as-is.
export function fmtTs(iso: string): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return iso;
  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  let h = d.getHours();
  const ap = h >= 12 ? "PM" : "AM";
  h = h % 12 || 12;
  const mm = String(d.getMinutes()).padStart(2, "0");
  return d.getDate() + " " + months[d.getMonth()] + " " + d.getFullYear() + " " + h + ":" + mm + " " + ap;
}

// parseCsv parses CSV text into rows of cells. Handles quoted fields, escaped
// quotes ("") and CRLF. Use for the Import flow — never split(",").
export function parseCsv(text: string): string[][] {
  const s = (text || "").replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let inQ = false;
  let i = 0;
  while (i < s.length) {
    const ch = s[i];
    if (inQ) {
      if (ch === '"') {
        if (s[i + 1] === '"') { field += '"'; i += 2; continue; }
        inQ = false; i++; continue;
      }
      field += ch; i++; continue;
    }
    if (ch === '"') { inQ = true; i++; continue; }
    if (ch === ",") { row.push(field); field = ""; i++; continue; }
    if (ch === "\n") { row.push(field); rows.push(row); row = []; field = ""; i++; continue; }
    field += ch; i++;
  }
  if (field !== "" || row.length > 0) { row.push(field); rows.push(row); }
  return rows;
}

// toCsv serialises rows of cells to CSV text — the exact mirror of parseCsv.
// Fields containing commas, quotes or newlines are quoted with "" escapes;
// rows join with CRLF (what Excel expects). Use for the Export flow — never
// row.join(",").
export function toCsv(rows: (string | number | boolean | null | undefined)[][]): string {
  const cell = (v: string | number | boolean | null | undefined) => {
    const s = v == null ? "" : String(v);
    return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  };
  return rows.map((r) => r.map(cell).join(",")).join("\r\n");
}

// downloadText saves text as a browser file download:
//   downloadText("sites.csv", toCsv(rows));
//   downloadText("backup.json", JSON.stringify(data, null, 2), "application/json");
// CSV downloads get a UTF-8 BOM so Excel decodes non-ASCII text correctly.
export function downloadText(filename: string, text: string, mime: string = "text/csv;charset=utf-8"): void {
  const body = mime.startsWith("text/csv") && !text.startsWith("\uFEFF") ? "\uFEFF" + text : text;
  const url = URL.createObjectURL(new Blob([body], { type: mime }));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

// Highlight renders text with each search term wrapped in <mark className="sm-mark">.
// Pass the applied search terms (lowercased or not — matching is case-insensitive).
export function Highlight({ text, terms }: { text: string; terms: string[] }) {
  const s = (text ?? "").toString();
  const uniq = Array.from(new Set(terms.filter(Boolean).map((t) => t.toLowerCase())));
  if (!s || uniq.length === 0) return <>{s}</>;
  const esc = uniq.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  const re = new RegExp("(" + esc.join("|") + ")", "ig");
  return <>{s.split(re).map((p, i) => (uniq.includes(p.toLowerCase()) ? <mark key={i} className="sm-mark">{p}</mark> : <span key={i}>{p}</span>))}</>;
}

// useColumnResize is the standard drag-to-resize behaviour for data tables
// (drag the sm-resizer handle in a th; 72px minimum width).
//
//   const { getW, startResize, tableMinW } = useColumnResize(COLUMNS);
//   <table className="sm-table" style={{ minWidth: tableMinW }}>
//     <colgroup>{COLUMNS.map(c => <col key={c.key} style={{ width: getW(c) }}/>)}<col style={{ width: 104 }}/></colgroup>
//     ... <th>...<span className="sm-resizer" onMouseDown={(e) => startResize(e, c)} onClick={(e) => e.stopPropagation()}/></th>
//
// cols entries need { key, width? } (width defaults to 160). actionColWidth is
// the fixed trailing Actions column added into tableMinW (104 to match the
// standard table; pass 0 if the table has no actions column).
export function useColumnResize(
  cols: { key: string; width?: number }[],
  actionColWidth: number = 104,
) {
  const [colW, setColW] = useState<Record<string, number>>({});
  const colWRef = useRef<Record<string, number>>({});
  colWRef.current = colW;
  const resizing = useRef<{ key: string; startX: number; startW: number } | null>(null);
  const getW = (c: { key: string; width?: number }) => colW[c.key] ?? c.width ?? 160;
  const onResize = useCallback((e: MouseEvent) => {
    const r = resizing.current;
    if (!r) return;
    const w = Math.max(72, r.startW + (e.clientX - r.startX));
    setColW((s) => ({ ...s, [r.key]: w }));
  }, []);
  const stopResize = useCallback(() => {
    resizing.current = null;
    window.removeEventListener("mousemove", onResize);
    window.removeEventListener("mouseup", stopResize);
    document.body.style.userSelect = "";
  }, [onResize]);
  const startResize = useCallback(
    (e: { preventDefault(): void; stopPropagation(): void; clientX: number }, c: { key: string; width?: number }) => {
      e.preventDefault();
      e.stopPropagation();
      const cur = colWRef.current[c.key] ?? c.width ?? 160;
      resizing.current = { key: c.key, startX: e.clientX, startW: cur };
      window.addEventListener("mousemove", onResize);
      window.addEventListener("mouseup", stopResize);
      document.body.style.userSelect = "none";
    },
    [onResize, stopResize],
  );
  useEffect(
    () => () => {
      window.removeEventListener("mousemove", onResize);
      window.removeEventListener("mouseup", stopResize);
    },
    [onResize, stopResize],
  );
  const tableMinW = cols.reduce((a, c) => a + getW(c), 0) + actionColWidth;
  return { getW, startResize, tableMinW };
}
