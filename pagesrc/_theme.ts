// ---------------------------------------------------------------------------
// This app's design system — the SINGLE SOURCE OF TRUTH for its look.
//
// The theme has a NAME (THEME_NAME) so tools and assistants can refer to it
// unambiguously ("this app uses the Graphite theme"). It ships TWO style
// exports, and every page renders BOTH once in a <style>:
//
//     import { THEME_ROOT_CSS, THEME_UI_CSS } from "@datumspace/theme";
//     ...
//     <style>{THEME_ROOT_CSS}</style>   // the palette (:root tokens)
//     <style>{THEME_UI_CSS}</style>     // the component stylesheet (.sm-* classes)
//
// Why per-page and not just in the app layout? A page's compiled bundle is
// mounted by the OtDots console directly into the DOM, WITHOUT the app layout's
// :root. So the tokens AND the component CSS must travel INSIDE each page bundle
// to resolve there. The build inlines this module into every bundle via the
// @datumspace/theme import, so there is no duplication in your source — this file
// is the one place the look is defined.
//
//   • THEME_NAME      — the theme's display name. Update it when you re-skin the
//                        app (e.g. "Acme Light") so the look stays identifiable.
//   • THEME_ROOT_CSS  — colours, radii. Edit these VALUES to re-skin the app
//                        (keep the token NAMES). This is what a "custom theme" edits.
//   • THEME_UI_CSS    — the full component stylesheet (page, KPI cards, toolbar,
//                        table, status pills, badges, buttons, forms, drawer,
//                        modal, pagination, empty states). Pages get their exact
//                        spacing / sizing / typography by USING these .sm-* classes.
//                        Don't rewrite it per page — use the classes.
//
// The default below is the standard "Graphite" enterprise dark theme.
// ---------------------------------------------------------------------------
export const THEME_NAME = "Graphite";

export const THEME_ROOT_CSS =
  ":root{" +
  // Surfaces: page bg, cards, inset/inputs, table header, hover
  "--bg:#161616;--surface:#202020;--surface-2:#1d1d1d;--head:#242424;--hover:#272727;" +
  // Borders: default divider, stronger divider
  "--border:#303030;--border-2:#3a3a3a;" +
  // Text: primary → faint
  "--ink:#f4f4f5;--ink-2:#b6bcc6;--ink-3:#8b909b;--ink-4:#6b7280;" +
  // Brand (primary action) + focus ring
  "--brand:#2563eb;--brand-hover:#1d4ed8;--brand-ring:rgba(37,99,235,.35);--brand-strong:#3b82f6;" +
  // Accent (links), accent surface, teal
  "--accent:#6ea0f9;--accent-bg:#20293a;--teal:#2dd4bf;" +
  // Radii
  "--r-sm:4px;--r-md:6px;--r-lg:8px;" +
  "}";

// The component stylesheet. Consumes only the var(--*) tokens above (plus a few
// fixed status hexes). Every .sm-* class a page uses is defined here — render it
// once per page as <style>{THEME_UI_CSS}</style>.
export const THEME_UI_CSS = `
.sm-page{font-family:Inter,system-ui,-apple-system,"Segoe UI",sans-serif;color:var(--ink);padding:16px 18px 18px;background:var(--bg);min-height:100vh;box-sizing:border-box;display:flex;flex-direction:column;-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility;}
.sm-page *{box-sizing:border-box;}
.sm-page svg{display:block;}

/* Header */
.sm-head{margin-bottom:14px;flex:0 0 auto;display:flex;align-items:flex-start;justify-content:space-between;gap:16px;}
.sm-head .sm-headtext{min-width:0;}
.sm-head .sm-btn.primary{flex:0 0 auto;margin-top:2px;}
.sm-head h1{font-size:26px;font-weight:700;margin:0;letter-spacing:-.02em;color:var(--ink);}
.sm-head p{margin:4px 0 0;font-size:13px;line-height:1.4;color:var(--ink-3);}

/* KPI cards */
.sm-kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:14px;flex:0 0 auto;}
.sm-kpi{background:var(--surface);border:1px solid var(--border);border-radius:var(--r-lg);padding:13px 15px;box-shadow:0 1px 2px rgba(0,0,0,.25);transition:border-color .15s ease,background .15s ease;}
.sm-kpi:hover{border-color:var(--border-2);background:#232323;}
.sm-kpi-top{display:flex;align-items:center;gap:9px;margin-bottom:8px;}
.sm-kpi-ic{width:28px;height:28px;border-radius:6px;display:inline-flex;align-items:center;justify-content:center;flex:0 0 auto;}
.sm-kpi-ic svg{width:15px;height:15px;}
.sm-kpi-ic.k-blue{background:rgba(37,99,235,.16);color:#4f86f7;}
.sm-kpi-ic.k-green{background:rgba(16,185,129,.15);color:#34d399;}
.sm-kpi-ic.k-amber{background:rgba(245,158,11,.15);color:#f5b13d;}
.sm-kpi-ic.k-gray{background:rgba(148,163,184,.15);color:#a2abba;}
.sm-kpi-label{font-size:12.5px;font-weight:600;color:var(--ink-2);letter-spacing:-.003em;}
.sm-kpi-val{font-size:28px;font-weight:700;line-height:1;letter-spacing:-.02em;color:var(--ink);margin-bottom:5px;font-variant-numeric:tabular-nums;}
.sm-kpi-desc{font-size:11.5px;color:var(--ink-4);line-height:1.3;}

/* Alerts */
.sm-warn{background:rgba(245,158,11,.1);border:1px solid rgba(245,158,11,.28);color:#f5b13d;padding:9px 13px;border-radius:var(--r-md);font-size:12.5px;margin-bottom:12px;}
.sm-ok{background:rgba(16,185,129,.1);border:1px solid rgba(16,185,129,.28);color:#34d399;padding:9px 13px;border-radius:var(--r-md);font-size:12.5px;margin-bottom:12px;}
.sm-err{background:rgba(239,68,68,.1);border:1px solid rgba(239,68,68,.3);color:#f87171;padding:9px 13px;border-radius:var(--r-md);font-size:12.5px;margin:10px 0;}

/* Toolbar (single row, never wraps) */
.sm-toolbar{display:flex;align-items:center;justify-content:space-between;gap:10px;flex:0 0 auto;flex-wrap:nowrap;background:var(--surface);border:1px solid var(--border);border-bottom:none;border-radius:var(--r-lg) var(--r-lg) 0 0;padding:9px 10px;}
.sm-toolbar-l{flex:0 1 320px;min-width:170px;}
.sm-toolbar-l .sm-searchwrap{width:100%;}
.sm-toolbar-r{display:flex;align-items:center;gap:8px;flex:0 0 auto;flex-wrap:nowrap;}
.sm-grp{display:inline-flex;align-items:center;gap:8px;}

/* Search */
.sm-searchwrap{position:relative;flex:1;display:flex;align-items:center;}
.sm-si{position:absolute;left:10px;top:50%;transform:translateY(-50%);display:flex;color:var(--ink-4);pointer-events:none;transition:color .16s;}
.sm-si svg{width:15px;height:15px;}
.sm-searchwrap:focus-within .sm-si{color:var(--brand);}
.sm-search{width:100%;height:34px;padding:0 32px;border:1px solid var(--border);border-radius:var(--r-md);font-size:13px;outline:none;background:var(--surface-2);color:var(--ink);transition:border-color .16s ease,box-shadow .16s ease,background .16s ease;}
.sm-search::placeholder{color:var(--ink-4);}
.sm-search:hover:not(:focus){border-color:var(--border-2);}
.sm-search:focus{border-color:var(--brand);box-shadow:0 0 0 2px var(--brand-ring);background:#1a1a1a;}
.sm-cx{position:absolute;right:6px;top:50%;transform:translateY(-50%);border:none;background:none;color:var(--ink-4);cursor:pointer;width:24px;height:24px;border-radius:5px;display:inline-flex;align-items:center;justify-content:center;transition:background .12s,color .12s;}
.sm-cx:hover{background:rgba(255,255,255,.06);color:var(--ink-2);}
.sm-cx svg{width:15px;height:15px;}

/* Buttons */
.sm-btn{height:34px;padding:0 12px;border-radius:var(--r-md);font-size:13px;font-weight:600;letter-spacing:-.004em;line-height:1;cursor:pointer;border:1px solid transparent;white-space:nowrap;display:inline-flex;align-items:center;justify-content:center;gap:7px;transition:background .16s ease,border-color .16s,box-shadow .16s,color .16s;}
.sm-btn:focus-visible{outline:none;box-shadow:0 0 0 2px var(--brand-ring);}
.sm-btn svg{width:15px;height:15px;}
.sm-btn .sm-cev{width:13px;height:13px;opacity:.6;margin-left:-1px;}
.sm-btn.primary{background:var(--brand);color:#fff;padding:0 14px;}
.sm-btn.primary:hover:not(:disabled){background:var(--brand-hover);}
.sm-btn.primary:active:not(:disabled){background:#1b4bc0;}
.sm-btn.ghost{background:transparent;border-color:var(--border);color:var(--ink-2);}
.sm-btn.ghost:hover:not(:disabled){background:var(--hover);border-color:var(--border-2);color:var(--ink);}
.sm-btn.ghost:active:not(:disabled){background:#2c2c2c;}
.sm-btn.danger{background:#e5484d;color:#fff;}
.sm-btn.danger:hover:not(:disabled){background:#d23a3f;}
.sm-btn.icon{width:32px;height:32px;padding:0;background:transparent;border-color:transparent;color:var(--ink-2);}
.sm-btn.icon:hover:not(:disabled){background:var(--hover);color:var(--ink);}
.sm-btn.icon svg{width:16px;height:16px;}
.sm-btn.full{width:100%;}
.sm-btn:disabled{opacity:.5;cursor:not-allowed;}

/* Icon set (segmented) */
.sm-iconset{display:inline-flex;align-items:center;gap:2px;background:var(--surface-2);border:1px solid var(--border);border-radius:var(--r-md);padding:2px;height:34px;box-sizing:border-box;}
.sm-iconset .sm-btn.icon{width:30px;height:28px;border-radius:4px;}
.sm-iconset .sm-btn.icon:hover:not(:disabled){background:var(--hover);}

/* Select */
.sm-ffield{display:flex;flex-direction:row;align-items:center;gap:8px;}
.sm-ffield label{font-size:12px;font-weight:600;color:var(--ink-3);white-space:nowrap;}
.sm-select{-webkit-appearance:none;appearance:none;border:1px solid var(--border);border-radius:var(--r-md);padding:0 30px 0 11px;height:34px;font-size:12.5px;font-weight:500;background-color:var(--surface-2);color:var(--ink-2);outline:none;cursor:pointer;transition:border-color .16s ease,box-shadow .16s ease,background .16s ease;background-image:url("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' width='14' height='14' viewBox='0 0 24 24' fill='none' stroke='%239ca3af' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'><path d='M6 9l6 6 6-6'/></svg>");background-repeat:no-repeat;background-position:right 10px center;}
.sm-select:hover{border-color:var(--border-2);}
.sm-select:focus{border-color:var(--brand);box-shadow:0 0 0 2px var(--brand-ring);}
.sm-select.tiny{height:30px;min-width:64px;padding:0 26px 0 9px;}
.sm-select:focus-visible,.sm-iconbtn:focus-visible,.sm-pg:focus-visible,.sm-cx:focus-visible{outline:none;box-shadow:0 0 0 2px var(--brand-ring);}

/* Dropdown menus */
.sm-rel{position:relative;}
.sm-drop{position:absolute;top:calc(100% + 6px);background:var(--surface);border:1px solid var(--border-2);border-radius:var(--r-lg);box-shadow:0 12px 30px -8px rgba(0,0,0,.6);padding:5px;z-index:30;min-width:190px;}
.sm-drop.right{right:0;}
.sm-drop button{display:flex;align-items:center;gap:9px;width:100%;text-align:left;border:none;background:none;padding:8px 10px;margin:1px 0;font-size:12.5px;font-weight:500;border-radius:5px;cursor:pointer;color:var(--ink-2);transition:background .14s,color .14s;}
.sm-drop button:hover{background:var(--hover);color:var(--ink);}
.sm-drop button svg{width:15px;height:15px;flex:0 0 auto;color:var(--ink-3);}
.sm-colopt{display:flex;gap:9px;align-items:center;padding:7px 10px;margin:1px 0;font-size:12.5px;font-weight:500;border-radius:5px;cursor:pointer;color:var(--ink-2);transition:background .14s,color .14s;}
.sm-colopt:hover{background:var(--hover);color:var(--ink);}
.sm-colopt input{width:14px;height:14px;accent-color:var(--brand);cursor:pointer;}

/* Table shell — connects to toolbar above */
.sm-tablearea{background:var(--surface-2);border:1px solid var(--border);border-radius:0 0 var(--r-lg) var(--r-lg);flex:1 1 auto;display:flex;flex-direction:column;min-height:0;overflow:hidden;}
.sm-tablewrap{flex:1 1 auto;min-height:0;overflow:auto;scrollbar-width:thin;scrollbar-color:var(--border-2) transparent;}
.sm-tablewrap::-webkit-scrollbar{width:9px;height:9px;}
.sm-tablewrap::-webkit-scrollbar-track{background:transparent;}
.sm-tablewrap::-webkit-scrollbar-thumb{background:var(--border-2);border-radius:999px;border:2px solid var(--surface-2);}

.sm-table{width:100%;border-collapse:collapse;font-size:13px;table-layout:fixed;}
.sm-table th{position:sticky;top:0;z-index:1;height:38px;text-align:left;padding:0 14px;background:var(--head);color:var(--ink-3);font-weight:600;font-size:11px;letter-spacing:.05em;text-transform:uppercase;border-bottom:1px solid var(--border);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;transition:background .16s,color .16s;}
.sm-table th:first-child,.sm-table td:first-child{padding-left:16px;}
.sm-table th.sm-actcol,.sm-table td.sm-actcol{padding-right:16px;}
.sm-thinner{display:inline-flex;align-items:center;overflow:hidden;white-space:nowrap;text-overflow:ellipsis;padding-right:6px;max-width:100%;}
.sm-table th.sortable{cursor:pointer;user-select:none;}
.sm-table th.sortable:hover{background:#2a2a2a;color:var(--ink-2);}
.sm-table th.sorted{color:var(--accent);background:var(--accent-bg);}
.sm-sortcaret{display:inline-flex;align-items:center;margin-left:5px;color:var(--ink-4);flex:0 0 auto;opacity:0;transition:opacity .16s,color .16s;}
.sm-table th.sortable:hover .sm-sortcaret{opacity:.6;}
.sm-table th.sorted .sm-sortcaret{opacity:1;color:var(--accent);}
.sm-sortcaret svg{width:11px;height:11px;}
.sm-resizer{position:absolute;top:0;right:0;width:10px;height:100%;cursor:col-resize;z-index:2;}
.sm-resizer::after{content:"";position:absolute;right:0;top:0;height:100%;width:2px;background:transparent;transition:background .12s;}
.sm-resizer:hover::after{background:var(--brand);}
.sm-table th.sm-actcol .sm-resizer::after{display:none;}
.sm-table td{height:44px;padding:0 14px;border-bottom:1px solid var(--border);vertical-align:middle;color:var(--ink-2);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}
.sm-table tbody tr:last-child td{border-bottom:none;}
.sm-table tbody tr{transition:background .12s ease;}
.sm-table tbody tr:nth-child(even){background:rgba(255,255,255,.015);}
.sm-table tbody tr:hover{background:var(--hover);}
.sm-table tbody tr.sm-emptyrow,.sm-table tbody tr.sm-emptyrow:hover{background:transparent;}

.sm-codelink{border:none;background:none;color:#5b91f5;font-weight:600;font-size:13px;cursor:pointer;padding:0;font-variant-numeric:tabular-nums;}
.sm-codelink:hover{color:#7aa8f9;text-decoration:underline;}

/* Class tag (muted teal) */
.sm-tag{display:inline-flex;align-items:center;max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;height:21px;padding:0 8px;font-size:11.5px;font-weight:600;border-radius:var(--r-sm);letter-spacing:.005em;background:rgba(45,212,191,.12);color:var(--teal);border:1px solid rgba(45,212,191,.22);}

/* Generic badge */
.sm-badge{display:inline-flex;align-items:center;max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;height:21px;padding:0 8px;font-size:11.5px;font-weight:600;border-radius:var(--r-sm);background:rgba(255,255,255,.06);color:var(--ink-2);}

/* Status pill */
.sm-status{display:inline-flex;align-items:center;gap:6px;height:21px;padding:0 9px;line-height:1;font-size:11.5px;font-weight:600;border-radius:999px;vertical-align:middle;}
.sm-status::before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor;flex:0 0 auto;}
.sm-status.tone-good{background:rgba(16,185,129,.14);color:#34d399;}
.sm-status.tone-warn{background:rgba(245,158,11,.14);color:#f5b13d;}
.sm-status.tone-bad{background:rgba(239,68,68,.14);color:#f87171;}
.sm-status.tone-neutral{background:rgba(148,163,184,.13);color:#a2abba;}

.sm-ts{color:var(--ink-3);font-size:12px;font-variant-numeric:tabular-nums;}
.sm-dash,.sm-muted{color:var(--ink-4);}

/* Actions */
.sm-actcol{text-align:right;white-space:nowrap;}
.sm-table td.sm-actcol{overflow:visible;}
.sm-actwrap{display:inline-flex;align-items:center;justify-content:flex-end;gap:3px;margin-right:-2px;}
.sm-iconbtn{width:28px;height:28px;border:none;background:transparent;color:var(--ink-3);cursor:pointer;border-radius:5px;display:inline-flex;align-items:center;justify-content:center;transition:background .15s ease,color .15s ease;}
.sm-iconbtn:hover{background:var(--hover);color:var(--ink);}
.sm-iconbtn.danger:hover{background:rgba(239,68,68,.14);color:#f87171;}
.sm-iconbtn svg{width:16px;height:16px;}

/* Empty */
.sm-empty{text-align:center;padding:0;vertical-align:middle;}
.sm-table.empty{height:100%;}
.sm-emptyinner{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:6px;padding:56px 24px;min-height:180px;}
.sm-emptytitle{font-size:15px;font-weight:650;color:var(--ink);}
.sm-emptysub{font-size:12.5px;color:var(--ink-3);max-width:340px;line-height:1.5;}
.sm-mark{background:#facc15;color:#1a1a1a;border-radius:2px;padding:0 1px;}

/* Footer */
.sm-foot{display:flex;justify-content:space-between;align-items:center;gap:12px 24px;padding:10px 16px;border-top:1px solid var(--border);flex:0 0 auto;flex-wrap:wrap;background:var(--surface-2);}
.sm-footleft{display:flex;align-items:center;gap:16px;flex-wrap:wrap;}
.sm-count{font-size:12.5px;color:var(--ink-3);}
.sm-rpp{font-size:12px;color:var(--ink-3);display:flex;align-items:center;gap:7px;}
.sm-rpplabel{white-space:nowrap;}
.sm-pager{display:flex;align-items:center;gap:5px;}
.sm-pg{min-width:30px;height:30px;padding:0 7px;border:1px solid var(--border);background:transparent;border-radius:var(--r-md);cursor:pointer;font-size:12.5px;font-weight:500;color:var(--ink-2);display:inline-flex;align-items:center;justify-content:center;transition:background .15s ease,border-color .15s ease,color .15s ease;}
.sm-pg:hover:not(:disabled):not(.active){background:var(--hover);border-color:var(--border-2);color:var(--ink);}
.sm-pg.active{background:var(--brand);color:#fff;border-color:var(--brand);}
.sm-pg:disabled{opacity:.4;cursor:not-allowed;}
.sm-pg svg{width:15px;height:15px;}
.sm-ellipsis{color:var(--ink-4);padding:0 2px;}

/* ===== Form page (create / edit) ===== */
.sm-formpage{flex:1 1 auto;display:flex;flex-direction:column;min-height:0;}
.sm-top{display:flex;justify-content:space-between;align-items:center;gap:16px;margin-bottom:16px;padding-bottom:14px;border-bottom:1px solid var(--border);flex:0 0 auto;}
.sm-top .sm-btn{height:36px;}
.sm-top .sm-btn.icon{width:36px;height:36px;}
.sm-formtitle{display:flex;align-items:center;gap:12px;}
.sm-formtitle h1{font-size:20px;font-weight:700;margin:0;letter-spacing:-.015em;color:var(--ink);}
.sm-formtitle p{margin:3px 0 0;color:var(--ink-3);font-size:12.5px;line-height:1.4;}
.sm-topactions{display:flex;gap:8px;align-items:center;}
.sm-back{width:36px;padding:0;background:var(--surface);border:1px solid var(--border);color:var(--ink-2);flex:0 0 auto;}
.sm-back:hover:not(:disabled){background:var(--hover);border-color:var(--border-2);color:var(--ink);}
.sm-back svg{width:18px;height:18px;}
.sm-card{background:var(--surface);border:1px solid var(--border);border-radius:var(--r-lg);padding:16px 18px;overflow:hidden;}
.sm-formcard{padding:8px 24px 20px;flex:1 1 auto;min-height:0;overflow:auto;}
.sm-formsection{padding-top:18px;}
.sm-formsection:first-child{padding-top:10px;}
.sm-formsection-t{font-size:13px;font-weight:700;letter-spacing:.01em;text-transform:uppercase;color:var(--ink-3);margin-bottom:14px;padding-bottom:11px;border-bottom:1px solid var(--border);}
.sm-formgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:14px 22px;align-items:start;}
.sm-formgrid .sm-field{margin-bottom:0;}
.sm-field-wide{grid-column:1 / -1;max-width:520px;}
.sm-field{margin-bottom:14px;}
.sm-field label{display:block;font-size:12px;color:var(--ink-2);margin-bottom:5px;font-weight:600;letter-spacing:-.003em;}
.sm-req{color:#f87171;}
.sm-hint{color:var(--ink-4);font-weight:400;}
.sm-field input,.sm-field select{width:100%;height:38px;padding:0 12px;border:1px solid var(--border);border-radius:var(--r-md);font-size:13px;font-weight:500;outline:none;box-sizing:border-box;background:var(--surface-2);color:var(--ink);transition:border-color .16s ease,box-shadow .16s ease,background .16s ease;}
.sm-field input::placeholder{color:var(--ink-4);font-weight:400;}
.sm-field input:hover:not(:focus):not(:disabled),.sm-field select:hover:not(:focus){border-color:var(--border-2);}
.sm-field select{-webkit-appearance:none;appearance:none;padding-right:32px;cursor:pointer;background-image:url("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' width='14' height='14' viewBox='0 0 24 24' fill='none' stroke='%239ca3af' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'><path d='M6 9l6 6 6-6'/></svg>");background-repeat:no-repeat;background-position:right 11px center;}
.sm-field input:focus,.sm-field select:focus{border-color:var(--brand);background:#1a1a1a;box-shadow:0 0 0 2px var(--brand-ring);}
.sm-field input:disabled{background:#191919;color:var(--ink-4);cursor:not-allowed;}
.sm-field input[type=date]{color-scheme:dark;}
.sm-filterrow{display:flex;gap:8px;flex-wrap:wrap;align-items:center;}
.sm-chip{display:inline-flex;align-items:center;gap:6px;background:rgba(37,99,235,.14);color:#7aa8f9;border:1px solid rgba(37,99,235,.28);border-radius:6px;padding:4px 6px 4px 10px;font-size:12px;font-weight:500;}
.sm-chip button{border:none;background:none;color:#7aa8f9;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;width:17px;height:17px;border-radius:4px;transition:background .12s,color .12s;}
.sm-chip button:hover{background:rgba(37,99,235,.25);}
.sm-chip button svg{width:12px;height:12px;}

/* ===== Overlays / drawer / modal ===== */
.sm-overlay{position:fixed;inset:0;background:rgba(0,0,0,.62);backdrop-filter:blur(1.5px);z-index:50;display:flex;justify-content:flex-end;animation:smfade .15s ease;}
@keyframes smfade{from{opacity:0;}to{opacity:1;}}
.sm-drawer{width:468px;max-width:94vw;background:var(--surface);height:100%;display:flex;flex-direction:column;border-left:1px solid var(--border-2);box-shadow:-16px 0 48px -12px rgba(0,0,0,.6);animation:smslide .2s cubic-bezier(.32,.72,.35,1);}
@keyframes smslide{from{transform:translateX(24px);opacity:.6;}to{transform:translateX(0);opacity:1;}}
.sm-drawer.wide{width:528px;}
.sm-dhead{display:flex;justify-content:space-between;align-items:center;padding:18px 22px;border-bottom:1px solid var(--border);}
.sm-dhead h2{margin:0;font-size:16px;font-weight:650;letter-spacing:-.01em;color:var(--ink);}
.sm-x{border:none;background:none;color:var(--ink-3);cursor:pointer;width:32px;height:32px;border-radius:7px;display:inline-flex;align-items:center;justify-content:center;transition:background .12s,color .12s;}
.sm-x:hover{background:var(--hover);color:var(--ink-2);}
.sm-x svg{width:20px;height:20px;}
.sm-dbody{padding:18px 22px;overflow-y:auto;flex:1;}
.sm-step{font-size:12.5px;font-weight:650;color:var(--ink-2);margin:16px 0 9px;}
.sm-step:first-child{margin-top:0;}
.sm-dropzone{border:2px dashed var(--border-2);border-radius:var(--r-lg);padding:22px;text-align:center;cursor:pointer;background:var(--surface-2);font-size:12.5px;color:var(--ink-2);transition:border-color .15s,background .15s;}
.sm-dropzone:hover{border-color:var(--brand);background:#1c2230;}
.sm-cloud{display:flex;justify-content:center;color:var(--brand);margin-bottom:8px;}
.sm-cloud svg{width:28px;height:28px;}
.sm-dropzone .sm-btn{margin:10px 0 8px;}
.sm-small{font-size:11px;}
.sm-or{text-align:center;margin:16px 0;border-top:1px solid var(--border);position:relative;}
.sm-or span{position:relative;top:-10px;background:var(--surface);padding:0 12px;color:var(--ink-4);font-size:11.5px;}
.sm-jsonbox{width:100%;min-height:92px;border:1px solid var(--border);border-radius:var(--r-md);padding:11px 13px;font-family:ui-monospace,Menlo,monospace;font-size:12px;box-sizing:border-box;margin-top:4px;outline:none;resize:vertical;background:var(--surface-2);color:var(--ink);transition:border-color .15s,box-shadow .15s;}
.sm-jsonbox::placeholder{color:var(--ink-4);}
.sm-jsonbox:focus{border-color:var(--brand);box-shadow:0 0 0 2px var(--brand-ring);}
.sm-radio{display:flex;gap:10px;align-items:flex-start;padding:11px 12px;border:1px solid var(--border);border-radius:var(--r-md);margin-bottom:8px;cursor:pointer;transition:border-color .15s,background .15s;}
.sm-radio:hover{border-color:var(--border-2);}
.sm-radio.sel{border-color:var(--brand);background:rgba(37,99,235,.08);box-shadow:0 0 0 1px var(--brand);}
.sm-radio input{margin-top:2px;accent-color:var(--brand);}
.sm-rtitle{font-size:12.5px;font-weight:600;color:var(--ink);}
.sm-rdesc{font-size:11.5px;color:var(--ink-4);margin-top:2px;line-height:1.4;}
.sm-valbox{margin-top:14px;padding:12px 14px;border:1px solid var(--border);border-radius:var(--r-md);background:var(--surface-2);font-size:12px;}
.sm-valok{color:#34d399;font-weight:600;}
.sm-valerr{color:#f5b13d;margin-top:8px;}
.sm-valerr ul{margin:6px 0 0;padding-left:18px;}
.sm-dfoot{display:flex;justify-content:flex-end;gap:10px;padding:16px 22px;border-top:1px solid var(--border);}

/* Confirm modal */
.sm-confirm{background:var(--surface);border:1px solid var(--border-2);border-radius:var(--r-lg);padding:22px;width:392px;max-width:92vw;margin:auto;box-shadow:0 24px 60px -12px rgba(0,0,0,.7);animation:smpop .15s ease;}
@keyframes smpop{from{opacity:0;transform:scale(.97);}to{opacity:1;transform:scale(1);}}
.sm-confirm h3{margin:0 0 8px;font-size:16px;font-weight:650;color:var(--ink);}
.sm-confirm p{margin:0 0 18px;color:var(--ink-2);font-size:13px;line-height:1.5;}
.sm-confirm b{color:var(--ink);}
.sm-confirmfoot{display:flex;justify-content:flex-end;gap:10px;}

@media (max-width:1100px){.sm-kpis{grid-template-columns:repeat(2,1fr);}}
@media (max-width:560px){.sm-kpis{grid-template-columns:1fr;}}
`;
