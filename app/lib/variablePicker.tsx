"use client";

// VariablePicker — Grafana-style template variable for source pages.
//
// A dropdown whose selected value parameterizes the page (one page serves a
// whole fleet instead of a page per machine). The selection persists in the
// URL (?<name>=<value>) so views are shareable and survive reload.
//
// Three option sources (first one provided wins):
//   • catalog  — auto-discover from page_tag_catalog: every TableSpace this
//     app owns or borrows that the person may READ (REQ-005 D311: another
//     app's table appears only once this app borrows it; "machines appear the
//     moment their tags exist"). The
//     source-agnostic filter is hasTags (TableSpaces containing ALL the named
//     tags, whatever feeds them — OPC-UA, MTConnect, MQTT, ODBC, REST, CSV,
//     FOCAS, or a script). sourceType optionally narrows to one protocol.
//     Entity grants filter the list server-side.
//   • registry — rows of ANY TableSpace type (smart / wide / transactional /
//     graph): pass the read verb matching the type. Label/value fields are
//     column names (query rows are name-keyed).
//   • options  — a fixed inline list.
//
// Usage (fleet page — the signals the page plots define the fleet, not the
// protocol):
//   const [machine, setMachine] = useState<VariableOption | null>(null);
//   <VariablePicker name="machine" label="Machine" natsClient={natsClient}
//     catalog={{ hasTags: ["Spindle Speed"] }} onChange={setMachine} />
//   {machine && <TrendChart natsClient={natsClient}
//     tablespaceXUID={machine.value} series={[{ tagName: "Spindle Speed" }]} ... />}

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useSourceClient } from "./clientContext";
import type { CatalogTablespace, SourceClient } from "./sourceClient";

export interface VariableOption {
  /** The substitutable value — for catalog options this is the TableSpace XUID. */
  value: string;
  label: string;
  /** Source-specific extras. Catalog options carry { connectionXUID, connectionName, tablespaceType, tags }. */
  meta?: Record<string, unknown>;
}

export interface VariablePickerProps {
  /** URL query-param name (e.g. "machine" → ?machine=<value>). */
  name: string;
  label?: string;
  natsClient?: SourceClient | null;
  /** Auto-discover from the tag catalog. `hasTags` is the source-agnostic
   *  filter: only TableSpaces containing ALL of these tag names qualify
   *  (works for any source — OPC-UA, MTConnect, MQTT, ODBC, REST, CSV,
   *  FOCAS, or script-computed tags). `sourceType` optionally narrows to one
   *  protocol. With neither, any TableSpace with connection-fed tags is
   *  offered. */
  catalog?: { sourceType?: string; hasTags?: string[] };
  /** Option label to start on when the URL carries no selection yet (else
   *  the first option). Lets the page author land visitors on a machine that
   *  has data instead of whatever sorts first. */
  defaultLabel?: string;
  /** Read options from a registry TableSpace of any type. `verb` must match
   *  the TableSpace type: "data" (smart/telemetry, default), "records"
   *  (wide_transactional), "graph". Fields are column names. */
  registry?: { tablespaceXUID: string; labelField: string; valueField: string; verb?: "data" | "records" | "graph" };
  /** Fixed inline options. */
  options?: VariableOption[];
  onChange?: (selected: VariableOption | null) => void;
}

function readParam(name: string): string | null {
  if (typeof window === "undefined") return null;
  return new URLSearchParams(window.location.search).get(name);
}

function writeParam(name: string, value: string) {
  if (typeof window === "undefined") return;
  const url = new URL(window.location.href);
  url.searchParams.set(name, value);
  window.history.replaceState(window.history.state, "", url.toString());
}

/** Build machine options from the catalog. `hasTags` is source-agnostic:
 *  a TableSpace qualifies when its tag NAMES include every entry, no matter
 *  how those tags are fed (any connection protocol, CSV import, or a script).
 *  Without it, one option per TableSpace with connection-fed tags (of
 *  sourceType, when given). Label prefers the connection's name — that's the
 *  machine — falling back to the TableSpace name. */
function catalogOptions(
  cat: CatalogTablespace[],
  sourceType?: string,
  hasTags?: string[],
): VariableOption[] {
  const out: VariableOption[] = [];
  for (const ts of cat) {
    const tags = ts.tags ?? [];
    if (hasTags?.length) {
      const names = new Set(tags.map((t) => t.name));
      if (!hasTags.every((n) => names.has(n))) continue;
    }
    const connTags = tags.filter(
      (t) => t.connection_xuid && (!sourceType || t.source_type === sourceType),
    );
    // Without hasTags, connection-fed tags are the qualifier (the historical
    // behavior). With hasTags, the name match alone qualifies — connTags then
    // only enriches the label/meta when present.
    if (!hasTags?.length && !connTags.length) continue;
    const first = connTags[0];
    out.push({
      value: ts.xuid,
      label: first?.connection_name || ts.name,
      meta: {
        tablespaceXUID: ts.xuid,
        tablespaceName: ts.name,
        tablespaceType: ts.tablespace_type,
        connectionXUID: first?.connection_xuid,
        connectionName: first?.connection_name,
        tags: connTags.length ? connTags : tags,
      },
    });
  }
  return out.sort((a, b) => a.label.localeCompare(b.label));
}

export function VariablePicker({
  name,
  label,
  natsClient,
  catalog,
  defaultLabel,
  registry,
  options,
  onChange,
}: VariablePickerProps) {
  const ctxClient = useSourceClient();
  const client = natsClient ?? ctxClient;

  const [opts, setOpts] = useState<VariableOption[]>(options ?? []);
  const [value, setValue] = useState<string | null>(() => readParam(name));
  const [error, setError] = useState<string | null>(null);
  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;

  // ---- load options -----------------------------------------------------
  useEffect(() => {
    if (options) {
      setOpts(options);
      return;
    }
    if (!client) return;
    let cancelled = false;
    (async () => {
      try {
        if (registry) {
          const q = registry.verb === "records"
            ? await client.queryRecords({ tablespaceXUID: registry.tablespaceXUID, query: { first: 500 } })
            : registry.verb === "graph"
              ? await client.queryGraphRecords({ tablespaceXUID: registry.tablespaceXUID, query: { first: 500 } })
              : await client.queryData({
                  tablespaceXUID: registry.tablespaceXUID,
                  queryType: "ast_rows",
                  query: { table: registry.tablespaceXUID, filter: null, limit: 500, offset: 0 },
                });
          const rows = (q.rows ?? []) as Record<string, unknown>[];
          const seen = new Set<string>();
          const list: VariableOption[] = [];
          for (const r of rows) {
            const v = String(r[registry.valueField] ?? "");
            if (!v || seen.has(v)) continue;
            seen.add(v);
            list.push({ value: v, label: String(r[registry.labelField] ?? v), meta: r });
          }
          if (!cancelled) setOpts(list.sort((a, b) => a.label.localeCompare(b.label)));
        } else {
          // Default: catalog discovery.
          const cat = await client.tagCatalog();
          if (!cancelled) setOpts(catalogOptions(cat, catalog?.sourceType, catalog?.hasTags));
        }
      } catch (e) {
        if (!cancelled) setError(e instanceof Error ? e.message : String(e));
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [client, options, registry?.tablespaceXUID, registry?.labelField, registry?.valueField, registry?.verb, catalog?.sourceType, catalog?.hasTags?.join("|")]);

  // ---- resolve selection (URL param wins; else defaultLabel; else first) --
  const selected = useMemo(() => {
    if (!opts.length) return null;
    return (
      opts.find((o) => o.value === value) ??
      (defaultLabel ? opts.find((o) => o.label === defaultLabel) : undefined) ??
      opts[0]
    );
  }, [opts, value, defaultLabel]);

  useEffect(() => {
    if (!selected) return;
    if (selected.value !== value) setValue(selected.value); // normalize stale/absent param
    writeParam(name, selected.value);
    onChangeRef.current?.(selected);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected?.value, name]);

  const pick = useCallback((v: string) => setValue(v), []);

  return (
    <label style={{ display: "inline-flex", alignItems: "center", gap: 8, fontSize: 13, color: "var(--ink-2)" }}>
      {label ?? name}
      <select
        value={selected?.value ?? ""}
        onChange={(e) => pick(e.target.value)}
        style={{
          background: "var(--bg)",
          color: "var(--ink)",
          border: "1px solid var(--border)",
          borderRadius: "var(--r-md, 8px)",
          padding: "6px 10px",
          fontSize: 13,
          minWidth: 180,
        }}
      >
        {!opts.length && <option value="">{error ? `error: ${error.slice(0, 60)}` : "loading…"}</option>}
        {opts.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </label>
  );
}
