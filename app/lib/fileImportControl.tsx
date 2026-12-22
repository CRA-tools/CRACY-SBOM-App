"use client";

// The page's import control (REQ-003 DATA-106 U3): upload a workbook or CSV,
// save its import row, and show each file's state from the import rows and the
// import script's progress rows. The rules are fileImport.ts; this file only
// sends and shows. No Stop here: stopping a run stays in the console's script
// editor. Platform runtime: REGENERATED.

import React, { useCallback, useEffect, useRef, useState } from "react";
import type { SourceClient } from "./sourceClient";
import { sessionUser } from "./session";
import { APP_CONFIG } from "../../app.config";
import {
  POLL_MS,
  checkFile,
  importLines,
  importRow,
  importsQuery,
  needsPoll,
  newUploadId,
  progressQuery,
  readRefusal,
  sendUpload,
  withinCap,
  stateText,
  uploadChunks,
  type ImportLine,
} from "./fileImport";

export interface FileImportProps {
  natsClient: SourceClient;
  /** The TableSpace of import rows (String columns file_name, original_name). */
  importTablespaceXUID: string;
  /** The import script's progress TableSpace (file_name, done, total, state). */
  progressTablespaceXUID: string;
  /** The import script's run limit; the stale bound is twice it. */
  runLimitMs?: number;
}

const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));

export function FileImport({ natsClient, importTablespaceXUID, progressTablespaceXUID, runLimitMs }: FileImportProps) {
  const [lines, setLines] = useState<ImportLine[]>([]);
  const [readError, setReadError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [resumed, setResumed] = useState<Set<string>>(new Set());
  const inputRef = useRef<HTMLInputElement | null>(null);
  const readSeq = useRef(0); // only the newest read sets the lines: an older answer arriving late is dropped

  const saveRow = useCallback(
    async (fileName: string, originalName: string) => {
      const r = await natsClient.createRecord({ tablespaceXUID: importTablespaceXUID, row: importRow(fileName, originalName) });
      if (r.status === "error") throw new Error(r.message || "the import row was not saved");
    },
    [natsClient, importTablespaceXUID],
  );

  const read = useCallback(async () => {
    const seq = ++readSeq.current;
    try {
      const now = Date.now();
      const [imp, prog] = await Promise.all([
        natsClient.queryRecords({ tablespaceXUID: importTablespaceXUID, query: importsQuery(now) }),
        natsClient.queryRecords({ tablespaceXUID: progressTablespaceXUID, query: progressQuery(now) }),
      ]);
      if (seq !== readSeq.current) return;
      const me = sessionUser(APP_CONFIG.appXUID)?.username ?? null;
      setLines(importLines(withinCap(imp.rows), withinCap(prog.rows), { now, me, runLimitMs }));
      setReadError("");
    } catch (e) {
      if (seq !== readSeq.current) return;
      setLines([]);
      setReadError(readRefusal(errText(e)));
    }
    setResumed(new Set()); // Resume is pressable again once read
  }, [natsClient, importTablespaceXUID, progressTablespaceXUID, runLimitMs]);

  useEffect(() => {
    void read();
  }, [read]);
  const polling = needsPoll(lines);
  useEffect(() => {
    if (!polling) return;
    const id = setInterval(() => void read(), POLL_MS);
    return () => clearInterval(id);
  }, [polling, read]);

  const onFile = async (file: File) => {
    const why = checkFile(file.name, file.size);
    if (why) {
      setNotice(why);
      return;
    }
    setBusy(true);
    setNotice(`uploading ${file.name}`);
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const chunks = uploadChunks(newUploadId(), importTablespaceXUID, file.name, bytes);
      const answer = await sendUpload((c) => natsClient.callAppVerb("edit", "app_file_upload", c), chunks);
      await saveRow(answer.file_name, file.name);
      setNotice(`${file.name} uploaded`);
    } catch (e) {
      setNotice(errText(e)); // the platform's own words
    } finally {
      setBusy(false);
      if (inputRef.current) inputRef.current.value = "";
      void read();
    }
  };

  const onResume = async (l: ImportLine) => {
    setResumed((s) => new Set(s).add(l.fileName));
    try {
      await saveRow(l.fileName, l.originalName);
      setNotice(`${l.originalName} resumed`);
    } catch (e) {
      setNotice(errText(e));
    }
    void read();
  };

  return (
    <div style={box} data-testid="file-import">
      <label style={{ display: "flex", gap: 8, alignItems: "center", color: "var(--ink)" }}>
        <span>Import a file (.xlsx or .csv, at most 20 MiB)</span>
        <input
          ref={inputRef}
          type="file"
          accept=".xlsx,.csv"
          disabled={busy}
          aria-label="Import a file"
          onChange={(e) => {
            const f = e.target.files?.[0];
            if (f) void onFile(f);
          }}
        />
      </label>
      {notice && (
        <p role="status" style={{ margin: "8px 0 0", color: "var(--ink-2)" }}>
          {notice}
        </p>
      )}
      {readError ? (
        <p role="alert" style={{ margin: "8px 0 0", color: "var(--ink)" }}>
          {readError}
        </p>
      ) : (
        <ul style={{ listStyle: "none", padding: 0, margin: "8px 0 0" }} aria-label="Imports">
          {lines.map((l) => (
            <li key={l.fileName} style={row} data-state={l.state}>
              <span style={{ color: "var(--ink)" }}>{l.originalName}</span>
              <span style={{ color: "var(--ink-2)" }}>
                {l.uploadedBy} · {new Date(l.uploadedAt).toLocaleString()}
              </span>
              <span style={{ color: "var(--ink)" }}>{stateText(l)}</span>
              {l.canResume && (
                <button type="button" style={button} disabled={resumed.has(l.fileName)} onClick={() => void onResume(l)}>
                  Resume
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

const box: React.CSSProperties = {
  padding: 12,
  border: "1px solid var(--border)",
  borderRadius: "var(--r-md)",
  background: "var(--bg)",
};
const row: React.CSSProperties = {
  display: "flex",
  flexWrap: "wrap",
  gap: 12,
  alignItems: "center",
  padding: "6px 0",
  borderTop: "1px solid var(--border)",
};
const button: React.CSSProperties = {
  padding: "4px 10px",
  borderRadius: "var(--r-md)",
  border: "1px solid var(--border)",
  background: "var(--bg)",
  color: "var(--ink)",
  cursor: "pointer",
};
