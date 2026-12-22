// Default welcome / home page for a freshly scaffolded app.
//
// This is a normal OtDots page: a default-exported React component that
// receives the live `natsClient` (plus edge/app/page XUIDs) as props. It's
// self-contained (React only) so it renders with zero extra dependencies.
//
// Edit this file (or replace it via the UI / MCP) — `npm run dev` hot-reloads.

import { useState } from "react";

export default function HomePage({
  natsClient,
  appXUID,
  edgeXUID,
  pageXUID,
}: {
  natsClient?: { isConnected?: boolean };
  appXUID?: string;
  edgeXUID?: string;
  pageXUID?: string;
  isEditing?: boolean;
}) {
  const connected = !!natsClient?.isConnected;
  const [count, setCount] = useState(0);

  return (
    <main style={wrap}>
      <div style={card}>
        <div style={{ fontSize: 13, color: "#2563eb", fontWeight: 700, letterSpacing: ".06em" }}>
          OTDOTS · LIVE
        </div>
        <h1 style={{ fontSize: 30, margin: "8px 0 6px", color: "#0f172a" }}>Welcome 👋</h1>
        <p style={{ color: "#475569", margin: 0 }}>
          Your app is running as a Next.js project. This is the welcome page —
          edit <code style={code}>pagesrc/welcome/page.tsx</code> and it hot-reloads.
        </p>

        <div style={statusRow}>
          <span style={{ ...dot, background: connected ? "#16a34a" : "#9ca3af" }} />
          <span style={{ color: connected ? "#166534" : "#6b7280", fontWeight: 600 }}>
            {connected ? "Connected to edge (live data ready)" : "Not connected"}
          </span>
        </div>

        <dl style={meta}>
          <Row k="App" v={appXUID} />
          <Row k="Edge" v={edgeXUID} />
          <Row k="Page" v={pageXUID} />
        </dl>

        <button style={btn} onClick={() => setCount((c) => c + 1)}>
          It works — clicked {count}×
        </button>
      </div>
    </main>
  );
}

function Row({ k, v }: { k: string; v?: string }) {
  return (
    <div style={{ display: "flex", gap: 10, fontSize: 13 }}>
      <dt style={{ width: 48, color: "#94a3b8" }}>{k}</dt>
      <dd style={{ margin: 0, color: "#334155", fontFamily: "ui-monospace, monospace" }}>{v || "—"}</dd>
    </div>
  );
}

const wrap: React.CSSProperties = { padding: 32, fontFamily: "Inter, system-ui, sans-serif", background: "#f6f8fb", minHeight: "100%" };
const card: React.CSSProperties = { maxWidth: 560, background: "#fff", border: "1px solid #e8ebf2", borderRadius: 16, padding: "28px 30px", boxShadow: "0 1px 3px rgba(20,30,60,.05)" };
const statusRow: React.CSSProperties = { display: "flex", alignItems: "center", gap: 8, margin: "20px 0 16px" };
const dot: React.CSSProperties = { width: 9, height: 9, borderRadius: 999 };
const meta: React.CSSProperties = { display: "grid", gap: 6, margin: "0 0 22px", padding: "14px 16px", background: "#f8fafc", border: "1px solid #eef1f6", borderRadius: 10 };
const code: React.CSSProperties = { background: "#eef2ff", color: "#3730a3", padding: "1px 6px", borderRadius: 5, fontSize: 12.5 };
const btn: React.CSSProperties = { padding: "9px 16px", background: "#2563eb", color: "#fff", border: "none", borderRadius: 9, fontWeight: 600, cursor: "pointer" };
