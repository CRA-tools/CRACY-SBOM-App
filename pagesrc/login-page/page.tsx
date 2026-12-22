import React, { useState } from "react";

// App login page — customize freely. Rendered on the deployed /view app BEFORE
// the user signs in. Props from the host: onSubmit(username, password) => Promise,
// error?: string, appName?: string, loading?: boolean.
export const config = { role: "login" };

type LoginProps = {
  onSubmit: (username: string, password: string) => Promise<unknown>;
  error?: string;
  appName?: string;
  loading?: boolean;
};

export default function AppLogin({ onSubmit, error, appName, loading }: LoginProps) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [show, setShow] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  const name = (appName || "").trim();
  const words = name.split(/\s+/).filter(Boolean);
  const monogram =
    words.length === 0
      ? "-"
      : (words.length >= 2 ? words[0][0] + words[1][0] : words[0][0]).toUpperCase();

  const busy = submitting || !!loading;

  const handleSubmit = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!username.trim() || !password || busy) return;
    setSubmitting(true);
    try {
      await onSubmit(username.trim(), password);
    } finally {
      setSubmitting(false);
    }
  };

  const labelStyle: React.CSSProperties = {
    fontSize: 12, fontWeight: 600, color: "var(--text-primary)",
    marginBottom: 6, display: "block", textAlign: "left",
  };
  const inputWrap: React.CSSProperties = {
    display: "flex", alignItems: "center", gap: 8,
    background: "var(--bg-surface)", border: "1px solid var(--border-default)",
    borderRadius: 8, padding: "0 11px", height: 40,
  };
  const inputStyle: React.CSSProperties = {
    flex: 1, minWidth: 0, border: 0, outline: "none",
    background: "transparent", color: "var(--text-primary)", fontSize: 14,
  };
  const disabled = busy || !username.trim() || !password;

  return (
    <div style={{ display: "flex", height: "100%", width: "100%", alignItems: "center", justifyContent: "center", background: "var(--bg-page)", padding: 32 }}>
      <form onSubmit={handleSubmit} style={{ width: "100%", maxWidth: 320, display: "flex", flexDirection: "column", alignItems: "center", textAlign: "center" }}>
        <div aria-hidden style={{ width: 48, height: 48, borderRadius: 12, display: "grid", placeItems: "center", background: "var(--primary)", color: "var(--primary-fg)", fontWeight: 700, fontSize: 20, letterSpacing: "-0.02em" }}>
          {monogram}
        </div>

        <div style={{ marginTop: 16, fontSize: 20, fontWeight: 600, color: "var(--text-primary)" }}>
          {name ? "Sign in to " + name : "Sign in"}
        </div>
        <div style={{ marginTop: 4, marginBottom: 24, fontSize: 13, color: "var(--text-secondary)" }}>
          Use your app credentials to continue.
        </div>

        {error ? (
          <div style={{ width: "100%", marginBottom: 16, padding: "8px 12px", borderRadius: 6, fontSize: 13, textAlign: "left", background: "var(--status-danger-bg)", color: "var(--status-danger-text)", border: "1px solid var(--status-danger-border)" }}>
            {error}
          </div>
        ) : null}

        <div style={{ width: "100%", display: "flex", flexDirection: "column", gap: 14 }}>
          <div>
            <label style={labelStyle}>Username</label>
            <div style={inputWrap}>
              <input style={inputStyle} type="text" value={username} autoFocus autoComplete="username" placeholder="username" onChange={(e) => setUsername(e.target.value)} />
            </div>
          </div>
          <div>
            <label style={labelStyle}>Password</label>
            <div style={inputWrap}>
              <input style={inputStyle} type={show ? "text" : "password"} value={password} autoComplete="current-password" onChange={(e) => setPassword(e.target.value)} />
              <button type="button" onClick={() => setShow(!show)} aria-label="Toggle password visibility" style={{ border: 0, background: "transparent", cursor: "pointer", color: "var(--text-muted)", fontSize: 12, padding: 0, flexShrink: 0 }}>
                {show ? "Hide" : "Show"}
              </button>
            </div>
          </div>
          <button type="submit" disabled={disabled} style={{ height: 41, borderRadius: 8, border: "1px solid transparent", background: "var(--primary)", color: "var(--primary-fg)", fontSize: 14, fontWeight: 600, cursor: disabled ? "default" : "pointer", opacity: disabled ? 0.6 : 1, marginTop: 2 }}>
            {busy ? "Signing in..." : "Sign in"}
          </button>
        </div>

        <div style={{ marginTop: 24, fontSize: 12, color: "var(--text-muted)" }}>
          Forgot your password? Contact your app admin.
        </div>
      </form>
    </div>
  );
}
