"use client";

export const dynamic = "force-dynamic";

import { useEffect, useState } from "react";
import {
  ORG_CODE_PATTERN,
  appRootPath,
  completeSignup,
  orgCodeAvailable,
  requestSignupCode,
  signupAvailable,
  signupError,
  verifySignupCode,
} from "../lib/signup";
import { signInUrl } from "../lib/session";
import { APP_CONFIG } from "../../app.config";

type Step = "email" | "code" | "details" | "working";

// Self-service "Create account" (REQ-005 ORG-30, D162, D206): email → 6-digit
// code → organisation code/name, username, password. Nothing exists until the
// code is verified. The page needs no session; finishing sends the browser to
// the console's sign-in, which brings the new Admin back to this app.
export default function SignUpPage() {
  const app = APP_CONFIG.appXUID;
  const [open, setOpen] = useState<boolean | null>(null);
  useEffect(() => {
    let live = true;
    signupAvailable(app).then((ok) => live && setOpen(ok));
    return () => {
      live = false;
    };
  }, [app]);
  if (open === null) {
    return (
      <main style={{ display: "grid", placeItems: "center", height: "100vh" }}>
        <p style={{ opacity: 0.8 }}>Loading…</p>
      </main>
    );
  }
  if (!open) {
    return (
      <main style={{ display: "grid", placeItems: "center", height: "100vh" }}>
        <div style={formStyle}>
          <h1 style={{ marginTop: 0, fontSize: 22 }}>Sign-up is not open</h1>
          <p style={{ opacity: 0.75, fontSize: 13 }}>
            {APP_CONFIG.appName || "This app"} is not open for new accounts. Ask an administrator of your
            organisation to give you access.
          </p>
          <button type="button" onClick={() => window.location.assign(signInUrl(appRootPath(window.location.pathname)))} style={buttonStyle}>
            Sign in
          </button>
        </div>
      </main>
    );
  }
  return <SignUp />;
}

function SignUp() {
  const app = APP_CONFIG.appXUID;
  const [step, setStep] = useState<Step>("email");
  const [email, setEmail] = useState("");
  const [code, setCode] = useState("");
  const [ticket, setTicket] = useState("");
  const [orgCode, setOrgCode] = useState("");
  const [orgName, setOrgName] = useState("");
  const [user, setUser] = useState("");
  const [pw, setPw] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [resendAt, setResendAt] = useState(0);
  const [now, setNow] = useState(Date.now());
  const [avail, setAvail] = useState<{ code: string; available: boolean; reason?: string } | null>(null);

  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);
  const resendIn = Math.max(0, Math.ceil((resendAt - now) / 1000));

  const org = orgCode.trim().toLowerCase();
  const orgFormat =
    org && !ORG_CODE_PATTERN.test(org)
      ? "2–31 characters: a lowercase letter, then lowercase letters, digits or '-'"
      : null;
  useEffect(() => {
    if (step !== "details" || !org || orgFormat) {
      setAvail(null);
      return;
    }
    const t = setTimeout(() => {
      orgCodeAvailable(app, ticket, org)
        .then((r) => setAvail({ code: org, ...r }))
        .catch(() => setAvail(null));
    }, 400);
    return () => clearTimeout(t);
  }, [app, ticket, org, orgFormat, step]);
  const taken = !!avail && avail.code === org && !avail.available;

  const send = async () => {
    setError(null);
    setBusy(true);
    try {
      const after = await requestSignupCode(app, email.trim());
      setResendAt(Date.now() + after * 1000);
      setInfo(`We sent a 6-digit code to ${email.trim()}. It works for 15 minutes.`);
      setStep("code");
    } catch (err) {
      setError(signupError(err, "The code could not be sent."));
    } finally {
      setBusy(false);
    }
  };
  const verify = async () => {
    setError(null);
    setBusy(true);
    try {
      setTicket(await verifySignupCode(app, email.trim(), code.trim()));
      setInfo(null);
      setStep("details");
    } catch (err) {
      setError(signupError(err, "That code is not right."));
    } finally {
      setBusy(false);
    }
  };
  const create = async () => {
    setError(null);
    setStep("working");
    try {
      const r = await completeSignup(
        app,
        {
          ticket,
          org_code: org,
          org_name: orgName.trim(),
          username: user.trim(),
          password: pw,
        },
        window.location.pathname,
      );
      window.location.assign(r.signInUrl);
    } catch (err) {
      setError(signupError(err, "Your account could not be created."));
      setStep("details");
    }
  };

  return (
    <main style={{ display: "grid", placeItems: "center", height: "100vh" }}>
      <form
        data-testid="signup-screen"
        onSubmit={(e) => {
          e.preventDefault();
          if (step === "email") send();
          else if (step === "code") verify();
          else if (step === "details") create();
        }}
        style={formStyle}
      >
        <h1 style={{ marginTop: 0, fontSize: 22 }}>
          {APP_CONFIG.appName ? `Create your ${APP_CONFIG.appName} account` : "Create an account"}
        </h1>
        {info && <div style={noticeStyle}>{info}</div>}
        {error && <div style={errorStyle}>{error}</div>}

        {step === "email" && (
          <>
            <label style={labelStyle} htmlFor="signup-email">Email</label>
            <input id="signup-email" type="email" autoComplete="email" value={email} required autoFocus
              onChange={(e) => setEmail(e.target.value)} style={inputStyle} />
            <button type="submit" disabled={busy || !email.trim()} style={buttonStyle}>
              {busy ? "Sending…" : "Send code"}
            </button>
          </>
        )}

        {step === "code" && (
          <>
            <label style={labelStyle} htmlFor="signup-code">Code</label>
            <input id="signup-code" inputMode="numeric" autoComplete="one-time-code" maxLength={6} value={code}
              required autoFocus onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} style={inputStyle} />
            <button type="submit" disabled={busy || code.length !== 6} style={buttonStyle}>Continue</button>
            <button type="button" disabled={busy || resendIn > 0} onClick={send} style={linkButtonStyle}>
              {resendIn > 0 ? `Send a new code (${resendIn}s)` : "Send a new code"}
            </button>
          </>
        )}

        {(step === "details" || step === "working") && (
          <>
            <label style={labelStyle} htmlFor="signup-org">Organisation code</label>
            <input id="signup-org" value={orgCode} required autoFocus onChange={(e) => setOrgCode(e.target.value)}
              style={inputStyle} />
            <div style={{ fontSize: 12, marginTop: -10, marginBottom: 12, opacity: 0.75 }}>
              {orgFormat ||
                (avail && avail.code === org
                  ? avail.available
                    ? "Available"
                    : avail.reason || "Not available"
                  : "Never changes. You and your team sign in with it.")}
            </div>
            <label style={labelStyle} htmlFor="signup-orgname">Organisation name</label>
            <input id="signup-orgname" value={orgName} required onChange={(e) => setOrgName(e.target.value)}
              style={inputStyle} />
            <label style={labelStyle} htmlFor="signup-user">Username</label>
            <input id="signup-user" autoComplete="username" value={user} required
              onChange={(e) => setUser(e.target.value)} style={inputStyle} />
            <label style={labelStyle} htmlFor="signup-password">Password</label>
            <input id="signup-password" type="password" autoComplete="new-password" value={pw} required
              aria-describedby="signup-password-rule" onChange={(e) => setPw(e.target.value)} style={inputStyle} />
            {/* The one password rule (REQ-005 D289): the route refuses outside it, in these words. */}
            <div id="signup-password-rule" style={{ fontSize: 12, marginTop: -10, marginBottom: 12, opacity: 0.75 }}>
              8 to 72 characters
            </div>
            <button
              type="submit"
              disabled={step === "working" || !!orgFormat || taken || !org || !orgName.trim() || user.trim().length < 3 || [...pw].length < 8}
              style={buttonStyle}
            >
              {step === "working" ? "Setting up your account…" : "Create account"}
            </button>
          </>
        )}
        <button
          type="button"
          disabled={step === "working"}
          onClick={() => window.location.assign(signInUrl(appRootPath(window.location.pathname)))}
          style={linkButtonStyle}
        >
          Back to sign in
        </button>
      </form>
    </main>
  );
}

const formStyle: React.CSSProperties = {
  width: 340,
  padding: 28,
  background: "#15161f",
  borderRadius: 12,
  border: "1px solid #2a2b3a",
};

const labelStyle: React.CSSProperties = { fontSize: 12, opacity: 0.7 };

const noticeStyle: React.CSSProperties = {
  background: "#16303a",
  color: "#9ad8ff",
  padding: "8px 10px",
  borderRadius: 8,
  fontSize: 13,
  marginBottom: 12,
};

const errorStyle: React.CSSProperties = {
  background: "#3a1620",
  color: "#ff9aa8",
  padding: "8px 10px",
  borderRadius: 8,
  fontSize: 13,
  marginBottom: 12,
};

const linkButtonStyle: React.CSSProperties = {
  width: "100%",
  marginTop: 10,
  padding: "8px 12px",
  background: "transparent",
  color: "#b9b9ff",
  border: "none",
  cursor: "pointer",
};

const inputStyle: React.CSSProperties = {
  width: "100%",
  boxSizing: "border-box",
  padding: "10px 12px",
  margin: "6px 0 14px",
  background: "#0e0f17",
  border: "1px solid #2a2b3a",
  borderRadius: 8,
  color: "#e6e6ef",
};

const buttonStyle: React.CSSProperties = {
  width: "100%",
  padding: "10px 12px",
  background: "#5b5bd6",
  color: "#fff",
  border: "none",
  borderRadius: 8,
  cursor: "pointer",
  fontWeight: 600,
};
