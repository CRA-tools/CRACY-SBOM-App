import type { ReactNode } from "react";
// Token vars + Tailwind utilities the real @datumspace components use, prebuilt
// by `make datumspace-bundle` (no Tailwind setup needed in the app itself).
import "./lib/datumspace.css";
// AFTER datumspace.css: the shipped Red Hat Display font files (CORE-38) and
// the monospace stack for code, which datumspace.css's forced font would win.
import "./lib/appfonts.css";

export const metadata = {
  title: "OtDots app",
  description: "An OtDots app, signed in through the console",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body
        style={{
          margin: 0,
          fontFamily:
            "ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif",
          background: "#0b0c15",
          color: "#e6e6ef",
        }}
      >
        {children}
      </body>
    </html>
  );
}
