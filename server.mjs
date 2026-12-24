// Local dev server for the standalone app (`npm run dev`).
//
// WHY THIS EXISTS — the self-signed-cert WebSocket trap
// -----------------------------------------------------
// A hand-run dev app is served over PLAIN http at http://localhost:3001, but the
// realtime data path connects to NATS over WebSocket-Secure (wss). In every
// platform-managed serve mode the app is served same-origin behind nginx (https),
// so the browser has already trusted that one self-signed cert and
// wss://<host>/ws-nats/ just works. Hand-run, the page is http://localhost:3001
// while the NATS wss endpoint presents a cert signed by a private CA (nats-ca)
// that the browser does NOT trust — and browsers SILENTLY refuse a wss handshake
// to an untrusted cert (no prompt, unlike a page navigation). nats.ws then
// surfaces a detail-less error and the shell used to render "❌ undefined".
//
// THE FIX — do what nginx does for the platform, here in the dev server:
// proxy a SAME-ORIGIN plaintext ws://localhost:3001/ws-nats/ to the real NATS
// wss endpoint, terminating TLS in Node (rejectUnauthorized:false — local dev
// against a private CA). The browser now speaks plain ws to its own origin, so
// there is no certificate to trust. See app/lib/nats.ts → defaultWsUrl().
//
// SCOPE — this custom server is DEV-ONLY (wired to the `dev` npm script).
// `next build` / `next start` and the platform's static/ssr builds never use it.
// Under a managed dev container (DATUM_BASE_PATH set) it still runs and Next
// serves under the base path with HMR flowing through getUpgradeHandler — but the
// /ws-nats proxy branch is dead there, since that browser connects same-origin
// through nginx over https, never to this server's plaintext port.

import { createServer } from "node:http";
import { mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import tls from "node:tls";
import next from "next";

// ---- args: parity with `next dev -p <port> -H <host>` (the platform dev
// container launches us as `npm run dev -- -H 0.0.0.0`). ----
const argv = process.argv.slice(2);
function argVal(...flags) {
  for (const f of flags) {
    const i = argv.indexOf(f);
    if (i !== -1 && argv[i + 1]) return argv[i + 1];
  }
  return undefined;
}
const hostname = argVal("-H", "--hostname") || "localhost";
const port = Number(argVal("-p", "--port") || process.env.PORT || 3001);

// The NATS wss endpoint the /ws-nats/ path tunnels to. Default is the local
// broker's websocket port; override for non-default topologies.
const upstreamUrl = new URL(process.env.DATUM_DEV_NATS_WS || "wss://localhost:8999/");

// ---- guard: a .next cache built under a DIFFERENT absolute path -----------
//
// This repo lives on one host directory but is reachable by two path roots: the
// browser IDE / managed dev container bind-mounts it at /workspaces/app (see
// appmgr/node/ide_container.go), while a hand-run `npm run dev` sees it at
// ~/datumspace/app_versions/<edge>/<app>. `.next` is gitignored, so it never
// travels through a commit — but it DOES persist on that shared directory.
//
// Next bakes absolute paths into its webpack chunks and client manifest, so
// starting here on top of a cache produced under the other root fails at runtime
// with a detail-less client error:
//
//   Could not find the module "/workspaces/app/app/app/layout.tsx#default"
//   in the React Client Manifest.
//
// Nothing in the source is wrong, so it survives `tsc` and `next build` and only
// shows up in the browser. Stamp the cache with the path that produced it and
// discard it when it came from somewhere else. A missing stamp is also treated as
// foreign — that costs one rebuild the first time an existing app upgrades, which
// is cheaper than shipping this failure again.
// The stamp lives OUTSIDE .next: `next dev` wipes .next during prepare(), so a
// marker kept in there would vanish on every run and the guard would clear the
// cache forever. node_modules/.cache survives and is already gitignored.
const NEXT_DIR = join(process.cwd(), ".next");
const STAMP_DIR = join(process.cwd(), "node_modules", ".cache");
const STAMP = join(STAMP_DIR, "datum-next-path-root");
try {
  let stamped = null;
  try {
    stamped = readFileSync(STAMP, "utf8").trim();
  } catch {
    stamped = null; // fresh checkout, or a cache built before this guard existed
  }
  let hasCache = true;
  try {
    statSync(NEXT_DIR);
  } catch {
    hasCache = false;
  }
  if (hasCache && stamped !== process.cwd()) {
    try {
      rmSync(NEXT_DIR, { recursive: true, force: true });
      console.log(stamped
        ? `⚠ .next was built under ${stamped} — cleared it for ${process.cwd()}`
        : "⚠ .next has no path stamp — cleared it once so this build owns the cache");
    } catch (err) {
      console.warn(`⚠ could not clear a stale .next (${err?.message ?? err}) — ` +
        "delete it by hand if the app fails with a React Client Manifest error");
    }
  }
  mkdirSync(STAMP_DIR, { recursive: true });
  writeFileSync(STAMP, process.cwd());
} catch (err) {
  // Never let cache hygiene stop the dev server from starting.
  console.warn(`⚠ .next path-root guard skipped: ${err?.message ?? err}`);
}

// ---- Managed dev container → hand off to the real `next dev --turbopack` ----
// Under DATUM_BASE_PATH (the platform's datum-dev-<app> container) the browser
// reaches NATS same-origin through nginx over https, so the /ws-nats proxy
// below is DEAD CODE there — the ONLY reason this custom server exists. And the
// custom server has a real cost: it runs the WEBPACK dev bundler (`webpack: true`
// below), which holds every visited page's module graph inside
// the V8 heap and repeatedly heap-OOM'd the container (exit 134) during
// recompile storms. The `next dev --turbopack` CLI bundles in native (Rust)
// memory with incremental rebuilds — so in managed mode, exec it and get out of
// the way. Hand-run (`npm run dev` on a laptop) keeps the custom server: there
// the ws-nats proxy is load-bearing (see the header comment).
if (process.env.DATUM_BASE_PATH) {
  const { spawn } = await import("node:child_process");
  const { fileURLToPath } = await import("node:url");
  const nextBin = fileURLToPath(new URL("./node_modules/next/dist/bin/next", import.meta.url));
  const child = spawn(
    process.execPath,
    [nextBin, "dev", "--turbopack", "-H", hostname, "-p", String(port)],
    { stdio: "inherit" },
  );
  for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => child.kill(sig));
  child.on("exit", (code, sig) => process.exit(code ?? (sig ? 1 : 0)));
} else {


  const app = next({ dev: true, webpack: true, hostname, port });
  await app.prepare();
  // getUpgradeHandler() (and the request handler) must be obtained AFTER prepare().
  const handle = app.getRequestHandler();
  const upgradeHandler = app.getUpgradeHandler();

  const server = createServer((req, res) => handle(req, res));

  server.on("upgrade", (req, socket, head) => {
    // Same-origin realtime data path → tunnel to NATS. Everything else (Next's
    // HMR websocket) → Next's own upgrade handler.
    if ((req.url || "").startsWith("/ws-nats")) {
      proxyWsNats(req, socket, head);
      return;
    }
    upgradeHandler(req, socket, head);
  });

  function proxyWsNats(req, clientSocket, head) {
    const upstream = tls.connect(
      {
        host: upstreamUrl.hostname,
        port: Number(upstreamUrl.port) || 443,
        servername: upstreamUrl.hostname,
        // Local dev only: NATS presents a private-CA (nats-ca) cert. Node — not
        // the browser — terminates this TLS hop, which is exactly what removes the
        // browser-side trust requirement.
        rejectUnauthorized: false,
      },
      () => {
        // Forward the client's upgrade request verbatim — same Sec-WebSocket-Key,
        // so NATS' 101 "Accept" is valid for the browser too — only rewriting Host.
        // Path is "/": NATS' websocket listener ignores the request path.
        const lines = ["GET / HTTP/1.1"];
        const rh = req.rawHeaders;
        for (let i = 0; i < rh.length; i += 2) {
          const k = rh[i];
          const v = rh[i + 1];
          if (k.toLowerCase() === "host") {
            lines.push(`Host: ${upstreamUrl.host}`);
            continue;
          }
          lines.push(`${k}: ${v}`);
        }
        upstream.write(lines.join("\r\n") + "\r\n\r\n");
        if (head && head.length) upstream.write(head);
        upstream.pipe(clientSocket);
        clientSocket.pipe(upstream);
      },
    );
    const bail = () => {
      clientSocket.destroy();
      upstream.destroy();
    };
    upstream.on("error", bail);
    clientSocket.on("error", bail);
  }

  server.listen(port, hostname, () => {
    const shown = hostname === "0.0.0.0" ? "localhost" : hostname;
    console.log(`▲ Next dev server ready on http://${shown}:${port}`);
    if (!process.env.DATUM_BASE_PATH) {
      console.log(
        `  ↳ ws://${shown}:${port}/ws-nats/ → ${upstreamUrl.origin} (same-origin proxy; no cert trust needed)`,
      );
    }
  });
}
