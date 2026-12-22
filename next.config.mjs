/** @type {import('next').NextConfig} */
import path from "path";
import { fileURLToPath } from "url";

// Platform-managed serve modes, all driven by env vars the edge sets:
//
//   DATUM_BASE_PATH        prefix every route/asset/HMR path — set by ALL
//                          managed modes: the platform dev server container
//                          (/dev/<app_xuid>) and the prod deploy builds
//                          (/apps/<slug>), so nginx can route the app
//                          same-origin under that prefix.
//   DATUM_STATIC_EXPORT=1  emit a fully static site under out/ (the
//                          the console deploy (serve_mode=static) sets this for apps with
//                          serve_mode="static").
//   DATUM_SSR=1            emit a standalone server build (.next/standalone/
//                          server.js) — set by the deploy for apps with
//                          serve_mode="ssr" (HMI screens render server-side;
//                          see docs/SSR_APP_SERVING.md).
//
// None of these vars are set outside the edge's managed builds (there is no local dev server in the workflow), so this whole block is inert outside the edge.
const staticExport = !!process.env.DATUM_STATIC_EXPORT;
const ssr = !staticExport && !!process.env.DATUM_SSR;
const basePath = process.env.DATUM_BASE_PATH || "";

const nextConfig = {
  reactStrictMode: true,
  // Pin file tracing to this app's own directory. Without this, Next walks up
  // the filesystem looking for a lockfile to guess a "workspace root" — a
  // stray package-lock.json in any ancestor (e.g. one accidentally created in
  // $HOME) re-roots the build and nests .next/standalone/server.js under the
  // mirrored ancestor path, which breaks the SSR deploy's server.js check.
  outputFileTracingRoot: path.dirname(fileURLToPath(import.meta.url)),
  // Inline the base path into client code (NEXT_PUBLIC_*) so runtime
  // navigation (sourceClient navigate → /render shim) stays inside the
  // app's prefix instead of escaping to the console origin.
  env: {
    NEXT_PUBLIC_DATUM_BASE_PATH: basePath,
    // Which edge this build/dev server belongs to — set by the platform so the
    // app addresses the edge it runs on, not the one that scaffolded it.
    NEXT_PUBLIC_DATUM_EDGE_XUID: process.env.DATUM_EDGE_XUID || "",
  },
  // Page source imports @mui/* heavily; keep barrel imports tree-shaken.
  experimental: {
    // Trades some webpack in-memory caching for a much smaller dev-server
    // footprint — page graphs (React + widgets + ECharts per page) are the
    // dominant cost of `next dev`.
    webpackMemoryOptimizations: true,
    optimizePackageImports: ["@mui/material", "@mui/icons-material"],
  },
  ...(basePath && {
    basePath,
    assetPrefix: basePath,
  }),
  ...(staticExport && {
    output: "export",
    // Emit <route>/index.html per page so nginx resolves deep links directly.
    trailingSlash: true,
    // next/image optimization needs a server; static hosting can't provide one.
    images: { unoptimized: true },
    // Deploy parity with the edge dev container: dev doesn't block on type/lint
    // errors, so a deploy of an app that runs fine in dev must not either.
    typescript: { ignoreBuildErrors: true },
    eslint: { ignoreDuringBuilds: true },
  }),
  ...(ssr && {
    // Self-contained server build: .next/standalone/server.js + pruned
    // node_modules — everything the datum-app-<slug> container needs.
    output: "standalone",
    // URL parity with the static mode (and the dev server): every page is
    // reachable at <route>/ so switching an app between serve modes never
    // changes its links.
    trailingSlash: true,
    // Keep the runtime image slim: no sharp/image pipeline in the container.
    images: { unoptimized: true },
    // Same deploy parity rule as static export.
    typescript: { ignoreBuildErrors: true },
    eslint: { ignoreDuringBuilds: true },
  }),
};

export default nextConfig;
