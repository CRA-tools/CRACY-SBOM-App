# Third-party notices

The app's own code is LGPL-3.0-or-later (see `LICENSE`). It uses the npm packages listed in
`package-lock.json`, each under its own licence. The runtime dependencies' licences are:

| Licence | Packages |
|---|---|
| MIT | 117 (among them React, MUI, Emotion, Zustand, axios, nats.ws, react-grid-layout) |
| Apache-2.0 | 11 (among them ECharts, TypeScript helpers) |
| BSD-3-Clause | 5 |
| ISC | 3 |
| 0BSD | 2 (tslib) |
| LGPL-3.0-or-later | 2 (`@img/sharp-libvips-*`, used by Next.js image handling) |
| CC-BY-4.0 | 1 (`caniuse-lite` data) |
| Unlicense | 1 (`tweetnacl`) |

Regenerate the full list with `npx license-checker-rseidelsohn --production`.

`app/lib/` and the app shell are written by the OtDots app scaffolder.

## Data sources

The app's connections read:

- **CISA Known Exploited Vulnerabilities catalogue** — https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  (U.S. Government work, public domain).
- **ENISA European Vulnerability Database (EUVD)** — https://euvd.enisa.europa.eu (ENISA's terms of use apply).
- **FIRST EPSS** — https://www.first.org/epss (free to use with attribution to FIRST).
