# Developing the app

For people who change, build or test the CRACY SBOM App, or who import it by hand. To use the app,
the [README](../README.md) is enough.

## What the app needs

- **OTdots runtime.** The app runs inside an OTdots installation (it is not a standalone web
  application): the platform serves its pages, stores its data model (`datum/`) and runs its
  connections. The installation must allow imported connector types. Without a licence file OTdots
  runs on **Community** (free, no end date, 1 app and 1 user), which allows them.
- **[CRACY SBOM Connector](https://github.com/CRA-tools/CRACY-SBOM-Connector)** `otdots.sbom`, in
  the version [`datum/connectors.json`](../datum/connectors.json) names, imported into the same
  installation.
- **Outbound HTTPS** from the edge to the threat-intelligence feeds (CISA KEV, ENISA EUVD, FIRST
  EPSS) and to the repositories and registries you scan.

## What the installer does

[`install.sh`](../install.sh) runs the OTdots installer,
[otdots/otdots-deploy](https://github.com/otdots/otdots-deploy), and has it offer this app and its
connector under **Ready to import**. It passes on every option you give. The otdots-deploy README
lists the options, where the files and data live, and what the machine needs. For example:

```
curl -fsSL https://raw.githubusercontent.com/CRA-tools/CRACY-SBOM-App/main/install.sh | bash -s -- --host <name>
curl -fsSL https://raw.githubusercontent.com/CRA-tools/CRACY-SBOM-App/main/install.sh | bash -s -- --tag <version>
```

`--host` sets the name people open the console at. `--tag` installs a fixed version of OTdots.

**The certificate.** The console's certificate is self-signed until you add your own, so browsers
warn about it.

**Building the connector.** The installer builds the connector on the machine, from its source, at
the version `datum/connectors.json` names. The build uses Docker and takes about 10 minutes the
first time; running the command again does not build the same version twice. If the build fails,
the installer warns and offers only the app; run the command again to retry.

**No signature.** A connector built this way is not signed. The console shows it as **Not signed**,
with the repository and the commit it was built from, and imports it only after you tick
**I trust this source**. To sign one with your own key, see the connector's
[developer page](https://github.com/CRA-tools/CRACY-SBOM-Connector/blob/main/docs/DEVELOPING.md).

## On another installation

On an OTdots installation that this repository's `install.sh` did not set up:

1. In the install's first organisation, import the CRACY SBOM Connector: the **Connector types**
   page, **Import**. The connector's [developer page](https://github.com/CRA-tools/CRACY-SBOM-Connector/blob/main/docs/DEVELOPING.md)
   says how to build the package.
2. Import this repository as an app: **Apps → Import app**, with this repository's address and the
   branch `main`.
3. Go on with step 6 of [First use](../README.md#first-use).

## Architecture

```
OTdots console ─┬─ this app (Next.js pages: pagesrc/, app/)
                │ │ NATS over WebSocket (the platform's session)
                │ ▼
                └─ OTdots edge ── data model (datum/: TableSpaces for sources, components,
                         │ findings, feeds, products, remediation)
                         ├─ CRACY SBOM Connector (Syft, Grype, analysers)
                         └─ REST connections to CISA KEV, ENISA EUVD, FIRST EPSS
```

| Path | Holds |
|---|---|
| `pagesrc/` | the app's pages (React/TypeScript) |
| `app/` | the platform's app shell and runtime library (`app/lib/`), written by the OTdots scaffolder |
| `datum/` | the data model and connections, imported by the platform |
| `scripts/` | data-model checks and unit tests |
| `docs/` | requirements, design, architecture and the user guide |

## Develop and test

Pinned toolchain: Node.js 22, TypeScript 5, Next.js 16, React 19 (exact versions in
`package-lock.json`).

```bash
npm ci                  # dependencies
npx tsc --noEmit -p .   # type check
npm run test:unit       # unit tests (node --test)
npm run datum:validate  # the data model is complete and importable
```

Pages are developed live on an OTdots edge: App → Development → Start serves this repository
with hot reload and live data.

## Contributing and releases

See [CONTRIBUTING.md](../CONTRIBUTING.md) and the [code of conduct](../CODE_OF_CONDUCT.md).
Releases follow [Semantic Versioning](https://semver.org/) and are tagged `vMAJOR.MINOR.PATCH`.
