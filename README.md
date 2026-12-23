# CRACY SBOM App

An [OTdots](https://otdots.com) application for **SBOM management, vulnerability monitoring and
remediation management**, developed in the CRACY project.

- **Sources** — scan Git repositories and container images, or upload CycloneDX and SPDX
  documents; the scans run on the [CRACY SBOM Connector](https://github.com/CRA-tools/CRACY-SBOM-Connector).
- **Components and vulnerabilities** — every package found, its known vulnerabilities and the
  analysers' results (AI models, Python usage, Ansible dependencies).
- **Threat intelligence** — findings matched with the CISA Known Exploited Vulnerabilities (KEV)
  catalogue, the ENISA European Vulnerability Database (EUVD) and FIRST EPSS scores.
- **Remediation worklist** — vulnerabilities prioritised by that intelligence, with a status per
  finding.
- **Products and export** — group sources into products and export their SBOM.

The person's guide is in [docs/05_user_documentation/](docs/05_user_documentation/).

## Requirements

- **OTdots runtime.** The app runs inside an OTdots installation (it is not a standalone web
  application): the platform serves its pages, stores its data model (`datum/`) and runs its
  connections. The installation must allow imported connector types.
  [Install OTdots](#install-otdots) below sets one up.
- **CRACY SBOM Connector** `otdots.sbom` 1.2.13 (`datum/connectors.json`), imported into the
  same installation.
- Outbound HTTPS from the edge to the threat-intelligence feeds (CISA KEV, ENISA EUVD,
  FIRST EPSS) and to the repositories and registries you scan.

## Install OTdots

The app runs on OTdots. One command installs it on a Linux machine, with this app and its
connector ready to import:

```
curl -fsSL --proto '=https' https://raw.githubusercontent.com/CRA-tools/CRACY-SBOM-App/main/install.sh | bash
```

Until the OTdots installer names a release version, the command needs one:
end it with `| bash -s -- --tag 0.86.1-console-20261223`, the first OTdots version
that imports the connector built on the machine.

It runs the OTdots installer, [otdots/otdots-deploy](https://github.com/otdots/otdots-deploy),
whose README lists what the machine needs (Linux on amd64 (x86_64), Docker Engine with its Compose plugin,
8 GB of memory, 20 GB of free disk, ports 80, 443, 4222 and 18883), the options (for example
`curl -fsSL …/install.sh | bash -s -- --host <name>`), where the files and data live, and how
to upgrade: run the same command again. The installer checks the machine first and says what is
missing; at the end it prints the console address and the **set-up code**. Open the console
(the certificate is self-signed until you add your own), enter the code, then name your
organisation and its first Super admin.

Without a licence file OTdots runs on **Community**: free, no end date, 1 app and 1 user, with
imported connector types allowed. That is enough for this app.

## Install the app

Installed with the command above, the app and its connector stand on **Apps** under
**Ready to import**: import them from there. The install builds the connector on the machine
from the [CRACY SBOM Connector](https://github.com/CRA-tools/CRACY-SBOM-Connector) source, at
the version `datum/connectors.json` names. The build needs Docker, which the install needs
anyway, and takes about 10 minutes the first time; running the command again does not build the
same version twice. If the build fails, the installer warns and only the app is offered.

The connector built this way is **not signed**: the console shows it as **Not signed**, with the
repository and the commit it was built from, and asks you to tick **I trust this source** before
it imports it.

On another installation:

1. In the install's first organisation, import the CRACY SBOM Connector:
   the **Connector types** page (**Import**) (see the connector's README).
2. Import this repository as an app: **Apps → Import from Repo**, with this repository's
   address and a release tag.
3. Open the app, add a repository or upload an SBOM on **Sources**, and run a scan.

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

Pinned toolchain: Node.js 22, TypeScript 5, Next.js 15, React 18 (exact versions in
`package-lock.json`).

```bash
npm ci # dependencies
npx tsc --noEmit -p. # type check
npm run test:unit # unit tests (node --test)
npm run datum:validate # the data model is complete and importable
```

Pages are developed live on an OTdots edge: App → Development → Start serves this repository
with hot reload and live data.

## Maintainers

- Sadaiyandi Ramadoss (LSEC) — <sadaiyandi.ramadoss@leadersinsecurity.org>, GitHub `sada-otdots`
- Suruthi Pandian (LSEC) — <suruthi@leadersinsecurity.org>, GitHub `suruthipandian`

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md).
Releases follow [Semantic Versioning](https://semver.org/) and are tagged `vMAJOR.MINOR.PATCH`.

## Licence

LGPL-3.0-or-later: see [LICENSE](LICENSE) (the GNU LGPL v3) and [LICENSE.GPL-3.0](LICENSE.GPL-3.0)
(the GNU GPL v3 it builds on). Third-party components and their licences are listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Acknowledgements

This work has been supported by the [CRACY project](https://cra-cy.eu/), funded by the
European Union's Digital Europe Programme under grant agreement No 101190492.

Funded by the European Union. Views and opinions expressed are however those of the
author(s) only and do not necessarily reflect those of the European Union or the
European Health and Digital Executive Agency (HaDEA). Neither the European Union nor
the granting authority can be held responsible for them.
