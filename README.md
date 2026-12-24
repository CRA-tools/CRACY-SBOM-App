# CRACY SBOM App

CRACY shows you which software is inside your code and container images, which known
vulnerabilities it has, and what to fix first. It was developed in the CRACY project.

- **Sources**: scan Git repositories and container images, or upload SBOM files (lists of the
  software in a product, in CycloneDX or SPDX format).
- **Vulnerabilities**: every software package found, with its known vulnerabilities.
- **Threat intelligence**: which of them attackers already use, or are likely to use.
- **Remediation**: a list of what to fix first, with a status for each finding.
- **Products and export**: group sources into products and export their SBOM.

CRACY runs on [OTdots](https://otdots.com). One command installs both on your machine.
The scanning is done by the CRACY connector, whose code is in
[CRACY-SBOM-Connector](https://github.com/CRA-tools/CRACY-SBOM-Connector); the installer builds
the connector from that repository on your machine. You need no
licence: without one, OTdots is free, with no end date, for 1 app and 1 user.

## Install

You need a Linux machine (64-bit Intel or AMD) with:

- 8 GB of memory and 20 GB of free disk,
- access to the internet,
- `curl`, `git`, and [Docker Engine](https://docs.docker.com/engine/install/) with its
  [Compose plugin](https://docs.docker.com/compose/install/linux/),
- a user that may run Docker without `sudo`: run `sudo usermod -aG docker $USER` once, then log
  out and in again,
- ports 80, 443, 4222 and 18883 free.

Run this command as that user:

```
curl -fsSL https://raw.githubusercontent.com/CRA-tools/CRACY-SBOM-App/main/install.sh | bash
```

It first checks the machine and tells you what is missing. The first install takes a while; leave
it running until it prints **OTdots is up**. Below that line it prints the address of the console
(the web page you work in) and a **set-up code**. If a warning above
that line says the connector is not offered, run the same command again before you go on.

## First use

1. Open the console address in your browser. A warning that the connection is not private is
   normal on a new install: choose to continue.
2. Enter the set-up code. Name your organisation, choose a user name and password for yourself,
   and sign in with them.
3. Open **Apps**. Under **Ready to import**, press **Import** on the **CRACY SBOM** card.
4. Leave **Import the connector too?** ticked: the connector does the scanning. Tick
   **I trust this source**; it is the CRACY project's own connector.
5. Press **Start the edge** (the edge is the part of OTdots that runs apps). If the button reads
   **Import**, press that. Keep the window open until it says **Import complete**, then press
   **Done**.
6. On the app's card, press **Build production** and wait until it says **Production is built**;
   this takes several minutes. Then press **Start**.
7. On the same card, open the **⋮** menu and choose **Open in a new tab**. This is the CRACY SBOM management tool.
8. In CRACY's menu, open **Sources** and press **Add Repo**. Enter the address of a Git repository,
   for example `https://github.com/org/repo`, and press **Add Repository**.
9. The first scan starts by itself, and its results appear on **Sources**. To scan again later,
   press **Run Scan** there.

A new install first downloads the list of known vulnerabilities (about 4 GB). Until that is done,
results read "not matched yet"; the vulnerabilities then appear by themselves.

The [user guide](docs/05_user_documentation/README.md) has one page per task.

## Update

```
curl -fsSL https://raw.githubusercontent.com/CRA-tools/CRACY-SBOM-App/main/install.sh | bash -s -- --update
```

This updates OTdots. Your data, settings and passwords stay as they are. It needs 20 GB of free
disk, as the install did.

The app itself changes only when you say so. In the console, open **Apps**, then **⋮** →
**Versions and status** on the app's card:

1. On the **Overview** tab, press **Stop app**.
2. On the **Versions** tab, press **Apply…** on the newest version, and confirm with **Apply**.
3. When that is done, go back to **Overview** and press **Start app**.
4. Run a scan to check that everything works. If it does not start,
   [open an issue](https://github.com/CRA-tools/CRACY-SBOM-App/issues).

## Remove

```
curl -fsSL https://raw.githubusercontent.com/CRA-tools/CRACY-SBOM-App/main/install.sh | bash -s -- --uninstall
```

**This deletes OTdots, CRACY and all your data for good.** It goes on only after you type `yes`.

To keep your data, add `--keep-data`:

```
curl -fsSL https://raw.githubusercontent.com/CRA-tools/CRACY-SBOM-App/main/install.sh | bash -s -- --uninstall --keep-data
```

## Help and security

If something does not work, [open an issue](https://github.com/CRA-tools/CRACY-SBOM-App/issues).
Report security problems privately, as described in [SECURITY.md](SECURITY.md).

## Maintainers

- Sadaiyandi Ramadoss (LSEC) — <sadaiyandi.ramadoss@leadersinsecurity.org>, GitHub `sada-otdots`
- Suruthi Pandian (LSEC) — <suruthi@leadersinsecurity.org>, GitHub `suruthipandian`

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

## For developers

To change, build or test the app, or to import it by hand, see
[docs/DEVELOPING.md](docs/DEVELOPING.md).
