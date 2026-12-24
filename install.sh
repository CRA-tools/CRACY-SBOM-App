#!/usr/bin/env bash
# Install or upgrade the OTdots platform with the CRACY SBOM App ready to import.
#
#   curl -fsSL --proto '=https' https://raw.githubusercontent.com/CRA-tools/CRACY-SBOM-App/main/install.sh | bash
#
# It runs the OTdots installer (https://github.com/otdots/otdots-deploy) with this app, and
# builds the app's connector on this machine from its source, not signed (Docker builds its
# tools: about 10 minutes the first time). Options, after "bash -s --" when piped, are that
# installer's: --host, --dir, --tag, --file (see its README). Sign in afterwards and open Apps: the app stands under
# "Ready to import".
set -euo pipefail

# Inside main, so bash has read the whole script before any of it runs.
main() {
  local raw="${OTDOTS_DEPLOY_RAW:-https://raw.githubusercontent.com/otdots/otdots-deploy/main}"
  local app="https://github.com/CRA-tools/CRACY-SBOM-App"
  # The connector's source at the tag of the version datum/connectors.json names.
  local connector="https://github.com/CRA-tools/CRACY-SBOM-Connector#v{version}"
  local installer
  command -v curl >/dev/null 2>&1 || { echo "ERROR: curl is not installed." >&2; exit 1; }
  installer="$(curl -fsSL --proto '=https' --proto-redir '=https' "$raw/install.sh")" \
    || { echo "ERROR: could not download $raw/install.sh" >&2; exit 1; }
  # Run only the OTdots installer: an empty download, an error page or this script itself
  # (OTDOTS_DEPLOY_RAW pointing back here) does not carry its first comment line.
  if ! grep -q '^# OTdots installer (otdots-deploy):' <<<"$installer"; then
    echo "ERROR: $raw/install.sh is not the OTdots installer." >&2
    exit 1
  fi
  exec bash -c "$installer" install.sh \
    --offer-app "$app" \
    --offer-description "Lists the software inside code and container images, and its known weaknesses." \
    --build-connector "$connector" "$@"
}

main "$@" </dev/null
