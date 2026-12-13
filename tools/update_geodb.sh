#!/bin/bash
# Maintainer tool: refresh the GeoIP CSV files that are compiled into the program (src/mod/geodb).
#
# The files come over HTTPS from the jsDelivr copy of the npm package @ip-location-db/geo-whois-asn-country.
# There is no signature to check, so before anything is replaced each download must pass these checks:
#   - every line is "first-ip,last-ip,CC" (an HTML error page or a cut-off download fails this),
#   - at least 100000 lines for IPv4 and 50000 for IPv6 (the current files have about 323000 and 235000),
#   - when GEODB_SHA256_V4 / GEODB_SHA256_V6 are set, the SHA-256 must be that value (pin a hash you
#     checked, for example after downloading the same file from a second source).
# The SHA-256 of what was downloaded is always printed, so it can be written into the commit message.
# Nothing in the source folder is touched unless both files pass; a failed run leaves the old files.
set -u

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
cd "${SCRIPT_DIR}"/../src/mod/geodb || exit 1

BASE=https://cdn.jsdelivr.net/npm/@ip-location-db/geo-whois-asn-country
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fetch_and_check() {   # $1 = 4 or 6, $2 = minimum number of lines, $3 = pinned SHA-256 (may be empty)
  local f="$tmp/geoipv$1.csv" lines bad got
  echo "Downloading IPv$1 database"
  curl -fsS --proto '=https' --tlsv1.2 "$BASE/geo-whois-asn-country-ipv$1.csv" -o "$f" || { echo "Failed to download IPv$1 database"; return 1; }
  lines="$(wc -l <"$f")"
  bad="$(grep -cvE '^[0-9a-fA-F.:]+,[0-9a-fA-F.:]+,[A-Z]{2}$' "$f")"
  if [ "$lines" -lt "$2" ]; then echo "IPv$1 file has only $lines lines (expected at least $2)"; return 1; fi
  if [ "$bad" -ne 0 ]; then echo "IPv$1 file has $bad lines that are not 'first-ip,last-ip,CC'"; return 1; fi
  got="$(sha256sum "$f" | cut -d' ' -f1)"
  echo "IPv$1: $lines lines, SHA-256 $got"
  if [ -n "$3" ] && [ "$got" != "$3" ]; then echo "IPv$1 SHA-256 is not the pinned $3"; return 1; fi
}

fetch_and_check 4 100000 "${GEODB_SHA256_V4:-}" && fetch_and_check 6 50000 "${GEODB_SHA256_V6:-}" || { echo "Not updated: the old files are unchanged."; exit 1; }

mv "$tmp/geoipv4.csv" geoipv4.csv
mv "$tmp/geoipv6.csv" geoipv6.csv
echo "Updated geoipv4.csv and geoipv6.csv"
