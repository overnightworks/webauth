#!/usr/bin/env bash
# Refuses unless the directory's wheels are exactly the one distribution at the version, holding
# only the webauth package, the test kit webauth.testing included, and its dist-info.
set -euo pipefail
export LC_ALL=C

if [ "$#" -ne 2 ]; then
  echo "usage: check_distributions.sh <version> <directory>" >&2
  exit 2
fi
version=$1
directory=$2

refuse() {
  echo "Refused: $*" >&2
  exit 1
}

distribution=overnightworks_webauth
wheel="$distribution-$version-py3-none-any.whl"

built=""
if [ -d "$directory" ]; then
  built=$(find "$directory" -maxdepth 1 -name '*.whl' -printf '%f\n' | sort | paste -sd, -)
fi
if [ "$built" != "$wheel" ]; then
  refuse "the build must hold exactly $wheel, but it holds ${built:-no wheel}."
fi

entries=$(unzip -Z1 "$directory/$wheel")
stray=""
while IFS= read -r entry; do
  case "$entry" in
    webauth/* | "$distribution-$version.dist-info"/*) ;;
    *) stray+="${stray:+,}$entry" ;;
  esac
done <<<"$entries"
if [ -n "$stray" ]; then
  refuse "$distribution holds entries outside webauth and its dist-info: $stray."
fi

if ! grep -qx 'webauth/testing/__init__.py' <<<"$entries"; then
  refuse "$distribution lacks the test kit webauth/testing."
fi
