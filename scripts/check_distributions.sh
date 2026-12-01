#!/usr/bin/env bash
# Refuses unless the directory's wheels are exactly the two distributions at the version, each holding
# only its own package, and the testing wheel requires the production one at exactly that version.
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

production=overnightworks_webauth
testing=overnightworks_webauth_testing

expected=$(printf '%s\n' "$production-$version-py3-none-any.whl" "$testing-$version-py3-none-any.whl" | sort | paste -sd, -)
built=""
if [ -d "$directory" ]; then
  built=$(find "$directory" -maxdepth 1 -name '*.whl' -printf '%f\n' | sort | paste -sd, -)
fi
if [ "$built" != "$expected" ]; then
  refuse "the build must hold exactly $expected, but it holds ${built:-no wheel}."
fi

refuse_entries_outside() {
  local distribution=$1 package=$2 stray="" entries entry
  entries=$(unzip -Z1 "$directory/$distribution-$version-py3-none-any.whl")
  while IFS= read -r entry; do
    case "$entry" in
      "$package"/* | "$distribution-$version.dist-info"/*) ;;
      *) stray+="${stray:+,}$entry" ;;
    esac
  done <<<"$entries"
  if [ -n "$stray" ]; then
    refuse "$distribution holds entries outside $package and its dist-info: $stray."
  fi
}

refuse_entries_outside "$production" webauth
refuse_entries_outside "$testing" webauth_testing

requirement="overnightworks-webauth==$version"
requires=$(unzip -p "$directory/$testing-$version-py3-none-any.whl" "$testing-$version.dist-info/METADATA" \
  | sed '/^$/q' | { grep -Ei '^Requires-Dist: overnightworks[-_.]webauth([^A-Za-z0-9_.-]|$)' || true; })
if [ "$requires" != "Requires-Dist: $requirement" ]; then
  found=${requires//$'\n'/ | }
  refuse "$testing must require exactly $requirement once, but it has: ${found:-no such line}."
fi
