#!/usr/bin/env bash
# Builds the distribution into dist/ with the hash-pinned build constraints, then refuses unless
# the build is exactly its wheel at the version. CI and the release run this one script.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ "$#" -ne 1 ]; then
  echo "usage: build_distributions.sh <version>" >&2
  exit 2
fi

uv build --build-constraint .github/requirements-build.txt --require-hashes
scripts/check_distributions.sh "$1" dist
