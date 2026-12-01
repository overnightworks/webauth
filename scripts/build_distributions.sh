#!/usr/bin/env bash
# Builds both distributions into dist/ with the hash-pinned build constraints, then refuses unless
# they are exactly the two wheels at the version. CI and the release run this one script.
# The testing member builds as a wheel only: its sdist lacks src/webauth.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ "$#" -ne 1 ]; then
  echo "usage: build_distributions.sh <version>" >&2
  exit 2
fi

build_options=(--build-constraint .github/requirements-build.txt --require-hashes)
uv build "${build_options[@]}"
uv build --package overnightworks-webauth-testing --wheel --out-dir dist "${build_options[@]}"
scripts/check_distributions.sh "$1" dist
