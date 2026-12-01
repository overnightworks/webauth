#!/usr/bin/env bash
# The static checks CI's `checks` job runs; the suite stays outside (run targeted: uv run pytest <files>).
set -euo pipefail
cd "$(dirname "$0")/.."

step() {
  printf '\n== %s ==\n' "$1"
  shift
  "$@"
}

step "Ruff" uv run --locked ruff check src tests packages/testing
step "Format" uv run --locked ruff format --check src tests packages/testing
step "Declared dependencies" uv run --locked deptry src
step "Declared dependencies of the test distribution" bash -c 'cd packages/testing && uv run --locked deptry src'
step "Pyright" uv run --locked --group dev --group e2e pyright --stats
step "Public types are fully annotated" uv run --locked --group dev pyright --verifytypes webauth --ignoreexternal
# verifytypes finds a module only on the interpreter's path, and the member's editable install is an import hook.
step "The test distribution's public types are fully annotated" env PYTHONPATH=packages/testing/src uv run --locked --group dev pyright --verifytypes webauth_testing --ignoreexternal
step "The typing hosts type-check against the built wheel" scripts/check_typing_hosts.sh
