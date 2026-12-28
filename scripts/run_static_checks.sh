#!/usr/bin/env bash
# The static checks CI's `checks` job runs but the types of `src` and `tests`; the suite stays outside (run targeted: uv run pytest <files>).
set -euo pipefail
cd "$(dirname "$0")/.."

step() {
  printf '\n== %s ==\n' "$1"
  shift
  "$@"
}

step "Ruff" uv run --locked ruff check src tests
step "Format" uv run --locked ruff format --check src tests
step "Declared dependencies" uv run --locked deptry src
step "The typing hosts type-check against the built wheel" scripts/check_typing_hosts.sh
