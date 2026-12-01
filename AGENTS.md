# webauth

## Commands

- `scripts/run_static_checks.sh`: every static check of CI's `checks` job, from any directory; it stops at the first failure.
- `uvx --from "git+https://github.com/overnightworks/quality@<sha>" quality check`, with the sha `.github/workflows/ci.yml` pins: the quality gate's local check.
- `uv run pytest <test module>`: a targeted run of the tests that prove a change.
- `scripts/build_distributions.sh <version>`: builds both wheels and refuses unless they are exactly the two at that version, each holding only its own package.
- `scripts/regenerate_build_constraints.sh`: regenerates `.github/requirements-build.txt` after a change to the setuptools floor in `[build-system]` of `pyproject.toml`.
- `gh workflow run release.yml -R overnightworks/webauth -f version=X.Y.Z`: the release dispatch, an agent's step once the version pull request has landed with its review and CI green. `main` must carry X.Y.Z in `webauth.__version__` and a green CI run.
- `scripts/run_oidc_proof.sh`: the real-browser proofs and the conformance suite in `tests/e2e/oidc/`, run only by hand as `docs/runbooks/` says.

## Rules

- Durable state reaches the library only through a Protocol in `webauth.ports`, which the host implements. A new host obligation is a new Protocol there.
- The library never commits. Durability is the host's: its adapter persists at each store call, or at the exit of a transaction port (`SessionTransaction`, `SignInTransaction`).
- Deployment facts reach the library as values the host passes in: `WebAuthConfig`, and the `TrustedProxies` it passes to the composition call or to `web_auth_front`. Nothing reads an environment variable or a global.
- `redis` is imported only under `TYPE_CHECKING`, so a host without the `redis` extra imports every module.
- `sqlalchemy` is imported only by `webauth.postgres`, and no module imports that, so a host without the `postgres` extra imports every other module; `.importlinter` and the import tests hold it.
- Tests of `webauth.postgres` run against a real Postgres: `WEBAUTH_TEST_POSTGRES_URL` names it, CI provides one, and a local run without it skips them.
- A name is private when it, or a module on its path, starts with `_`. Tests take public names, or the functions and classes a module defines, never its private values or the names it only imports.
- Tests arrange through the builders in `tests/support/` and `webauth_testing.FakeIssuer`, never through a second set of fakes: no class in `tests/support/` stands in for the issuer's token endpoint and key set together (`LoopbackHttpsServer`, `FakeTokenEndpoint` and `FakeKeySetEndpoint` serve canned answers).
- `webauth_testing` takes only public names, never from a `_` module (`tests/test_webauth_public_api.py`); no `webauth` module imports it (`.importlinter`).
- An allowance for a known secret false positive lives only in `quality/config.toml`.
- A pull request that changes what a host sees states its **Breaking** line when a public contract changes, and the hosts' migration or "No migration".
- `webauth.__version__` is the one version: `overnightworks-webauth-testing` reads it, and its `overnightworks-webauth==X.Y.Z` in `packages/testing/pyproject.toml` is raised with it. Both stay plain string literals, raised alone, in the pull request before the release. `scripts/build_distributions.sh` refuses unless both wheels carry the version and the testing wheel requires `overnightworks-webauth` at exactly it.
- A tag is never moved or re-created; a broken release gets the next patch tag.
- A gate refusal leaves no tag, so the release is dispatched again once its cause is gone; after a failed `tag` job, re-run the failed jobs, never all jobs.

## Owners

- After the release run, the head replaces GitHub's generated notes with the release page, written by hand from the open release item, which lists every change since the last tag.

## Documents

- `docs/host-contract.md`: read when you change what a host calls, configures or sees.
- `docs/ARCHITECTURE.md`: read when you change what the host or the library owns, or a boundary between modules.
- `docs/VISION.md`: read when you judge whether a capability belongs in webauth.
- `docs/runbooks/`: read when you run, stop or clean up a real-browser proof or the conformance suite, or refresh its pins.
- `README.md`: read when you change how a host installs, pins or wires webauth.
