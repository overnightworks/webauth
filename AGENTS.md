# webauth

## Commands

- `scripts/run_static_checks.sh`: the static checks of CI's `checks` job but the types of `src` and `tests`, from any directory, stopping at the first failure.
- `uv run --locked --group dev --group e2e pyright --stats`, `uv run --locked --group dev pyright --verifytypes webauth --ignoreexternal`: the type steps of CI's `checks` job, over `src`, `tests` and public types.
- `quality check`: runs the gate's rules locally at the release `.github/workflows/ci.yml` pins.
- `uv run pytest <test module>`: tests that prove a change.
- `scripts/build_distributions.sh <version>`: builds the wheel, refusing unless it is the one at that version, holding only `webauth` with its `webauth.testing`.
- `scripts/regenerate_build_constraints.sh`: regenerates `.github/requirements-build.txt` after the setuptools floor changes in `pyproject.toml`.
- `gh workflow run release.yml -R overnightworks/webauth -f version=X.Y.Z`: the release dispatch, an agent's step once the version pull request landed green.
- `scripts/run_oidc_proof.sh`: the real-browser proofs and conformance suite in `tests/e2e/oidc/`, run only by hand as `docs/runbooks/` says.

## Rules

- Durable state reaches the library only through a Protocol in `webauth.ports`, which the host implements. A new host obligation is a new Protocol there.
- The library never commits. Durability is the host's: its adapter persists at each store call or at a transaction port's exit.
- Deployment facts reach the library as values the host passes in: `WebAuthConfig`, and the `TrustedProxies` it passes to the composition call or to `web_auth_front`. Nothing reads an environment variable or a global.
- `redis` is imported only under `TYPE_CHECKING`, so a host without the `redis` extra imports every module.
- `sqlalchemy` is imported only by `webauth.postgres`, and no module imports that, so a host without the `postgres` extra imports the rest.
- Tests of `webauth.postgres` need a real Postgres, named by `WEBAUTH_TEST_POSTGRES_URL`; a local run without it skips them.
- A name is private when it, or a module on its path, starts with `_`. Tests take public names, or the functions and classes a module defines without a leading underscore, a private module's included; never a value outside its `__all__` or a name it only imports.
- Tests arrange through the builders in `tests/support/` and `webauth.testing.FakeIssuer`, never through a second set of fakes: no class in `tests/support/` stands in for the issuer's token endpoint and key set together (`LoopbackHttpsServer`, `FakeTokenEndpoint`, `FakeKeySetEndpoint` serve canned answers).
- `webauth.testing` takes only public webauth names, never from a `_` module (`tests/test_webauth_public_api.py`); no other `webauth` module imports it (`.importlinter`).
- An allowance for a known secret false positive lives only in `quality/config.toml`.
- A pull request that changes what a host sees states its **Breaking** line when a public contract changes, and the hosts' migration or "No migration".
- `webauth.__version__` is the one version, a plain string literal, raised alone in the pull request before the release.
- A tag is never moved or re-created; a broken release gets the next patch tag.
- A gate refusal leaves no tag, so dispatch the release again once its cause is gone; after a failed `tag` job, re-run the failed jobs, never all jobs.

## Owners

- After the release run, the head replaces GitHub's generated notes with the release page, written by hand from the open release item, which lists every change since the last tag.

## Documents

- `docs/host-contract.md`: read when you change what a host calls, configures or sees.
- `docs/ARCHITECTURE.md`: read when you change what the host or the library owns, or a boundary between modules.
- `docs/VISION.md`: read when you judge whether a capability belongs in webauth.
- `docs/runbooks/`: read when you run, stop or clean up a real-browser proof or the conformance suite, or refresh its pins.
- `README.md`: read when you change how a host installs, pins or wires webauth.
