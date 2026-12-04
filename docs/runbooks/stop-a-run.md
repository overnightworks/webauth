# Runbook: stop a run
Symptom: a `prove`, `test` or `conformance` run must end now (wrong checkout, wrong pin, stuck). Impact: the run ends after its teardown.

## Check
- `scripts/run_oidc_proof.sh` prints `run directory: <path>` when a run starts; that run is the one to stop.
- Processes that can outlive the driver, and what ends each:
  - The host app dies with the driver; `cleanup` kills the host apps of this checkout's dead runs that still listen.
  - The bearer phase's Postgres container is a docker object; the driver removes it, `cleanup` removes it through the project recorded in the run directory.
  - Relay containers are docker objects; the driver removes them, `cleanup` removes what remains.
  - The browser runs in a session of its own and ends only when its pipe closes after the Playwright driver dies (not measured here). `cleanup` does not stop it.
  - Playwright's driver and the platform's `keycloak_hold.sh` process (which then removes its own project) end the same way, when the driver dies (not measured here).

## Fix
Stopping has no verb of its own; steps 1 and 2 are signals, step 3 waits, and step 4's `cleanup` is the shipped command.
1. Press Ctrl-C in the terminal of the run. Expect `FAILED: interrupted` and exit status 1, after the teardown of the host app, the stack, `runtime/` and the result table. Further signals during the teardown are ignored.
2. Without the terminal, send SIGTERM to the `timeout` process or to the driver's python process. The run ends the same way.
3. Wait for the run to exit. The teardown takes at most 255 s. If it overruns, nothing stops the driver and it runs on.
4. Run `scripts/run_oidc_proof.sh cleanup` as in `clean-up-after-a-killed-run.md` when the run printed `the browser worker did not stop`, or when any process listed above remains.

Rollback: none needed; start the run again.

## Escalate
- The driver still runs after 270 s: `clean-up-after-a-killed-run.md`, then open an issue in overnightworks/webauth with the last lines of the run.
- `probe-run` exited 75: the load stayed above the limit for an hour and nothing ran; start the run again when the machine has room.
