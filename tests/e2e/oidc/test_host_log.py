"""What the harness quotes from a host's log when the host did not come up."""

from __future__ import annotations

from pathlib import Path

import pytest

# The job that installs the lowest declared versions leaves out the `e2e` group the harness imports.
pytest.importorskip("playwright")

CLIENT_SECRET = "client-secret-the-host-was-told"
SESSION_SECRET = "session-secret-the-host-was-told"
DATABASE_PASSWORD = "database-password-the-host-was-told"


@pytest.mark.parametrize(
    ("postgres_url", "secrets_told"),
    [
        pytest.param(
            f"postgresql+psycopg://postgres:{DATABASE_PASSWORD}@127.0.0.1/postgres",
            (CLIENT_SECRET, SESSION_SECRET, DATABASE_PASSWORD),
            id="host-with-a-database",
        ),
        pytest.param(None, (CLIENT_SECRET, SESSION_SECRET), id="host-in-memory"),
    ],
)
@pytest.mark.usefixtures("proof_modules")
def test_log_end_answers_only_the_last_lines_without_any_secret_the_host_was_told(
    tmp_path: Path, postgres_url: str | None, secrets_told: tuple[str, ...]
) -> None:
    from harness import log_end
    from host_app import HostSettings

    settings = HostSettings(
        app_origins=("https://app.example.test",),
        port=1,
        observe_port=2,
        tls_certificate="certificate.pem",
        tls_key="key.pem",
        issuer="https://issuer.example.test",
        login_group="app",
        admin_group="admin",
        authorization_endpoint="https://issuer.example.test/authorize",
        token_endpoint="https://issuer.example.test/token",
        jwks_url="https://issuer.example.test/keys",
        end_session_endpoint="https://issuer.example.test/logout",
        client_id="app",
        client_secret=CLIENT_SECRET,
        session_secret=SESSION_SECRET,
        postgres_url=postgres_url,
    )
    earlier = [f"earlier line {number}" for number in range(1000)]
    last = [f"told {secret}" for secret in secrets_told]
    log_file = tmp_path / "host.log"
    log_file.write_text("\n".join([*earlier, *last]) + "\n")

    answered = log_end(log_file, settings).splitlines()

    assert len(last) < len(answered) < len(earlier)
    assert answered[: -len(last)] == earlier[len(last) - len(answered) :]
    assert all(line.startswith("told ") for line in answered[-len(last) :])
    assert not [secret for secret in secrets_told if secret in "\n".join(answered)]
