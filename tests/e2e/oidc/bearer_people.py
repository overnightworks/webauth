"""The people routes at a real Keycloak: ``webauth.people``'s export and erasure, mounted on the
bearer host over Postgres, answer real access tokens (scenarios 77 to 83, the matrix's PH1 to PH7).

The person is ``d1-user``: signed in at the host in a browser (one session), with two notes the
host keeps for the account behind the member's own token (``POST /api/me/notes``). The
operator is ``d1-admin`` with an admin token. Each scenario's tokens are minted fresh by
``CHECK people-tokens``.

- 77 (PH1) the admin token's export answers the ZIP: the notes, the session and no secret.
- 78 (PH2) a member's token: 403 on both routes, and nothing is removed.
- 79 (PH3) a token whose ``aud`` adds ``account``: 401 on both routes, and nothing is removed.
- 80 (PH4) a dry run counts the session, the notes and the account, and removes nothing.
- 81 (PH5) the erasure answers the counts and the database holds none of the person.
- 82 (PH6) a second dry run reads zeros.
- 83 (PH7) ``dry_run=maybe``: 422, before any store is reached.
"""

from __future__ import annotations

import urllib.parse
from typing import Any

from bearer_run import (
    BEARER_CLIENT,
    HOST_SCOPE,
    BearerRun,
    Call,
    assert_answer,
    claims_of,
    erasure_of,
    export_of,
)

from webauth.ports import SESSION_KIND, SESSIONS_DATA_KEY

NOTES = ("first note", "second note")
ACCOUNT_AUDIENCE_SCOPE = f"{HOST_SCOPE} aud-account"
HELD = ("accounts", "notes", "sessions")


def export_path(subject: str) -> str:
    return f"/api/admin/people/{subject}/export"


def erase_path(subject: str, query: str = "") -> str:
    return f"/api/admin/people/{subject}" + (f"?{query}" if query else "")


def person_subject(run: BearerRun) -> str:
    return claims_of(run.tokens["people_user"])["sub"]


def held(run: BearerRun) -> dict[str, int]:
    """What the database holds of the one person the scenarios use."""
    state = run.state()
    return {name: state[name] for name in HELD}


def counted(body: dict[str, Any]) -> dict[str, int]:
    """The kinds an erasure body counts, by kind."""
    return {item["kind"]: item["count"] for item in body["kinds"]}


def mint_people_tokens(run: BearerRun) -> str:
    people = run.people
    run.tokens["people_admin"] = run.mint(people["admin"], BEARER_CLIENT, HOST_SCOPE)[
        "access_token"
    ]
    run.tokens["people_user"] = run.mint(people["user"], BEARER_CLIENT, HOST_SCOPE)["access_token"]
    run.tokens["people_account_audience"] = run.mint(
        people["admin"], BEARER_CLIENT, ACCOUNT_AUDIENCE_SCOPE
    )["access_token"]
    audiences = claims_of(run.tokens["people_account_audience"])["aud"]
    assert "account" in audiences, f"the token names {audiences!r}"
    return "an admin, a member and an admin token that adds the account audience minted"


def keep_a_note(run: BearerRun, text: str) -> None:
    query = urllib.parse.urlencode({"text": text})
    answer = run.send(Call("POST", f"/api/me/notes?{query}", run.tokens["people_user"]))
    assert answer.status_code == 201, f"the note answered {answer.status_code}: {answer.text[:80]}"


def test_admin_token_exports_a_person(run: BearerRun) -> str:
    """PH1: an admin token's export gives the ZIP of the person's notes and session."""
    run.sign_in_after_reset(run.people["user"])
    for text in NOTES:
        keep_a_note(run, text)
    subject = person_subject(run)
    document = export_of(run.send(Call("GET", export_path(subject), run.tokens["people_admin"])))
    assert document["subject"] == subject, document["subject"]
    assert document["data"]["notes"] == list(NOTES), document["data"]
    assert len(document["data"][SESSIONS_DATA_KEY]) == 1, document["data"]
    assert held(run) == {"accounts": 1, "notes": len(NOTES), "sessions": 1}, held(run)
    return f"the export of {document['app']}'s person: the {len(NOTES)} notes and 1 session"


def test_a_member_is_refused_on_both_routes(run: BearerRun) -> str:
    """PH2: a member's token is the plain 403 on the export and on the erasure."""
    before = held(run)
    token = run.tokens["people_user"]
    for call in (
        Call("GET", export_path(person_subject(run)), token),
        Call("DELETE", erase_path(person_subject(run)), token),
    ):
        assert_answer(run.send(call), 403, "insufficient_scope", "Admin access required")
    assert held(run) == before, (before, held(run))
    return f"d1-user's token: 403 on the export and the erasure; the database still holds {before}"


def test_a_foreign_audience_is_refused_on_both_routes(run: BearerRun) -> str:
    """PH3: an admin token whose ``aud`` adds ``account`` is a 401 on both routes."""
    before = held(run)
    token = run.tokens["people_account_audience"]
    for call in (
        Call("GET", export_path(person_subject(run)), token),
        Call("DELETE", erase_path(person_subject(run)), token),
    ):
        assert_answer(run.send(call), 401, "invalid_token", "Invalid token")
    assert held(run) == before, (before, held(run))
    return f"the account audience: 401 on both routes; the database still holds {before}"


def test_a_dry_run_counts_what_the_person_holds(run: BearerRun) -> str:
    """PH4: a dry run counts the session, the notes and the account and changes nothing."""
    before = held(run)
    path = erase_path(person_subject(run), "dry_run=true")
    body = erasure_of(run.send(Call("DELETE", path, run.tokens["people_admin"])))
    assert body["dry_run"] is True, body
    assert counted(body) == {SESSION_KIND: 1, "notes": len(NOTES), "accounts": 1}, body
    assert held(run) == before, (before, held(run))
    return f"the dry run counts {counted(body)} and the database still holds {before}"


def test_the_erasure_removes_what_the_dry_run_counted(run: BearerRun) -> str:
    """PH5: the erasure answers the counts, and the database holds nothing of the person."""
    path = erase_path(person_subject(run))
    body = erasure_of(run.send(Call("DELETE", path, run.tokens["people_admin"])))
    assert body["dry_run"] is False, body
    assert counted(body) == {SESSION_KIND: 1, "notes": len(NOTES), "accounts": 1}, body
    assert held(run) == {"accounts": 0, "notes": 0, "sessions": 0}, held(run)
    return f"the erasure answers {counted(body)}; accounts, notes and sessions are 0 in Postgres"


def test_a_second_dry_run_reads_zeros(run: BearerRun) -> str:
    """PH6: after the erasure a dry run reads zero of every kind."""
    path = erase_path(person_subject(run), "dry_run=true")
    body = erasure_of(run.send(Call("DELETE", path, run.tokens["people_admin"])))
    assert counted(body) == {SESSION_KIND: 0, "notes": 0, "accounts": 0}, body
    assert held(run) == {"accounts": 0, "notes": 0, "sessions": 0}, held(run)
    return f"the second dry run counts {counted(body)}"


def test_a_dry_run_that_is_no_boolean_is_refused(run: BearerRun) -> str:
    """PH7: ``dry_run=maybe`` with a real admin token is a 422."""
    path = erase_path(person_subject(run), "dry_run=maybe")
    answer = run.send(Call("DELETE", path, run.tokens["people_admin"]))
    assert answer.status_code == 422, f"answered {answer.status_code}: {answer.text[:80]}"
    return f"dry_run=maybe: 422, detail {answer.json()['detail']!r}"
