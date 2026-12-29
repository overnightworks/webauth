"""The sign-in steps over the relying party, the host's stores and the session opener."""

from __future__ import annotations

import urllib.parse
from dataclasses import dataclass
from enum import Enum, StrEnum
from typing import TYPE_CHECKING, Final

from pydantic import SecretStr

from webauth import admission as _admission
from webauth._account_provisioning import admit_account
from webauth._end_session_page import end_session_page
from webauth._media_types import media_type_of
from webauth._paths import same_app_path
from webauth.cookies._signed import begin_pending_login, clear_session_cookies
from webauth.dependencies._session_readers import is_admitted, whole_second_now
from webauth.oidc import (
    PENDING_LOGIN_MAX_AGE_SECONDS,
    IdpErrorCode,
    OidcRefusal,
    OidcRefusalReason,
)
from webauth.oidc._relying_party import RelyingPartySteps
from webauth.ports import (
    AccountEvent,
    AccountEventKind,
    AccountThemeWriteOutcome,
)
from webauth.sessions._opener import NewSession, end_session_with

if TYPE_CHECKING:
    from collections.abc import Callable

    from starlette.requests import Request
    from starlette.responses import Response

    from webauth.admission import AdmissionConfig, AdmissionRefusal
    from webauth.config import WebAuthConfig
    from webauth.oidc import OidcIdentity, OidcRelyingParty
    from webauth.ports import (
        AccountTheme,
        AccountThemeWriter,
        SessionGrantTransaction,
        SessionRecordStore,
        SessionTransaction,
        SignInStores,
        SignInTransaction,
    )

__all__ = [
    "AccessTokenRefusal",
    "AccessTokenRefusalReason",
    "current_groups",
    "fresh_access_token",
]


@dataclass(frozen=True)
class AdmittedLogin:
    """An identity the bound issuer vouched for, admitted as ``role``."""

    identity: OidcIdentity
    role: str


def start_login(
    relying_party: OidcRelyingParty,
    request: Request,
    response: Response,
    config: WebAuthConfig,
    *,
    return_to: str | None,
    ui_locales: str | None,
) -> str:
    """Begin a login: set its pending-login cookie on ``response`` and return
    the authorization URL the start route redirects the browser to, naming ``ui_locales`` as the
    person's language when it is not ``None``; a string that is not a language tag in shape
    raises ``ValueError`` before any cookie is set.

    ``return_to`` is the raw path and query as the app sees them, ``root_path``
    included and not the percent-decoded ``request.url.path``, that the callback
    hands back after the login. It is kept only as a
    same-origin path of this app, ASCII (other characters are percent-encoded)
    and at most 512 bytes once encoded; anything else is dropped and the login
    still succeeds, landing on the app root. Dropped are a path a
    browser reads as another host (``//x``, ``/\\x``, a tab, CR or LF between
    the slashes), an absolute URL, a bare host, a control character, the empty
    string, a ``.`` or ``..`` segment (also as ``%2e``), a literal ``#`` and a
    path outside ``root_path``. Under a ``root_path`` the path must already lie
    below it at a segment boundary and nothing is prepended: with
    ``root_path="/app"``, ``/app/albums/42`` is kept and ``/albums/42`` is
    dropped; a ``root_path`` with a character other than ASCII letters, digits,
    ``-._~`` and ``/`` keeps no return path. A login route inside a mounted
    sub-app is judged against that mount's ``root_path``. The fragment is lost,
    because browsers never send it.
    """
    authorization = relying_party.begin_login(ui_locales=ui_locales)
    pending = authorization.pending.returning_to(same_app_path(request, return_to))
    begin_pending_login(
        request,
        response,
        pending,
        max_age_seconds=PENDING_LOGIN_MAX_AGE_SECONDS,
        config=config,
    )
    return authorization.url


def name_the_session_of(
    admitted: AdmittedLogin, *, keeps_id_token: bool
) -> Callable[[SignInStores], NewSession]:
    """The step the callback runs first inside its sign-in entry: admit the account, then name it
    with the login's refresh token, its account language and theme and, when ``keeps_id_token`` is
    true, its ID token. Raises ``UsernameTakenSignal`` before any session is touched."""

    def name_the_session(stores: SignInStores) -> NewSession:
        account = admit_account(
            admitted.identity,
            admitted.role,
            accounts=stores.accounts,
            audit=stores.audit,
        )
        identity = admitted.identity
        return NewSession(
            account.id,
            refresh_token=identity.refresh_token,
            id_token=SecretStr(identity.id_token) if keeps_id_token is True else None,
            account_language=identity.account_language,
            account_theme=identity.account_theme,
        )

    return name_the_session


def log_out(
    relying_party: OidcRelyingParty,
    request: Request,
    config: WebAuthConfig,
    *,
    transaction: SignInTransaction,
    language: str,
    button_label: str,
) -> Response:
    """The logout route's whole sequence: end the session the request's cookie names, if any,
    and answer the page that ends the issuer's.

    The row is read and then deleted in one ``transaction`` entry, and only when the cookie names
    a session; the ID token's value is copied inside the block. The answer clears the session
    cookie in every case. Never commits and makes no outbound call."""
    _session_id, id_token = end_session_with(
        request, config, transaction, read_the_row=_id_token_of_session
    )
    form = RelyingPartySteps(relying_party).end_session_form(id_token_hint=id_token)
    answer = end_session_page(form, language=language, button_label=button_label)
    clear_session_cookies(answer, config)
    return answer


def _id_token_of_session(sessions: SessionRecordStore, session_id: str) -> SecretStr | None:
    record = sessions.load(session_id)
    if record is None or record.id_token is None:
        return None
    return SecretStr(record.id_token.get_secret_value())


class AccessTokenRefusalReason(StrEnum):
    """Why a session yields no access token."""

    SESSION_ENDED = "session-ended"
    """The session is gone or outside its lifetime: the person is signed out.
    The host treats them as signed out, as after a refused request."""
    SIGN_IN_AGAIN = "sign-in-again"
    """The session holds no refresh token (it began before the host stored them,
    or the issuer gave none), or the issuer refused it as ``invalid_grant``,
    which includes a realm SSO session that ended while the app session stands.
    The host sends the person to sign in again; the app session itself stands,
    and only this call is refused."""
    ISSUER_UNAVAILABLE = "issuer-unavailable"
    """The issuer is unreachable, answered something unusable, or refused for a
    reason other than ``invalid_grant``; ``AccessTokenRefusal.issuer_refusal``
    says which. The host fails the call and logs it; the person stays signed in."""


@dataclass(frozen=True)
class AccessTokenRefusal:
    """A session that yields no access token. ``issuer_refusal`` is the issuer's
    answer for ``ISSUER_UNAVAILABLE`` (``invalid_client`` shows its cause here),
    and ``None`` otherwise."""

    reason: AccessTokenRefusalReason
    issuer_refusal: OidcRefusal | None = None


_SESSION_ENDED: Final = AccessTokenRefusal(AccessTokenRefusalReason.SESSION_ENDED)
_SIGN_IN_AGAIN: Final = AccessTokenRefusal(AccessTokenRefusalReason.SIGN_IN_AGAIN)


def fresh_access_token(
    relying_party: OidcRelyingParty,
    session_id: str,
    *,
    session_transaction: SessionGrantTransaction,
    config: WebAuthConfig,
) -> SecretStr | AccessTokenRefusal:
    """A new access token for the person ``session_id`` signs in, in memory only.

    Reads the session in one transaction, sends its refresh token to the issuer
    with no transaction and no lock open, then reads the session again in a
    second transaction and stores the issuer's new refresh token when it
    differs from the one sent (not the one read again). The token is handed
    out only when the second transaction has been left and the session still
    stood in it; a session gone by then is ``SESSION_ENDED`` whatever the
    issuer returned. Admission's own decision judges the session both times,
    and nothing renews it: asking for a token is not the person's request.

    A call that finds the session ended or without a refresh token answers
    before the issuer is contacted; every other call costs one refresh grant at
    the issuer. The host holds the token in memory for the one call it serves
    and stores it nowhere. No session row or lock is held during the grant, so
    a slow issuer holds only the caller's thread, for as long as the
    transport's documented bounds allow (its deadline excludes the host name
    lookup and connecting).

    The second transaction is the last check: a token handed out stays valid at the
    service it is sent to, and at the issuer's own endpoints, until its own
    ``exp``, even after a logout or an expiry that lands later. No revocation
    call is made. Where the issuer lets a refresh token be used again, two
    overlapping calls for one session each get a valid token and the later
    write wins; where it revokes the token on use, the second is refused as
    ``invalid_grant`` and answers a false ``SIGN_IN_AGAIN``.

    Call it from a worker thread, outside any open session transaction and
    outside any open session or sign-in transaction. ``session_id`` is the id by which
    the transaction's store finds the session: for a request the cookie's id,
    which ``session_id_from_request`` bounds. It raises when the store fails or
    when the transaction's exit fails; no token is handed out then. A
    ``replace_refresh_token`` answer other than ``True`` ends as ``SESSION_ENDED``.
    """
    held = _evidence_of_standing_session(session_id, session_transaction, config)
    if isinstance(held, AccessTokenRefusal):
        return held
    sent = held.refresh_token
    renewed = relying_party.renew_access(sent)
    if isinstance(renewed, OidcRefusal):
        return _refusal_of_grant(renewed)
    stands = _kept_after_grant(
        session_id,
        session_transaction,
        config,
        sent=sent,
        rotated=renewed.refresh_token,
    )
    return renewed.access_token if stands else _SESSION_ENDED


def _kept_after_grant(
    session_id: str,
    session_transaction: SessionGrantTransaction,
    config: WebAuthConfig,
    *,
    sent: SecretStr,
    rotated: SecretStr | None,
) -> bool:
    """Whether the session still stands after the grant, storing the rotated refresh
    token when it does and differs from the one sent. A deleted session is never recreated."""
    with session_transaction() as sessions:
        record = sessions.load(session_id)
        stands = record is not None and is_admitted(
            config.session_lifetime,
            record,
            whole_second_now(config),
        )
        if stands and rotated is not None and rotated != sent:
            stands = sessions.replace_refresh_token(session_id, refresh_token=rotated) is True
    return stands


@dataclass(frozen=True)
class _StandingEvidence:
    refresh_token: SecretStr
    subject: str


def current_groups(
    relying_party: OidcRelyingParty,
    session_id: str,
    *,
    session_transaction: SessionGrantTransaction,
    config: WebAuthConfig,
) -> tuple[str, ...] | AccessTokenRefusal:
    """The group paths the issuer holds for the person ``session_id`` signs in, from the
    verified ID token of a refresh grant made in this call; ``()`` is no membership.

    It shares ``fresh_access_token``'s grant, second transaction, rotation and overlap
    behaviour, its refusals, and what ``session_id`` is. The stored ID token
    plays no part. A replacement refresh token is stored even when the new ID token is refused
    (``ISSUER_UNAVAILABLE`` with ``issuer_refusal`` naming why), and a session gone by then
    is ``SESSION_ENDED``."""
    held = _evidence_of_standing_session(session_id, session_transaction, config)
    if isinstance(held, AccessTokenRefusal):
        return held
    refreshed = RelyingPartySteps(relying_party).refreshed_groups(
        held.refresh_token, subject=held.subject
    )
    if isinstance(refreshed, OidcRefusal):
        return _refusal_of_grant(refreshed)
    if not _kept_after_grant(
        session_id,
        session_transaction,
        config,
        sent=held.refresh_token,
        rotated=refreshed.refresh_token,
    ):
        return _SESSION_ENDED
    if isinstance(refreshed.groups, OidcRefusal):
        return _refusal_of_grant(refreshed.groups)
    return refreshed.groups


def _evidence_of_standing_session(
    session_id: str,
    session_transaction: SessionGrantTransaction,
    config: WebAuthConfig,
) -> _StandingEvidence | AccessTokenRefusal:
    with session_transaction() as sessions:
        record = sessions.load(session_id)
        if record is None or not is_admitted(
            config.session_lifetime,
            record,
            whole_second_now(config),
        ):
            return _SESSION_ENDED
        if record.refresh_token is None:
            return _SIGN_IN_AGAIN
        return _StandingEvidence(record.refresh_token, record.user.id)


def _refusal_of_grant(refusal: OidcRefusal) -> AccessTokenRefusal:
    if (
        refusal.reason is OidcRefusalReason.TOKEN_REQUEST_REFUSED
        and refusal.idp_error is IdpErrorCode.INVALID_GRANT
    ):
        return _SIGN_IN_AGAIN
    return AccessTokenRefusal(AccessTokenRefusalReason.ISSUER_UNAVAILABLE, refusal)


class AccountThemeOutcome(StrEnum):
    """How setting a person's theme from their session ended. No member claims an unchanged
    account where the write may have arrived."""

    STORED = "stored"
    """The account and the session's row hold the choice."""
    SESSION_ENDED = "session-ended"
    """The session is gone or outside its lifetime. The account is unchanged, unless the row
    went between the write and its rewrite: then it holds the choice."""
    SIGN_IN_AGAIN = "sign-in-again"
    """As ``AccessTokenRefusalReason.SIGN_IN_AGAIN``; nothing changed."""
    ISSUER_UNAVAILABLE = "issuer-unavailable"
    """The grant, the exchange or the writer failed in a way a repeat may get past; neither the
    account nor the row changed."""
    ISSUER_REFUSED = "issuer-refused"
    """The issuer refuses this write; neither the account nor the row changed."""
    NOT_CONFIRMED = "not-confirmed"
    """The account may have changed and the row did not; a repeat makes both agree."""


_OUTCOME_OF_REFUSED_ACCESS: Final = {
    AccessTokenRefusalReason.SESSION_ENDED: AccountThemeOutcome.SESSION_ENDED,
    AccessTokenRefusalReason.SIGN_IN_AGAIN: AccountThemeOutcome.SIGN_IN_AGAIN,
    AccessTokenRefusalReason.ISSUER_UNAVAILABLE: AccountThemeOutcome.ISSUER_UNAVAILABLE,
}
_OUTCOME_OF_UNSTORED_WRITE: Final = {
    AccountThemeWriteOutcome.ISSUER_UNAVAILABLE: AccountThemeOutcome.ISSUER_UNAVAILABLE,
    AccountThemeWriteOutcome.ISSUER_REFUSED: AccountThemeOutcome.ISSUER_REFUSED,
    AccountThemeWriteOutcome.NOT_CONFIRMED: AccountThemeOutcome.NOT_CONFIRMED,
}
# The exchange errors that say the client may not have the scope; any other may pass.
_REFUSING_EXCHANGE_ERRORS: Final = frozenset(
    {IdpErrorCode.INVALID_SCOPE, IdpErrorCode.ACCESS_DENIED}
)


def set_account_theme(
    relying_party: OidcRelyingParty,
    writer: AccountThemeWriter,
    session_id: str,
    *,
    account_theme: AccountTheme | None,
    session_transaction: SessionTransaction,
    config: WebAuthConfig,
) -> AccountThemeOutcome:
    """Set the theme of the person ``session_id`` signs in, ``None`` removing the choice, on
    their account through ``writer`` and then on that session's row alone.

    The writer gets an access token exchanged for its one scope from the one a refresh grant of
    the session answers, as ``fresh_access_token`` answers it, so the rotated refresh token is
    stored before anything is written and whatever the write answers. No transaction is open
    during a call to the issuer. A store that raises raises through, at the row write too, where
    the account already holds the choice and a repeat completes the row.

    Call it from a worker thread, outside any open transaction, for a session alone: a bearer
    caller has none.
    """
    access_token = fresh_access_token(
        relying_party, session_id, session_transaction=session_transaction, config=config
    )
    if isinstance(access_token, AccessTokenRefusal):
        return _OUTCOME_OF_REFUSED_ACCESS[access_token.reason]
    exchanged = RelyingPartySteps(relying_party).token_exchange(
        access_token.get_secret_value(), (writer.scope,)
    )
    if isinstance(exchanged, OidcRefusal):
        if exchanged.idp_error in _REFUSING_EXCHANGE_ERRORS:
            return AccountThemeOutcome.ISSUER_REFUSED
        return AccountThemeOutcome.ISSUER_UNAVAILABLE
    written = writer.write(exchanged.access_token, account_theme=account_theme)
    if written is not AccountThemeWriteOutcome.STORED:
        return _OUTCOME_OF_UNSTORED_WRITE[written]
    with session_transaction() as sessions:
        rewritten = sessions.replace_account_theme(session_id, account_theme=account_theme) is True
    return AccountThemeOutcome.STORED if rewritten else AccountThemeOutcome.SESSION_ENDED


class BackchannelLogoutResult(Enum):
    ACCEPTED = "accepted"
    """The token held: the subject's sessions, if any, are deleted in the transaction."""
    REFUSED = "refused"
    """The form or the token did not hold; nothing was changed."""


def receive_backchannel_logout(
    relying_party: OidcRelyingParty,
    form_body: bytes,
    content_type: str | None,
    *,
    transaction: SignInTransaction,
) -> BackchannelLogoutResult:
    """End every session of the subject a verified Logout Token names.

    A request that is not one URL-encoded form with exactly one non-empty ``logout_token`` is
    refused before anything is verified, and the token is verified before the transaction is
    entered. In the one entry, a subject with no account is accepted and creates none; a known
    subject loses every session in every browser, and one ``backchannel_logout`` audit event
    with ``actor_id=None`` is emitted when at least one session ended. It never commits, rolls
    back, clears a cookie or calls the issuer: the host's transaction rolls back when this
    raises, including when the audit sink fails after the deletion.

    The verification and the stores are synchronous: run it in a worker thread, which
    creates, enters and leaves the transaction.
    """
    logout_token = _logout_token_of(form_body, content_type)
    if logout_token is None:
        return BackchannelLogoutResult.REFUSED
    logout = relying_party.verify_logout_token(logout_token)
    if isinstance(logout, OidcRefusal):
        return BackchannelLogoutResult.REFUSED
    with transaction() as stores:
        account = stores.accounts.get(logout.subject)
        if account is not None and stores.sessions.delete_for_user(account.id):
            stores.audit.account_event(
                AccountEvent(
                    kind=AccountEventKind.BACKCHANNEL_LOGOUT,
                    actor_id=None,
                    subject_id=account.id,
                )
            )
    return BackchannelLogoutResult.ACCEPTED


def _logout_token_of(form_body: bytes, content_type: str | None) -> str | None:
    if media_type_of(content_type) != "application/x-www-form-urlencoded":
        return None
    try:
        fields = urllib.parse.parse_qsl(
            form_body.decode(),
            keep_blank_values=True,
            strict_parsing=True,
            errors="strict",
        )
    except ValueError:
        return None
    tokens = [value for name, value in fields if name == "logout_token"]
    return tokens[0] if len(tokens) == 1 and tokens[0] else None


def decide_admission(
    identity: OidcIdentity,
    *,
    admission: AdmissionConfig,
) -> AdmittedLogin | AdmissionRefusal:
    """Whether ``identity`` may sign in, and as which role. Pure: it reads nothing but its
    arguments and writes nothing.

    The role is ``"admin"`` when the identity is a member of ``admission.admin_group``
    (or below it), otherwise ``"user"``, whatever role a stored account holds. The
    order of refusals is ``FOREIGN_ISSUER``, then ``NOT_A_MEMBER`` (the identity's groups
    hold no path of ``admission.login_group``, or are missing or empty). Both write nothing and
    look up no account.

    A groups claim that is not a list of strings never reaches this function:
    ``OidcRelyingParty.complete_login`` refuses it as ``INVALID_IDENTITY_CLAIM``.
    A missing claim is an empty list of groups.
    """
    if identity.issuer != admission.bound_issuer:
        return _admission.AdmissionRefusal.FOREIGN_ISSUER
    derived = _admission.app_role(identity.groups, admission)
    if derived is None:
        return _admission.AdmissionRefusal.NOT_A_MEMBER
    return AdmittedLogin(identity, derived.value)
