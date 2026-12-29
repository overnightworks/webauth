"""A resource app whose gate's relying party posts to a fake token endpoint, and the routes that
exchange the token the resource admitted."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from threading import get_ident
from typing import TYPE_CHECKING, Any

from fastapi import Request, WebSocket
from fastapi.responses import JSONResponse
from starlette.middleware import Middleware

from tests.support.gate_arrangement import (
    ADMISSION,
    MACHINE_PREFIX,
    PERSON_PATHS,
    PERSON_PREFIX,
    BearerApp,
    ScopeRelay,
    a_bearer_app,
    a_key_set_answering,
    a_known_person,
    a_resource,
    an_interactive_agent_token,
    relayed,
)
from tests.support.gated_stack_arrangement import an_issuer_called_through
from tests.support.oidc_arrangement import (
    ACCESS_TOKEN_TYPE,
    APP_CLIENT_ID,
    REALM_ISSUER,
    FakeTokenEndpoint,
    a_realm_client_config,
    changed,
    token_endpoint_answer,
)
from webauth.middleware import (
    MarkedRoute,
    ProtectedResource,
    exchanged_access_token,
)
from webauth.oidc import (
    ExchangedAccess,
    OidcRefusal,
    OidcRelyingParty,
    TokenEndpointAnswer,
    TokenRequest,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from webauth.web_auth import IssuerCalls


@dataclass(frozen=True)
class ExchangeScenario:
    """The values one exchange scenario is built around: where its routes are, what the issuer
    hands out and which scopes and issuers its tests exchange for and at."""

    path: str = "/exchange"
    person_path: str = f"{PERSON_PREFIX}exchange"
    machine_path: str = f"{MACHINE_PREFIX}exchange"
    socket_path: str = "/exchange-socket"
    exchanged_token: str = "exchanged-token-canary-never-shown"  # noqa: S105
    lifetime_seconds: int = 300
    scopes: tuple[str, ...] = ("calendar:read", "calendar:write")
    other_issuer: str = "https://other-login.example.org/realms/workshop"


SCENARIO = ExchangeScenario()


def an_exchange_answer(**changes: Any) -> TokenEndpointAnswer:
    """The issuer's accepted answer to a token exchange; `changes` replace its members, and
    `ABSENT` removes one."""
    document = {
        "access_token": SCENARIO.exchanged_token,
        "issued_token_type": ACCESS_TOKEN_TYPE,
        "token_type": "Bearer",
        "expires_in": SCENARIO.lifetime_seconds,
    }
    return token_endpoint_answer(200, changed(document, changes))


@dataclass
class ExchangeIssuer(FakeTokenEndpoint):
    """A token endpoint that keeps the thread of each post and the end of it in `events`, and
    runs `before_answer` while the post is in flight."""

    threads: list[int] = field(default_factory=list[int])
    events: list[str] = field(default_factory=list[str])
    before_answer: Callable[[TokenRequest], object] = lambda _request: None

    def __call__(self, request: TokenRequest) -> TokenEndpointAnswer:
        self.threads.append(get_ident())
        try:
            self.before_answer(request)
            return super().__call__(request)
        finally:
            self.events.append("post-ended")


@dataclass
class ExchangeApp:
    """The resource app, its issuer and what its exchange routes saw.

    The routes ask for `scopes`, which a test changes; `outcomes` are the results of the calls
    and `raised` the exceptions they raised."""

    app: BearerApp
    issuer: ExchangeIssuer
    resource: ProtectedResource
    relying_party: OidcRelyingParty
    relay: ScopeRelay
    issuer_url: str = REALM_ISSUER
    scopes: tuple[str, ...] = SCENARIO.scopes
    outcomes: list[ExchangedAccess | OidcRefusal] = field(
        default_factory=list[ExchangedAccess | OidcRefusal]
    )
    raised: list[Exception] = field(default_factory=list[Exception])
    route_threads: list[int] = field(default_factory=list[int])

    def exchange(
        self,
        path: str = SCENARIO.path,
        *,
        token: str | None = None,
        cookie: bool = False,
        **request: Any,
    ) -> Any:
        """A request to an exchange route, bearing `token` (default: the resource's token)."""
        bearing_token = self.admitted_token() if token is None and not cookie else token
        authorization = () if bearing_token is None else (f"Bearer {bearing_token}",)
        return self.app.ask(path, authorization=authorization, cookie=cookie, **request)

    @property
    def token_endpoint(self) -> str:
        return _token_endpoint_of(self.issuer_url)

    def admitted_token(self) -> str:
        return an_interactive_agent_token(
            self.resource, iss=self.issuer_url, aud=[self.resource.url, APP_CLIENT_ID]
        )

    def moving_the_clock_during_the_post(self, seconds: float) -> None:
        def move(_request: TokenRequest) -> None:
            self.app.clock.now += seconds

        self.issuer.before_answer = move


def _exchange_route(exchange: ExchangeApp) -> Callable[[Request], Any]:
    async def route(request: Request) -> JSONResponse:
        exchange.route_threads.append(get_ident())
        try:
            outcome = await exchanged_access_token(request, scopes=exchange.scopes)
        except (RuntimeError, ValueError) as error:
            exchange.raised.append(error)
            return JSONResponse({"raised": type(error).__name__})
        exchange.outcomes.append(outcome)
        return JSONResponse({"answered": type(outcome).__name__})

    return route


def _add_exchange_routes(exchange: ExchangeApp) -> None:
    app = exchange.app.auth.app
    route = _exchange_route(exchange)
    for path in (SCENARIO.path, SCENARIO.person_path, SCENARIO.machine_path):
        app.add_api_route(path, route, methods=["GET", "POST"])

    @app.websocket(SCENARIO.socket_path)
    async def socket(websocket: WebSocket) -> None:
        await websocket.accept()
        try:
            await exchanged_access_token(websocket, scopes=SCENARIO.scopes)
        except RuntimeError as error:
            exchange.raised.append(error)
        await websocket.send_json({"raised": len(exchange.raised)})
        await websocket.close()


def _token_endpoint_of(issuer_url: str) -> str:
    return f"{issuer_url}/protocol/openid-connect/token"


def an_exchange_app(
    answer: TokenEndpointAnswer | Exception | None = None,
    *,
    issuer_url: str = REALM_ISSUER,
    inner_middleware: tuple[Middleware, ...] = (),
    issuer_calls: IssuerCalls | None = None,
) -> ExchangeApp:
    """An app whose resource admits `an_interactive_agent_token`s and whose gate exchanges at
    `issuer_url`, which answers `answer` (default `an_exchange_answer()`), or through
    `issuer_calls` when given, which then replace the answering endpoint and the key set.

    `SCENARIO.path` is a marked route of the resource, `SCENARIO.person_path` is on a person
    path, `SCENARIO.machine_path` on a machine path and `SCENARIO.socket_path` is a WebSocket; each
    calls `exchanged_access_token` for `ExchangeApp.scopes`. The resource admits the client
    audience, and `admitted_token` names it beside the resource.
    """
    resource = replace(a_resource(), admits_client_audience=True)
    issuer = ExchangeIssuer(answer or an_exchange_answer())
    key_sets = a_key_set_answering()
    app = a_bearer_app(
        resource=resource,
        host_marked_routes=frozenset({MarkedRoute("GET", SCENARIO.path)}),
        person_paths=PERSON_PATHS,
        known_accounts=(a_known_person(),),
        inner_middleware=inner_middleware,
        key_sets=key_sets,
        admission=replace(ADMISSION, bound_issuer=issuer_url),
        policies={
            "client": a_realm_client_config(
                issuer=issuer_url, token_endpoint=_token_endpoint_of(issuer_url)
            ),
            "issuer_calls": issuer_calls or an_issuer_called_through(issuer, key_sets),
        },
    )
    relying_party = app.auth.web_auth.relying_party
    exchange = ExchangeApp(
        app, issuer, resource, relying_party, relayed(app.auth), issuer_url=issuer_url
    )
    _add_exchange_routes(exchange)
    return exchange
