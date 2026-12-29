# Host contract

For a host developer: what a host sees from webauth and what it must provide.

A rule webauth promises is a list item that opens with its ID and a colon, such as
`- CSRF-01:`, and a test that proves it names the ID at the start of its
docstring. Of the tests under `tests/e2e/`, the browser proofs and the conformance suite
run by hand against a real Keycloak; CI runs the rest, the account write's against a real
Keycloak too. A list item that opens with **Host duty:** says what the host
must do and prove itself. A sentence with neither an ID nor a label explains.

## Trusted proxies

Ruled by the operator.

The operator ruled the rule that PROXY-07 and PROXY-17 to PROXY-23 state, and the unix-socket rule that PROXY-10 and PROXY-12 to PROXY-16 state; no other sentence of this section is ruled.

`TrustedProxies.parse("10.0.0.0/8")` names the trusted proxy addresses for the host, as the `front`
of the composition call or the `trusted_proxies` of `web_auth_front`. Those are the two places a
host configures them; `WebAuthConfig` carries none. `TrustedProxies.parse` skips blank entries,
so an empty setting trusts nobody; a malformed entry still raises.

- PROXY-01: A request from a peer that `trusted_proxies` does not list keeps the
  peer's address and the connection's own scheme, whatever forwarded headers it carries.
- PROXY-02: webauth reads `X-Forwarded-For` and `X-Forwarded-Proto` from a trusted peer.
- PROXY-03: webauth never reads RFC 7239 `Forwarded`.
- PROXY-04: It reads the `X-Forwarded-For` chain from the right and takes the first
  address it does not trust as the client.
- PROXY-05: A proxy whose address the chain carries but which the list lacks becomes
  the client address.
- PROXY-06: Every visitor that reaches the app through that proxy shares its address
  and its rate-limit budget.
- **Host duty:** list the app's direct peer and every proxy whose address the
  `X-Forwarded-For` chain carries; listing every proxy between the client and the app is
  the simple way to be sure. With a CDN, a tunnel and a reverse proxy in front of the
  app, list whichever of their addresses appear in the chain. The operator's
  [platform](https://github.com/overnightworks/platform) project owns that reachability
  infrastructure.
- **Host duty:** turn the ASGI server's own forwarded-header handling off (uvicorn's
  `proxy_headers`, on by default: `proxy_headers=False` or `--no-proxy-headers`);
  `trusted_proxies` decides alone only when the server does not rewrite the client
  address or scheme from those headers.
- PROXY-10: `TrustedProxies(unix_socket_peer=True)` also trusts the peer of a connection whose
  ASGI `server` is a path and `None`, the form uvicorn reports for a unix socket, whether or not
  the scope carries a client.
- PROXY-12: From a trusted unix-socket peer `X-Forwarded-For` is read from the right and
  `X-Forwarded-Proto` is believed, as for a trusted TCP peer, so `client_address`, the request
  line's `ip` and the rate-limit budget carry the forwarded address, for HTTP and WebSocket alike.
- PROXY-13: The flag is off by default, and a unix-socket peer is then never trusted.
- PROXY-14: A TCP scope is judged by `networks` alone, and a scope whose `server` is `None` (the
  form hypercorn and daphne give a unix socket) is never trusted as a unix peer and reads `unknown`.
- PROXY-15: A trusted unix-socket peer that sends no usable `X-Forwarded-For` reads `unknown`.
- PROXY-16: The flag is keyword-only, and `TrustedProxies.parse` has no token for it.
- **Host duty:** every process that can open the socket may name any client. Under uvicorn's `--uds`
  the socket itself is world-writable (mode `0o666`), so the boundary is its directory, which only
  the app's user and the proxy can enter, or a pre-bound `0600` socket handed to uvicorn with
  `--fd`.
- **Host duty:** keep the server's forwarded-header handling off on the socket too, as above, and
  never set `--forwarded-allow-ips` to `*`, which takes the leftmost entry, the one the client wrote.
- **Host duty:** turn the flag on only behind a proxy that sets or appends `X-Forwarded-For` (HTTP
  mode, as `tailscale serve`'s HTTP proxy does), never behind a TCP pass-through
  (`tailscale serve --tcp` or `--tls-terminated-tcp`), where the client writes the header itself.
- **Host duty:** prove the forwarded address once on the host's own server and proxy: a request
  through the proxy shows its client in the request line's `ip`.
- PROXY-11: `TrustedProxies.parse` raises a `WebAuthSettingError` with `field` `raw` for a refused entry and names its position among the non-empty entries, counted from 1, never its text.
- PROXY-07: webauth places the client-address writer and logline's `RequestLineMiddleware`
  itself, and a host adds neither by hand.
- PROXY-17: `install` places them outermost, the request line first, when `front` is `TrustedProxies`.
- PROXY-18: A host that serves several apps behind one router builds each with `front=ServedBehind.SHARED_FRONT`, for which `install` places neither.
- PROXY-19: A host serves `web_auth_front(app, trusted_proxies=...)` outside all of them, the request line outermost, the writer inside it, around the router of the apps.
- PROXY-20: Every http and WebSocket request inside, a preflight, the router's own 404 and 405 and a child's WebSocket, then carries the resolved client as the `ip` of its line (LOG-06).
- PROXY-21: A child's stack sets the `sub` of that app's account.
- PROXY-22: A lifespan passes through the front untouched and writes no client.
- PROXY-23: `trusted_proxies` is a required keyword with no default.
- PROXY-08: The writer resolves each http and websocket scope once, records the address and
  whether the connection is HTTPS (`https` or `wss`, or `X-Forwarded-Proto` from a trusted peer),
  and rewrites neither the scope's peer nor its scheme; any other scope passes untouched. A host
  reads the record through `webauth.proxies.client_address(connection)` and
  `webauth.proxies.request_is_https(connection)`, which only read: no host resolves a second
  time, and `forwarded_for.ignored` (LOG-04) is written at most once per request. One writer in
  front of several apps that each carry a stack resolves once for all of them. An in-process
  request a host builds as a fresh scope, such as agents' `route_tools` replaying a tool call, is
  a request of its own: the one front it enters resolves it once and gives it its own request
  line, and webauth carries no client record from one scope into another.
- PROXY-09: An app built with `SHARED_FRONT` and served without `web_auth_front` fails loud on
  its first request, before any `outside` entry can answer (a CORS preflight included): an http
  request answers the library 500 with the security headers and its exception reaches the server,
  a WebSocket raises before the app runs, and `client_address` raises `RuntimeError` naming
  `web_auth_front`. webauth never falls back to the socket peer.
- **Host duty:** serve every app built with `SHARED_FRONT` through one `web_auth_front` that stands
  outside all of them, and an app built with `TrustedProxies` never inside one, which would write
  a second request line. No library check catches an app served bare; the 500 of PROXY-09 shows
  it on the first request. A host's own test proves the front by sending a request through a trusted
  proxy that the router answers itself (an unknown `Host`, a wrong method): the `ip` of its request
  line is the forwarded client, not the proxy.

## The composition call

Ruled by the operator.

The operator ruled the form of the call (build, then install), COMPOSE-05, COMPOSE-06, COMPOSE-08, COMPOSE-12, COMPOSE-14, COMPOSE-15, COMPOSE-16 and COMPOSE-17, and that the OpenID Connect settings are one optional block, without which the build makes no relying party and the install mounts no sign-in route; no other sentence of this section is ruled.

`WebAuth.build(settings, oidc=, stores=, front=, gate=, outside=, inside=)` runs before the host's routes and `auth.install(app, bearer=, people=)` after the last one; `auth.relying_party`, `auth.config` and `auth.admission` serve the host's routes. `oidc` has no default: an `OidcSignIn`, the host's OpenID Connect settings (`client`, `sign_in_paths`, `keeps_id_token`, `groups`, `pages` and `issuer_calls`, `None` for the HTTPS calls), or `None` for an app the operator ruled off the provider (see "A session after the host's own proof"). The readers `current_user`, `admin_user` and `authenticate_websocket` are module functions in `webauth.dependencies` over the installed handle. The host fills `WebAuthSettings` from its environment; webauth reads none. webauth relies on the host's type checker for the types of its settings: a setting that decides security (`cookie_secure`, `unix_socket_peer`, `admits_client_audience`, `keeps_id_token`, `authorization_response_iss_parameter_supported`, the two admission groups, the answers of `touch` and `replace_refresh_token`) is read so that a value that is none of its declared ones ends on the safe side. `front` is the `TrustedProxies` the client-address writer believes, or `ServedBehind.SHARED_FRONT` for an app a `web_auth_front` serves (PROXY-18, PROXY-19), and `outside` and `inside` are tuples of Starlette `Middleware`, outermost first.

- COMPOSE-01: With `front=TrustedProxies`, the install places logline's `RequestLineMiddleware` outermost and the client-address writer immediately inside it; with `SHARED_FRONT` it places neither (PROXY-17, PROXY-18).
- COMPOSE-02: The `outside` entries sit between the writer and the library stack. A request an `outside` layer answers itself, such as a CORS preflight, writes one line with the forwarded `ip` and never reaches the stack.
- COMPOSE-03: The `inside` entries sit inside the stack, so they see only admitted requests, and a `ContextVar` they set is visible to an `outside` layer after the call returns (STACK-04).
- COMPOSE-04: A WebSocket handshake through the proxy with a live session writes one line with the forwarded `ip` and the person as `sub`.
- COMPOSE-05: With `oidc`, the install registers the start, callback, logout, back-channel logout and, with a session gate, session probe routes of `oidc.sign_in_paths` with the policies SIGNIN-03 to SIGNIN-08 derive.
- COMPOSE-06: `build` and `install` read no environment and make no outbound call. The relying party reaches the issuer through `oidc.issuer_calls` (default: the HTTPS ones), and the clock through `settings.config.wall_clock`.
- COMPOSE-07: `oidc.pages` is the host's: its `refused` answers a callback that ended without a session, its `logout_page_text` gives the logout page its words and language (`None` exactly when `sign_in_paths.logout` is `False`), and its `ui_language` is sent to the issuer as `ui_locales`.
- COMPOSE-08: `current_user` opens and closes exactly one `stores.sessions()` entry. The session renewal is durable when the entry's exit returns, before the endpoint runs; a failing exit means no endpoint runs, and an endpoint that fails afterwards keeps the renewal. A stream's entry is closed before its first byte. A direct call `current_user(request)` does the same and bypasses `dependency_overrides`.
- COMPOSE-09: `oidc.groups` decides who is admitted and who is admin: a member passes `current_user`, a non-member is refused with `RefusalPage.NO_ACCESS`, and only an admin passes `admin_user`.
- COMPOSE-10: The host's `outside` and `inside` entries keep the order given, outermost first.
- COMPOSE-11: A `bearer` given to `install` after the last route has its resource-metadata route served and its public rule added to `gate.public`, and a token on a person path is admitted. The routes the install adds, the sign-in routes of COMPOSE-05 and the resource metadata, answer ahead of every route the host registered before, a catch-all included.
- COMPOSE-12: `build` raises `WebAuthSettingError` naming the field, never the value, for invalid early values: `oidc.groups.bound_issuer`, `oidc.pages.logout_page_text` and `settings.max_sessions`.
- COMPOSE-13: A second `install` of one handle, on the same app or on another, or an app that already carries the stack of another handle, raises `RuntimeError` and leaves the app's routes, middleware and state as they were. Each app of a shared front is built and installed once. The handle's own flag cannot see a second handle on the app, so the check for another handle's stack stays; no host can name the stack classes or the client-address writer, so no check looks for one added by hand.
- COMPOSE-14: Every check webauth owns raises a `ValueError` subclass naming the field, never the value, at `install` for the late bearer, before `install` changes the app: a `bearer` with machine paths for `oidc.groups` whose `admin_group` is `NoAdmins` (no token could pass there) raises a `WebAuthSettingError` naming `bearer.machine_paths`. `BearerGate` refuses a gate that names no kind when it is constructed.
- COMPOSE-15: `admin_user` opens no entry and checks the identity it is given, so `app.dependency_overrides[current_user]` decides both.
- COMPOSE-16: `authenticate_websocket(connection)` refuses a missing or foreign `Origin` before it opens any `stores.sessions()` entry (CSRF-15), then opens one.
- COMPOSE-17: A host that builds and never installs gets a `RuntimeError` naming the missing `auth.install` on its first request that reads it (`current_user`, `admin_user`, or `authenticate_websocket`), an HTTP request or a WebSocket handshake. A request that reads none of them is served without the library's stack, and the sign-in routes do not exist.
- COMPOSE-18: `WebAuth.build` is the only way to make a `WebAuth`: the class takes a private permit as its first positional argument, which only `build` holds.
- COMPOSE-19: The host passes each transaction once, in `stores`, and the call binds it: the session gate and `current_user` enter `stores.sessions`, the sign-in routes, the person paths and the protected resource enter `stores.sign_in`, and the bearer gate verifies with `auth.relying_party` and decides roles by `oidc.groups`. `SessionGate`, `PersonPaths`, `ProtectedResource` and `BearerGate` carry no transaction, relying party or admission of their own.
- **Host duty:** `stores.sessions` and `stores.sign_in` address the same session data.
- COMPOSE-20: `oidc` is a required keyword with no default, so a build that forgets it raises `TypeError`. A build with `oidc=None` constructs no relying party: `auth.relying_party` and `auth.admission` raise `RuntimeError` naming `oidc`.
- COMPOSE-21: The install of such a handle registers no route and derives no rule: the routes are the host's own, and the session gate's public rules, the rate-limit rules and exemptions, the body-size rules, the CSRF exemptions and the cache-control rules are exactly the host's, so a path that is a sign-in path elsewhere is gated like any other. The stack and the readers behave as with OpenID Connect: security headers, path refusal, body size, rate limit, store outage, CSRF origin rule and session gate, and `current_user`, `admin_user` and `authenticate_websocket` over the installed handle. `admin_user` passes the stored role `admin`, which only the host writes.
- COMPOSE-22: The install of such a handle refuses a `bearer`, then a non-`None` `people`, before the app changes, with a `WebAuthSettingError` naming it, peer `oidc`: a bearer gate needs the relying party, the people routes the login group.
- COMPOSE-23: `WebAuthSettingError` is `webauth.config.WebAuthSettingError`, a `ValueError`; `build`, `install` and the calls COMPOSE-26, COMPOSE-27 and COMPOSE-30 to COMPOSE-37 list raise it for a value they refuse.
- COMPOSE-24: A `WebAuthSettingError` carries read-only `field` and `rule` (`str`) and `peer` (`str | None`); `str(error)` is `field`, `rule` and, when set, `peer` joined by spaces. `rule` is a `must …` predicate; none holds the value.
- COMPOSE-25: `field` is the refused value's path from the host's call: its parameter, dotted into a value that call checks. For a rule relating two values, `field` names the dependent one, `peer` the other by path, `rule` the relation alone.
- COMPOSE-26: `OidcClientConfig` and, for its own arguments, `discover_oidc_client_config` name `issuer`, `authorization_endpoint`, `token_endpoint`, `jwks_url`, `end_session_endpoint`, `redirect_uri`, `post_logout_redirect_uri`, `client_id`, `client_secret`, `scopes` or `leeway_seconds`.
- COMPOSE-27: `WebAuthConfig` names `session_secret`, `cookie_samesite` or `allowed_hosts_exact`; `SessionLifetime` names `idle_seconds` or `absolute_max_age_seconds`; `TrustedProxies.parse` names `raw` (PROXY-11).
- COMPOSE-28: `build` names the values of COMPOSE-12, peers `oidc.client.issuer` for `oidc.groups.bound_issuer` and `oidc.sign_in_paths.logout` for `oidc.pages.logout_page_text`; `install` names `bearer` and `people` (peer `oidc`), `bearer.machine_paths` (peer `oidc.groups.admin_group` when that is `NoAdmins`) or `oidc.groups.login_group`.
- COMPOSE-29: A `field` or `peer` value that COMPOSE-26 to COMPOSE-28 and COMPOSE-30 to COMPOSE-37 list is public; renaming one is breaking.
- COMPOSE-30: `PathRules` names `exact`, `AuthorizedParties` `client_ids`, `BodySizeRule` and `PublicRule` `methods`, `BodySizePolicy` `start_send_seconds`, `CacheControlRule` and `ContentSecurityPolicyRule` `value`, and `SecurityHeadersPolicy` `content_security_policy` or `permissions_policy`. `RateLimitBudget` names `name`, `max_requests` or `window_seconds`, `RateLimitPolicy` `default` or `rules`, and `default_content_security_policy` `script_hashes` or `added_sources`.
- COMPOSE-31: `AppLanguages` names `offered` or `default`, and `LogoutPageText` `language`. A refused entry of `offered`, `rules` or `script_hashes` is named in `rule` by its position from 1; one of `added_sources` by its `CspDirective`.
- COMPOSE-32: `MachinePaths` and `PersonPaths` name `paths`, `MarkedRoute` `method` or `template`, and `ProtectedResource` `url` or `scope`. `BearerGate` with no kind of credential stays a plain `ValueError`: no one field is at fault.
- COMPOSE-33: Of two values a rule ties together, `AppLanguages` names `default` when it is not one of `offered`.
- COMPOSE-34: `SignInPageAddresses` names `signed_out` or `no_access`, and `no_access` when the two are equal; `PageShell.load_framed_sign_in_page` names `address`; `LoginRedirect` names `path`, which must be a route path (no query, fragment or dot segment).
- COMPOSE-35: `ServiceIdentity` names `issuer`, `audience`, `jwks_url`, `workload_role`, `group_claim` or `leeway_seconds`; `RegisteredApp` names `app`; `ServiceCallerCheck` names `registered_apps`, with `identity.issuer` as `peer` for an app whose bound issuer differs.
- COMPOSE-36: `GroupPath` names `path`; `AdmissionConfig` names `admin_group` when it does not lie below `login_group`.
- COMPOSE-37: `RateLimitPolicy` names `default`, with `sign_in` as `peer`, when it repeats the `sign_in` budget's name, else `rules`, with the earlier budget it repeats as `peer` (`sign_in`, `default` or `rules`); `rule` gives the earlier entry of `rules` by its position from 1.
- COMPOSE-38: `installed_web_auth_config(app)` and `web_auth_config(connection)` of `webauth.config` answer the installed handle's configuration; an app without one raises `RuntimeError`.
- A host reads `auth.config` where it holds `auth`. Where code holds only the application, such as a lifespan, it calls `installed_web_auth_config(app)`; where it holds only a request or WebSocket, `web_auth_config(connection)`, also usable as a FastAPI dependency.
- **Host duty:** a host without OpenID Connect names its own public paths and its `LoginRedirect` in `gate`, and gives its proof routes their own `RateLimitRule`; the reserved `sign-in` budget stays unused.
- LIFETIME-01: `SessionLifetime.opened_at(reading)` returns `(created_at, expires_at)` for a session opened at clock reading `reading`: `created_at` is the reading in whole seconds as the gate reads it, `expires_at` its first expiry within the absolute lifetime.
- LIFETIME-02: The callback, `open_session` and `webauth.testing.signed_in_session` take a new session's instants only from `opened_at(config.wall_clock())`; the gate's renewal and `opened_at` share one expiry rule.

**COMPOSE-01, in detail.** The writer is the one for `front`. A request the stack refuses (the 400 for a path, the CSRF 403, the 429) writes exactly one request line whose `ip` is the forwarded client, and carries the security headers.

## What every app gets

Ruled by the operator.

The operator ruled APP-20, APP-21, APP-22, APP-34, APP-35, APP-36 and APP-37; no other sentence of this section is ruled.

Every app that signs people in through Keycloak behaves the same way, except for the
two values below. The details are in the sections that follow.

- APP-01: An app that configures `EverySubject` requires no login group.
- APP-02: An app that configures `NoAdmins` grants no admin role.
- APP-03: Only members of the app's `login_group`, a `GroupPath` such as `GroupPath("/apps/notes")`, get in.
- APP-04: Members of its `admin_group`, a `GroupPath` below it such as
  `GroupPath("/apps/notes/admin")`, are admins. An `admin_group` at, beside or outside the
  `login_group` is a `WebAuthSettingError` naming `admin_group`.
- APP-38: `webauth.admission.GroupPath` is the one value for a group path, so a host
  checks its realm keys where it reads its settings. `path.is_held_in(groups)` is true
  only when a token's `str` groups hold the path or a path below it.
- APP-39: A group path starts with `/` and has no empty segment, no whitespace around a
  segment and no control, format or line-separator character, else `WebAuthSettingError`
  naming `path` and the rule, never the value.
- APP-41: A group path is equal by value and never equal to a `str`.
- APP-42: `a.lies_below(b)` is true only for a path strictly below `b`, by segment, so
  `/apps/lab2` does not lie below `/apps/lab`.
- APP-43: `str(path)` is the text. A group a token's `groups` claim holds stays a `str`. A
  pydantic-settings field typed `GroupPath` carries `NoDecode`, because settings
  JSON-decode a dataclass field before any validator runs.
- APP-44: `login_group` admits every subject only as `EverySubject.OF_THE_BOUND_ISSUER` and
  `admin_group` names no admin only as `NoAdmins.IN_THIS_APP`; any other value is read as a
  `GroupPath`, so one that is none raises at the first admission that reads it and admits no one.
- APP-05: An `AdmissionConfig` binds the issuer whose groups count, and only that
  issuer's groups decide the role.
- APP-06: Membership and role are decided again at every login, so a change in
  Keycloak takes effect at the person's next sign-in.
- APP-07: An app session that is already open keeps its access until it ends.
- APP-08: A changed admin role, which lives on the account, reaches every open
  session at the person's next sign-in.
- APP-09: The session's absolute cap bounds the delay before a login-group removal
  takes effect.

The issuer's SSO session makes a fresh login a redirect the person does not notice;
an immediate removal requires disabling the user at the issuer together with
[back-channel logout](ARCHITECTURE.md#back-channel-logout). See
[Admitting an identity](ARCHITECTURE.md#admitting-an-identity).

- APP-10: The stored role is a plain string: webauth writes `"admin"` for an admin
  and `"user"` for every other member.
- APP-11: The admin checks admit exactly `"admin"`.
- APP-12: `NoAdmins` demotes a stored admin to `"user"` at its next sign-in or
  person-token admission.
- APP-13: Resource admission rewrites no role.

The host's store keeps the stored roles. Only a Breaking release that names the
migration of stored accounts changes these values.

- APP-14: A person is a member when one of their groups is the group's path or a
  subgroup of it, compared character for character and by path segment, so
  `/apps/notes/admin` counts for `/apps/notes` and `/apps/notes2` does not.
- **Host duty:** switch Keycloak's group mapper to `full.path` on, because the groups
  claim must carry full paths.
- APP-15: A missing or empty groups claim means no membership.
- APP-16: The membership check runs before any account is looked up or created.
- APP-17: A person removed from the group is refused at their next login while their
  account and data stay.
- APP-18: A person put back into the group returns to the same account.
- APP-19: `app_role` in `webauth.admission` is the membership rule's public form, for
  a second service that verifies the issuer's token itself.

- APP-20: Admission never looks up a username.
- APP-21: Admission has no local active-user flag; disabling people belongs to the
  issuer.
- APP-22: A host store may still reject a new account's name with `UsernameTakenError`.

- APP-23: People who are already signed in keep working until their app session
  ends, because the app checks a session in its own store and never asks Keycloak.
- APP-24: Only when Keycloak fails during the sign-in, or the browser reaches
  Keycloak but the app does not, does the sign-in stop at the app's callback, on the
  host's refusal page.

When Keycloak is down, a new sign-in fails at Keycloak, not at the app.

- APP-25: The sign-in route answers with a redirect to the issuer's sign-in page and
  reaches no issuer endpoint first.

That page does not load, so the person sees the browser's or the proxy's error page, not
the app's. webauth offers no local fallback login. See
[The store decides every request](ARCHITECTURE.md#the-store-decides-every-request).

For the machine callers and the person's token, see
[The host's machine routes](#the-hosts-machine-routes)
and [The person's token on the app's API](#the-persons-token-on-the-apps-api).

- APP-26: Signing out of an app ends its session in that browser at once.
- APP-27: Signing out shows a short page that posts to Keycloak.
- APP-28: Posting that page to Keycloak ends the person's Keycloak session in that
  browser without asking anything.
- APP-29: Each app that Keycloak tells ends all of the person's sessions, on every
  device.
- APP-30: The logout page is `no-store`.
- APP-31: The logout page clears the app's cookies.
- APP-32: The logout page submits itself; where scripts cannot run, it shows one
  button.
- APP-33: If Keycloak is down, the person still leaves the app signed out.

Keycloak tells each app the person signed in to through that Keycloak session. An app
they used only on another device is not told and keeps them signed in there. On their
other devices, the next sign-in asks for no password while that device's own Keycloak
session lasts.

- APP-34: The page sends the client ID, `post_logout_redirect_uri` and the stored ID
  token as `id_token_hint` by POST to Keycloak's end-session endpoint.
- APP-35: No URL carries the token.
- APP-36: Without the session's row (ended by the host, swept, pruned or ended by
  back-channel logout), or with a row that holds no ID token (stored before the host
  held them or opened with `keeps_id_token=False`), the page sends no hint.
- APP-37: Without a hint, Keycloak asks once to confirm while its own session lives.

If the realm key that signed a supplied token has been deleted since, Keycloak shows
an error page instead. See
[Logging out and the ID token hint](ARCHITECTURE.md#logging-out-and-the-id-token-hint)
for the mechanism and its trust boundaries.

## Where the host's own middleware goes

Decided by the head.

- STACK-01: Named in `inside`, or added to the app before `auth.install`, a host middleware
  sits inside the library stack, so a request the library refuses early (400 for a malformed path,
  413 by `Content-Length`, 429, 503, the CSRF 403s, the session gate's 302 and 401) never
  reaches it.
- **Host duty:** put a middleware that must see only admitted requests (session lookups,
  audit) in `inside`.
- STACK-02: Named in `outside`, or added to the app after `auth.install`, a host middleware
  sits outside the library stack and sees every library refusal with its headers already set.
  The request line and the client-address writer stay outermost (PROXY-17, PROXY-19).
- STACK-03: A response or exception that such a host middleware produces itself does
  not carry the library headers.
- STACK-04: The library middleware run the app in the caller's task, so a `ContextVar`
  that the app or an inner middleware sets is visible to an outer host middleware after
  the call returns.
- **Host duty:** write a middleware that must see admitted requests as pure ASGI. A host
  `BaseHTTPMiddleware` or `@app.middleware("http")` makes a response that fails
  mid-stream look complete wherever it sits, and added before the call it also turns the
  413 for a streamed body the route reads into the library 500.
- **Host duty:** a host that relied on `BaseHTTPMiddleware`'s task isolation restores its
  own context, for example by resetting the token it set.

What the installer refuses before any rule or route:

- STACK-08: A request whose route path, the path below `root_path`, carries a control character (U+0000 to U+001F or U+007F) gets 400 with the JSON body `{"detail": "Malformed request path"}` and the security headers.
- STACK-09: The refusal sits directly inside the security headers and ahead of every other library middleware: a refused request spends no rate budget, opens no session lookup, and reaches neither a host middleware added before the call nor a route.
- STACK-10: The refusal reads the path below `root_path`; a control character in `root_path` itself refuses nothing.
- STACK-11: The install always places it. It has no policy and no option, and no host names the class: `auth.install` is the only way to add it, and an app that already carries it, which only another handle installed, is refused (COMPOSE-13).
- STACK-12: The lifespan scope passes, and a WebSocket scope passes once a client is recorded (PROXY-09): no library rule reads a handshake's path, and `authenticate_websocket` decides a handshake.
- STACK-13: A path with a space, a `;`, a trailing slash or a non-ASCII character keeps the answer it has without the refusal.
- **Host duty:** a route takes no control character in its path; free text goes in the query or the body.
- STACK-14: A rate limiter that raises fails closed: each refused request answers 503 with `Retry-After: 5`. The host's log gets one `rate_limit_backend.failed` line at ERROR when the limiter first raises, and one `rate_limit_backend.recovered` line at INFO when it next answers; refusals in between log nothing (fields: [What webauth logs](#what-webauth-logs)). The state is per process, so each pod logs its own outage. A host whose backend raises from a bug logs its own traceback; watch the limiter's health through the host's own check.
- **Host duty:** a host that builds `RedisRateLimitBackend(redis, key_prefix)` of `webauth.rate_limit` passes a `key_prefix` of its own, and a Redis client with short timeouts and few retries. The client is the synchronous `redis.Redis`, not the one of `redis.asyncio`, against Redis 5.0 or later, or Valkey.
- STACK-16: A store, or a transaction's entry or exit, that cannot reach its backing store raises `webauth.ports.StoreUnavailableError` (the port's duty; see [Proving a store adapter](#proving-a-store-adapter)), and webauth answers it 503 with `Retry-After: 5` and `{"detail": "Store unavailable"}`.
- STACK-17: That 503 carries no traceback, token or session id, and webauth sends it wherever the error leaves a transaction before the response has started.
- STACK-18: It covers both gates (an optional session path too, which never reads it as signed out and never runs the route), the bearer gate's person paths, `current_user`, the host's `inside` entries and its routes.
- STACK-19: The sign-in callback sends the 503 with the deletion of its pending-login cookie, and the logout sends it without clearing a session cookie so a retry can end the session.
- STACK-20: The back-channel logout keeps its empty 400 (OpenID Back-Channel Logout 1.0, section 2.8) and logs no traceback. Neither it, the callback nor the logout re-raises the error.
- STACK-21: A failure that is no `StoreUnavailableError` stays a 500 with its traceback, except at the back-channel logout, which keeps its empty 400 (SIGNIN-50).
- STACK-22: webauth sets no session cookie on a failure, replays nothing and promises no rollback. `Retry-After` is no promise that a consumed callback is safe to replay: a person starts a new sign-in.
- STACK-23: `authenticate_websocket` raises to the host, which closes the socket. The host's `outside` middleware and its background calls to `current_groups` or `fresh_access_token` are no part of the stack's answer.
- The library never commits, so the host's transaction decides what an aborted one keeps: its exit unwinds first, a transactional host rolls back, a per-call store keeps its earlier writes, and a failed commit leaves the outcome uncertain.

What the installer applies when the host passes none:

- STACK-05: The policy's default budget is 600 requests per 60 seconds per address unless the host names one, and the installer applies that policy when the host passes none; that budget is named "default", so a host rule takes another name unless the host names its own default.
- **Host duty:** a host behind a shared proxy address, where many people share one budget (PROXY-06), passes its own policy.
- STACK-06: Without a `body_size`, and in a `BodySizePolicy` that names no default, the body limit is 4 KiB unless the host names another; a larger body gets 413.
- STACK-07: Without a `permissions_policy` the header turns off `camera`, `microphone`, `geolocation` and `display-capture`.

What a host adds to the security headers:

- STACK-15: `SecurityHeadersPolicy.content_security_policy` is the policy of every answer. A host that serves a path with its own policy, for example a sandboxed mount framed by the same host on an opaque origin that needs `sandbox allow-scripts; frame-ancestors 'self'`, passes `content_security_policy_rules`, a tuple of `ContentSecurityPolicyRule(paths, value)` shaped like `cache_control_rules`: the first rule whose `PathRules` match the route path wins, and every other path keeps the default. The rule's value is checked as a header field value when it is built. `X-Frame-Options` follows the policy the answer leaves with (a rule without `frame-ancestors` keeps `X-Frame-Options: DENY`), and the sign-out page keeps its own policy. Admission of the path stays the host's (`SessionGate`), and webauth sets no `Access-Control-*` header.

**STACK-02, in detail.** Such a middleware is the place for access logs and metrics. The install or `web_auth_front` places the request line and the client-address writer.

## What webauth logs

Decided by the head.

Every line webauth writes goes through the standard-library logger `webauth` or one below it, with a literal `<noun>.<verb_past>` event as the message and its values as scalar fields in `extra=`, as the fleet logging standard of [logline](https://github.com/overnightworks/logline) asks. A host sets the level of webauth's lines on `webauth` and tells one line from another by its event; the names below `webauth` follow webauth's modules and are no contract. A host that calls logline's `configure` gets each line as one JSON record. webauth depends on `overnightworks-logline` as a version range by name, so the host pins its git tag and the tag must lie in that range. No line webauth writes carries a traceback, a message, an address, a path, a header, a token or a key; the request line below is logline's own.

- LOG-01: `rate_limit_backend.failed` (ERROR) carries `error_type`, the exception's class name; `rate_limit_backend.recovered` (INFO) carries `refused_count`, the requests refused meanwhile.
- LOG-08: `session_store_connection.failed` (ERROR) carries `error_type`, the class name of the raised error's `__cause__` when it has one, else of the error itself; `session_store_connection.recovered` (INFO) carries `refused_count`, every failure noted during the outage, a back-channel logout's 400 included, not only the 503s. The failed line is written only for a `StoreUnavailableError`, never for another store failure such as a `SessionStoreError`, which stays a 500 with its traceback. An outage opens when a `StoreUnavailableError` leaves a transaction of the handle, at its entry, in its block or at its exit (an error the host's exit suppresses opens none and closes none), and ends at the next clean exit of either transaction; a request that touches no store ends nothing, and concurrent failures open one outage. The state is per handle and per process, so each pod logs its own. No line carries an error text, token or session id.
- LOG-02: `bearer.refused` is written at INFO and carries `reason`, the refusal case, and, when the token was refused, `oidc_reason` and `token_rejection` when one applies.
- LOG-03: `key_set_refresh.failed` (WARNING) carries `reason`, the code of why the fetched key set was refused (for example `not-json`, `duplicate-key-id`, `key-too-short`), and no error class. A refresh that failed because the fetch failed writes no such line: the fetch's own `key_set_fetch.ended` line (LOG-05) already records that failure.
- LOG-04: `forwarded_for.ignored` (WARNING) carries `reason`: `not-an-address` when the nearest entry of the chain is no address, `too-many-trusted-hops` when more trusted hops follow in a row than the bound. Behind uvicorn's own proxy-header handling (its default `--proxy-headers` with `forwarded-allow-ips`), uvicorn rewrites the peer from `X-Forwarded-For` before webauth sees it, so `TrustedProxies` and this line apply only when the host turns uvicorn's handling off.
- LOG-05: The calls to the issuer each write one `.ended` line through logline's `StepTimer`: `key_set_fetch.ended`, `provider_metadata_fetch.ended` and `token_request.ended` carry `duration_ms`, `outcome`, `status` once the origin answered, a `reason` code when the call failed (`unreachable`, `tls-failed`, `timed-out`, `broken-off` or `too-large`) or the origin answered a status it does not accept (`status-not-accepted`, outcome `refused`, at INFO), and `error_type`, the class name of the transport error, when the call failed on one (an answer past the size limit fails as `too-large` with no error). An exception other than an `OSError` that the host's propagator raises inside the call propagates unchanged from it, its line `failed` with its class as `error_type` and no `reason`, so the verifier, discovery or the sign-in fails with it and it is no failure of the fetch; an `OSError` fails the call like a transport error (the reason by its class, `broken-off` for most). A failed key-set fetch is a WARNING, since the verifier goes on with the key set it holds; a failed provider-metadata fetch is an ERROR, since the host cannot start without it, and so is a failed token request. No line carries the URL, the document or a secret.
- LOG-13: The account's read and write each write one such line, `account_read.ended` and `account_write.ended`, with the fields and reasons of LOG-05; a failed one is an ERROR.
- LOG-12: Each call of LOG-05 and LOG-13 accepts status 200 alone, the account write 204 alone. The token request still hands any other answer to its caller, status and body, unless it is a redirect or past the size limit.
- LOG-06: The request line, `request.ended`, is written by logline's `RequestLineMiddleware`, which the install or `web_auth_front` places outermost (PROXY-17, PROXY-19); the host adds no request line, no writer, no `set_client_ip` and no `set_sub`.
- LOG-07: The sign-in callback writes one line for its outcome, `sign_in.refused` or `sign_in.completed`, both at INFO. Logout and back-channel logout write no line of their own.
- LOG-09: `sign_in.refused` carries `reason`, the value of the refusal's `OidcRefusalReason` or `AdmissionRefusal` (renaming a value is Breaking); `token_rejection` when the verifier rejected a token; `idp_error`, the refusal's `idp_error`, when the issuer named a well-formed one (REFUSE-29).
- LOG-10: `sign_in.refused` carries no identity, token, username or return path (REFUSE-27). `sign_in.completed` carries `sub`, the value `set_sub` gets, and nothing else.
- LOG-11: Every refusal writes its line once, before the host's `refused` hook runs, also when the hook raises; a failure that becomes the plain 500 writes no sign-in line.

**LOG-06, in detail.** The host still calls the `configure` of logline's `RequestLineMiddleware`. The writer gives the line its `ip` and webauth's stack gives it `sub`. `ip` is the client address `TrustedProxies` resolves (the rightmost hop no entry vouches for), set for every http request and every WebSocket the writer wraps, so a proxied preflight, an outer router's own 404 and 405, every refusal of the stack and an exempt path carry it; a WebSocket's line carries it on logline 1.0 and later, since below that a WebSocket has no line. `sub` is the `id` of the account `admitted_user` returns: the session gate sets it for a live session on a gated or optional path, the bearer gate for the account behind a token on a person path or at a protected resource, and the sign-in callback sets it once it has signed a person in, so the callback's own line carries the new person, and `current_user` sets it for the account it resolves, so a route guarded by `current_user` alone, with no `SessionGate`, carries it too. `authenticate_websocket` sets it for the account it admits, so a WebSocket's line carries the person, and a refused handshake's line has `sub` `null`. `admit_session` takes no connection and sets no `sub`: a host that admits a socket through it calls logline's `set_sub` itself, or uses `authenticate_websocket`. A request with no admitted account, and a machine admitted on a machine path (a `BearerCaller`, no account), has `sub` `null`.

## What an issuer call carries

Ruled by the operator.

The operator ruled TRACE-01; no other sentence of this section is ruled.

The key-set fetch, the provider-metadata fetch, every token-endpoint POST and the account's read and write carry the caller's trace context, so the issuer's side of a sign-in, a refresh or a workload grant joins the trace.

- TRACE-01: Inside a trace each call carries `traceparent`, and `tracestate` when the context has one; outside a trace nothing is added and the request is the one it was before. logline's `configure` (1.11 or later) carries it on every outgoing `http.client` request, which urllib3 sends through; webauth sets no propagator, creates no span and injects nothing, so a host that never calls `configure` sends no trace context or baggage on issuer calls.
- TRACE-02 (retired).
- TRACE-03 (retired).
- TRACE-04 (retired).

What the carrier writes beside the headers webauth fixes, and what a propagator that raises does, are logline's: see [logline's host contract](https://github.com/overnightworks/logline/blob/main/docs/host-contract.md#outgoing-calls).

## CSRF origin

Ruled by the operator.

The operator ruled CSRF-01, CSRF-03, CSRF-04, CSRF-05, CSRF-06, CSRF-07, CSRF-08, CSRF-09, CSRF-10, CSRF-11, CSRF-12, CSRF-13, CSRF-14, CSRF-15, CSRF-16 and CSRF-17; no other sentence of this section is ruled.

- CSRF-01: Every app supplies `csrf_origin=CsrfPolicy(...)` when installing the
  middleware.
- CSRF-02: An install without it is refused.
- CSRF-03: There is no frontend CSRF-token obligation.
- CSRF-04: A state-changing request (POST, PUT, PATCH or DELETE) needs trustworthy
  provenance regardless of its body or content type.
- CSRF-05: `Sec-Fetch-Site: same-origin` passes.
- CSRF-06: `same-site` or an absent Fetch Metadata header falls back to `Origin`.
- CSRF-07: Every other Fetch Metadata value is refused.
- CSRF-08: Without either header the request is refused.
- CSRF-09: `Referer` is never read.

- CSRF-10: Only verified bearer admission (on a machine path or a person path) and the
  sessionless server paths the host names in `CsrfPolicy.exempt` bypass this check.
- CSRF-11: An adjacent path is still checked.

- CSRF-12: The `Origin` fallback matches exact hosts in
  `WebAuthConfig.allowed_hosts_exact`, never host patterns; its docstring owns port
  matching.
- CSRF-13: With `cookie_secure` on, the origin must use HTTPS; with it off, the scheme
  is not compared.
- CSRF-14: A repeated `Origin` header counts as foreign.
- CSRF-15: These three also hold for WebSocket handshakes, which check `Origin`
  directly.

- CSRF-16: webauth supports the current releases of Chrome, Edge, Firefox and Safari
  (macOS and iOS).
- CSRF-17: On every request whose method is not GET or HEAD, each sends `Origin`,
  possibly `null`, and, to an HTTPS app, `Sec-Fetch-Site`.
- CSRF-18: `WebAuthConfig` refuses an `allowed_hosts_exact` entry that no `Origin` can match,
  with a `WebAuthSettingError` naming `allowed_hosts_exact`.
- CSRF-19: An entry is a lower-case hostname or an IPv6 address in brackets, with an optional
  port, as an `Origin`'s host reads; an empty entry, `*`, an origin, a path or userinfo is none.

## Signed out and refused

Ruled by the operator.

The operator ruled the opening paragraph and the host duty after it, REFUSE-01, REFUSE-02, REFUSE-03, the first sentence of the ruled deviation after REFUSE-03, REFUSE-04 and the host duty after it, REFUSE-05, REFUSE-06, REFUSE-07, REFUSE-08, the lead-in of the machine table, REFUSE-09, REFUSE-10, REFUSE-11, REFUSE-12, REFUSE-22 and the host duty after it, REFUSE-23 and the host duty after it, REFUSE-24, REFUSE-25, REFUSE-26, REFUSE-27, REFUSE-28, the host duty after it that names page choice and presentation, and the paragraph that closes the section; no other sentence of this section is ruled.

Every app shows signed-out and refused people the same way. This is the rule
every app follows; [the session gate](ARCHITECTURE.md#the-session-gate) enforces it.

- **Host duty:** a host without the gate follows this rule itself.
- REFUSE-01: A page without a session sends the browser straight to the app's start
  route, with `next` naming the page.
- REFUSE-02: The person then lands there after signing in.
- REFUSE-03: The start route reads `next` as the path to return to, and the callback
  sends the browser to it when it is a same-origin path of the app, otherwise to the
  app root. See [The sign-in routes](#the-sign-in-routes) and, for the rule the return
  path must pass, [The return path](ARCHITECTURE.md#the-return-path).
- **Ruled deviation:** a call-mode framed table page whose session check answers 401 never navigates to the start route; it reloads, the gate leads the frame to skat's call sign-in page, and one tap on Log in there signs in again through a separate window and brings the frame back to the table, and the frame is never left blank. skat's head owns it; it holds while the issuer refuses to be framed, which is why that page signs in through a separate window; a second app framed the same way makes it a case of REFUSE-01. The same gate path also leads a first framed load there.
- REFUSE-04: An API call without a session gets 401.
- **Host duty:** the app's UI navigates to its start route when an API call gets 401.
- REFUSE-05: For a server-rendered host, `SessionGate.login_redirect` makes the
  redirect-or-401 split; `current_user` alone never redirects. See
  [The session gate](ARCHITECTURE.md#the-session-gate).
- REFUSE-06: To keep the deep link, only request-address construction may prepend
  `root_path`.
- REFUSE-07: The start route never prepends `root_path` to an explicit `next`.
- REFUSE-08: A machine route (see [The host's machine routes](#the-hosts-machine-routes))
  never answers with a redirect.

  A machine route answers 401 with a `WWW-Authenticate: Bearer realm="admin"` challenge,
  and 403 for a valid token without the admin group:

  | ID | Case | Status | `WWW-Authenticate` | `detail` |
  |---|---|---|---|---|
  | REFUSE-09 | no credentials | 401 | `Bearer realm="admin"` | `Authentication required` |
  | REFUSE-10 | malformed request (repeated or combined `Authorization`, or `access_token` in the query beside an `Authorization: Bearer`; in the query alone it is no credential) | 401 | `Bearer realm="admin", error="invalid_request"` | `Invalid request` |
  | REFUSE-11 | invalid token (any verification failure, an unavailable key set included) | 401 | `Bearer realm="admin", error="invalid_token"` | `Invalid token` |
  | REFUSE-12 | valid token, not an admin | 403 | `Bearer realm="admin", error="insufficient_scope"` | `Admin access required` |

  A **person path** (see [The person's token on the app's API](#the-persons-token-on-the-apps-api))
  answers a bearer credential as follows; the challenge names `realm="api"` only where
  no credential was sent:

  | ID | Case | Status | `WWW-Authenticate` | `detail` |
  |---|---|---|---|---|
  | REFUSE-13 | no bearer credential, refused by the library for want of a session (`current_user`, `admin_user`, the session gate) | 401, or the 302 a navigation gets under the session gate's `login_redirect` | `Bearer realm="api"` on the 401 | the session refusal's own |
  | REFUSE-14 | malformed (as above) | 401 | `Bearer error="invalid_request"` | `Invalid request` |
  | REFUSE-15 | invalid token (any verification failure, a foreign audience and an unavailable key set included) | 401 | `Bearer error="invalid_token"` | `Invalid token` |
  | REFUSE-16 | valid token, not a member of the app | 403 | `Bearer error="insufficient_scope"` | `No access` |
  | REFUSE-17 | valid member token, the store refuses the new username | 403 | none | `Login failed` |
  | REFUSE-18 | token person refused by `admin_user` | 403 | `Bearer error="insufficient_scope"` | `Admin access required` |

- REFUSE-19: A cookie person refused by an admin reader on a person path keeps the
  403 without a challenge,
- REFUSE-20: and a path outside the person paths keeps its answers.

  The 401 challenge follows RFC 7235 section 3.1 and RFC 6750 section 3; a malformed
  header answers 401, not the 400 RFC 6750 section 3.1 recommends, as the machine paths do.

- REFUSE-21: A host's own 401 on a person path carries no challenge unless the host
  adds it.
- REFUSE-22: Public paths are the exception: they need no session and do not redirect.
- **Host duty:** each app names its own public paths.
- REFUSE-23: The page after signing out is the app's `post_logout_redirect_uri`.
- **Host duty:** the page after signing out never redirects by itself.
- REFUSE-24: "No access" is for `AdmissionRefusal.NOT_A_MEMBER`;
- REFUSE-25: "Login failed" is for an `OidcRefusal` and for
  `AdmissionRefusal.FOREIGN_ISSUER` and `USERNAME_TAKEN`, which are setup errors, not
  missing rights.
- REFUSE-26: Both types reach the host's `refused` hook inside a `SignInRefusal`, whose
  `page` is this mapping; see [The sign-in routes](#the-sign-in-routes).
- REFUSE-27: A refusal carries no identity.
- REFUSE-28: A `NOT_A_MEMBER` login stores no session.
- REFUSE-29: `OidcRefusal.idp_error` is an `IdpErrorCode` or `None`: the issuer's registered
  error code (RFC 6749 sections 4.1.2.1 and 5.2, OpenID Connect Core section 3.1.2.6, RFC 8693
  section 2.2.2), `IdpErrorCode.OTHER` (`_OTHER`) for any other well-formed code, since the
  callback's query is the visitor's, and `None` when the issuer named none or a malformed one.
  Narrowing the type from `str | None` is Breaking for a host that handed the field on as a
  plain string; a host comparing it with strings keeps working, since a `StrEnum` equals its
  string. Removing or renaming a member is Breaking.
- **Host duty:** page choice and presentation.
- **Host duty:** give the three pages (logged out, no access, login failed), their
  wording and their ways out, the sign-in pattern of
  [ui-style](https://github.com/overnightworks/ui-style); take the colours from the
  app's own tokens.

A refusal carries no identity, so the page has no name to show. A `NOT_A_MEMBER` login
stores no session, so signing out from "no access" follows the missing-ID-token case in
[Signing out](#what-every-app-gets).

## The host's machine routes

Ruled by the operator.

The operator ruled MACHINE-01 to MACHINE-06, MACHINE-24 and MACHINE-25; no other sentence of this section is ruled.

hal is the operator's CLI for calling an app's machine routes with a bearer
token. It calls them with the access token Keycloak issued it in `Authorization: Bearer`.

- **Host duty:** A host declares its machine (admin) paths once. `BearerGate` is passed to
  `auth.install(app, bearer=..., people=...)`; it holds `MachinePaths(paths, authorized_parties)`: the paths
  (`PathRules`) and `AuthorizedParties`, the `azp` values (hal's client ids) the host admits on
  them, read from configuration. The install verifies tokens with the handle's relying party and
  decides the admin role by the handle's `oidc.groups` (COMPOSE-19).

- MACHINE-01: A route reads the admitted caller with `Depends(bearer_caller)`;
  `BearerCaller.subject` is the token's `sub`.
- MACHINE-02: The caller carries no account and no role.
- MACHINE-03: Admission is opt-in.
- MACHINE-04: Admission opens no session.
- MACHINE-05: Admission sets no cookie.
- MACHINE-06: Bearer requests share the per-address rate limits of browser requests.

- **What passes.**
  - MACHINE-07: A token passes only as an RS256 `at+jwt`.
  - MACHINE-08: A token passes only from the app's issuer.
  - MACHINE-09: A token passes only if its only `aud` is the app's client.
  - MACHINE-10: A token passes only if its `azp` is allowed.
  - MACHINE-11: A token passes only if its `groups` hold the admin group or a group below it.
  - MACHINE-12: Nothing is created or provisioned.
  - MACHINE-13: webauth emits no event.
  - **Host duty:** The host audits the admitted call itself (subject, route, outcome), except on the people routes (PEOPLE-13).
- **What it replaces.** On a gated path:
  - MACHINE-14: The cookie decides nothing.
  - MACHINE-15: The CSRF check decides nothing.
  - MACHINE-16: The session gate decides nothing.
  - MACHINE-17: Every answer is `no-store`.
  - MACHINE-18: webauth sets no cookie.
  - MACHINE-19: `admitted_user` returns `None`, whatever cookie the request carries.
  - MACHINE-20: `session_id_from_request` answers `None`, whatever cookie the request carries.
  - MACHINE-21: The same rate limit applies: the installer always installs one.
  - MACHINE-22: A flood of invalid tokens is bounded only by that rate limit.
  - MACHINE-23: A session dependency (`current_user`, `admin_user`) on a
    machine path raises, so the library answers 500.
- **Token lifetime.**
  - MACHINE-24: A block at Keycloak reaches the gate only when the token expires, plus the leeway.
  - MACHINE-25: Signing out of a browser leaves the token valid.
- **The paths** are written as every other policy's are; the `PathRules` docstring says how.
  - **Host duty:** The paths must cover every machine route, a prefix being the safe form.
  - MACHINE-26: Every method is gated, `OPTIONS` included.
  - **Host duty:** A CORS preflight is the host's own layer outside the stack.
  - MACHINE-27: A path that machine paths and person paths both select is a machine path.
- **Mounts and sockets.**
  - **Host duty:** Install the gate on the app that serves the machine routes.
  - MACHINE-28: A sub-app mounted below a gated path keeps its own CSRF check.
  - MACHINE-29: A sub-app mounted below a gated path keeps its own session gate.
  - MACHINE-30: The `bearer_caller` of a route in such a sub-app raises, and so do the session readers there (`current_user`, `admin_user`, `admitted_user`).
  - MACHINE-31: WebSocket scopes are not gated.

## The people routes

Ruled by the operator.

The operator ruled PEOPLE-05, PEOPLE-07, PEOPLE-09, PEOPLE-10, PEOPLE-11, PEOPLE-12 and PEOPLE-13, with the "in detail" paragraphs of those IDs, and the host duties that say how `erase` keeps files findable, what `stop_work` does, that a late session must not outlive the account, and that no record of the host names the caller or the subject; no other sentence of this section is ruled.

`auth.install(app, bearer=..., people=...)` answers platform's `GET /api/admin/people/{subject}/export` and `DELETE /api/admin/people/{subject}` for an app that keeps data about people. [Platform's `docs/people.md`](https://github.com/overnightworks/platform/blob/main/docs/people.md) owns every shape the routes answer; this section restates none. webauth writes the routes, their caller check, the ZIP with its `export.json`, both erasure bodies and the person's sessions. The host supplies everything else it holds about the person through `webauth.ports.PersonHoldings`. The install registers both routes together.

- **Host duty:** pass the host's `PersonHoldings` as `people` to `auth.install(app, bearer=..., people=...)`, with a `BearerGate` whose `MachinePaths` select `PEOPLE_PATH_PREFIX` and whose authorized parties name the client platform's people command uses. A host without platform's people client passes `people=None`, and the routes do not exist.

- **Host duty:** a host that keeps files of a person hands each one to the export as a `HeldFile`, and lists one it leaves out in `withheld`.

- PEOPLE-01: Routes admit only the caller the bearer gate admitted on a machine path (`bearer_caller`), and answer ahead of the host's earlier routes. The export answers `GET` only (`HEAD` gets 405, no body, no host call), the erasure `DELETE` only.
- PEOPLE-02: `install` refuses before the app changes: `people` for a handle built with `oidc=None`; `bearer.machine_paths` when the bearer is `None` or its machine paths do not select both routes; `oidc.groups.login_group` for a login group that is not `/apps/<name>`.
- PEOPLE-03: The bearer gate checks the caller as on every machine path (MACHINE-07 to MACHINE-11, REFUSE-09 to REFUSE-12), and a session cookie decides nothing. No request provisions an account (MACHINE-12). Every answer is `no-store` (MACHINE-17).
- PEOPLE-04: `app` is the `<name>` of the login group `/apps/<name>`, and `subject` is the path segment, handed to the host and to the session store unchanged.
- PEOPLE-05: The export answers a ZIP that holds the host's files under `files/` and, as its last member, `export.json`, with the shared keys of `docs/people.md`, the host's `data`, `files` and `withheld`, and the person's sessions with their withheld secrets.
- PEOPLE-06: A `datetime` inside `data` is written in RFC 3339, UTC, with `Z`, and `HeldExport` refuses at construction (`ValueError`) any value outside `ExportValue`.
- PEOPLE-07: `dry_run` absent or `false` erases and `true` counts. Any other value, an empty or a repeated one answers 422 and calls no host method.
- PEOPLE-08: A dry run reads the person's sessions in one sign-in entry, then calls `census` after leaving it, in one worker call. It never enters `stop_work`, never waits on running work and changes nothing.
- PEOPLE-09: A real erasure runs as one worker call inside a shielded cancel scope, so a cancelled or disconnected request does not interrupt it.
- PEOPLE-10: Both erase bodies list `session` first under `kinds`, then the host's kinds; `affects_others` is the host's. A complete erasure answers 200 without `leftover`; an `ErasureIncomplete` answers 500 with the same body plus `leftover`, `[]` when it names nothing.
- PEOPLE-11: An erase answers 503 (STACK-16) for a `StoreUnavailableError` only before work was blocked or cancelled: in a dry run, in `census` and in `stop_work`'s entry. A later failure answers the plain 500, since a 503 promises that nothing changed.
- PEOPLE-12: A host's words are lowercase (`[a-z][a-z0-9_-]*`) and none that webauth writes itself, and the records raise `ValueError` at construction for a break, so a host's own tests fail before an irreversible erasure runs.
- PEOPLE-13: Each call writes one `people_export.ended` or `people_erasure.ended` line that carries neither the subject nor the caller, and the routes take no host audit of the call.
- PEOPLE-14: `webauth.people.PEOPLE_PATH_PREFIX` owns `/api/admin/people/`, the prefix the routes mount below; a host builds `bearer.machine_paths` from it. Every answer is `no-store`, ahead of the host's `cache_control_rules`, which need no `no-store` rule for these paths.
- PEOPLE-15: `HeldFile.open` is called after `export` has returned, at most once, and a file is opened, read and closed on worker threads, not always the same one.
- **Host duty:** for a subject the host holds nothing of, `export` answers empty data, no files and no withheld kinds, `census` and `erase` answer zero counts, and none creates an account. A subject whose account is gone but whose files remain is one the host still holds something of.
- **Host duty:** `census` and `erase` count only what still names the person, so a second dry run after a complete erasure reads zero.
- **Host duty:** `erase` deletes the files before the rows that locate them, or keeps them findable through a per-person directory. The order of everything else, the account included, is the host's.
- **Host duty:** `stop_work` blocks new work for the person, cancels queued and retrying work, waits at most 60 seconds, and yields the busy kinds or `()`. It lifts the block at its exit, also when the block raised, and holds no sign-in entry and not the lock `SignInTransaction` takes, because the frame enters one inside the block. Its cancellation may commit on its own, so its enter raises `StoreUnavailableError` only before it has blocked or cancelled anything, and any other error after that.
- **Host duty:** `erase` runs after the frame's session entry has exited, so it may take the host's own sign-in lock. A session that arose after the session step must not outlive the account: the account's delete cascades to it (PGSTORE-01), or the delete fails on the foreign key of the late session, so that a repeat ends it.
- **Host duty:** `census` never waits, changes nothing and lists running work as a kind.
- **Host duty:** no record of the host names the caller or the subject.
- **Host duty:** the host's own document names its kinds, its withheld kinds and the copies it cannot trace.
- **Host duty:** `export` and `census` run on one of webauth's worker threads after the frame has left its session entry, so each may take the host's own sign-in lock. A host whose state is bound to the event loop reaches it with `anyio.from_thread.run`; `stop_work` that waits holds one pool thread for up to 60 seconds.
- **Host duty:** what `HeldFile.open` opens may be read for as long as the caller takes to download. It holds no transaction, no lock and no database connection. A file that is gone by then raises. What `open`, the read or the close raises names no path, key or subject, its cause included, because the server logs it with its traceback: a plain `FileNotFoundError` carries the path, so the host raises an error of its own `from None`.

**PEOPLE-02, in detail.** The error is a `WebAuthSettingError` naming the setting. "Selects both routes" is decided by asking the bearer's `PathRules` about both paths (`/api/admin/people/{subject}/export` and `/api/admin/people/{subject}`) with one fixed subject: a rule that selects that subject only leaves a real request unselected, `bearer_caller` raises, and the route answers 500 and stays closed. The admin group is trusted as the contract's admin right; `AdmissionConfig` requires it to lie below the login group.

**PEOPLE-05, in detail.** `exported_at` is `config.wall_clock` in whole seconds. `data` is the host's `HeldExport.data` plus `sessions` when the person has any, each with `started_at`, `expires_at`, `account_language` and `account_theme`, oldest first. `files` lists each `HeldFile` in the host's order as `path` (`files/` and the host's path), `kind` and `bytes`; it is `[]` for a host without files. `withheld` is the host's list plus `session_id`, `refresh_token` and `id_token`, each with reason `secret`, counting the sessions that hold one and listed only when the count is above zero. A subject of whom webauth and the host hold nothing gets empty `data`, `files` and `withheld`. The session read takes one `stores.sign_in` entry; the host's `export` follows after the frame has left it, and one worker call does both and writes `export.json`. A `StoreUnavailableError` from either answers the 503 of STACK-16 before any byte of the ZIP is sent, and any other failure answers the plain 500. Then the ZIP streams, one file open at a time, and no file is held whole in memory. A file whose reader raises, ends before its declared `bytes` or gives more ends the stream: the connection closes without a proper end, the ZIP has neither `export.json` nor a directory, and the caller repeats the export. webauth sets no limit on size or duration. A download that breaks off ends without HTTP's proper end and without the ZIP's own complete directory. A complete `export.json` is written only after every file was written whole. The caller judges by the proper end of the answer first: a host's file may itself be a ZIP, which a reader that ignores the cut can open in its place.

The caller sees a broken download's missing end only if the host's own middleware keeps the duty on pure ASGI under [Where the host's own middleware goes](#where-the-hosts-own-middleware-goes).

**PEOPLE-06, in detail.** A `datetime` keeps its sub-second part when it is not zero. Any `Mapping` with `str` keys is written as an object in its iteration order; only lists and tuples are sequences. `HeldExport` refuses `bytes`, `bytearray`, a set, a `UUID`, a `Decimal`, a plain `Enum`, a `date` without time, a naive `datetime`, a non-finite float and a non-`str` key. The writer is strict as well: anything that slips through answers the plain 500, and no ZIP leaves.

**PEOPLE-09, in detail.** In that call the frame enters `stop_work`; when it yields busy kinds it builds the 409 and has changed nothing; otherwise it ends every session of the person in one sign-in entry and leaves it, calls `erase`, builds the answer and leaves `stop_work`. `stop_work`'s enter, the session entry, `erase` and `stop_work`'s exit share one thread, so a thread-bound lock taken in `stop_work` is safe to re-enter in `erase`. The block lifts once the answer is built, just before it is sent; holding it longer would carry a thread-bound lock across an await. The shielded scope also covers a task the host's `erase` starts with `anyio.from_thread.run`, which belongs to the request's own scope; the request's cancellation takes effect at the next await after the call. The 409 carries `Retry-After: 60`, the bound of `stop_work`'s wait, and the `busy` body of `docs/people.md`. The session count is the number of sessions the frame ended; a second dry run reads `session` as 0.

**PEOPLE-11, in detail.** The sessions already ended stay ended and a repeat finishes the erasure. A failure of `stop_work`'s exit after a complete erasure answers the plain 500, and a dry run then shows what is left. A bad `dry_run` answers 422 before any store is reached and before any host method, after the bearer gate's 401 and 403.

**PEOPLE-12, in detail.** webauth writes the `sessions` key of `data` (`SESSIONS_DATA_KEY`), the `session` kind of an erasure's `kinds` (`SESSION_KIND`) and the withheld kinds `session_id`, `refresh_token` and `id_token` (`SessionSecretKind`); `HeldExport`, `Withheld` and `KindCount` refuse them, and `Withheld.count` and `KindCount.count` refuse a number that is no whole number from 0 up. `OthersCount` and `Leftover` refuse a kind that is not a lowercase word, and `Leftover` a `path` that is absolute or holds `..`. The frame writes its own entries directly into the body, not through these records. `HeldFile` refuses a `kind` that is not a lowercase word, `bytes` that is no whole number from 0 up, and a `path` that is empty, absolute or has a part outside `[a-z0-9][a-z0-9._-]*`; `HeldExport` refuses two files with one path, and a file whose path is a folder of another's.

**PEOPLE-13, in detail.** The line comes from logline's `StepTimer` (LOG-05): `duration_ms`, `outcome`, `error_type` for a failure, and for an exported one `sessions`, `withheld` and `archive_bytes`, the counts of sessions and withheld entries and the size of the ZIP. The export's line is written when the download ends. One that breaks off on a failure is `failed` with the `error_type`, one whose caller leaves before webauth handed the last byte to the server is `cancelled`, and neither carries `archive_bytes`. `ok` says that byte was handed over, not that the caller received it. No line names a file. A call whose `dry_run` is bad writes the line with `outcome` `refused` and `reason` `dry_run`, and no `dry_run` field. An erasure line otherwise carries `dry_run`, `sessions`, `items` and `others` (the totals of the host's kinds and of its `affects_others`), `busy` for a 409 (`outcome` `refused`) and `leftovers` for an incomplete erasure (`outcome` `failed`). The MACHINE host duty "The host audits the admitted call itself" does not apply here, because `docs/people.md` says the app's record "names neither the caller nor the person".

## The person's token on the app's API

Ruled by the operator.

The operator ruled TOKEN-01, TOKEN-02, TOKEN-06, TOKEN-07, TOKEN-08, TOKEN-09 and TOKEN-10; no other sentence of this section is ruled.

- TOKEN-01: A token created through hal can call an app's ordinary API with exactly the rights of
  the person behind it, deletion included.

- TOKEN-02: No layer sits on top of the person's rights.

- **Host duty:** Name the API paths in `PersonPaths(paths, authorized_parties)` and pass
  it as `BearerGate(person_paths=...)`.

- TOKEN-03: `machine_paths` may then be left out.

- TOKEN-04: A gate needs one kind of path.

- TOKEN-05: A `NoAdmins` app may name person paths alone.

- TOKEN-06: On such a path `Authorization: Bearer` is the account behind the token: `current_user`,
  `admin_user` and `admitted_user` return it as they return the browser's person,
  and no host route changes.

- TOKEN-07: A token carries the rights of the identity behind it and the app checks it as it
  checks the browser.

- TOKEN-08: Ordinary routes admit tokens issued to the hal registration, the same way in every app.

- TOKEN-09: Whoever holds the operator's token may do what the operator may.

- TOKEN-10: That holds with no extra security layer.

- **Which paths.**
  - TOKEN-11: Only the paths the host names take a token: an API route outside `PersonPaths` is
    not reachable by token.
  - TOKEN-12: A path neither rule selects is untouched.
  - TOKEN-13: A route that takes a foreign secret in `Authorization: Bearer` (a webhook) keeps
    working.
  - TOKEN-14: A request with no bearer credential (no header, another scheme such as `Basic` or
    `DPoP`, or `access_token` only in the query) is decided by the cookie as on any other path.
  - TOKEN-15: A bearer credential is judged by the token and never falls back to the cookie.
- **The account.**
  - TOKEN-16: The verified `sub` is admitted by the same `app_role` and the same account step as
    a browser sign-in; a `sub` that is not a non-empty string of valid text never reaches it, the verifier
    refuses it as CALLER-26 says.
  - TOKEN-17: Every token request enters the host's serialized `SignInTransaction` once.
  - TOKEN-18: A person outside the app's login group is refused before any store is touched.
  - TOKEN-19: An unknown subject gets an account of the kind `PERSON` with the token's `preferred_username` (the
    subject when it carries none) and `USER_CREATED`.
  - TOKEN-20: A known subject keeps its account.
  - TOKEN-21: Its role follows the token's groups, written and recorded as `ROLE_CHANGED` when
    it differs, exactly as at sign-in.
  - TOKEN-22: No session is created.
  - TOKEN-23: Nothing is committed here: durability is the exit of the host's transaction.
  - TOKEN-24: A store, audit or exit failure is the library 500, except a `StoreUnavailableError`, which is the 503 of STACK-16.
  - TOKEN-25: No issuer call happens inside the block.
- **Clients.**
  - TOKEN-26: Each kind of path names its own `AuthorizedParties`, so a client admitted on the
    person paths is refused on the machine routes unless `MachinePaths` lists it too, and the
    other way round.
  - TOKEN-27: No empty set admits anybody.
- **No origin, no cookie.**
  - TOKEN-28: A verified token request bypasses the CSRF origin check, so a CLI needs no
    `Origin`.
  - TOKEN-29: A cookie-only request is checked as before.
- **The cookie beside a token.**
  - TOKEN-30: The token decides and the cookie names no session for that request:
    `session_id_from_request` answers `None`.
  - TOKEN-31: The session is not renewed.
  - **Host duty:** A host route that binds work to the session answers its own refusal when it
    gets `None`.
- **Refusals.** See the person-path table under
  [Signed out and refused](#signed-out-and-refused).
- **Residues.**
  - TOKEN-33: Disabling the person at Keycloak does not end a token: it works until its `exp`
    plus leeway.
  - TOKEN-34: Signing out in a browser does not end a token before its `exp` plus leeway.
  - TOKEN-35: A back-channel logout does not end a token before its `exp` plus leeway.
  - Group changes reach a token request with the next token, at most one token lifetime later.
  - TOKEN-36: An older token can write the old role back within its lifetime.
  - TOKEN-37: There is no sender constraint: webauth checks no DPoP proof, so a bound token is
    plain bearer here, and a copied token is the person until it expires.
  - TOKEN-38: The per-address rate limit is shared with the browser's.
  - TOKEN-39: A WebSocket handshake is not gated.

## A person's access token

Decided by the head.

A host that calls another service for a signed-in person gets a token for that one call with
`fresh_access_token` of `webauth.oidc_login`. It passes `auth.relying_party`, the session's id, its own
session transaction ([GROUPS-31](#a-persons-current-groups)) and `auth.config`. For a request, the id is
`session_id_from_request(connection, auth.config)` of `webauth.dependencies`; on `None` the request names
no session by cookie, and the host makes no call.

- ACCESS-01: `fresh_access_token(relying_party, session_id, *, session_transaction, config)` answers a new access token for the session's person as a `SecretStr`, or an `AccessTokenRefusal`.

- **Host duty:** map each `reason` of an `AccessTokenRefusal` once; it and `AccessTokenRefusalReason`
  are imported from `webauth.oidc_login`:

  | ID | Reason | Meaning | The host |
  |---|---|---|---|
  | ACCESS-02 | `SESSION_ENDED` | the session is gone or outside its lifetime | treats the person as signed out |
  | ACCESS-03 | `SIGN_IN_AGAIN` | the session stood, when read, without a usable refresh token: none held, or refused as `invalid_grant` | sends the person to sign in again |
  | ACCESS-04 | `ISSUER_UNAVAILABLE` | the issuer is unreachable, unusable or refuses otherwise; only here is `issuer_refusal` set, else `None` | fails the call and logs `issuer_refusal`; the person stays signed in |

- ACCESS-05: A session that ends during a successful grant yields no token: the call answers `SESSION_ENDED`.
- ACCESS-06: Asking for a token does not renew the session.
- ACCESS-07: A store failure raises, and no token is handed out.
- ACCESS-08: A failed transaction exit raises, and no token is handed out.

A token handed out stays valid until its own `exp`, even after a logout: webauth makes no revocation call.

Overlapping calls for one session are [GROUPS-26](#a-persons-current-groups) where the issuer lets a
refresh token be used again; for an issuer that revokes it on use, the false `SIGN_IN_AGAIN` that section
describes applies.

- **Host duty:** call it from a worker thread, outside any open session or sign-in transaction.
- **Host duty:** hold the token in memory for the one call it serves, and store it nowhere.

## A person's current groups

Ruled by the operator.

The operator ruled GROUPS-01 and GROUPS-09; no other sentence of this section is ruled.

- GROUPS-01: `current_groups(relying_party, session_id, *, session_transaction, config)` answers the
  group paths the issuer holds for the person a session signs in, from the ID token of a
  refresh grant made in that call.

A check at the moment of use, such as whether a person may start a turn that spends the app's
budget, is judged against groups that are fresh and verified, not those of the login.

- GROUPS-02: `current_groups` stores nothing but the rotated refresh token.

- GROUPS-03: No token leaves webauth.

- GROUPS-31: `current_groups` and `fresh_access_token` use only `load` and `replace_refresh_token` of the store, so they take a `SessionGrantTransaction`, whose block yields a `SessionGrantStore`; every `SessionTransaction` is one.

- **Host duty:** The caller is the app, which maps each outcome once:

  | ID | Outcome | Meaning | Turn? |
  |---|---|---|---|
  | GROUPS-04 | a tuple of paths | the current groups | only if the check below holds |
  | GROUPS-05 | `()` | no membership, so a realm without the groups scope admits nobody | only if the check below holds |
  | GROUPS-06 | `SESSION_ENDED` | the session is gone, expired or deleted during the grant | no |
  | GROUPS-07 | `SIGN_IN_AGAIN` | no refresh token, or the issuer refused it as `invalid_grant` (its session ended, or overlapping calls where the issuer refuses reuse) | no |
  | GROUPS-08 | `ISSUER_UNAVAILABLE` | the issuer failed or its new ID token was refused; `issuer_refusal` says why | no |

- GROUPS-09: The call reads no stored ID token, so a session with or without one answers alike,
  and a host with `keeps_id_token=False` works.
- GROUPS-10: A store failure raises, and no groups are handed out then.
- GROUPS-11: A failed transaction exit raises, and no groups are handed out then.

- GROUPS-12: A subgroup-aware check passes the tuple, or the `frozenset` the async reader answers, to `app_role` as it is, with `AdmissionConfig(bound_issuer=...,
  login_group=GroupPath(...), admin_group=NoAdmins.IN_THIS_APP)`: a member of the group or of a subgroup of it is admitted.

- **The source.** Only the new ID token counts:
  - GROUPS-13: `iss` is the configured issuer.
  - GROUPS-14: `sub` is the session account's id.
  - GROUPS-15: `aud` is the client.
  - GROUPS-16: `azp` is as at login.
  - GROUPS-17: `exp` has not passed.
  - GROUPS-18: It holds no `nonce` key: a present nonce, whatever its value, is refused as
    `nonce-mismatch`.
  - OpenID Connect Core 1.0 section 12.2 says the refreshed ID token SHOULD NOT have a nonce and
    section 2 requires a present one to be verified; webauth keeps nothing to verify it against.
    The precondition is that the issuer's refreshed ID token holds no nonce.
  - GROUPS-19: An issuer that echoes the original's nonce is refused.
  - GROUPS-20: Freshness is judged against the grant's start, with the configured leeway.
  - GROUPS-21: A reply without an ID token is `ISSUER_UNAVAILABLE`, never `()`.
  - GROUPS-22: A `groups` claim that is not a list of strings is `ISSUER_UNAVAILABLE`, never `()`.
- **The rotation survives.**
  - GROUPS-23: While the session stands, a replacement refresh token is stored whatever the ID token said.
  - GROUPS-24: A session that is gone is `SESSION_ENDED` and never recreated.
- **Overlap.**
  - GROUPS-25: Each call is one grant.
  - GROUPS-26: Where the issuer lets a refresh token be used again, two overlapping calls, with
    each other or with `fresh_access_token`, each succeed and the last replacement written wins.
  - GROUPS-27: An echoed token never overwrites a replacement.
  - The fleet's issuer allows reuse: the realm export in overnightworks/platform
    (`infrastructure/keycloak/realm.yaml`) sets no revoke-on-use for refresh tokens, so overlapping
    calls are the GROUPS-26 case and give no false `SIGN_IN_AGAIN` there, two overlapping `fresh_access_token` calls included.
  - Where the issuer is configured to refuse reuse, the second call answers a false `SIGN_IN_AGAIN` on a standing session.
  - **Host duty:** An app that calls this on every turn against such an issuer must expect that.
- **Residue.** The second transaction cannot rule out a session deleted after its load: with a
  store that commits each statement, a deletion before the transaction's exit also escapes when
  the rotation is omitted or echoed, as [Risks and Technical Debt](ARCHITECTURE.md#8-risks-and-technical-debt) says.
- **The async reader.** `SessionGroups(relying_party, session_transaction, config)` from
  `webauth.session_groups` takes the host's `SessionTransaction`, not the narrower
  `SessionGrantTransaction`, because `of_connection` hands over a cookie's id, by which the
  stored-key view (PGSTORE-19) finds nothing:
  - GROUPS-28: `await of_session(session_id)` and `await of_connection(connection)` answer the
    groups of a session, or of the session the connection's cookie names, as a `frozenset` or the
    refusal `current_groups` answers, by one `current_groups` call on a worker thread. The `frozenset`
    passes to `app_role` as it is (GROUPS-12).
  - GROUPS-29: A connection without a session answers `SIGN_IN_AGAIN` and makes no grant.
  - GROUPS-30: A cancelled caller gets no answer, but its grant still stores its rotated refresh token.
    The cancellation reaches the caller only after the grant ends, so a timeout around the call fires
    then, not at its deadline; the host's `SessionTransaction` is entered and left on the worker thread.
  - It takes no lock, so overlapping calls are GROUPS-26.
  - **Host duty:** The app maps each refusal to
    its own answer and names the group it checks.

## A person's language

Ruled by the operator.

The operator ruled LANGUAGE-04; no other sentence of this section is ruled.

`request_language(connection)` from `webauth.dependencies` answers one of the app's own languages for a
request, over the `AppLanguages(offered, default)` the app builds once and passes as
`WebAuthSettings.languages`. It reads the account's tag as the issuer gave it and the request's
`Accept-Language` header, reusing the session gate's recorded `account_language` on gated and optional
paths without opening a second store transaction.
`SignInPages.ui_language` names the resolved language to the issuer.

A host that serves its build through `webauth.page_shell` leaves the `<html lang>` write to it (SHELL-03); a host's own write is page-shell behaviour, and its copy does not grow (see "The page shell").

- LANGUAGE-01: `AppLanguages` raises `ValueError` when built if an offered tag or the default is not a
  language tag in shape, the shape `SIGNIN-14` gives.

- LANGUAGE-02: `AppLanguages` raises `ValueError` when built if `default` is not one of `offered` exactly
  as spelled, which includes an empty `offered`.

- LANGUAGE-03: `AppLanguages` raises `ValueError` when built if two offered tags are equal ignoring case,
  the same tag included.

- LANGUAGE-04: The answer is the first of these that finds an offered tag: the account's tag, then each
  language range of the header by descending weight, then `default`.

- LANGUAGE-05: A range is matched by RFC 4647 Lookup (section 3.4): first as given, equal to an offered
  tag ignoring case; if none is, the range loses its last subtag and any single-character subtag left at
  its end, and is tried again, until nothing is left. `de-DE-u-co-phonebk` is tried as `de-DE-u-co`,
  `de-DE` and `de`.

- LANGUAGE-06: A range never matches an offered tag more specific than itself: `de` does not find an
  offered `de-CH`.

- LANGUAGE-07: The answer is the offered tag as the app spelled it: `de-de` answers an offered `de-DE`.

- LANGUAGE-08: The header is a list of language ranges separated by commas, each with an optional `;q=`
  weight from 0 to 1 with at most three decimals, which is 1 when absent (RFC 9110 section 12.5.4). The
  ranges answer by descending weight, and equal weights keep the header's order.

- LANGUAGE-09: A range of weight 0 is skipped and excludes no other element: `de;q=0, de` answers `de`
  when `de` is offered.

- LANGUAGE-10: `*` is skipped, whatever its weight.

- LANGUAGE-11: An element whose range is not a language tag in shape (`de-*`, `pt_BR`) or whose weight is
  malformed (`q=2`, `q=x`) is dropped alone, and the rest of the header still counts.

- LANGUAGE-12: An account tag that is `None`, not a language tag in shape (`pt_BR`, `x-private`,
  `i-klingon`, the empty string), or that matches no offered tag counts as absent, and the header decides.
  Nothing is normalised: `" de"` is not `de`.

- LANGUAGE-13: The callback reads the verified ID token's `locale` claim into the session row it creates,
  as `SessionRecord.account_language`: kept when it is a non-empty string of at most
  `MAX_ACCOUNT_LANGUAGE_CHARS` characters (35, the length RFC 5646 section 4.4.1 asks every implementation
  to support) and every character of it is printable (`str.isprintable`), else `None`: a missing claim, a
  claim that is not a string, the empty string, a longer one, one carrying a control character such as NUL or a
  line break. The printable rule is storage hygiene, not a judgement of the tag.

- LANGUAGE-14: The tag is kept as the issuer gave it: webauth neither checks its shape nor normalises it.
  `request_language` is the one place that judges a tag.

- LANGUAGE-15: A `locale` claim never refuses a sign-in.

- LANGUAGE-16: The tag is written once, when the callback creates the session. Renewal, refresh-token
  rotation and `touch` leave it, so a change of the account's language shows after the next sign-in.

- LANGUAGE-21: `SignInPages` requires `ui_language: Callable[[Request], str | None]`, with no
  default: building the pages without it raises `TypeError`.

- LANGUAGE-22: The start route calls it once per request, with that request.

- LANGUAGE-23: A tag sends `ui_locales=<tag>` in the authorization request (OpenID Connect Core 1.0
  section 3.1.2.1), exactly once and spelled as the host gave it. The rest of the request is the one
  sent without a language.

- LANGUAGE-24: `None` sends no `ui_locales`.

- LANGUAGE-25: A string that is not a language tag in shape (`pt_BR`, the empty string, two tags with a
  space) raises `ValueError` from the start route: a host's error, never sent to the issuer. The route
  sends no redirect and sets no pending cookie.

- LANGUAGE-26: `OidcRelyingParty.begin_login(*, ui_locales)` requires the keyword and follows
  LANGUAGE-23 to LANGUAGE-25 on its own, for a host that begins a login itself. `is_language_tag` is the
  one judge of the shape.

- LANGUAGE-27: The value is stored in neither the pending cookie nor the session, and webauth writes it
  to no log line.

- LANGUAGE-28: `request_language(connection)` from `webauth.dependencies` answers its language by
  LANGUAGE-04's order over `WebAuthSettings.languages`, joining multiple `Accept-Language` header lines with commas.
  Without an installed `WebAuth` or `WebAuthSettings.languages`, it raises `RuntimeError`.

- LANGUAGE-29: Behind the session gate on a gated or optional path, `request_language` reads
  `account_language` from the gate's recorded admission without opening `stores.sessions` again.

- LANGUAGE-30: On a public path, an ungated app or a WebSocket, `request_language` calls `load` alone,
  only for a validly signed session cookie (never bearer-admitted). A missing row, or one outside its
  lifetime or without a tag, counts as no account tag.

- LANGUAGE-31: There, a `StoreUnavailableError` reads as no account tag, answers from
  `Accept-Language`, and is reported as `session_store_connection.failed` and `.recovered`. A gated
  request, the callback and logout keep the 503 of STACK-16.

- **Host duty:** The session table has a nullable column of at least `MAX_ACCOUNT_LANGUAGE_CHARS`
  characters, written at `create` and returned by the record as `account_language`; a row stored before
  the column reads `None`.

- **Host duty:** The app writes only `request_language`'s answer into `<html lang>`,
  never an account's tag as received.

- **Host duty:** The `ui_language` callable answers `request_language`'s answer for the request, or `None` for
  a host that names no language (`lambda request: None`).

## A person's theme

Ruled by the operator.

The operator ruled that a person's choice of light or dark lives with their account, like their
language, and holds in every app after sign-in; no sentence of this section is ruled in its words.

The choice arrives with the sign-in and is kept on the session row as `SessionRecord.account_theme`: an
`AccountTheme` from `webauth.ports`, `LIGHT` or `DARK`, or `None` for no choice. Of webauth's pages only
the page shell's `shell.page` and `shell.page_with_status` carry it (SHELL-36), from the `theme_of` the host
passes, such as `request_theme`.

- THEME-01: The callback reads the verified ID token's claim `theme`, by that name, into the session row it
  creates: `light` is `AccountTheme.LIGHT` and `dark` is `AccountTheme.DARK`, each exactly as written.

- THEME-02: Any other value counts as absent, `None`: a missing claim, `null`, another spelling (`DARK`,
  ` dark`), another word, the empty string, a number or a list. A `theme` claim never refuses a sign-in.

- THEME-03: The session row is the only copy an app holds; only `create` and `replace_account_theme`
  write it. Renewal and `touch` leave it, and a refresh does not update it, so a choice made
  elsewhere arrives at the next sign-in.

- THEME-04: `SessionRenewalStore.replace_account_theme(session_id, *, account_theme)` answers `True` when
  the stored row now holds the value and `False`, writing nothing, when the row is gone. It changes that
  one row and only its theme, and `None` removes the choice.

- THEME-05: `request_theme(connection)` from `webauth.dependencies` answers the `account_theme` of the
  connection's session row, `AccountTheme.LIGHT`, `AccountTheme.DARK` or `None`. Without an installed
  `WebAuth` it raises `RuntimeError`.

- THEME-06: Behind the session gate on a gated or optional path, `request_theme` reads the theme from the
  gate's recorded admission without opening `stores.sessions` again.

- THEME-07: On a public path, an ungated app or a WebSocket, `request_theme` calls `load` alone, only for
  a validly signed session cookie.

- THEME-08: A bearer-admitted request, a missing row or one outside its lifetime, and a
  `StoreUnavailableError`, reported as LANGUAGE-31 says, answer `None`.

- **Host duty:** The session table has a nullable text column, written at `create`, rewritten by
  `replace_account_theme` and returned by the record as `account_theme`; a row stored before the column
  reads `None`. The column exists before a release that writes it serves.

The choice is written to the person's account through the port `webauth.ports.AccountThemeWriter`.
`webauth.keycloak.KeycloakAccountThemeWriter(config)`, built from the `OidcClientConfig` that signs
people in, is its adapter for Keycloak's account interface.

- THEME-09: `write(access_token, account_theme=...)` takes a token of the writer's one `scope`, `None`
  removing the choice, and answers `STORED`, `ISSUER_UNAVAILABLE`, `ISSUER_REFUSED` or `NOT_CONFIRMED`.

- THEME-10: The adapter's `scope` is `account-theme`, and it sends the token it is given only to
  `<config.issuer>/account`, under the bounds of the other calls to the issuer.

- THEME-11: A `config` whose `scopes` hold `account-theme` raises `WebAuthSettingError` with `field`
  `scopes`, since a sign-in asking for it puts the right into every ordinary token.

- THEME-12: The adapter reads the account first. Unless the account offers `theme` for editing, it
  writes nothing and answers `ISSUER_REFUSED`, a removal included.

- THEME-13: It sends the account back as read, `theme` set or, for `None`, removed; another write
  to the account between the read and this write is lost.

- THEME-14: A 4xx answers `ISSUER_REFUSED`. Another failed read answers `ISSUER_UNAVAILABLE`. A write
  that brings neither 204 nor a 4xx answers `NOT_CONFIRMED`: the account may have changed.

- **Host duty:** Before the adapter is used, the realm declares the user attribute `theme`, editable
  by the person and with no default, and lets the client exchange its tokens for `account-theme`.

## The protected resource

Ruled by the operator.

The operator ruled RESOURCE-08 to RESOURCE-10, RESOURCE-70 to RESOURCE-80 and RESOURCE-86; no other sentence of this section is ruled.

A host that serves an MCP-style resource names it in `ProtectedResource(url, scope, required_group, agent_group, authorized_parties, marked_routes, admits_client_audience)` and passes
it as `BearerGate(resource=...)`.

- RESOURCE-01: A gate needs one kind of path, and the resource counts as one.
- RESOURCE-02: `url` is the resource's identifier, an endpoint URL with a plain host, an optional port and a path, https or the http form RESOURCE-89 allows; its path is the entry point. Any other `url` is a `ValueError` naming `url`.
- RESOURCE-88: The path of `url` has one or more segments of RFC 3986 unreserved characters (letters, digits, `-`, `.`, `_`, `~`), none being `.` or `..`, and no trailing slash.
- RESOURCE-89: `url` may be http when the host is exactly `localhost`, `127.0.0.1` or `[::1]`, as DISCOVERY-15 allows for the app's own URLs.
- RESOURCE-03: `scope` is one scope token, else `ValueError`.
- `scope` is the scope the challenge asks for and a token must hold. `authorized_parties` are the clients whose token
  the resource takes, apart from the parties of the machine and person paths. `required_group` is the group a person
  must hold in the token, or one below it, besides the admission's login group. `agent_group` is the group an autonomous
  agent's own client holds in its token, as an exact element: the realm alone decides which clients can mint a token for
  `url`, and the group lets them through the party check at this resource only.
- The resource enters `stores.sign_in`, the same port the person paths use (COMPOSE-19).
- Everything else derives from `url`:
  - RESOURCE-06: the metadata path is `/.well-known/oauth-protected-resource` plus the entry
    point (RFC 9728 section 3.1);
  - RESOURCE-07: the challenge names the metadata URL.

**The resource admits a token for an agent.** An interactive agent's token is capped and read-only; the token of an agent with its own client, which holds `agent_group`, registers its account.

- RESOURCE-08: A token for the resource is refused on the machine paths.
- RESOURCE-09: A token for the resource is refused on the person paths except on a route the resource marks.
- RESOURCE-10: An app token is refused at the entry point.
- RESOURCE-11: A party the resource lists is not thereby listed on the machine and person paths.
- RESOURCE-12: A party the machine or person paths list is not thereby listed on the resource.

At the entry point, on every method and the exact path only:

- RESOURCE-13: The gate decides before CSRF and the session gate.
- RESOURCE-14: No credential: 401 `WWW-Authenticate: Bearer resource_metadata="<metadata url>", scope="<scope>"`. No route runs.
- RESOURCE-15: A token the resource's check refuses: 401 with `error="invalid_token"` and the same two
  parameters, and no route runs. The check is `OidcRelyingParty.resource_token_verifier`:
  - RESOURCE-16: an RS256 `at+jwt`,
  - RESOURCE-17: of the relying party's issuer,
  - RESOURCE-18: whose only audience is the resource's `url` (not the app's client ID,
    not a list of two); a resource declared with `admits_client_audience=True` also admits a token
    whose audiences are exactly its `url` and the relying party's client ID, in either order, and
    nothing else,
  - RESOURCE-19: and whose `azp` is one of the resource's parties, unless the next rule applies.
- RESOURCE-70: A token whose validated `groups` list holds `agent_group` as one element passes the party check
  (RESOURCE-19) whatever its `azp`, and other groups beside it change nothing. Every other check of
  RESOURCE-15 to RESOURCE-22 stays.
- RESOURCE-71: These do not count as the agent group: a path below it (`/agents/x`), a path that only starts with it
  (`/agentsX`) and a malformed `groups` claim, which stays a 401 `invalid_token`.
- RESOURCE-72: The group widens no other path's parties: the person paths and the machine paths keep their own.
- RESOURCE-73: With the agent group, `agent_owner` must be a non-empty string and `agent_name` a printable string
  (`str.isprintable`) of 1 to 64 characters, else 401 `invalid_token` as RESOURCE-15. The claims are checked inside the
  token check, so this refusal comes before the scope (RESOURCE-20), before the group refusals (RESOURCE-21,
  RESOURCE-22) and before any `stores.sign_in` entry, also when the `azp` is among the resource's parties.
- RESOURCE-74: Without the agent group both claims are ignored and the token is a person's, with `agent` `None`.
- RESOURCE-84: `admits_client_audience` is `False` by default.
  It exists for an app that exchanges the admitted token at the issuer, which exchanges only a token that
  names the exchanging client; an app that does not exchange leaves it off.
- RESOURCE-86: A token naming the `url` and the client ID is refused on the machine paths and on the person paths
  whatever the flag says (MACHINE-09 and the person paths' one-audience rule stay), and on a resource without the flag.
- RESOURCE-87: With the flag on, the one-audience check of the machine and person paths is the layer between a token
  minted for the resource and the rights of a person path.
- RESOURCE-20: A token that passes that but whose `scope` claim, read as space-separated tokens, lacks the
  resource's scope (absent, not a string, another scope, or the scope only as a substring of
  another): 403 with `error="insufficient_scope"` and the same two parameters, and no route runs.
- A token that holds, whose person the resource does not admit, gets a plain 403 without `WWW-Authenticate`, because a client answers `insufficient_scope` with a new sign-in, which cannot help. No route runs, and nothing is created, changed or audited:
  - RESOURCE-21: the groups lack `required_group`, and the store is not touched;
  - RESOURCE-22: the groups lack the admission's login group, and the store is not touched;
  - RESOURCE-23: no account has the token's subject, for a token without the agent group.

  RESOURCE-21 and RESOURCE-22 hold for a token with the agent group as for any other.
- A token with the agent group that holds and passes RESOURCE-21 and RESOURCE-22, at the entry point and on a marked route alike, registers its account in the one `transaction` entry:
  - RESOURCE-75: no account has its subject: `create_for_subject(subject, username, "user", AccountKind.AGENT)` with
    the username TOKEN-19 gives (the token's `preferred_username`, else the subject), and `USER_CREATED`;
  - RESOURCE-76: its account's kind is `PERSON`: `set_kind(id, AccountKind.AGENT)` and one `KIND_CHANGED` event
    carrying `account_kind` and `previous_account_kind`; its kind is `AGENT`: the account is only read.
- A token that holds, whose person is admitted:
  - RESOURCE-24: the request passes with no cookie and no `Origin`, the session gate reading the admission as it reads a person path's;
  - RESOURCE-25: CSRF reads the admission as it reads a person path's;
  - RESOURCE-26: for a token without the agent group, the lookup is one `accounts.get` in one entry of `stores.sign_in`, so a person must have signed in once;
  - RESOURCE-27: the person is `AuthenticatedUser(id, username, role, agent)` with the role `"user"` whatever role is stored: a stored admin is admitted as a plain user, and `agent` is `None` without the agent group;
  - RESOURCE-77: with the agent group the admitted agent is `AuthenticatedUser(id, username, "user", agent=AgentFacts(owner, name))` whatever role is stored and whatever kind the account stores, its `kind` derived from `agent`; CSRF and the session gate step aside as RESOURCE-24 and RESOURCE-25 say, `current_user`, `admitted_user` and `resource_person` return it with its `AgentFacts` (RESOURCE-62, RESOURCE-63, RESOURCE-65), and a changed method or `Authorization` header still ends the admission (RESOURCE-67 to RESOURCE-69);
  - RESOURCE-28: `admin_user` answers that person 403 without `WWW-Authenticate` (a person path's 403 keeps its `insufficient_scope` challenge);
  - RESOURCE-29: a store or exit failure is the library's 500 and records no admission, except a `StoreUnavailableError`, which is the 503 of STACK-16;
  - RESOURCE-78: the same for a failed `create_for_subject`, `set_kind`, `USER_CREATED` or `KIND_CHANGED` audit of an agent: the library promises no rollback, so what the failed entry leaves is the host's, as the `SignInTransaction` docstring says: a host whose stores apply each call can keep the `AGENT` account or kind, and a later request then admits it as known with no second event;
  - RESOURCE-79: a username already taken at an agent's creation is a plain 403 without `WWW-Authenticate`, after the transaction's cleanup; a failing cleanup stays the 500, as on the person paths, except a `StoreUnavailableError`, which is the 503 of STACK-16;
  - RESOURCE-80: a token without the agent group keeps RESOURCE-23, RESOURCE-26, RESOURCE-27 and RESOURCE-60 unchanged, and a stored `AGENT` account met so is only read: its stored kind stays, `agent` is `None`, and the derived `kind` is `PERSON`.
- **Host duty:** The store keeps each account's kind, an existing store backfills `person`, and its `SubjectUserStore` implements `set_kind`.
- **Host duty:** An agent account's username is no display name: show an agent by `AgentFacts.name`.
- **Host duty:** The library only records the kind; "an agent's service account is no person" is the host's to apply with `AuthenticatedUser.kind`.
- RESOURCE-30: A credential the gate refuses (a repeated header, a malformed one): that refusal, with the same
  two parameters, and no route runs.
- RESOURCE-31: A cookie decides nothing there: no session transaction runs.
- RESOURCE-32: The entry point's answers carry `no-store`.
- RESOURCE-33: A trailing slash or a longer path is not the entry point.
- RESOURCE-34: A machine path that overlaps the entry point stays a machine path.
- RESOURCE-35: An entry point below a person path is decided as the entry point.

`auth.install(app, bearer=, people=)` with a `BearerGate` that holds a resource:

- RESOURCE-36: registers `GET` of the metadata path,
- RESOURCE-37: answering JSON with `resource`, `authorization_servers` (`[issuer]`) and `scopes_supported`
  (`[scope]`).
- The install answers ahead of any catch-all route of the host and lists `resource.public_rule` in
  `SessionGate.public` itself (COMPOSE-11).
- RESOURCE-38: A client without a session reads the metadata document.
- **Host duty:** A host below a `root_path` names no resource: the entry point is matched on the route path,
  as every policy is, and the `url` is the public identifier, so the route path differs from it.

**Marked routes.** `marked_routes` are the host's operations besides the entry point that take the same token.

- RESOURCE-40: It is empty by default, so a resource has only its entry point.
- RESOURCE-41: `method` is one upper-case HTTP method token, else `ValueError`.
- RESOURCE-42: `template` is one or more `/`-separated segments, each a literal of unreserved characters
  or one `{name}` filling the whole segment.
- RESOURCE-43: Any other `template` is a `ValueError`: a converter, a partial parameter, an empty segment, a
  trailing slash, a missing leading `/`, a literal `.` or `..` segment or a literal of other characters.
- RESOURCE-44: The match is exact, on the route path: the method equals, the segment count equals, each literal equals, each parameter is one non-empty segment other than `.` and `..`.
- RESOURCE-45: A trailing slash, `HEAD` on a marked `GET`, a longer path below a template and a decoded `/` in a parameter do not match.
- The gate passes the session probe (SESSION-05), then selects machine path, entry point, marked route, person path:
  - RESOURCE-46: a marked template overlapping a machine path stays a machine path;
  - RESOURCE-47: a marked route at the entry point is decided as the entry point;
  - RESOURCE-48: a marked route below a person path is decided as the marked route.

On a marked route:

- RESOURCE-49: With no bearer credential the session decides as without the marking.
- RESOURCE-50: With no bearer credential CSRF decides as without the marking.
- RESOURCE-51: Another scheme is no bearer credential.
- A token whose audience is not the resource (the resource's check refuses it as `INVALID_AUDIENCE`) goes on exactly as unmarked, so the audience decides there whatever the token's `typ`, the app's own ID token included:
  - RESOURCE-52: a person path runs its complete check;
  - RESOURCE-53: any other path ignores the bearer;
  - RESOURCE-54: it is never a resource admission.
- Any other refusal answers there as at the entry point with the challenge, a valid cookie beside it deciding nothing:
  - RESOURCE-55: a refused credential;
  - RESOURCE-56: an invalid or expired token, and a token naming the resource among audiences its check does not admit;
  - RESOURCE-57: `insufficient_scope`.
- A token that holds runs the entry point's admission:
  - RESOURCE-58: the groups lack `required_group`: the plain 403;
  - RESOURCE-59: the groups lack the admission's login group: the plain 403;
  - RESOURCE-60: no account has the subject, for a token without the agent group: the plain 403;
  - RESOURCE-61: a stored admin on an `admin_user` route: the plain 403;
  - RESOURCE-62: the capped person is recorded for the request's method, so CSRF and the session gate step aside;
  - RESOURCE-63: `current_user`, `admitted_user` and `resource_person` return the capped person.
- **Host duty:** The gate runs before routing, so prove that every request a marked route permits resolves to a marked operation (no earlier unmarked route shadows the template).
- **Host duty:** Mark no operation in a deletion area and no admin operation, because the role cap keeps neither out (an ordinary user may delete, and an admin operation only answers 403).
- **Host duty:** Let the token reach a marked route directly, not only through the entry point.
- RESOURCE-64: Responses on a marked route are the host's own and carry no `no-store`, as on a person path.

`webauth.middleware.resource_person(connection)`:

- RESOURCE-65: at the entry point `resource_person` and `current_user` return the capped person for this very request;
- RESOURCE-66: `resource_person` raises `RuntimeError` on a session, person or machine request;
- RESOURCE-67: at the entry point `resource_person` raises `RuntimeError` in a sub-app, and after the `Authorization` header or the method changed;
- RESOURCE-68: the same on a marked route;
- RESOURCE-69: `current_user` refuses after a method change, at the entry point and on a marked route.

`webauth.middleware.is_resource_admission(connection)`:

- RESOURCE-81: it is true for this very request at the resource's entry point and on a marked route, with agent facts or without;
- RESOURCE-82: it is false on a session, on a person-path token (on a marked route below a person path too, and for a token of another audience on a marked route), on a machine request, on a request without a credential, on a WebSocket, and in an app without a bearer gate;
- RESOURCE-83: it raises `RuntimeError` where a bearer admission is recorded but no longer holds for this request: in a sub-app, and after the `Authorization` header or the method changed. Otherwise it never raises.

## The exchange of an admitted token

Ruled by the operator.

The operator ruled the sentence that says the call exists for every app and names the delegation policy: the issuer grants an exchanged scope only when the realm offers it to the app's client, and the service alone checks that the principal is in its group. No other sentence here is ruled.

An app whose protected resource admitted a caller's token acts for that caller at another service by exchanging the token at the issuer (RFC 8693).
`await webauth.middleware.exchanged_access_token(connection, scopes=...)` answers an `ExchangedAccess` (`access_token`, a `SecretStr`, and `expires_at`, whole wall-clock seconds) or an `OidcRefusal`.

- EXCHANGE-01: It raises `RuntimeError` exactly where `resource_person` raises (RESOURCE-66 to RESOURCE-68): on a session, person or machine request, in a sub-app, after the `Authorization` header or the method changed, and on a WebSocket. Nothing is posted.
- EXCHANGE-02: It then reads the credential again with the gate's one grammar, and any refusal of that reading is the same `RuntimeError`, which can only happen when `access_token` was added to the query after admission.
- EXCHANGE-03: `scopes` is judged after the admission, by the rule and with the message of `workload_access_token`: a non-empty tuple of RFC 6749 scope tokens, else `ValueError`, and nothing is posted.
- EXCHANGE-04: The token is posted only to the token endpoint of the relying party whose gate admitted it, as that gate's client, `client_secret_basic`; the admission record carries that relying party's grant, so no registry and no relying-party argument exists.
- EXCHANGE-05: The form is `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, `subject_token` byte for byte, `subject_token_type` and `requested_token_type` both `urn:ietf:params:oauth:token-type:access_token`, and `scope` the `scopes` joined by one space; it names no `audience` and no `resource`. Nothing is cached or locked, so each call is one post.
- EXCHANGE-06: The post runs on a worker thread, not on the event loop.
- EXCHANGE-07: A cancelled caller gets no answer, and its cancellation arrives after the post ends (GROUPS-30).
- EXCHANGE-08: An accepted answer holds the workload grant's bearer token (`token_type` compared in ASCII case-insensitively, an `access_token` of RFC 6750's `b64token` shape), an `issued_token_type` equal to `urn:ietf:params:oauth:token-type:access_token` and an `expires_in` that is a whole number of at least 1 (`bool` and `float` are not); `expires_at` is the wall clock read before the post, in whole seconds, plus `expires_in`. `refresh_token` and `scope` are not read.
- EXCHANGE-09: Any other answer, a transport error, an answer that is not JSON and an answer without an `error` code on a refused status is `TOKEN_ENDPOINT_FAILED`; requiring `expires_in` is stricter than RFC 8693 section 2.2.1, which recommends it.
- EXCHANGE-10: Unlike every other grant, a 403 with an `error` code is `TOKEN_REQUEST_REFUSED` with that code (as 400 and 401 are); the issuer's free text is never carried.
- EXCHANGE-11: It never returns, stores or logs the admitted token; the host sees only the exchanged one.
- EXCHANGE-12: The exchanged expiry is never compared with the admitted token's; it can lie after it.
- EXCHANGE-13: The admission is no freshness proof: the issuer judges the subject token, so a call late in a long request can be refused.
- EXCHANGE-14: The exchanged token's audiences are what the realm gives the requested scopes; the call names none.
- **Host duty:** `scopes` come from the host's configuration, never from the request. Admission at the resource proves access to the resource, not agreement to a downstream scope; what the app may obtain for a principal is the issuer's policy (the realm offers the scope to the app's client) and the service's group check.
- **Host duty:** A held exchanged token is keyed by `resource_person(connection).id` of the same request.
- **Host duty:** At most one exchange is in flight per principal, and a refusal is not retried on every request; the post runs on the worker threads the gate's verifier uses.
- **Host duty:** A resource whose token must be exchangeable declares `admits_client_audience=True` (RESOURCE-18).
- **Host duty:** A host's test passes its own `post_token_request` in `IssuerCalls` and answers this grant type there (beside HOSTTEST-04).

## The app's own token

Ruled by the operator.

The operator ruled WORKLOAD-07; no other sentence of this section is ruled.

An app that calls a service on its own authority asks `OidcRelyingParty.workload_access_token(scopes=...)` for the client's own token, a `client_credentials` grant (RFC 6749 section 4.4). The call answers a `SecretStr` or an `OidcRefusal`. The grant issues no refresh token, so a new grant is the renewal, and the relying party reuses the token until shortly before it expires.

- WORKLOAD-01: A token is kept by the relying-party instance, per `scopes` tuple exactly as given (the order is the form's `scope`), and handed out again while the injected monotonic clock, read before the post, has advanced less than `expires_in` minus the margin. Different tuples have separate entries; a wall-clock jump neither prolongs nor shortens the reuse.
- WORKLOAD-02: The margin is 30 s: the time from hand-out to the receiver's one check at opening (a speech render takes up to 20 s) plus skew. A token within its margin is replaced before it is handed out.
- WORKLOAD-03: At most one grant per `scopes` tuple is in flight, across threads. Callers that arrive while it runs wait for it and share its outcome, a refusal or a raised error included.
- WORKLOAD-04: A refusal, a raised error, an answer without a whole `expires_in` of at least 1 (`bool` and `float` are not), an answer whose `expires_in` is at most the margin, and one too large for a float deadline (above 2^53 s) are handed out and not kept, so the next call posts again.
- WORKLOAD-05: The answer is read as before: a bearer `token_type` (compared in ASCII case-insensitively) and an `access_token` of RFC 6750's `b64token` shape, anything else is `TOKEN_ENDPOINT_FAILED`. Unlike the exchange it needs no `issued_token_type`, which RFC 6749 does not send for this grant, and an unusable `expires_in` does not refuse the answer.
- WORKLOAD-06: The token stays a `SecretStr` in the entry; no `repr`, log or error shows it.
- WORKLOAD-07: A role the realm removes, or a token it revokes, stays in use until the entry ends, at most `expires_in` minus the margin; the service decides on its own check (CALLER-20). No forced refresh exists.
- **Host duty:** `scopes` come from the host's configuration, so the entries stay as few as the configured scope sets.
- **Host duty:** The host builds the relying party in each worker process after a fork; one built before and used in the child can inherit a held lock.
- Each process keeps its own token. Callers waiting on a grant wait as long as the post, which the transport's deadlines bound except for name resolution.

EXCHANGE-05 stays true for the exchange: it caches nothing and locks nothing.

## A service's callers

Ruled by the operator.

The operator ruled CALLER-06, CALLER-20 and CALLER-26; no other sentence of this section is ruled.

A service that is not a browser app (no sessions, no sign-in) admits an app acting for a person, with
`ServiceCallerCheck` of `webauth.service_callers`. The service builds one per process from a
`ServiceIdentity` (issuer, key-set URL, its own audience, the realm role that marks a workload, the group
claim, the clock leeway) and its registered apps, keyed by the workload client id: each is a `RegisteredApp`,
which takes `app` and `admission`, an `AdmissionConfig`.

- **Host duty:** the service also passes `ServiceCallerCheck` three arguments: as `fetch_key_set`,
  `webauth.https_client.fetch_key_set_over_https`; as `wall_clock`, `time.time`; as `monotonic_clock`,
  `time.monotonic`.
- CALLER-01: nothing has a default;
- CALLER-02: nothing is read from the environment;
- CALLER-03: `person_caller(workload_token, person_token)` is synchronous;
- **Host duty:** an async service runs `person_caller` in a thread.
- CALLER-04: it returns a `PersonCaller` (the app, the client id, the person's `Principal` and groups, and the
  person's `AppRole`) or a `CallerRefusal`;
- CALLER-05: it never says which token a refusal concerns;
- CALLER-06: both tokens are verified and read before any check that compares them, so every `UNAUTHENTICATED` and
  `UNAVAILABLE` refusal comes before any `FORBIDDEN` one;
- CALLER-07: the checks run in this order: the workload token is checked for a missing token and then by the
  verifier, then the person token the same way; then the workload token's subject and groups, then the person
  token's; then the rows from `NOT_A_WORKLOAD` down, in table order. The first fault is the refusal;
- CALLER-08: `CallerRefusal.refusal_class` names its `CallerRefusalClass`;

  The table lists each reason where it is first checked:

  | ID | Reason | Fault | Class |
  |---|---|---|---|
  | CALLER-09 | `MISSING_TOKEN` | the workload token, then the person token, is absent or empty | `UNAUTHENTICATED` (401) |
  | CALLER-10 | `KEY_SET_UNAVAILABLE` | the verifier cannot fetch the key set, see below | `UNAVAILABLE` (503) |
  | CALLER-11 | `TOKEN_REJECTED` | the verifier refuses either token, see below | `UNAUTHENTICATED` (401) |
  | CALLER-12 | `INVALID_SUBJECT` | `sub` absent, in the workload token, then in the person token | `UNAUTHENTICATED` (401) |
  | CALLER-13 | `MALFORMED_GROUPS` | the group claim is present and not a list of strings, in the workload token, then in the person token | `UNAUTHENTICATED` (401) |
  | CALLER-14 | `NOT_A_WORKLOAD` | the workload token's `realm_access.roles` lacks the workload role | `FORBIDDEN` (403) |
  | CALLER-15 | `UNBOUND_CLIENT` | the workload token's `azp` is absent or empty, or its `client_id` differs from it | `FORBIDDEN` (403) |
  | CALLER-16 | `UNREGISTERED_CLIENT` | the workload token's `azp` is no registered app | `FORBIDDEN` (403) |
  | CALLER-17 | `CLIENT_MISMATCH` | the person's `azp` is not the workload's `azp` | `FORBIDDEN` (403) |
  | CALLER-18 | `SAME_SUBJECT` | the person's subject is the workload's | `FORBIDDEN` (403) |
  | CALLER-19 | `NOT_A_MEMBER` | the person's groups make no member of the app, by `app_role` and the registered admission | `FORBIDDEN` (403) |

- **Host duty:** the host owns the wire codes, here the recommended ones.

- CALLER-20: Neither token's lifetime is bounded beyond its `exp` against the clock; the issuer owns it.

- CALLER-21: The person token gets no role check.

- CALLER-22: The person token's `azp` is the client binding and is never evidence of an exchange.

The verifier stage keeps the verifier's own order:

- CALLER-23: a malformed header or unsupported algorithm is `TOKEN_REJECTED` before any key lookup, so no key set
  is fetched;
- CALLER-24: `KEY_SET_UNAVAILABLE` (503) is the verifier's refusal when the key set cannot be fetched and the
  token's key is not among the cached ones, also when other keys are cached;
- CALLER-25: with a usable cached key, a failed refresh still verifies;
- CALLER-34: any token verification, not only a service caller's, that finds no current key set while another
  request refreshes waits for that refresh, at most `KEY_SET_REFRESH_WAIT_SECONDS`, unless the last refresh attempt
  failed; it then uses the key set the refresh left or is refused `KEY_SET_UNAVAILABLE`;
- CALLER-35: one relying party keeps one key set of its issuer: its ID-token, logout-token, access-token and
  resource checks share its fetch, its one-hour expiry, its refresh cooldown and its last refresh's outcome; each
  `ServiceCallerCheck` keeps its own;
- CALLER-26: every other verifier refusal is `TOKEN_REJECTED` (401) with its `token_rejection`; a `sub` that is not a non-empty string of valid text (no lone surrogate, which a JSON `\ud800` escape or a surrogate encoded in the payload bytes, `ED A0 80`, carries) is `INVALID_CLAIM` for every token kind, so a bearer gate, a sign-in and a back-channel logout refuse it too.

By class: `UNAVAILABLE` (503) is `KEY_SET_UNAVAILABLE`; `UNAUTHENTICATED` (401) is `MISSING_TOKEN`, `TOKEN_REJECTED`,
`INVALID_SUBJECT` and `MALFORMED_GROUPS`; `FORBIDDEN` (403) is `NOT_A_WORKLOAD`, `UNBOUND_CLIENT`,
`UNREGISTERED_CLIENT`, `CLIENT_MISMATCH`, `SAME_SUBJECT` and `NOT_A_MEMBER`.

- CALLER-27: a group claim that is a JSON `null` is `MALFORMED_GROUPS`;
- CALLER-28: only an absent group claim means no groups;
- CALLER-29: the token's `aud` must name the service;
- CALLER-30: the token's `aud` may name others;
- CALLER-31: the check has no policy;
- **Host duty:** which groups reach which route is the service's;
- CALLER-32: nothing taken from a token (subject, client id, groups) appears in a repr, an error message or a log
  record of the module;
- CALLER-33: `jwks_url` is left out of the repr of `ServiceIdentity`;
- CALLER-36: `ServiceIdentity` accepts any https `jwks_url`, a query included, as its issuer gave it; `OidcClientConfig.jwks_url` refuses a query.

## The client configuration

Decided by the head.

`webauth.oidc.discover_oidc_client_config` builds the `OidcClientConfig` of one client from the issuer's OpenID Connect Discovery 1.0 document, so a host names the issuer and its own values and not the issuer's endpoint layout. The README's quick start shows the call.

- DISCOVERY-01: `discover_oidc_client_config(issuer, *, fetch_provider_metadata, client_id, client_secret, redirect_uri, post_logout_redirect_uri, scopes, leeway_seconds)` fetches `{issuer}/.well-known/openid-configuration`, with one trailing `/` of `issuer` removed first (Discovery 1.0 section 4.1), and answers an `OidcClientConfig` holding the host's own arguments, `issuer` as given, and the document's `authorization_endpoint`, `token_endpoint`, `jwks_uri` (as `jwks_url`) and `end_session_endpoint`, and whether the issuer sends `iss` (DISCOVERY-12). `scopes` defaults to `("openid",)` as the configuration does.
- DISCOVERY-02: The document's `issuer` must equal `issuer` exactly (section 4.3); a trailing slash on one side only is a refusal.
- DISCOVERY-03: A document that lists `code_challenge_methods_supported` must list `S256`, the one method webauth sends; a document without the member is accepted.
- DISCOVERY-04: Each of the four members must be a string; a missing or non-string member is refused, and the error names it.
- DISCOVERY-05: `OidcClientConfig` judges every URL, so a URL it refuses raises its `WebAuthSettingError` naming the parameter, as COMPOSE-26 lists, except a URL the document supplies (DISCOVERY-14). The check stays the one URL check.
- DISCOVERY-06: A body that is not a JSON object, a missing or unequal `issuer`, a bad member (DISCOVERY-04), a method list without `S256` and a non-boolean `authorization_response_iss_parameter_supported` raise `OidcDiscoveryError`, a `WebAuthError`, whose message names the member and never repeats the document's value.
- DISCOVERY-07: `fetch_provider_metadata_over_https` is the production `fetch_provider_metadata`, with the key-set fetch's posture: https only, system trust, a timeout per operation, a deadline over the TLS handshake and answer (name resolution and connecting lie outside it), no redirect, no retry.
- DISCOVERY-08: A failure of the fetch propagates unchanged from `discover_oidc_client_config`.
- DISCOVERY-09: The call reads the document once and keeps nothing: no cache, no refresh, nothing read at login time. `OidcRelyingParty` and the sign-in routes do not know of the document.
- DISCOVERY-10: The `OidcClientConfig` constructor with every URL stays for an issuer that publishes no document. `authorization_response_iss_parameter_supported` states whether the issuer sends `iss`; it defaults to `False`, and a host whose issuer sends it with every authorization response (Keycloak) sets `True`.
- DISCOVERY-11: An `issuer` that `OidcClientConfig` refuses (not an https URL, or with a query or fragment) raises that same `WebAuthSettingError` with `field` `issuer`, before any fetch and without repeating the value.
- DISCOVERY-12: The document's `authorization_response_iss_parameter_supported` (RFC 9207 section 2.3) becomes the field of the same name: `true` and `false` as given, a missing member `False`; any other value raises `OidcDiscoveryError` naming the member.
- DISCOVERY-13: When `authorization_response_iss_parameter_supported` is `True`, the sign-in callback refuses a response without `iss` as `ISSUER_MISMATCH` (RFC 9207 section 2.4), an error response included, and exchanges no code; an `iss` that differs from `issuer` is `ISSUER_MISMATCH` whatever the field says. The callback's other checks keep their order: state, the pending login's age, then `iss`, then the IdP's `error`.
- DISCOVERY-14: An endpoint of the document that `OidcClientConfig` refuses, as a URL or as the plain host and optional port of the logout page, raises `OidcDiscoveryError` naming the document member (`jwks_uri` for `jwks_url`) and the rule it breaks, never the value.
- DISCOVERY-15: `redirect_uri` and `post_logout_redirect_uri` are https URLs, or the same over http when the host is exactly `localhost`, `127.0.0.1` or `[::1]`, for local and CI stacks.
- DISCOVERY-16: `IssuerCalls.fetch_provider_metadata` defaults to `fetch_provider_metadata_over_https`. A host builds one `IssuerCalls` and passes its `fetch_provider_metadata` to `discover_oidc_client_config` and the same object to `OidcSignIn.issuer_calls`; `WebAuth.build` never calls the field, so it still calls no issuer (COMPOSE-06).
- DISCOVERY-17: The fetch bounds the document at 64 KiB, enforced as a refusal, valid JSON included.
- DISCOVERY-18: A failure of the fetch raises `ProviderMetadataFetchError`, a `WebAuthError` whose `failure` names why; the error and the `provider_metadata_fetch.ended` line (LOG-05) carry no part of the URL.
- DISCOVERY-19: An exception other than an `OSError` that the host's propagator raises is no such failure: it propagates unchanged; an `OSError` fails the fetch like a transport error (LOG-05's reason by its class, `broken-off` for most).
- **Host duty:** the host calls it once at startup, passes the result as `OidcSignIn.client`, and fails to start when it raises. It cannot start while its issuer is down, and a changed document takes effect at the next start; the host's supervisor restarts it. A host that must start within a bound also sets its resolver's own `timeout` and `attempts` (`resolv.conf`, or the pod's `dnsConfig` options), since neither the fetch's timeout nor its deadline bounds the host name lookup.
- **Host duty:** `issuer` is the host's own configuration, never a value from a request: the document decides where the client secret, the code and the PKCE verifier are sent, and the library trusts it as it trusts what the issuer signs.
- **Host duty:** a host's test passes its own `fetch_provider_metadata` that answers the document as `IssuerCalls.fetch_provider_metadata`, beside HOSTTEST-04.

## The sign-in routes

Ruled by the operator.

The operator ruled the host duty that a single-page app logs out by a top-level form POST; SIGNIN-58; the host duty that a host serving no logout route passes `False`; SIGNIN-60; SIGNIN-61; no other sentence of this section is ruled.

`webauth.page_shell` answers a build's signed-out, no-access and login-failed pages and a `refused` hook (`load_sign_in_pages`, SHELL-10, SHELL-11), and a framed sign-in page (`load_framed_sign_in_page`, SHELL-28); a host's own sign-in pages are page-shell behaviour, and its copy does not grow.

The routes `auth.install` registers (COMPOSE-05) all read the one `auth.relying_party`, which `WebAuth.build` makes once from the host's `OidcSignIn`.

`auth.install` takes the host's `oidc.sign_in_paths` and applies the policies for exactly those paths:

- SIGNIN-03: the session gate's public rules, when a session gate is installed (`GET` of start and callback, `POST` of logout and of the back-channel);
- SIGNIN-04: the sign-in rate budget on start, callback and logout;
- SIGNIN-05: the back-channel path is exempt from the origin check;
- SIGNIN-06: the back-channel path is exempt from the rate limit;
- SIGNIN-07: a body rule of 32 KiB for `POST` of the back-channel path;
- SIGNIN-08: `no-store` on every sign-in path;
- SIGNIN-09: `SignInPaths.login_redirect` is the one derived value the host passes itself, to its session gate.

So the host lists the paths once. `login_redirect` is browser-absolute, so it is right for an app at its origin's root.

- **Host duty:** a host below a `root_path` builds its own `LoginRedirect`.
- SIGNIN-64: `sign_in_paths` of `OidcSignIn` defaults to `SignInPaths()` (PATHS-01); a host names no path (PATHS-02).
- SIGNIN-65: The derived rules come ahead of the host's own in every policy, so the first match is the derived one (a host exemption wins: SIGNIN-69).
- SIGNIN-66: The sign-in budget is `RateLimitPolicy.sign_in`, 40 requests per 600 seconds per address unless the host's policy sets another, and it is the first rate rule.
- SIGNIN-67: The name of the `sign_in` budget (`"sign-in"` unless the host renames it) is reserved: a `RateLimitPolicy` whose default or rule carries it raises a `WebAuthSettingError` naming `default` or `rules` when it is built.
- SIGNIN-68: A `SignInPaths` with `False` for `logout`, `backchannel_logout` or `session` derives no rule for the route it switches off.
- SIGNIN-69: A path in the host's `RateLimitPolicy.exempt` spends no budget, a sign-in path included.
- SIGNIN-70: The rate limit counts every method on a path, so `HEAD` and `OPTIONS` on a sign-in path spend the sign-in budget; a host's CORS middleware installed outside the stack answers preflights first.
- SIGNIN-10: The library serves the logout route at `SignInPaths.logout_path` for `POST` only,
- SIGNIN-11: with the page's text from the host's `logout_page_text`, read per request:
- SIGNIN-12: a `LogoutPageText` whose `button_label` is the title and the button,
- SIGNIN-13: and whose `language` is the page's `<html lang>`;
- SIGNIN-14: `language` is a BCP 47 tag, validated in shape when the record is built.
- **Host duty:** a single-page app logs out by a top-level form POST to that route.
- **Host duty:** the host never lists the logout path in `CsrfPolicy.exempt`.

- SIGNIN-17: `webauth.cookies` carries the pending login in a signed cookie of its own, one per login.

So the library keeps no server-side store and `WebAuthConfig` knows nothing
of OpenID Connect. The `webauth.sign_in_routes` module docstring holds the routes' contract, the
`webauth.oidc_login` and `webauth.cookies` module docstrings hold the login and its
cookies, and `build_app` in [`tests/e2e/oidc/host_app.py`](../tests/e2e/oidc/host_app.py)
is the worked host, type-checked and run against a real issuer.

- **Host duty:** the host supplies a `SignInTransaction` (`webauth.ports`) and a `refused` hook.
- A host's own sign-in adapter may take `webauth.ports.DeferredAudit` as `SignInStores.audit`, which passes the entry's events to the host's sink only after a clean exit, as `webauth.postgres` does. It may also compare expiry against the instant `webauth.sessions.whole_second_at` returns for its clock's timestamp, the one the session gate reads.
- SIGNIN-18: The callback enters the transaction once,
- SIGNIN-19: only after the issuer's code exchange and the pure admission decision, so no issuer call runs inside it,
- SIGNIN-20: and a refusal before admission enters none.
- SIGNIN-21: It writes the account and the session through `SignInStores`
- SIGNIN-22: and issues the session cookie only after the transaction's exit returned.
- SIGNIN-71: It mints the id of each new session and passes it to `SessionRecordStore.create` as `session_id`: 256 bits from a CSPRNG in URL-safe base64 without padding, 43 characters. No store mints one; the port documents the id as an opaque, cookie-safe string.
- **Host duty:** `create` stores the `session_id` it is given, and raises when a session is stored under it already, leaving that row unchanged.

- SIGNIN-23: The library never commits: a successful exit makes the writes durable.

What is rolled back is the host's choice:

- SIGNIN-24: an exception in the block escapes through the exit, and a rolling-back host keeps none of the account created, the sessions ended and the events recorded;
- SIGNIN-25: a host whose stores apply each call keeps the account created and the events recorded before the failure;
- SIGNIN-26: a host whose stores apply each call keeps the sessions ended by replacement or pruning;
- SIGNIN-27: a host whose stores apply each call opens a new session at its next sign-in after a failure and restores nothing.

The hook:

- SIGNIN-28: receives a `SignInRefusal` (the cause and its `page`) for every refusal
- SIGNIN-29: and returns any `Response`.
- SIGNIN-30: Every callback answer sent after the pending cookie was selected carries its deletion,
- SIGNIN-31: also when the hook raises or the answer fails before it starts: the
  route then sends a plain 500 with the deletion and raises the failure; a `StoreUnavailableError` is answered 503 with the deletion and not raised (STACK-16, STACK-19, STACK-20).
- SIGNIN-32: Other tabs' pending cookies stay.
- SIGNIN-72: The callback writes `sign_in.refused` and `sign_in.completed` ([What webauth logs](#what-webauth-logs), LOG-07).

A pending login is single-use because its cookie is cleared and the
issuer accepts a code once; webauth keeps no replay store.

- SIGNIN-33: The logout route never commits:

- SIGNIN-34: it enters the transaction once,
- SIGNIN-35: only when the request's cookie names a session.
- SIGNIN-36: An exception in the route answers a plain 500 with no page and no cookie cleared.
- SIGNIN-37: An exception in the transaction, on entering it or at its exit, answers the same, except a `StoreUnavailableError`, which answers 503 with `Retry-After` and clears no cookie, and is not raised (STACK-16, STACK-19, STACK-20).
- SIGNIN-38: An exception in the host's callables answers the same.
- SIGNIN-39: A rolling-back host keeps the session, and a retry ends it with its hint.
- SIGNIN-40: Under per-call persistence or an uncertain commit the row and its ID token may already be gone, and a retry still reaches the
  issuer's end-session page, without the hint.

The back-channel logout route:

- SIGNIN-41: `SignInPaths.backchannel_logout_path` serves the issuer's back-channel logout for `POST` only.
- SIGNIN-43: Only that exact path is exempt from the origin check, and logout is never exempt;
- SIGNIN-44: only that exact path is exempt from the rate limit, and logout is never exempt.

A logout token verifies only when it carries all of:

- SIGNIN-73: an RS256 signature of the configured issuer's keys, the header type `logout+jwt` and the configured issuer as `iss`;
- SIGNIN-74: the client ID as its one audience, so a token naming a further audience is refused;
- SIGNIN-75: a non-empty `sub`, so a token naming only a `sid` is refused, and webauth never reads a `sid` because it stores no session id;
- SIGNIN-76: an `events` object whose only member is the back-channel logout event, itself an object;
- SIGNIN-77: no `nonce`, not even as `null`;
- SIGNIN-78: an integer `iat` no more than the leeway in the future and no more than 120 seconds plus the leeway in the past, an `exp` after its `iat` that has not passed by more than the leeway.

The answers are, in order:

- SIGNIN-45: 413 for a declared `Content-Length` over the bound, before the body is read;
- SIGNIN-46: 413 for a streamed body over the bound;
- SIGNIN-47: an empty 400 for a request that is not one URL-encoded form with exactly one
  non-empty `logout_token`, before any transaction is entered;
- SIGNIN-48: an empty 400 for a token that does not verify, before any transaction is entered;
- SIGNIN-49: an empty 200 after the clean exit of one `SignInTransaction` entry;
- SIGNIN-50: an empty 400, then the failure re-raised, for any exception in the verification, a store, the audit
  sink or the exit, except a `StoreUnavailableError`, which gets the 400 and is not re-raised (STACK-20).

- SIGNIN-51: A subject without an account is accepted and provisions nothing;
- SIGNIN-52: a known subject loses every session in every browser,
- SIGNIN-53: and one `BACKCHANNEL_LOGOUT` event with `actor_id=None` is recorded when at least one session ended.
- SIGNIN-54: The route clears no cookie
- SIGNIN-55: and calls no issuer endpoint beyond the key fetch of verification.

- **Host duty:** the host's transaction rolls back when the back-channel block raises, also when the audit
  sink fails after the deletion.
- **Host duty:** the host's transaction commits only for an accepted token.
- SIGNIN-57: A per-call host keeps the sessions ended before the failure, and no event is emitted again.

The back-channel route is open to anyone who can reach it, and the token is its only control.

- **Host duty:** the host lets the issuer reach it over an internal network alone, never the public route
  (tunnel, CDN, access proxy); its URL may name the public hostname through an internal alias.

The session probe:

- SESSION-01: `SignInPaths.session_path` serves the probe unless `SignInPaths.session` is `False`, which mounts no probe.
- SESSION-02: `GET` at the session path answers 204 with no body for a request whose cookie session admits. It never redirects.
- SESSION-03: Without an admitting session it answers the gate's REFUSE-04 401. On a store outage it answers 503 with `Retry-After`.
- SESSION-04: The session path is a derived rule of the session gate and carries `no-store`. It spends the host's default rate-limit budget and none of the sign-in budget.
- SESSION-05: A bearer credential is not read there. The probe renews a session as any gated `GET` does.

The 401 goes also to a browser navigation, and no host `public` or `optional` rule opens the probe. A host built without a session gate mounts no probe, since it would answer 204 to everyone. The answer follows the forward-auth convention (oauth2-proxy's `/oauth2/auth`, Traefik ForwardAuth), so a proxy or a live check reads the gate's decision without a business route. It carries no person data: the app's own account route does. `HEAD` is not served.

- SIGNIN-58: `OidcSignIn` requires the host's explicit `keeps_id_token` choice, with no
  default.
- **Host duty:** a host that serves no logout route passes `False`.
- SIGNIN-60: With `False`, its session row keeps no ID token, while refresh-token storage is unchanged.
- SIGNIN-61: With `True`, the row keeps the login's ID token for logout.
- SIGNIN-62: Renewal and refresh-token rotation preserve the original token of a row that keeps it,
- SIGNIN-63: and the choice of a row that keeps none.

## Web host auth paths

Ruled by the operator.

The operator ruled that webauth owns the fleet's auth paths, the five paths of PATHS-01, and that a covered host passes none; no other sentence of this section is ruled.

The standard covers every fleet web app that mounts webauth's sign-in routes. Today it covers board, hopin, presentator, skat and songmaker.

The trigger is the webauth release carrying `SignInPaths.session`. A covered app takes the defaults at that release, in an item webauth's head opens on the app's board, naming the release. The edge's refusal of the back-channel path from the internet holds because every app mounts the same path.

Only the operator rules a deviation from the standard, and a ruled one is recorded in this section. A covered app's head asks for one as "How a standard works" in [marketplace's `docs/standards.md`](https://github.com/overnightworks/marketplace/blob/main/docs/standards.md) says: a request that names enduring harm, which webauth's head reviews. None is recorded.

- PATHS-01: `SignInPaths` fixes the fleet's paths, read as `start`, `callback`, `logout_path`, `backchannel_logout_path` and `session_path`: start `/auth/start`, callback `/auth/callback`, logout `/logout`, back-channel logout `/auth/backchannel-logout`, session check `/auth/session`.
- PATHS-02: A covered host takes `SignInPaths()` and names no path. A secondary host that ends no sessions passes `False` for `logout` and `backchannel_logout`.

## The page shell

Ruled by the operator.

The operator ruled that the page shell is a fleet standard that webauth owns, the apps it covers and its trigger; no other sentence of this section is ruled. The standard is no rule webauth promises and no host duty its code relies on; the rules and host duties of `webauth.page_shell` below are.

The standard covers every fleet app that serves a SvelteKit static build from its own server. Page-shell behaviour is serving the build, the `<html lang>` write, the `<html data-theme>` write, the sign-in pages and their CSP sources. Today it covers skat, hopin, board, songmaker and presentator.

The trigger has two halves. A covered app adds no page-shell behaviour to its own copy. It adopts the shell at the first webauth release whose shell covers its copy, in an item webauth's head opens on the app's board, naming that copy as predecessor and its exit.

The shell covers the copies of board, hopin, songmaker, skat and presentator. When a release first covers an app's copy, its release page names that copy, and webauth's head opens the app's exit item on its board, naming that release: the app's head learns it from that item. Until the item exists, the app keeps its copy as it is, and the host duties of "A person's language" and "The sign-in routes" stand as written.

Only the operator rules a deviation from the standard, and a ruled one is recorded in this section. A covered app's head asks for one as "How a standard works" in [marketplace's `docs/standards.md`](https://github.com/overnightworks/marketplace/blob/main/docs/standards.md) says: a request that names enduring harm, which webauth's head reviews. None is recorded.

`PageShell.load(build, languages, *, language_of, theme_of)` from `webauth.page_shell` reads a SvelteKit static build once, at the host's start:

- `build` is the build's root `Path`.
- `languages` is the app's `AppLanguages`.
- `language_of` is a `Callable[[Request], str]` that answers the request's language.
- `theme_of` is a `Callable[[Request], AccountTheme | None]` that answers the person's choice of light or dark for the request, or `None` for no choice. `request_theme` answers it from the session row; a host that offers no choice passes `lambda request: None`.

A host whose build holds sign-in pages then calls `shell.load_sign_in_pages(SignInPageAddresses(signed_out=..., no_access=...))`, naming where it serves its signed-out and no-access pages; `sign_in_pages` below is the `BuiltSignInPages` it answers. A host without sign-in pages does not call it.

A host that another origin frames, where the issuer refuses to be framed, also calls `shell.load_framed_sign_in_page(address)`, naming where it serves its framed sign-in page; `framed_page` below is the `FramedSignInPage` it answers. The framed sign-in page is the one sign-in page that may run a script, since a framed page cannot show the issuer and reaches it through a window of its own (the ruled deviation after REFUSE-03).

The build is `index.html` (the shell) and `_app/` (its assets). Its sign-in pages are `<tag>/login.html`, `<tag>/login-failed.html` and `<tag>/no-access.html` for each offered tag as spelled, as SvelteKit's static adapter writes a prerendered route `/<tag>/login`. Its framed sign-in page is `<tag>/login/framed.html` for each offered tag, a prerendered route that runs SvelteKit's client. The signed-out page is the page after signing out (REFUSE-23); a page without a session still sends the browser to the start route with `next` (REFUSE-01), so the signed-out page carries no `next`. The shell answers pages and names sources. The host registers every route, composes its policy and its gate, and chooses which page answers where. The shell serves an app at its origin's root: the addresses are paths of the session gate's public rule and the browser-absolute `Location` of SHELL-11, and the build names its assets under `/_app/`, so a host below a `root_path` is not covered.

- SHELL-01: `load`, `load_sign_in_pages` and `load_framed_sign_in_page` raise `PageBuildError`, a `WebAuthError` whose message names the file below `build` and the cause and never repeats a page, for:
  - SHELL-15: a build without `index.html` or `_app/`, or a sign-in page missing for an offered tag;
  - SHELL-16: a page that is not UTF-8 or has no single `<html>` start tag with a double-quoted `lang`;
  - SHELL-35: a page whose `<html>` start tag already holds a `data-theme` attribute, its name in any case, with or without a value;
  - SHELL-17: no route-announcer style, or more than one, in `_app/immutable/**/*.js`;
  - SHELL-18: a sign-in page that holds a `<script>` element, a `<style>` element or a `style` attribute;
  - SHELL-19: a sign-in page that names a `_app/` file in a `srcset`, or in an `href` or `src` that is not an absolute `/_app/` path;
  - SHELL-20: a `/_app/` file that a sign-in page or its stylesheet names and the build lacks, or a stylesheet's `@import` of a `/_app/` file;
  - SHELL-27: a framed sign-in page missing for an offered tag; SHELL-16, SHELL-35, SHELL-19 and SHELL-20 hold for it as for a sign-in page, and SHELL-18 holds for its `<style>` elements and `style` attributes but not for its scripts.
- SHELL-02: `load`, `load_sign_in_pages` and `load_framed_sign_in_page` read each page once and hold it in each offered language, the shell per theme choice. No request reads it from disk, so a rewritten build changes no answer before the next start.
- SHELL-03: A page's language is the value of its `<html>` tag's one `lang` attribute; every other byte stays as built, apart from the attribute of SHELL-36, so a build may carry `lang="en"` or a placeholder.
- SHELL-36: The shell of SHELL-05 carries `data-theme="light"` or `data-theme="dark"` directly after the `lang` attribute when `theme_of(request)` answers that `AccountTheme`, and nothing for `None`.
- SHELL-37: No sign-in page, framed sign-in page or logout page carries `data-theme`, so before sign-in every page follows the device.
- SHELL-04: Every page answer but the 304 of SHELL-33 carries:
  - `Content-Type: text/html; charset=utf-8`;
  - `Content-Language` with the tag;
  - a strong `ETag`, the quoted SHA-256 hex digest of its bytes;
  - `Vary: Accept-Language, Cookie`;
  - `Cache-Control: no-cache`, or the host's `cache_control_rules` entry for the path.
- SHELL-33: A page answer of status 200 to `GET` or `HEAD` whose `If-None-Match` matches its `ETag` (weak comparison, a list or `*`) is `304` with no body and the `ETag`, `Cache-Control`, `Vary` and `Content-Language` of SHELL-04.
- SHELL-05: `shell.page(request)` answers the shell with 200, and `shell.page_with_status(status_code)` answers a `Callable[[Request], Response]` that answers it with that `HTTPStatus`.
  - SHELL-38: Each answers in `language_of(request)` and with the choice of `theme_of(request)`, at any address the host chooses: its root, its client-routed paths, its 404, its own refusal.
  - SHELL-39: Each takes only the request, so a host registers it as a FastAPI route as it stands, and no query parameter reaches the status.
- SHELL-06: When `language_of` answers a tag that `languages` does not offer exactly as spelled, the shell raises `ValueError` naming `language_of`, the host's error. An exception `language_of` or `theme_of` raises passes through unchanged (STACK-16 answers a `StoreUnavailableError`).
- SHELL-07: `shell.script_hashes` holds the bare hash (`sha256-<base64>`) of each inline `<script>` of `index.html`, in document order and each once, for `default_content_security_policy(script_hashes)`.
- SHELL-08: `shell.style_sources` is `'unsafe-hashes'` and the quoted SHA-256 hash of the one `style` attribute SvelteKit writes on its route announcer, read from the build's immutable JavaScript at `load` and hashed after decoding its character references, as the browser does, for `added_sources[CspDirective.STYLE_SRC]`.
- SHELL-09: `shell.asset_mount`, a Starlette `Mount`, serves `build/_app` at `/_app` as Starlette's `StaticFiles` does: GET and HEAD, 304 to a matching validator (SHELL-34), no listing, nothing outside `_app/`.
  - SHELL-21: A file below `_app/immutable/` answers `Cache-Control: private, max-age=31536000, immutable`, its 304 included; every other file answers `no-cache`; a 404 answers `no-store`.
  - SHELL-22: A host `cache_control_rules` entry for the path replaces the mount's `Cache-Control`.
  - SHELL-23: The request line names `/_app` as its route, never the file.
  - SHELL-34: An asset answers a conditional request by SHELL-33's rule: with `If-None-Match` present, `304` exactly when it matches (a tag, a list or `*`) and `If-Modified-Since` is ignored; without it, `304` when the file is not newer than `If-Modified-Since`.
- SHELL-10: `sign_in_pages.signed_out(request)` and `sign_in_pages.no_access(request)` answer their page in `language_of(request)` with 200.
- SHELL-11: `sign_in_pages.refused(request, refusal)` fits `SignInPages.refused`:
  - `RefusalPage.NO_ACCESS` answers `303 See Other` to the `no_access` address, with no body;
  - `RefusalPage.LOGIN_FAILED` answers the login-failed page in `language_of(request)` with 403, under the callback's `no-store` (SIGNIN-08).
- SHELL-12: `sign_in_pages.public_rule` is a `PublicRule` for `GET` and `HEAD` on the two addresses and on the `/_app/` paths below, each without its query and fragment. No other file of the build is on it.
  - SHELL-24: Each `/_app/` path a sign-in page names in an `href` or `src`.
  - SHELL-25: Each `/_app/` path that a stylesheet, which a sign-in page links from `/_app/`, names in `url()`, a relative one resolved against the stylesheet.
- SHELL-13: `SignInPageAddresses` raises a `WebAuthSettingError` naming the field, never the address, when an address is not a route path (COMPOSE-34), and naming `no_access` when the two are equal.
  - SHELL-26: That rule: an absolute path that reads as no other host and holds no `?`, `#` or dot segment; a browser reads `/\x` and `/<tab>/x` as `//x`.
- SHELL-28: `framed_page.page(request)` answers the framed sign-in page in `language_of(request)` with 200.
- SHELL-29: `framed_page.script_hashes` holds the bare hash of each inline `<script>` of the framed sign-in page, in the order of `languages.offered` and then of the document, each once, for the host to add to `shell.script_hashes`.
- SHELL-30: `framed_page.public_rule` is a `PublicRule` for `GET` and `HEAD` on the address, on the `/_app/` paths that SHELL-24 and SHELL-25 name for the page, on `/_app/version.json` and on the paths of SHELL-32.
  - SHELL-32: Every path below `/_app/immutable/` whose segments each start with a letter, a digit, `_` or `-` and hold only these and `.`.
- SHELL-31: `load_framed_sign_in_page` raises a `WebAuthSettingError` naming `address`, never its value, when it breaks the rule of SHELL-26.
- SHELL-14: `webauth.page_shell` registers no route, installs no middleware and composes no policy; no other webauth module imports it.
- **Host duty:** compose the policy as `default_content_security_policy(shell.script_hashes, added_sources={CspDirective.STYLE_SRC: shell.style_sources, ...})`. A host that keeps `'unsafe-inline'` in `style-src` leaves `style_sources` out: a hash beside `'unsafe-inline'` switches it off in every browser that knows hashes. A host with a framed sign-in page passes `(*shell.script_hashes, *framed_page.script_hashes)` in place of `shell.script_hashes`.
- **Host duty:** before `auth.install`:
  - add `shell.asset_mount` to the app's routes and register its page routes;
  - with sign-in pages, register `GET` routes at the two addresses that answer `sign_in_pages.signed_out` and `sign_in_pages.no_access`, pass `refused=sign_in_pages.refused` in `SignInPages`, and put `sign_in_pages.public_rule` into `SessionGate.public`;
  - with a framed sign-in page, register a `GET` route at its address that answers `framed_page.page`, and put `framed_page.public_rule` into `SessionGate.public`.
- **Host duty:** a host with a framed sign-in page keeps nothing below `_app/immutable/`, any source maps it ships included, that a signed-out browser may not see (SHELL-32): SvelteKit's client, which the page runs, imports modules the page names nowhere, such as a language's words, and fetches the build's version, so the whole immutable bundle is public to a signed-out browser.
- **Host duty:** `language_of` is the decider the host also hands `SignInPages.ui_language` and `logout_page_text`, so the page, the issuer's sign-in and the logout page speak one language.

## A session after the host's own proof

Ruled by the operator.

The operator ruled that webauth offers a public session opener and a public provider-free sign-out for an app he ruled off the provider, sharing one sequence with the OpenID Connect callback so that no second copy exists; the names and every other sentence of this section are not ruled.

For an app the operator ruled off the OpenID Connect provider: the host builds with `oidc=None` (COMPOSE-20 to COMPOSE-22), checks who someone is itself, and then `webauth.sessions.open_session(request, response, account_id) -> str` gives the account its session and `end_session(request, response) -> str | None` ends it. webauth runs no proof and holds no device binding: no passkey code, no challenge, no credential port, no slot for a host value on the session. The account must exist in the host's store: `open_session` provisions none and checks none, and the store's `create` raises for a missing account.

Both functions are synchronous and enter `stores.sign_in` of the installed handle, so a store outage answers the library's 503 as elsewhere and a handle that was never installed raises as COMPOSE-17 says. The OpenID Connect callback and logout route run the same private bodies, with the callback's account step and tokens inside the same entry.

- OWNPROOF-01: `open_session` opens a session for the account with a fresh id, which it returns. The session expires one idle period after one wall-clock reading and holds no refresh token, no ID token, no account language and no theme.
- OWNPROOF-09: The response of `open_session` carries the session cookie that names the new id and `Cache-Control: no-store`, and the request line carries the account as `sub`.
- OWNPROOF-02: `open_session` ends the session the request's cookie names, whoever it belongs to; a missing, forged, oversized or duplicated cookie ends none.
- OWNPROOF-03: Under `settings.max_sessions` the account's newest `max_sessions - 1` sessions stay and the new one counts as the last.
- OWNPROOF-04: A failure in the sign-in entry or at its exit sets no cookie and reaches the host's route; a `StoreUnavailableError` there answers 503.
- OWNPROOF-05: `end_session` ends the session the request's cookie names in one sign-in entry, clears the session cookie, sets `Cache-Control: no-store` and returns the id the cookie names.
- OWNPROOF-06: `end_session` returns that id whether or not a row still stood under it, and `None` when the cookie names none (missing, forged, oversized, duplicated), which enters no transaction; the cookie is cleared in both.
- OWNPROOF-07: A failure in the sign-out's entry or at its exit clears nothing and reaches the host's route.
- OWNPROOF-08: On a handle built with `oidc`, both functions raise `RuntimeError` naming `oidc` before any store call.
- **Host duty:** a `cache_control_rules` entry of the host's `SecurityHeadersPolicy` that matches a proof route replaces the `Cache-Control: no-store` of OWNPROOF-09 and OWNPROOF-05; no rule is derived for those paths.
- **Host duty:** pass the response the route actually returns: FastAPI drops the cookies set on an injected `Response` when the route returns its own.
- **Host duty:** call both functions from a worker thread or a plain `def` route, never on the event loop (the `SignInTransaction` contract), and outside any transaction the host holds open over the same stores.
- **Host duty:** call them from a state-changing route that the CSRF origin rule covers (a POST), never from a GET; the method is the route's decision.
- **Host duty:** the returned ids are credentials: a host that keeps one, for example to close a socket, stores its digest, as the `postgres` extra does.
- **Host duty:** a socket outlives its session: call `authenticate_websocket` again before protected work on an open socket and close it on a refusal, as that function's contract says. The id `end_session` returns only lets the host close the signed-out socket at once; a session also ends by replacement, by the cap, by expiry and by revocation, none of which returns an id.
- **Host duty:** what a per-call host keeps when the entry or its exit fails is what SIGNIN-24 to SIGNIN-27 state for the callback.

## The Postgres session store

Ruled by the operator.

The operator ruled the introduction, PGSTORE-01, PGSTORE-02, PGSTORE-04, PGSTORE-09, PGSTORE-14 and PGSTORE-15; no other sentence of this section is ruled.

`webauth.postgres`, from the `postgres` extra (`overnightworks-webauth[postgres]`, which adds SQLAlchemy 2; the host brings its driver), implements the session half of the ports over a SQLAlchemy `Connection` the host has opened inside its own transaction. The host keeps its accounts table, its `SubjectUserStore` and its `AuditSink`.

- **Host duty:** the host's Alembic creates the table. `session_table(metadata, accounts.c.id)` puts `sessions` on the host's `MetaData`, referencing the host's account id column, and runs no DDL. A release that changes the table names the host's migration in its notes.
- PGSTORE-01: `sessions` holds `id_hash` (text, primary key), `account_id` (text, not null, foreign key to the account id column, `ON DELETE CASCADE`), `created_at` and `expires_at` (timestamptz, not null), `refresh_token`, `id_token`, `account_language` and `account_theme` (text).
- PGSTORE-14: `sessions` has indexes on `(account_id, created_at)` and on `expires_at`. An Alembic autogenerate over a table so migrated shows no difference.
- PGSTORE-02: `PostgresSessionStore(connection, accounts, sessions_table)` runs every call on the connection and never begins, commits or rolls back: the host's `SessionTransaction` and `SignInTransaction` are `with engine.begin() as connection:` around it, and what a failure keeps is the host's.
- PGSTORE-03: `sign_in_entry(connection, advisory_lock_key=..., accounts=..., audit=..., sessions_table=...)` takes `pg_advisory_xact_lock` on the key before it yields any store, so entries over one database run one at a time across pods until the host's transaction ends. It yields the host's `accounts` and the session store over the same connection, and holds the block's audit events back until the block has ended without an exception: a block that raises reports none, and a sink that fails fails the entry, which the host rolls back.
- **Host duty:** the host picks the lock key, one integer no other advisory lock in its database uses, and its transaction (`engine.begin()`) opens before the shell is entered.
- PGSTORE-04: A session is stored under the SHA-256 hex digest of its id and `create` and `load` hand the raw id back; `touch`, `replace_refresh_token`, `replace_account_theme` and `delete` find the row by the same digest.
- PGSTORE-15: No row holds a raw session id, so a stored value is no live cookie. Account ids are never hashed.
- PGSTORE-05: `load` reads the session row, then its account through the host's `SubjectUserStore` over the same connection, and returns `None` when the account is gone; it returns an expired row and leaves it in place, the gate refuses it, and it stays until the host's scheduled `delete_expired` (PGSTORE-09) or a delete removes it.
- PGSTORE-06: `delete_for_user` ends every session of the account and keeps the account; deleting an account deletes its sessions.
- PGSTORE-07: A failure of the database in a store call or in the lock raises `StoreUnavailableError` when the database cannot be reached and `SessionStoreError` otherwise, and both hide the database error they replace. The classification reads structured evidence and never the message: SQLAlchemy's pool timeout, a connection SQLAlchemy invalidated, and a driver `OperationalError` that carries no SQLSTATE (a connection the client could not open or lost; psycopg 3 sets no SQLSTATE on a failed connect, a rejected password included) or one of class `08` or `57P01` to `57P03` are unreachable, with the driver read through its `sqlstate` attribute as psycopg 3 sets it. A deadlock (`40P01`), a serialization failure (`40001`), a constraint violation and every other database error are `SessionStoreError`, since the server answered and aborted one statement. `StoreUnavailableError`'s text is fixed; `SessionStoreError`'s text names the driver error's class and SQLSTATE and carries no statement, parameter, id, token or subject. `database_errors_as_store_errors()` maps the same way around the host's `engine.begin()`, so a connection that cannot open and a commit that fails raise them too, and it passes every other exception, `UsernameTakenError` and the library's own among them, unchanged.
- **Host duty:** the host creates its engine with `hide_parameters=True` and logs nothing from `sqlalchemy.engine` at `INFO` or `DEBUG` and sets no `echo`, because result logging prints rows, which hold refresh tokens and subjects.
- **Host duty:** the host's `SubjectUserStore` writes over the entry's connection. Its `AuditSink` writes over it too, or gets the events only after the commit.
- **Host duty:** a sink that writes elsewhere, to a log or a queue, is not the `audit` of `sign_in_entry`, which reaches it before the commit. The host passes a `webauth.ports.DeferredAudit` of its own and flushes it to the sink after its transaction has ended:

  ```python
  committed = DeferredAudit()
  with database_errors_as_store_errors(), engine.begin() as connection:
      with sign_in_entry(
          connection,
          advisory_lock_key=advisory_lock_key,
          accounts=accounts_over(connection),
          audit=committed,
          sessions_table=sessions_table,
      ) as stores:
          yield stores
  committed.flush_to(sink)
  ```

  A block or a commit that fails never reaches the flush. A sink that fails after the commit fails the request although what the entry wrote stays committed (a new account or session, a changed role or kind, or the sessions a back-channel logout ended), and that event is lost.
- PGSTORE-08: The core imports without the extra: no module but `webauth.postgres` imports SQLAlchemy, and no module imports `webauth.postgres`.
- PGSTORE-09: `delete_expired(connection, sessions_table, now)` deletes every session whose `expires_at` lies before `now` in whole seconds, the sessions the gate refuses for their expiry (the gate reads its clock in whole seconds, so a session whose expiry equals that second stays), and returns how many it deleted. It is one conditional delete inside the host's transaction and never commits; a repeat deletes 0, and two sweeps at once leave no expired row once both transactions have ended, the later one waiting for the earlier and then finding its rows gone. A naive `now` raises `ValueError` before any statement, as a naive `now` or `expires_at` does in `create` and a naive `expires_at` in `touch`: every instant the store takes is timezone-aware, and a refused call changes no row. A database failure raises `StoreUnavailableError` or `SessionStoreError` as PGSTORE-07 says.
- **Host duty:** the host schedules the sweep, in a transaction of its own (`with engine.begin() as connection:`), on any pod and on a timer: an expired session's row, with its tokens, stays until a sweep or a delete removes it. A sweep that raises `SessionStoreError`, a deadlock between two pods' sweeps included, deleted nothing; the host retries it in a fresh transaction or on its next cycle.
- PGSTORE-10: `stored_key(session_id)` is the SHA-256 hex digest of the id (PGSTORE-04), the key the row carries and never the id.
- PGSTORE-12: `summaries_for_user(subject)` answers as MEMSTORE-18 says, timezone-aware instants included, and equal `created_at` instants in one stable order. A database failure raises as PGSTORE-07 says.
- PGSTORE-13: `live_session_clause(sessions_table, now, lifetime)` returns the clause selecting the rows the session gate admits at `now`, in whole seconds, under `lifetime`; it is not the complement of `delete_expired`, and a naive `now` raises `ValueError`.
- PGSTORE-16: `PostgresStoredKeySessions(connection, accounts, sessions_table)` finds the rows of `PostgresSessionStore` by their stored key (PGSTORE-10): `load` answers the session's record with the key as its `id`, and `replace_refresh_token` replaces the token in that row.
- PGSTORE-19: A raw session id finds nothing in `PostgresStoredKeySessions`. The view has these two calls only, so it creates, renews and ends no session. The transaction and a database failure are as PGSTORE-02 and PGSTORE-07 say.
- PGSTORE-17: Over a `SessionGrantTransaction` that yields this view, `current_groups` and `fresh_access_token` take the stored key and answer as they do for the raw id over the store.
- PGSTORE-20: A rotated refresh token is stored in the same row, and a session that ends before or during the grant answers `SESSION_ENDED` and is not recreated.
- PGSTORE-18: `AccountTheme.read(value)` answers the choice whose text is exactly `value`, else `None`.
- PGSTORE-21: The Postgres store reads its `account_theme` column through `AccountTheme.read`, in the record and in the summaries, so a theme the release does not know is no choice and fails no request. The column keeps its text.
- **Host duty:** a host column that keeps a session for later work holds the stored key and references `sessions.id_hash` with `ON DELETE SET NULL`, in the host's own migration. The host locks the session's row before it writes the key, or writes it inside `database_errors_as_store_errors()`, because the database's text for a refused reference can print the value.

webauth runs the store contract kit against the extra over a real Postgres, the cross-process check included; a block that raises, an audit sink that fails and a commit that fails each leave no session row.

## Proving a store adapter

Decided by the head.

`webauth.testing.store_contract` holds the duties of the account, session and sign-in transaction ports as checks, for a host that implements them over its database. It ships in `overnightworks-webauth`, which the host pins as [Install](../README.md#install) says, and needs no test framework.

- **Host duty:** a store, or a transaction's entry or exit, raises `webauth.ports.StoreUnavailableError` when it cannot reach its backing store, with a text that names no statement, parameter, id, token or subject, and every other failure stays as it is (STACK-16). No check covers it: a host proves it by stopping its database.
- **Host duty:** the host builds one `StoreAdapter` in its own fixture, from its `accounts`, `sessions` and `transaction` over its database, and runs every check of `STORE_CHECKS` against it, for example by parametrizing its database test over the tuple. No check covers `SessionTransaction`: the host proves it itself.
- STORECHECK-01: A check returns when the adapter keeps its duty and raises `AssertionError` when it breaks it, whatever the interpreter's assert setting.
- STORECHECK-02: A check mints its own random subjects, usernames and session ids and takes its times from itself, so the checks run in parallel against a shared database and the adapter needs no clock. Its session ids have the form sign-in writes (`new_session_id()` in `webauth.sessions`, 43 characters), and its subjects are at most 36 characters, the length of a uuid `sub`.
- **Host duty:** the host removes the rows the checks leave.
- STORECHECK-03: `create` stores the session under exactly the given id and `load` finds it; `load` of an unknown or deleted id answers `None`.
- STORECHECK-08: A second `create` under a stored id raises, expired row included, and leaves the stored row unchanged. Any exception counts: `ValueError` is `SingleProcessStores`' own (MEMSTORE-22).
- STORECHECK-09: `prune_overflow` keeps the newest sessions by `created_at`, and `0` keeps none; `delete_for_user` returns how many sessions ended, and `get` still finds the account after it.
- STORECHECK-10: `touch`, `replace_refresh_token` and `replace_account_theme` answer `True` for a stored session and `False` for a missing one, and write no row for a missing session.
- STORECHECK-11: `get` compares the subject exactly, with no case, accent, trailing-space or Unicode-normalization folding.
- STORECHECK-12: `set_role` and `set_kind` on an existing account return the same account (its id) with the asked role or kind, and a following `get` sees it.
- STORECHECK-13: `set_role`, `set_kind` and a session `create` for a missing account raise.
- STORECHECK-14: `load` answers the `AccountTheme` or `None` that `create` was given, and `replace_account_theme` changes the theme of that one row and no other field, `None` removing it.
- STORECHECK-04: Two `SignInTransaction` entries exclude each other across processes. The check holds one entry open in its own process, enters a second one in a child started with `spawn` that inherits no connection or lock, and fails when the child makes a store call inside its entry before the first one exits, or does not leave its entry cleanly once the first one has.
- **Host duty:** the host sets `StoreAdapter.transaction_in_another_process`, a required field, to a picklable callable without arguments that builds its `SignInTransaction` in the child, for example a frozen dataclass that carries the database location.
- STORECHECK-05: A correct adapter always passes the cross-process check. A broken one is caught unless the child is scheduled later than the window the first entry stays open.
- STORECHECK-06 (retired).
- STORECHECK-07: `summaries_for_user` answers the account's sessions oldest first, their themes included, with no session id or token, aware instants, and sessions created at one instant in one order even after a `touch`; it answers `()` for an unknown account and after `delete_for_user`.

webauth runs the kit against `SingleProcessStores` for every check but the cross-process one, against a file-lock adapter and its lockless twin for the cross-process one, and against a broken adapter for each check. The kit takes over the proof of MEMSTORE-02 (create and load), MEMSTORE-03, the raising of MEMSTORE-04, MEMSTORE-05 and MEMSTORE-08 for any adapter; `SingleProcessStores` keeps its tests for the rest of its rows.

## Testing a host

Decided by the head.

A test that needs a signed-in person needs no issuer:

- **Host duty:** it creates the account and a session, under an id it passes to `create`, inside the configured lifetime in the host's own store, or in `SingleProcessStores` ([the single-process stores](#the-single-process-stores)).
- HOSTTEST-01: `issue_session_cookies(response, session_id, config)` from `webauth.cookies`, called on a `Response`, sets one cookie.
- HOSTTEST-05: `session_cookie(session_id, config)` from `webauth.cookies` returns that cookie as a frozen `SessionCookie`: `name`, `value`, `path`, `secure`, `http_only`, `same_site` and `max_age`. A host reads the cookie's attributes there, never from the header.
- **Host duty:** it copies that cookie into its client.
- HOSTTEST-02: A request with that cookie and that session in the store is admitted as that person on a session path.
- HOSTTEST-03: A state-changing request is admitted the same way when it also sends `Sec-Fetch-Site: same-origin` ([CSRF origin](#csrf-origin)).
- **Host duty:** when the client keeps the cookie's attributes and `cookie_secure` is on, it uses an `https` base URL.

A test of a host built with `WebAuth.build`:

- HOSTTEST-04: `IssuerCalls` takes its own `post_token_request` (a `TokenRequestPost`, from
  `webauth.oidc`) and `fetch_key_set` (a `KeySetFetch`, from `webauth.jwt_verification`) instead of the HTTPS ones,
  and the callback route then makes no HTTPS call.

The sign-in flow itself is proven against a real issuer: webauth's own proof
drives Keycloak in a real browser ([run the browser
proof](runbooks/run-the-browser-proof.md)).

- **Host duty:** a host proves its own sign-in against an issuer of its choosing.

### The fake issuer

webauth ships a fake issuer for hosts' tests as the package `webauth.testing` of `overnightworks-webauth`, at webauth's tag and version. [Install](../README.md#install) gives the pin line.

The fake follows one rule: it answers the members Keycloak answers, wherever webauth reads them. A member webauth never reads is a test's to add through the answer members (FAKEISSUER-05). The refresh grant's ID token follows it: Keycloak answers one, with the subject's claims (webauth's hand-run check `CHECK refreshed-id-token-facts` proves it against Keycloak).

- **Host duty:** the host's production code imports no `webauth.testing` module. A `FakeIssuer` wired as the host's `IssuerCalls` breaks sign-in and admits nobody by itself. It refuses every code and refresh token the real issuer gave out. Its key set verifies no token the real issuer signed. Production code that itself calls the kit's `authorize`, `sign` or `signed_in_session` can sign in anyone, because these stand in for the person's sign-in. A host that pins quality v0.40.0 or later has quality's `kit-import` rule as the check.
- FAKEISSUER-01: `FakeIssuer(*, issuer, client_id, client_secret=None, clock=time.time)` generates an RS256 key of its own. `IssuerCalls(post_token_request=issuer.post_token_request, fetch_key_set=issuer.fetch_key_set)` then completes a sign-in with no HTTPS call.
- FAKEISSUER-12: `fetch_key_set` (a `KeySetFetch`) answers the key set that publishes the public half, whatever the URL. `post_token_request` (a `TokenRequestPost`) answers the token endpoint.
- FAKEISSUER-13: Every `FakeIssuer` signs under the same key id, so a token a second `FakeIssuer` signed names a key the first one's key set publishes but does not verify.
- FAKEISSUER-02: `authorize(authorization_url, *, subject, claims=None)` plays the person who signs in at the issuer. It answers the callback query (`code`, `state` and `iss`) of the login that URL starts.
- FAKEISSUER-14: `subject_claims` holds each subject's claims, and a subject that holds none reads as an empty mapping a test writes into, for example `subject_claims[subject]["groups"] = [...]`.
- FAKEISSUER-15: `claims` replace the ones `subject` holds; without `claims` the subject keeps them, and holds none at first. A test changes them at any time, for example a subject's `groups` between two grants.
- FAKEISSUER-16: The code exchange answers each code once, and only to the PKCE verifier of the URL's `code_challenge`. An unknown, used or unproven code, or a missing or malformed verifier, is 400 `invalid_grant`.
- FAKEISSUER-32: A code whose verifier fails the proof is consumed, as Keycloak's `OAuth2CodeParser.parseCode` removes the code before the PKCE check (26.8.2): the right verifier answers 400 `invalid_grant` after it.
- FAKEISSUER-17: The code exchange's 200 answer holds `id_token`, `access_token`, `token_type` `Bearer` and `refresh_token`, and nothing else.
- FAKEISSUER-18: The ID token carries `iss`, `aud` (the client id), `sub`, the URL's `nonce`, `iat` at the clock's reading and `exp` 300 seconds later, under the header `alg` `RS256`, the issuer's key id and `typ` `JWT`.
- FAKEISSUER-19: The subject's claims, as they stand at the exchange, add members to the ID token or replace its own (for example `groups`, `preferred_username`, `locale`), and `ABSENT` removes one.
- FAKEISSUER-20: `issued_id_tokens` lists, in order, every `id_token` string an answer of either grant carried.
- FAKEISSUER-21: Every access and refresh token the fake issues is an opaque string, never a JWT, distinct from every other token that issuer answered. A test reads it from the answer, or fixes it through the answer members (FAKEISSUER-05).
- FAKEISSUER-03: The refresh grant answers 200 with a new `access_token`, `token_type` `Bearer`, a new `refresh_token` and an `id_token`, as Keycloak does for the `openid` scope.
- FAKEISSUER-22: A refresh token belongs to the subject of the grant whose answer carried it, whatever `sub` that answer's ID token names. `refresh_tokens` maps each accepted refresh token to its subject, so a test adds one without a sign-in.
- FAKEISSUER-23: The refresh grant's ID token is the refresh token's subject's, signed when the grant answers, after `before_exchange`: `iss`, `aud` (the client id), `sub`, `iat` at the clock's reading, `exp` 300 seconds later, no `nonce`, under FAKEISSUER-18's header.
- FAKEISSUER-24: The subject's claims, as they stand when the refresh grant answers, add members to its ID token or replace its own, as in FAKEISSUER-19.
- FAKEISSUER-25: The refresh grant accepts every issued refresh token again and again, as Keycloak does unless a realm revokes them (FAKEISSUER-33), and answers 400 `invalid_grant` for any other.
- FAKEISSUER-33: While `revoke_refresh_tokens` is set (default false, Keycloak's realm setting "Revoke Refresh Token" with reuse count 0), the refresh grant forgets the token it accepts, so a second use is 400 `invalid_grant`, described as Keycloak 26.8.2 does.
- FAKEISSUER-26: `end_sso_session()` forgets every refresh token issued so far; a token issued after it is accepted.
- FAKEISSUER-04: The `client_credentials` grant answers 200 per request with a new `access_token`, `token_type` `Bearer` and `expires_in` 300, Keycloak's default access-token lifespan, and no refresh token.
- FAKEISSUER-27: While `service_accounts_enabled` is false the `client_credentials` grant answers 401 `unauthorized_client`, as Keycloak's `ClientCredentialsGrantType.process` does (26.8.2). Any other grant type is 400 `unsupported_grant_type`.
- FAKEISSUER-05: `code_answer_members`, `refresh_answer_members` and `workload_answer_members` add members to each grant's 200 answer or replace them, the refresh grant's `id_token` and the workload grant's `expires_in` included, and `ABSENT` removes one.
- FAKEISSUER-38: The token-exchange grant (RFC 8693) answers 200 for a `subject_token` that is an access token the fake answered, of any grant, with a new opaque `access_token`, `issued_token_type` `urn:ietf:params:oauth:token-type:access_token`, `token_type` `Bearer` and `expires_in` 300 (FAKEISSUER-04), and nothing else.
- FAKEISSUER-43: A JWT signed through `FakeIssuer.sign` with the issuer's `iss` is a `subject_token` too, as Keycloak verifies a token it signed (`AuthenticationManager.verifyIdentityToken`, 26.8.2), until the fake's clock passes its `exp`.
- FAKEISSUER-44: A signed token with no `exp`, or `exp` 0 as Keycloak's `JsonWebToken.isExpired` has it, never expires.
- FAKEISSUER-39: `exchange_answer_members` adds members to the exchange's 200 answer or replaces them, `expires_in` included, and `ABSENT` removes one, as FAKEISSUER-05 has it for the other grants.
- FAKEISSUER-40: While `standard_token_exchange_enabled` is false (default true, Keycloak's client setting "Standard token exchange"), the exchange answers 400 `invalid_request` with an `error_description`, as Keycloak's `StandardTokenExchangeProvider.supports` and `TokenExchangeGrantType.process` do (26.8.2).
- FAKEISSUER-41: Any other `subject_token`, among them a JWT with another key, another `iss`, a passed `exp` or an `exp` that is not a number, is 400 `invalid_request` with an `error_description`, as Keycloak's `StandardTokenExchangeProvider.processSubjectToken` answers a token that does not verify (26.8.2).
- FAKEISSUER-42: `issued_access_tokens` lists, in order, every `access_token` string an answer of any grant carried and no subject token a test signed, beside `issued_id_tokens` (FAKEISSUER-20).
- FAKEISSUER-28: `requests` holds every token request, `key_set_fetches` every key-set URL and `provider_metadata_fetches` every discovery URL, in order, each recorded as the call arrives, also while its endpoint is down.
- FAKEISSUER-29: `before_exchange` receives each `TokenRequest` before its grant is answered, so a test can hold one grant type, for example only `refresh_token`.
- FAKEISSUER-06: While `token_endpoint_down` is set, `post_token_request` raises `TokenEndpointError`. While `key_set_down` is set, `fetch_key_set` raises `KeySetFetchError`. Both carry `ExchangeFailure.UNREACHABLE`, as the HTTPS calls raise them.
- FAKEISSUER-07: `sign(claims, *, header=None)` signs any claims with the issuer's key, under the header `alg` `RS256`, the key id and `typ` `JWT`. `header` adds or replaces members, and `ABSENT` removes one.
- FAKEISSUER-31: A test uses `sign` for an access token, or for a token it shapes itself.
- FAKEISSUER-10: `logout_token(subject, *, claims=None)` is a Back-Channel Logout Token for the client, signed with the issuer's key under `typ` `logout+jwt`.
- FAKEISSUER-34: `claims` of `logout_token` add members to the logout token or replace its own (for example `aud` or `iat`), and `ABSENT` removes one.
- FAKEISSUER-35: While `client_secret` is set, a token request whose `Authorization` is not HTTP Basic (RFC 6749 section 2.3.1) of the client id and that secret is refused with 401 before any grant, after `requests` records it.
- FAKEISSUER-37: That refusal is `unauthorized_client` for a wrong secret and `invalid_client` for another client id, each with an `error_description`, as Keycloak 26.8.2 answers; a header that is no HTTP Basic credential gets no body.
- FAKEISSUER-36: Every token-endpoint refusal with a body carries the `error_description` Keycloak 26.8.2 answers for it: a wrong, malformed or missing PKCE verifier each has its own, and a spent refresh token has another than an unknown one.
- FAKEISSUER-30: A logout token carries `iss`, `aud` (the client id), `sub`, `iat` at the clock's reading, `exp` 60 seconds later, a fresh `jti` and the logout event, and no `sid` or `nonce`.
- FAKEISSUER-08: `fetch_provider_metadata` (a `ProviderMetadataFetch`) answers the issuer's discovery document as Keycloak serves it: the authorization, token, key-set and end-session endpoints under `{issuer}/protocol/openid-connect/`, `S256`, and `authorization_response_iss_parameter_supported: true`. `discover_oidc_client_config` reads a client configuration from it. While `provider_metadata_down` is set, it raises `ProviderMetadataFetchError`.
- FAKEISSUER-09: `refuse_authorization(authorization_url)` answers the callback query of a person who did not sign in: `error` `access_denied`, `state` and `iss`.
- FAKEISSUER-11: `end_session(form)` answers the end-session endpoint the logout page posts to. It ends the issuer's session as `end_sso_session()` does and returns where it sends the browser: the form's `post_logout_redirect_uri`. It checks nothing in the form; webauth's own tests prove the form.
- **Host duty:** the fake serves no socket. A browser test answers the browser's requests to the authorization and end-session endpoints itself, for example with a Playwright route that redirects to the host's callback with `authorize`'s query.

### A signed-in session for a host's tests

Decided by the head.

`webauth.testing` opens a session in a host's own store, so a test needs neither an issuer nor a hand-built row. It signs under the config's key, imports no test framework and offers no way past the gate.

- TESTSESSION-01: `signed_in_session(sign_in, config, account_id, *, max_sessions=None, refresh_token=None, id_token=None, account_language=None, account_theme=None)` opens a session for an existing account inside one entry of the host's `SignInTransaction` and returns a `SignedInSession`.
- `refresh_token` and `id_token` are each a `SecretStr` or `None`.
- TESTSESSION-02: The row matches what the callback writes at the same `config.wall_clock` second: a `new_session_id()` id, created then, expiring one idle period later within the absolute lifetime; under `max_sessions` the account keeps at most that many.
- TESTSESSION-03: `SignedInSession` holds `session_id`, `account_id`, `session_cookie` (its `SessionCookie`), `issued_at`, `cookies` (each cookie's name to its value) and `cookie_header`, the `Cookie` value a browser sends back.
- TESTSESSION-06: `SignedInSession.browser_cookies(host)` returns the session cookie as a list of `BrowserCookie` dicts for Playwright's `add_cookies` and CDP's `Network.setCookie`: `name`, `value`, `domain` (the host), `path`, `secure`, `httpOnly`, `sameSite` (`Strict` or `Lax`) and `expires`, the issue second plus `Max-Age`.
- TESTSESSION-05: `session_cookies(session_id, config)` returns that mapping for a session id alone, so a test can present a signed cookie whose row does not exist and prove the gate refuses it.
- TESTSESSION-04: The kit touches only the entry's session store and `config`: it never reads or writes accounts or the audit, never chooses a role or groups, never commits, signs only under `config`'s key, and offers no way past the gate.
- **Host duty:** the test created the account first, and the host's transaction commits or rolls back the row as it does for a sign-in.

### The single-process stores

Decided by the head.

`webauth.testing.single_process_stores` implements the account, session and sign-in transaction ports in the memory of one process, for a host's tests. It ships in `overnightworks-webauth`, which the host pins as [Install](../README.md#install) says.

- **Host duty:** a host keeps these stores out of its production code: a restart forgets every account and session and a second worker sees none of the first's. A host's production implements the ports over its database.
- MEMSTORE-01: `SingleProcessStores(audit=...)` bundles `accounts` (a `SubjectUserStore`), `sessions` (a `SessionRecordStore`) and `transaction` (a `SignInTransaction`) over one set of tables; the host passes its own `AuditSink`, and webauth ships no logging sink.
- MEMSTORE-02: `create` stores the session under the `session_id` it is given and mints none; `load` finds it under that id. STORECHECK-03's check, which runs against `SingleProcessStores`, proves it.
- MEMSTORE-03: `get` compares the subject character for character: no case, trailing-space or Unicode-normalization folding. STORECHECK-11's check, which runs against `SingleProcessStores`, proves it.
- MEMSTORE-04: `set_role`, `set_kind` and a session `create` for a missing account raise.
- MEMSTORE-05: `touch`, `replace_refresh_token` and `replace_account_theme` on a missing session answer `False` and create no row. STORECHECK-10's and STORECHECK-14's checks, which run against `SingleProcessStores`, prove it.
- MEMSTORE-06: `touch` writes the `expires_at` it is given and keeps both tokens; `replace_refresh_token` keeps the ID token; `replace_account_theme` changes only the theme.
- MEMSTORE-07: `delete` of an unknown id is a no-op.
- MEMSTORE-08: `prune_overflow` keeps the newest sessions by `created_at`; `0` keeps none. STORECHECK-09's check, which runs against `SingleProcessStores`, proves it.
- MEMSTORE-09: `delete_for_user` ends every session of the account, returns how many ended, and keeps the account, as PGSTORE-06 does: a host's export or erasure after a sign-out needs it, and the next sign-in finds it and writes no `USER_CREATED`.
- MEMSTORE-10: `create_for_subject` never raises `UsernameTakenError` and has no flag: the username is for display and the issuer decides who a subject is, so a raise would lock a re-created person out until a restart.
- MEMSTORE-11: `load` returns an expired row, as the port says; the gate decides expiry.
- MEMSTORE-12: `delete_expired(now)` removes the expired sessions and returns how many; `create` prunes the sessions expired at its `now`, once it has accepted its id.
- MEMSTORE-13: An entry of the transaction holds one re-entrant guard from enter to exit, so a second entry, and every store call from another thread, waits until the first exits; an entry whose enter fails gives the guard back.
- MEMSTORE-14: Store calls from several threads leave the stores consistent.
- MEMSTORE-15: A raise inside an entry restores both stores from a snapshot taken at entry and drops the entry's audit events; a clean entry hands them to the sink as its last step.
- MEMSTORE-16: A sink that fails at the exit rolls the entry back and its exception reaches the route.
- MEMSTORE-17: Entering an entry again raises; the transaction hands out a new entry per call.
- MEMSTORE-18: `summaries_for_user(subject)` answers `SessionSummary` values oldest first, each with its start, expiry, account language, theme and whether it holds a refresh token and an ID token, and no session id or token; an unknown subject answers `()`. STORECHECK-07's check proves it.
- MEMSTORE-19: `StoredAccount` and `StoredSession` implement `UserRecord` and `SessionRecord`.
- MEMSTORE-20: The sign-in routes and the session gate hold over the adapter: callback, gate, logout and back-channel logout.
- MEMSTORE-21: `create` keeps the account's language and theme it is given on the session, and `load` returns them.
- MEMSTORE-22: `create` with an id already stored raises `ValueError`, expired row included, and never overwrites the row.
- MEMSTORE-23: `SingleProcessAccountStore.remove(user_id)` removes the account and every session of it, as a foreign-key cascade does, and returns how many sessions ended; an unknown id answers `0`. The next sign-in creates a fresh account and writes `USER_CREATED`.
- **Host duty:** an entry copies both tables, so its cost grows with the stored accounts and sessions; a test that stores many sessions calls `delete_expired`.

The adapter has no public guard, no write-lock class and no `SessionTransaction` class: the port's own docstring names `lambda: nullcontext(sessions)`.
