# webauth architecture

## 1. Context and Scope

webauth runs inside a FastAPI host, with no deployment of its own and no schema or ORM in its core. Host developers start at the [README](../README.md).

```mermaid
flowchart LR
    subgraph process["Host process"]
        lib["webauth<br/>middleware, cookies, relying party"] --> host["Host application<br/>routes, user model, transactions"]
    end
    stores[("Host infrastructure (trusted)<br/>sessions, rate limits, audit sink, clock")]
    subgraph serviceprocess["Service process"]
        check["webauth<br/>ServiceCallerCheck"] --> service["Service application"]
    end
    browser["Browser<br/>(any visitor, in scope)"] -- "cookies, CSRF, Origin" --> lib
    hal["hal<br/>(operator's CLI)"] -- "Authorization: Bearer" --> lib
    app["App acting for a person"] -- "workload token + person token" --> check
    lib -- "https only, no redirects" --> issuer["OpenID Connect issuer<br/>(trusted for what it signs)"]
    check -- "key set, https only" --> issuer
    browser -- "sign-in redirects" --> issuer
    lib -- "ports" --> stores
```
Request boundaries for the changing engineer, from [`middleware`](../src/webauth/middleware/), [`ports`](../src/webauth/ports.py), [`oidc`](../src/webauth/oidc/), [`service_callers`](../src/webauth/service_callers.py) and [`https_client`](../src/webauth/https_client/).

## 2. Building Block View

Module owners in `webauth`: `oidc_login` coordinates the sign-in decision, logout, fresh tokens and the write of a person's theme; `sessions` owns how a session is opened and ended.

A public module whose non-public code other modules need becomes a package that forwards its `__all__` from private children, as `oidc` does; each middleware layer lives in `middleware/_<layer>.py`, its policy in `webauth.policies` or its public module.

- `web_auth` is the composition call ([host contract](host-contract.md#the-composition-call)): `WebAuth.build` checks the host's settings and, for a host with an `OidcSignIn`, builds the relying party, and `install` composes the request line and the client-address writer (only for `front=TrustedProxies`), the host's `outside` and `inside` middleware, the stack and, with an `OidcSignIn`, the sign-in routes and, for the host's `people` holdings, the people routes in one order, and `web_auth_front` puts the request line and the writer around a router of several apps built with `ServedBehind.SHARED_FRONT`; `dependencies` reads the sessions entry the install publishes on the app.
- `sessions` is the one owner of opening and ending a session: `open_session` and `end_session` serve a host that proves who someone is itself (built with `oidc=None`, [host contract](host-contract.md#a-session-after-the-hosts-own-proof)), and the callback and the logout route of `sign_in_routes` run the same private bodies, so the sequence of replacing, capping, creating and ending exists once in webauth. It holds `new_session_id`; no module under it knows a proof.
- `sign_in_routes` registers the sign-in start, callback, logout, back-channel logout and session-probe routes at the fleet's fixed `SignInPaths` and answers failures; the private `middleware._stack` derives the `SignInPaths` policies.
- `admission` decides who gets in and as which `AppRole`, from the groups and an `AdmissionConfig`, with no I/O, importing only the standard library and the setting-error leaf; `_account_provisioning` owns finding, creating, re-roling and re-kinding the account a sign-in or a bearer token names, which `oidc_login` and the bearer gate apply, and services call `app_role`.
- `config` holds deployment facts; the private `_installed` holds the one record `WebAuth.install` publishes on the app; `policies` selects exemptions, caching, rate limits and admitted `AuthorizedParties`.
- `cookies` signs, issues and clears session/pending cookies; `dependencies` admits sessions and WebSocket users; the private `_bearer_admission` holds what the bearer gate admitted for a request, and the session readers, both gates and the CSRF check read it there.
- `middleware` enforces the malformed-path refusal, body size, CSRF, rate limits, the store-outage 503, security headers and bearer/session gates in one installed order. Its client-address writer is private: `install` places it immediately inside logline's request line for `front=TrustedProxies`, and `web_auth_front` places both around a router of several apps built with `ServedBehind.SHARED_FRONT`, so that the request line names the client for every answer, including those given before the stack.
- `proxies` is the one owner of proxy trust: the host's `TrustedProxies` reach it through that writer alone (the `front` of the composition call or `web_auth_front`), never through `WebAuthConfig`, and it resolves the client address and the HTTPS scheme once per request and records them; `client_address` and `request_is_https` only read the record, and an app without the writer fails on its first request; `rate_limit` measures sliding windows in Redis or in process.
- `people` answers platform's people export and erasure ([host contract](host-contract.md#the-people-routes)): the private `_routes`, which only `web_auth` imports, takes the bearer's machine paths and the login group from `install`, registers both routes behind `bearer_caller`, reads or ends the person's sessions in one sign-in entry and writes the ZIP and the bodies, while the host's `PersonHoldings` carries the rest of the data.
- `postgres` is the optional `[postgres]` extra: the session table, the session store and the sign-in shell over a connection the host opened, on the host's side of the ports; no other module imports it, and it alone imports SQLAlchemy.
- `ports` defines host Protocols (`PersonHoldings` among them), `AuthenticatedUser` and `BearerCaller`; `jwt_verification` verifies RS256 against cached issuer keys.
- `oidc` owns authorization URLs, PKCE, callback/code/ID-token checks, access-token verification, back-channel logout token verification, refresh, client-credentials and token-exchange grants, and the client configuration read from the issuer's discovery document.
- `service_callers` is how a service proves the caller of its API ([host contract](host-contract.md#a-services-callers)); it holds no policy and logs nothing.
- `session_groups` reads a session's current groups for an async host on a worker thread.
- `languages` holds the app's languages; the private `_language_negotiation` resolves a person's language from the account's tag, the `Accept-Language` header and those languages with no I/O, for `request_language` alone, and both take the shape of a language tag from the private leaf `_language_tag`, which imports only the standard library ([host contract](host-contract.md#a-persons-language)).
- `page_shell` serves a SvelteKit static build and its sign-in pages in the person's language, the build's shell also with their choice of light or dark, and names the sources the host's content policy and session gate take from them ([host contract](host-contract.md#the-page-shell)). It lives in webauth because it changes in the same commit as `default_content_security_policy`, `PublicRule` and `SignInPages.refused`, which its outputs feed; no other module imports it.
- `issuer_exchange` owns what an exchange with an issuer's documents raises and how much it may bring back: `KeySetFetchError`, `ProviderMetadataFetchError` and `ExchangeFailure`. It is core, so `jwt_verification`, `oidc` and `webauth.testing` share the names without importing the adapter that raises them.
- `keycloak` is the adapter of Keycloak's account interface: `KeycloakAccountThemeWriter` implements `ports.AccountThemeWriter` for a host that builds it, and no other module imports it.
- `https_client` owns outbound HTTPS, the key-set and provider-metadata fetches and the account's read and write among it, and raises `issuer_exchange`'s errors for the fetches; `oidc_transport.post_token_request_over_https` implements the injected `TokenRequestPost`.
- `testing` is the test kit: the fake issuer, the store contract kit, the single-process stores and the signed-in session for hosts' tests. It ships in the one distribution, takes only webauth's public names and imports no adapter, and no other webauth module imports it.

The host owns users; webauth owns the role names (`AppRole`), writes the group-derived role and authorizes only the admin check.
The host owns transactions: rollback removes auth writes, per-call persistence keeps them; rate limits count attempts either way.
The sign-in callback, the logout route and the back-channel logout route, `open_session` and `end_session`, the people export's and dry run's session read and the people erasure's session end, each enter one host-owned `SignInTransaction`, serialized against every other entry over the same stores. Session-gate renewal is durable before route execution. The library never commits or issues access/ID tokens.
The host owns its routes except those `auth.install` registers for the sign-in paths and the people routes for the `people` it is given; [the library's responses](host-contract.md#signed-out-and-refused) are in the host contract.

## 3. Runtime View

```mermaid
sequenceDiagram
    actor Browser
    participant L as webauth.<br/>sign_in_routes
    participant R as OidcRelyingParty
    participant H as Host<br/>refusal hook
    participant S as Host stores<br/>accounts<br/>sessions
    participant Issuer as OpenID Connect<br/>issuer
    Browser->>L: Start (next)
    L->>R: begin_login
    L-->>Browser: 303 to the issuer + signed pending cookie
    Browser->>Issuer: Authorization request (PKCE, state, nonce)
    Issuer-->>Browser: Redirect to callback with code + state
    Browser->>L: Callback + pending cookie
    L->>R: complete_login
    R->>Issuer: Code + PKCE verifier via injected transport
    Note over R: Verify ID token<br/>cached keys<br/>(fetch if needed)
    alt refused
        L->>H: SignInRefusal
        H-->>Browser: The host's answer + pending clearing
    else admitted
        L->>S: One SignInTransaction: account/role, replace/prune/create session
        S-->>L: Exit returned (durable)
        L-->>Browser: 303 to the return path + session cookie + pending clearing
    end
```
A host built with `oidc=None` runs the last step alone, after its own proof:

```mermaid
sequenceDiagram
    actor Browser
    participant H as Host route<br/>(its own proof)
    participant X as webauth.<br/>sessions
    participant S as Host stores<br/>sessions
    Browser->>H: POST, proof
    H->>H: Check who it is
    H->>X: open_session(request, response, account_id)
    X->>S: One SignInTransaction: replace/prune/create session
    S-->>X: Exit returned (durable)
    X-->>H: Session id, cookie and no-store set on the response
    H-->>Browser: The host's answer + session cookie
```
Successful-login ownership for the changing engineer, from [`oidc_login`](../src/webauth/oidc_login/), [`oidc`](../src/webauth/oidc/), [`jwt_verification`](../src/webauth/jwt_verification/), [`cookies`](../src/webauth/cookies/) and the [host callback](../tests/e2e/oidc/host_app.py).

### The store decides every request

Every authenticated request reads `SessionRenewalStore`, never a cache ([`ports`](../src/webauth/ports.py) owns the duties); the library judges validity.

### The bearer gate

The gate verifies the bearer with the handle's `OidcRelyingParty` off-loop, decides roles by the handle's `AdmissionConfig`, enters the handle's `stores.sign_in` for a person or an agent, and admits by the kind of path (machine, person, protected resource), each with its own `AuthorizedParties`; the resource's agent group admits an agent's own client beyond them.
[The host contract](host-contract.md#the-hosts-machine-routes) owns the outcomes; `no-store` and the selection order are in [the person paths](host-contract.md#the-persons-token-on-the-apps-api) and [the protected resource](host-contract.md#the-protected-resource).

### The people export and erasure

`auth.install` registers both routes for its `people` holdings behind `bearer_caller`, so only a token the bearer gate admitted on a machine path reaches either. One worker call reads the person's sessions in one `stores.sign_in` entry, leaves it, asks the host's `PersonHoldings.export` and writes `export.json`; a store that cannot be reached answers the 503 of [a store that cannot be reached](#a-store-that-cannot-be-reached) before any byte is sent. Then the ZIP streams, the host's files first, each block made in a worker call of its own, so no thread, sign-in entry or transaction waits for a slow caller, and memory is bounded by the block and not by a file. `export.json` comes last and the ZIP's directory after it, so a download that a file's failure breaks off, whose status can no longer change, holds neither; one cut any other way lacks at least the end of the directory. No temporary file is built first: a person's videos may outgrow the node's disk, and the first byte would wait for the last. A dry run reads the sessions the same way and then asks `census`. A real erasure is one worker call inside a shielded cancel scope, so a cancelled request does not interrupt it and a task the host's `erase` starts with `anyio.from_thread.run` is not cancelled with the request: it enters the host's `stop_work`, and if no work is busy ends the person's sessions in one `stores.sign_in` entry, leaves that entry, calls `erase` and builds the answer before the block lifts. [The host contract](host-contract.md#the-people-routes) owns the outcomes.

### Reading the session

`current_user` and `admin_user` read the session in one `stores.sessions` entry of the installed handle; `admit_session` judges a host-read id. `session_id_from_request` reads the signed cookie; [the host contract](host-contract.md#signed-out-and-refused) owns `LoginRedirect`/401 outcomes.

### The session gate

`SessionGate` enforces [the host contract](host-contract.md#signed-out-and-refused) without route dependencies, in the `stores.sessions` entry the composition call binds to it; `admitted_user` reads admission.

### WebSocket handshakes

`authenticate_websocket` checks Origin before session: cross-site handshakes carry cookies too. The host rechecks while streaming; ending a session alone does not end a socket.

### The return path

The return path survives login only as a same-origin app path, else the app root without refusal; the start route owns validation, [the host contract](host-contract.md#signed-out-and-refused) owns the landing outcome.

### Logging out and the ID token hint

The logout route reads the row's ID token before deleting the session and builds an end-session form without an outbound call;
[the host contract](host-contract.md#what-every-app-gets) owns the outcomes and [retention](host-contract.md#the-sign-in-routes) is explicit.
webauth never signs, decodes, verifies or logs the hint; Keycloak judges it. [Trust](#trust) and [Risks](#8-risks-and-technical-debt) own exposure and copied-token consequences.

### Back-channel logout

`auth.install` registers the issuer's route for `POST` only; it verifies the form's `logout_token` before it enters one `SignInTransaction` that deletes the subject's sessions. [The host contract](host-contract.md#the-sign-in-routes) owns the answers.

### Admitting an identity

The callback's admission decision and its account write share `AdmissionConfig`; the host store binds to one issuer, whose subject is the account `id`. `app_role` owns the [group decision](host-contract.md#what-every-app-gets), also used by services verifying issuer tokens themselves.
`OidcRelyingParty` runs authorization-code/PKCE for one client and issuer from an `OidcClientConfig`. A host builds it once at startup with `discover_oidc_client_config`, which reads the issuer's OpenID Connect Discovery 1.0 document, requires its `issuer` to equal the configured one exactly and maps its four endpoints and whether it sends `iss` (RFC 9207) into the configuration, whose own checks stay the one URL check ([host contract](host-contract.md#the-client-configuration)). Nothing is read at login time, and the document is neither cached nor refreshed: a changed document takes effect at the next start.

## 4. Deployment View

webauth has no deployment of its own: each host runs it in its own process at a git-pinned tag ([Install](../README.md#install)).
Rate-limit windows shared across processes need the `redis` extra ([Rate limiting](#rate-limiting-and-the-optional-redis-extra)); sessions in the host's Postgres need the `postgres` extra ([Sessions in Postgres](#sessions-in-postgres-the-optional-postgres-extra)).
The proof harness runs by hand on the operator's machine, in Docker, on free loopback ports ([runbooks](runbooks/run-the-browser-proof.md)); CI holds the same Keycloak for the account write's tests.
The operator's account and environment are trusted. A same-user race between listing and removal in `scripts/run_oidc_proof.sh` is out of scope.

## 5. Crosscutting Concepts

### Session lifetime

`SessionLifetime` bounds idle time and total time since creation. Groups are not rechecked during a session; [the host contract](host-contract.md#what-every-app-gets) owns membership/role changes.

### Rate limiting, and the optional Redis extra

`WebAuthConfig.rate_limits` supplies `RateLimitBackend`; `RateLimitPolicy` sets budgets. Backend errors fail closed. The private `_outage` owns when a dependency outage opens and closes and the 503 that refuses meanwhile, for the rate limiter and for the host's stores alike; each of the two writes its own failed and recovered lines. `RedisRateLimitBackend` shares windows across processes and needs `[redis]`; `SingleProcessRateLimitBackend` needs no Redis, for one worker only.

### A store that cannot be reached

A host store, or a transaction's entry or exit, that cannot reach its backing store raises `StoreUnavailableError` ([`ports`](../src/webauth/ports.py)). `WebAuth.install` wraps `stores.sessions` and `stores.sign_in` once, so the gates, the sign-in routes and `current_user` open only the wrapped factories, and the private `_outage` tracker notes an outage when that error leaves a transaction and closes it at the next clean exit. A pure-ASGI layer inside the rate limit and outside both gates answers it 503 with `Retry-After`; the sign-in routes, which send their own failure answer before they raise, send the 503 themselves, and the back-channel logout keeps its 400. Every other failure stays a loud 500, so a bug is never read as an outage ([host contract](host-contract.md#where-the-hosts-own-middleware-goes), STACK-16 to STACK-23).

### Sessions in Postgres, the optional Postgres extra

`webauth.postgres` implements `SessionRecordStore` and the session half of `SignInTransaction` over a SQLAlchemy `Connection` the host has opened inside its own transaction. It opens no engine, pool or transaction and never begins, commits or rolls back, so the library still never commits and the host's `engine.begin()` decides what a failure keeps. The host keeps its accounts table, its `SubjectUserStore` and its `AuditSink`; the extra owns the session table, which the host's Alembic creates from `session_table`. Session ids are stored as their SHA-256 hex digest, so a copy of the table holds no live cookie. `summaries_for_user` reads a subject's sessions as `SessionSummary` values with no id and no token, so a host reads them through the port and keeps no statement of its own over the table. `PostgresStoredKeySessions` is the view of the same rows by their stored key, for work that reads a session after its request ended: it has only `load` and `replace_refresh_token`, so the type checker refuses it as the store the gate runs over. [The host contract](host-contract.md#the-postgres-session-store) owns the duties.

### Proof strategy

CI's `checks` job runs `scripts/run_static_checks.sh` (ruff, format, deptry, the typing hosts against the built wheel), pyright over `src` and `tests` in strict mode, pyright's check that every public type is annotated, `pytest` over the `testpaths` suites with branch coverage over `webauth`, the test kit included, and the hash-pinned build of the one wheel, refused unless it holds only `webauth` at the version;
those two jobs run against a Postgres service, so the tests of the `postgres` extra, the store contract kit among them, run on a real database; `lowest-direct` runs the tests at the lowest declared versions with the `redis` and `postgres` extras; `quality / verdict` takes the coverage artifact, SonarCloud and the import contracts.
CI's `keycloak` job holds the platform's Keycloak and realm at the commit `tests/e2e/oidc/platform_sha.txt` names and runs `tests/e2e/oidc/test_account_theme.py` against it: setting, changing and removing a theme through the step and `webauth.keycloak`. The other jobs skip that module.
The browser proof (Chromium, Firefox and WebKit against a real Keycloak) and the OIDF conformance suite run by hand through `scripts/run_oidc_proof.sh` and the [runbooks](runbooks/run-the-browser-proof.md); `tests/e2e/oidc/test_browser_proofs.py` is collected and skips without `--platform`, so CI collects it and runs none of it.
The test kit's own tests live in `tests/`: those that pin the kit alone are named `test_testing_*` and import no adapter, and those that drive it through the composed host are named after that composition. Each test names the rule it proves by its ID at the start of its docstring, and quality's `spec-citation` rule holds that every rule of the host contract is cited by a test.

### Trust

1. **Browser to library** (cookies, [CSRF](host-contract.md#csrf-origin), Origin, [return path](#the-return-path), body size, [the session gate](#the-session-gate), [rate limit](#rate-limiting-and-the-optional-redis-extra), [WebSocket handshake](#websocket-handshakes)): any browser or cross-site attacker is in scope. A network attacker below TLS is out of scope; the host's TLS, HSTS and `cookie_secure` own that.
2. **Library to issuer:** the configured issuer is trusted for what it signs and serves over TLS, and gets no defence beyond the JOSE and OpenID Connect specifications and PyJWT.
   - In scope: anyone presenting a token that lacks the issuer's signature or carries the wrong `alg`, `aud`, `iss`, type or time.
   - In scope: a network attacker against TLS. The library speaks https only, verifies the issuer's certificate against the system's trusted CAs and follows no redirect.
   - A person's exchanged access token, the one token that may change their account, goes only to the account interface under the configured issuer, and into no log line or error.
   - The issuer's metadata document is trusted like what the issuer signs: it decides where the client secret, the authorization code and the PKCE verifier are sent. The library reads it once at startup, over https, bounded in size, from the issuer the host configured, and requires its `issuer` to equal that issuer exactly.
   - The realm alone decides which clients can mint a token for an app's MCP audience; a protected resource's agent group lets a token of any such client past the party check, and the token's own claims (`agent_owner`, `agent_name`) then decide only who the agent says it is, not whether it is admitted.
   - A resource that admits the app's client beside its `url` (`admits_client_audience`) accepts a token the app's sign-in client can also exchange; the flag governs the local admission, and the realm alone decides which tokens name both and which scopes that client may ask for.
3. **Host configuration to library:** the host developer and the operator are trusted but fallible. The library checks the values whose mistake would silently weaken security or stick: secret length, a single string where a collection belongs, https URLs (or http on a loopback host for the app's own and the resource's URLs), group paths, ranges, and structure-breaking characters. It does not check types that pyright proves: an ill-typed value raises at its first use, and a security reading (`cookie_secure`, the proxy and audience flags, the admission groups, the answers of a store's `touch` and `replace_refresh_token`) ends on the safe side, by reading one stored value or an identity and never a truthiness. It does not re-check a grammar the browser already parses fail-closed. An answer that carries the private marker header `webauth-own-policy` keeps its own Content-Security-Policy and `Cache-Control`, and the security-headers middleware removes the marker: only the logout route's page sets it, host code is trusted, and no library path copies a request header into an answer, so no browser can set it. A host that relays another server's response headers would relay that server's marker too; without the middleware the page still carries its own policy and the marker reaches the browser, which ignores it. The page build is host configuration too: `webauth.page_shell` refuses a page that would break or carry a script where none belongs and hashes every inline script of the shell and of a framed sign-in page, so whoever writes the build decides what runs; a host with a framed sign-in page shows its whole immutable bundle, any source maps it ships included, to signed-out browsers too, so that bundle holds nothing a signed-out browser may not see.
4. **Host store to library (ports):** webauth mints the session id, and the store is trusted to keep its Protocol docstring duties ([`webauth.ports`](../src/webauth/ports.py)): keep the id it is given and refuse a duplicate, exact comparison, atomicity, serialization of sign-in entries, and raising on a missing row. The library re-derives every decision it owns from the record's fields, so a wrong `expires_at` is refused ([Session lifetime](#session-lifetime)). It does not detect a store that breaks a duty; a host proves its adapters with [the store contract kit](host-contract.md#proving-a-store-adapter), and the kit's single-process stores keep atomicity and serialization ([host contract](host-contract.md#the-single-process-stores)). The store holds the session's refresh token in plain text, and a dump of it holds no credential usable on its own: the issuer renews it only with the client secret. An ID token stored there carries the person's identity claims, not an authentication credential; a copy nevertheless allows its holder to invoke the [hinted logout](host-contract.md#what-every-app-gets). The row also holds the account's language tag and its choice of light or dark, which are no credential. The `postgres` extra stores the session id only as its SHA-256 hex digest, so a dump of its table holds no live cookie.
5. **Host infrastructure** (`WallClock`, Redis, the logging pipeline): trusted. The library itself never logs a token, secret, cookie or session id, and keeps urllib3 from logging during its exchanges.
6. **The back-channel logout route:** anyone who can reach it is untrusted. The token signature is the control; reachability is the host's duty ([Back-channel logout](#back-channel-logout)).
7. **Bearer caller to library:** anyone who can reach a gated path is untrusted. [The bearer gate](#the-bearer-gate) owns the mechanism and the [host contract](host-contract.md#the-hosts-machine-routes) owns token lifetime, cookie handling and socket exclusions; the residues are in [Risks](#8-risks-and-technical-debt). An app that exchanges the token its resource admitted ([host contract](host-contract.md#the-exchange-of-an-admitted-token)) spends its caller's identity at every service the realm lets its client ask for, bounded by the realm's scopes and the service's group check.
8. **A service's caller:** anyone who can reach a service's API is untrusted. [`service_callers`](../src/webauth/service_callers.py) owns the workload proof and the person binding and refuses 401 and 503 causes before any 403 ([host contract](host-contract.md#a-services-callers)). Replay of an app's token between services is closed only while each app requests the callee's audience alone in each workload grant and no service holds an app's credentials.
9. **A unix-socket peer** (`TrustedProxies(unix_socket_peer=True)`, [host contract](host-contract.md#trusted-proxies), PROXY-10): every process that can open the socket may name the client, because the library trusts the peer of a connection the server reports as a unix socket and ASGI passes no peer credential. File permissions on the socket's directory are the only boundary, and they are the host's duty. The flag is off by default, and a TCP scope or a scope without a `server` is never read as such a peer.
10. **A host's own proof** (an app built with `oidc=None`): the host's proof route says who someone is in the issuer's place, and `webauth.sessions.open_session` believes the account it is given. That route is host code, trusted as item 3 says, and webauth runs no proof; opening a session from a GET, or for an account the proof did not establish, is the host's fault.

To report a vulnerability, see [SECURITY.md](../.github/SECURITY.md).

## 6. Constraints and reasons

- The library never commits: durability belongs to the host, so each host decides what a failure keeps ([host contract](host-contract.md#the-sign-in-routes)).
- It caches no session: the store decides every request, so a session the host ended is refused on its next request ([`SessionRenewalStore`](../src/webauth/ports.py)).
- One install order: the gates sit in a fixed order, each placed for what it must see first, and the install puts the rules derived from the host's `SignInPaths` and the bearer gate's resource ahead of the host's own; an app that already holds another handle's stack is refused untouched. No host reaches the installers or the stack classes: `WebAuth.build` and `auth.install` are the only way in, so the order is one the library owns ([`stack`](../src/webauth/middleware/_stack.py)).
- The store is bound to one issuer: an account's `id` is the issuer's subject, so moving issuers is a migration of the host's accounts ([`oidc_login`](../src/webauth/oidc_login/)).
- The pending login lives in its own signed cookie, one per login, so two tabs never overwrite each other and the library keeps no server-side store ([`oidc_login`](../src/webauth/oidc_login/)).
- ASGI owns HTTP framing (h11 and httptools may legally differ), so the body-size limit counts streamed bytes and never re-parses framing.
- Outbound calls are https only, bounded and without redirects, because the issuer is trusted only over TLS ([Trust](#trust)).
- A host without the `redis` or `postgres` extra imports every module but `webauth.postgres`, so each extra stays optional ([`AGENTS.md`](../AGENTS.md)).
- The test kit ships inside the one distribution as `webauth.testing`, so a host names one package from one git source and Dependabot moves one tag; two distributions cannot be bumped together, and one pinned at a different tag than the other would lock a kit that does not match its webauth. The kit's dependencies are all runtime dependencies, so it has no extra. The cost is that a production image holds the kit (a few modules that `import webauth` never loads), including a fake that signs tokens. Wiring it into production is a cooperative agent's mistake, since code that runs in the host's process already wins ([Trust](#trust)). A host that pins quality v0.40.0 or later has quality's `kit-import` rule as the check against importing the kit; the [host contract](host-contract.md#the-fake-issuer) says what a misuse does.
- The port contract ships as `webauth.testing.store_contract` in the one distribution: the library trusts the store and cannot detect a broken one ([Trust](#trust), boundary 4), a database adapter can be exercised only by its host, and each host that wrote the checks itself would let them drift apart. It is versioned at the same tag as the port it proves ([host contract](host-contract.md#proving-a-store-adapter)).

## 7. Not chosen

- A `jti` replay store for logout tokens: replay detection is optional in Back-Channel Logout, and a repeat only ends the same person's sessions again while the issuer signs them back in without a prompt. It reopens when a repeated logout is no longer harmless, as when the issuer stops signing a person back in without a prompt.
- Sessions bound to the issuer's `sid`: a back-channel logout ends every session of the person, and other devices sign back in through their own live issuer sessions, so one device's precision buys nothing. It reopens when other devices can no longer sign back in invisibly, or when the logout-before-login residue in [Risks](#8-risks-and-technical-debt) must close.
- Sender-constrained tokens (DPoP, mTLS): the operator's machine is trusted and the person is locked in the issuer before an erasure, so binding guards a theft the trust model leaves out. It reopens if hal binds its tokens: the library then checks DPoP proofs (RFC 9449) at the resource server, or that binding protects nothing.
- A local flag that locks an account: disabling a person happens at the issuer, and a flag no one writes after the cutover decides nothing. It reopens when the issuer can no longer disable a person.
- A relying party built from dummy provider settings for an app without a provider: it would make the library call an issuer nobody runs and mount sign-in routes no one uses. `oidc=None` builds none. It reopens when a second app needs both a provider and its own proof.
- A passkey or other proof run by webauth for an app ruled off the provider: the library would own a second way to sign in beside the provider, with its own storage duty for the host. The host proves who someone is and webauth gives the session. It reopens when a second app is ruled off the provider and needs the same proof.
- A CSRF token layer, or reading `Referer`: the token protects only script calls, and every supported browser sends `Origin` and, to an HTTPS app, `Sec-Fetch-Site` on a state-changing request ([CSRF origin](host-contract.md#csrf-origin)). It reopens when a supported browser sends neither on such a request.
- A constructor that derives the endpoints from Keycloak's path layout (`{issuer}/protocol/openid-connect/...`): it ties the library to one vendor's URL scheme that the issuer's own document already states, and a realm behind a front-end hostname or a path change would break it silently. It reopens when an issuer must be supported that publishes no discovery document. `webauth.keycloak` does derive the one account address from the configured issuer: no discovery document names the account interface, and an address the host handed in could send the person's token elsewhere.
- Lazy or refreshing discovery (reading the document at the first login, or re-reading it on a schedule): it puts a network call and a decision about where credentials go inside the login, and needs a cache with a failure policy. It reopens when a host must start or serve while its issuer is down.
- A factory that owns the app (`WebAuth.create_app(...)` returning the `FastAPI`): the host's routes, lifespan, exception handlers and middleware are its own, and the library would have to take each as an argument or a hook. The call a host makes (build before its routes, install after the last) places the library's parts and leaves the app the host's. It reopens when a host has no routes of its own to order.
- A page shell that registers the host's routes (`shell.install(app)`): page choice is the host's. The addresses differ (`/c/{room}`, a table page, the 404 fallbacks), and so do route order and OpenAPI marks. It reopens when every covered host chooses the same pages.
- Hashes the build states (a build plugin writing the announcer's hash into a file): it needs a JavaScript piece in every app and a file contract across two repositories, and the bytes the server hashes at start are the bytes it sends. It reopens when a build can no longer be read at start.

- The people routes in a distribution of their own, or as a package of platform that each app mounts: they read the installed record, the bearer gate's caller and the session ports, which change in the same commit as `ports`, and they add no dependency and no extra. A package outside webauth would read those from outside and need a second release in step. It reopens when an app that does not use webauth must answer the routes, or when they need a dependency that webauth's core must not carry.

## 8. Risks and Technical Debt

- A host that builds its client configuration by discovery cannot start while its issuer is down, and keeps the endpoints it read until its next start; the host's supervisor restarts it.
- An admin token opens every machine route; there is no sender constraint (no DPoP or mTLS).
- A person's token is the person until its `exp` plus leeway, and a sign-out does not end it; the [host contract](host-contract.md#the-persons-token-on-the-apps-api) owns the person-path residues. Every token request there, and every request at a resource's entry point or marked route whose token holds the groups, enters the host's serialized transaction.
- Only the realm keeps a service account out of the admin group. Key-set unavailability fails verification; its response is in [Signed out and refused](host-contract.md#signed-out-and-refused).
- A compromised app credential defeats the replay protection between services ([trust boundary 8](#trust)). `account` stays in `aud` of tokens as the realm issues them. A workload token the issuer signs with a longer life, for example through a client-level override, is admitted until its `exp` plus leeway; the realm's lifespan and its probe own that bound.
- The ID token reaches the browser only in the one `no-store` logout answer; what a browser's session restore keeps of that page is the browser's, and a same-origin script reads the hint only by posting the logout itself, which ends the session.
- A logout that completes before a verified sign-in cannot end that later session; closing that needs sessions bound to the issuer's `sid`. A failed sign-in is not repaired later: a host whose store applies each call keeps the account created, the sessions ended and the events recorded before the failure.
- A node whose clock runs more than 60 s behind the node that last renewed a session, or a clock that steps back more than 60 s, refuses that session until its clock catches up ([Session lifetime](#session-lifetime)). A clock reading past year 9999 fails closed.
- Name resolution is bounded by the system resolver; connecting is bounded per resolved address, outside the total deadline.
- An access token that `fresh_access_token` handed out stays valid at the service it is sent to, and at the issuer's own endpoints, until its own `exp`, even after a logout; webauth revokes nothing. The same holds for `workload_access_token` and for the token `exchanged_access_token` answers. `workload_access_token` reuses its token until a margin before it expires ([host contract](host-contract.md#the-apps-own-token)), so it posts one grant per lifetime, but a refusal and an answer it cannot keep post on every call, and `exchanged_access_token` is not reused: webauth bounds the rate of neither beyond that. The workload proof beside a principal's token binds the token to a client but is no sender constraint.
- A copy of a logout token replays within its age bound plus the leeway, so it ends the sessions of a login made after the first delivery; webauth keeps no `jti` store, as `OidcRelyingParty.verify_logout_token`'s docstring says.
- With a store that commits every statement, a session deleted in `fresh_access_token`'s window escapes the rotation check; the [host contract](host-contract.md#a-persons-current-groups) states it.
- A real browser and the OIDF suite are proven only by hand-run proofs that CI skips ([run the browser proof](runbooks/run-the-browser-proof.md), [refresh the e2e pins](runbooks/refresh-the-e2e-pins.md)); a real Keycloak is proven in CI for the account write alone.
- Keycloak labels its account interface alpha, so a Keycloak upgrade may change what `webauth.keycloak` reads and writes; the `keycloak` job shows it at the pin, not on a live issuer.
- The right behind `account-theme` is wider than the theme: its token may change the person's whole profile. An app that is taken over could exchange any signed-in person's token for it.
- The account write sends back the whole account as read, so another write to it between the adapter's read and its write is lost. Two overlapping theme writes of one session can also end in opposite order at the account and at the row, until the next write or sign-in.
- Behind a trusted unix-socket peer, any local process that can open the socket names any client and so chooses its rate-limit budget; the socket's directory permissions are the host's. That a real server reports a unix socket in the form the library reads (a path and `None`) is proven by hand, not in CI, and the host proves it once for its own server; granian's form is unknown. What `tailscale serve` sends to a unix backend (`X-Forwarded-For` as the source address, `X-Forwarded-Proto` only under TLS) is read from its source, not proven live.
- Branch coverage measures the unit layer only.
