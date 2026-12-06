"""Where the sign-in routes live: ``SignInPaths``, defined here so the middleware stack can
name it without importing the sign-in steps. ``webauth.sign_in_routes`` is its public home."""

from __future__ import annotations

from dataclasses import dataclass

from webauth._paths import route_path_problem
from webauth._setting_error import WebAuthSettingError, require_rule_kept
from webauth.dependencies import LoginRedirect

__all__ = ["RETURN_PATH_QUERY_NAME", "SignInPaths"]

RETURN_PATH_QUERY_NAME = "next"


@dataclass(frozen=True)
class SignInPaths:
    """Where the sign-in routes live, mount-relative like every webauth policy path.

    The defaults are the fleet's paths, so a host passes none of its own. Every path must be
    absolute, name nothing a browser reads as another host, hold no dot segment, ``?`` or ``#``,
    and differ from the others; a ``WebAuthSettingError`` at construction, before any route is
    registered, names the first that is not, or the later of two equal paths, and never the path.
    ``logout`` is ``None`` for a host that serves no logout route, ``backchannel_logout`` for one
    that serves no back-channel logout route, and ``session`` for one that serves no session
    probe. A host built without a session gate serves no probe either.
    ``WebAuth.install`` derives the policies for exactly these paths.
    """

    start: str = "/auth/start"
    callback: str = "/auth/callback"
    logout: str | None = "/logout"
    backchannel_logout: str | None = "/auth/backchannel-logout"
    session: str | None = "/auth/session"

    def __post_init__(self) -> None:
        named = named_sign_in_paths(self)
        for name, path in named:
            require_rule_kept(name, route_path_problem(path))
        for position, (name, path) in enumerate(named):
            for earlier_name, earlier_path in named[:position]:
                if path == earlier_path:
                    raise WebAuthSettingError(name, "must differ from", peer=earlier_name)

    @property
    def login_redirect(self) -> LoginRedirect:
        """Send a signed-out browser to the start route, carrying the address it asked for.

        The path is browser-absolute, so it is right for an app at its origin's root; a
        host below a ``root_path`` builds its own ``LoginRedirect``."""
        return LoginRedirect(self.start, RETURN_PATH_QUERY_NAME)


def named_sign_in_paths(paths: SignInPaths) -> tuple[tuple[str, str], ...]:
    """Every configured sign-in route as its field name and path."""
    optional = (
        ("logout", paths.logout),
        ("backchannel_logout", paths.backchannel_logout),
        ("session", paths.session),
    )
    return (
        ("start", paths.start),
        ("callback", paths.callback),
        *((name, path) for name, path in optional if path is not None),
    )


def no_store_paths(paths: SignInPaths) -> frozenset[str]:
    """The routes whose answers are never cached: every configured one."""
    return frozenset(path for _, path in named_sign_in_paths(paths))


def rate_limited_paths(paths: SignInPaths) -> frozenset[str]:
    """The routes that spend the sign-in budget: start, callback and logout, when served."""
    return no_store_paths(paths) - backchannel_paths(paths) - session_paths(paths)


def signed_out_get_paths(paths: SignInPaths) -> frozenset[str]:
    """The routes a signed-out browser may GET: start and callback."""
    return frozenset({paths.start, paths.callback})


def signed_out_post_paths(paths: SignInPaths) -> frozenset[str]:
    """The routes a signed-out browser may POST: logout and back-channel logout, when served."""
    return frozenset(path for path in (paths.logout, paths.backchannel_logout) if path)


def backchannel_paths(paths: SignInPaths) -> frozenset[str]:
    """The back-channel logout route when served, else none."""
    return _served(paths.backchannel_logout)


def session_paths(paths: SignInPaths) -> frozenset[str]:
    """The session probe route when served, else none."""
    return _served(paths.session)


def _served(path: str | None) -> frozenset[str]:
    return frozenset() if path is None else frozenset({path})
