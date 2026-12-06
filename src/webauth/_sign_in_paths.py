"""Where the sign-in routes live: ``SignInPaths``, defined here so the middleware stack can
name it without importing the sign-in steps. ``webauth.sign_in_routes`` is its public home."""

from __future__ import annotations

from dataclasses import dataclass
from typing import ClassVar

from webauth.dependencies import LoginRedirect

__all__ = ["RETURN_PATH_QUERY_NAME", "SignInPaths"]

RETURN_PATH_QUERY_NAME = "next"


@dataclass(frozen=True)
class SignInPaths:
    """Where the sign-in routes live, mount-relative like every webauth policy path.

    The five paths are the fleet's and fixed: ``start``, ``callback``, ``logout_path``,
    ``backchannel_logout_path`` and ``session_path``. ``logout`` is ``False`` for a host that
    serves no logout route, ``backchannel_logout`` for one that serves no back-channel logout
    route, and ``session`` for one that serves no session probe. A host built without a session
    gate serves no probe either. ``WebAuth.install`` derives the policies for exactly the served
    routes.
    """

    start: ClassVar[str] = "/auth/start"
    callback: ClassVar[str] = "/auth/callback"
    logout_path: ClassVar[str] = "/logout"
    backchannel_logout_path: ClassVar[str] = "/auth/backchannel-logout"
    session_path: ClassVar[str] = "/auth/session"

    logout: bool = True
    backchannel_logout: bool = True
    session: bool = True

    @property
    def login_redirect(self) -> LoginRedirect:
        """Send a signed-out browser to the start route, carrying the address it asked for.

        The path is browser-absolute, so it is right for an app at its origin's root; a
        host below a ``root_path`` builds its own ``LoginRedirect``."""
        return LoginRedirect(self.start, RETURN_PATH_QUERY_NAME)


def named_sign_in_paths(paths: SignInPaths) -> tuple[tuple[str, str], ...]:
    """Every served sign-in route as its name and path."""
    optional = (
        ("logout", paths.logout, paths.logout_path),
        ("backchannel_logout", paths.backchannel_logout, paths.backchannel_logout_path),
        ("session", paths.session, paths.session_path),
    )
    return (
        ("start", paths.start),
        ("callback", paths.callback),
        *((name, path) for name, served, path in optional if served),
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
    return frozenset(
        path
        for path, served in (
            (paths.logout_path, paths.logout),
            (paths.backchannel_logout_path, paths.backchannel_logout),
        )
        if served
    )


def backchannel_paths(paths: SignInPaths) -> frozenset[str]:
    """The back-channel logout route when served, else none."""
    return _served(paths.backchannel_logout, paths.backchannel_logout_path)


def session_paths(paths: SignInPaths) -> frozenset[str]:
    """The session probe route when served, else none."""
    return _served(paths.session, paths.session_path)


def _served(switch: bool, path: str) -> frozenset[str]:
    return frozenset({path}) if switch else frozenset()
