"""Where the sign-in routes live: ``SignInPaths``, defined here so the middleware stack can
name it without importing the sign-in steps. ``webauth.sign_in_routes`` is its public home."""

from __future__ import annotations

from dataclasses import dataclass

from webauth._paths import route_path_problem
from webauth.dependencies import LoginRedirect

__all__ = ["SignInPaths"]

_RETURN_PATH_QUERY_NAME = "next"


@dataclass(frozen=True)
class SignInPaths:
    """Where the sign-in routes live, mount-relative like every webauth policy path.

    Every path must be absolute, name nothing a browser reads as another host, hold no
    dot segment, ``?`` or ``#``, and differ from the others; ``ValueError`` at
    construction, before any route is registered, names the first that is not.
    ``logout`` is ``None`` for a host that serves no logout route, and
    ``backchannel_logout`` for one that serves no back-channel logout route.
    ``WebAuth.install`` derives the policies for exactly these paths.
    """

    start: str
    callback: str
    logout: str | None = None
    backchannel_logout: str | None = None

    def __post_init__(self) -> None:
        named = named_sign_in_paths(self)
        for name, path in named:
            _require_sign_in_path(name, path)
        paths = [path for _, path in named]
        if len(set(paths)) != len(paths):
            names = ", ".join(f"SignInPaths.{name}" for name, _ in named)
            raise ValueError(f"{names} must differ")

    @property
    def login_redirect(self) -> LoginRedirect:
        """Send a signed-out browser to the start route, carrying the address it asked for.

        The path is browser-absolute, so it is right for an app at its origin's root; a
        host below a ``root_path`` builds its own ``LoginRedirect``."""
        return LoginRedirect(self.start, _RETURN_PATH_QUERY_NAME)


def named_sign_in_paths(paths: SignInPaths) -> tuple[tuple[str, str], ...]:
    """Every configured sign-in route as its field name and path."""
    optional = (("logout", paths.logout), ("backchannel_logout", paths.backchannel_logout))
    return (
        ("start", paths.start),
        ("callback", paths.callback),
        *((name, path) for name, path in optional if path is not None),
    )


def no_store_paths(paths: SignInPaths) -> frozenset[str]:
    """The routes whose answers are never cached: every configured one."""
    return frozenset(path for _, path in named_sign_in_paths(paths))


def rate_limited_paths(paths: SignInPaths) -> frozenset[str]:
    """The routes that spend the sign-in budget: every configured one but back-channel logout."""
    return no_store_paths(paths) - backchannel_paths(paths)


def signed_out_get_paths(paths: SignInPaths) -> frozenset[str]:
    """The routes a signed-out browser may GET: start and callback."""
    return frozenset({paths.start, paths.callback})


def signed_out_post_paths(paths: SignInPaths) -> frozenset[str]:
    """The routes a signed-out browser may POST: logout and back-channel logout, when served."""
    return frozenset(path for path in (paths.logout, paths.backchannel_logout) if path)


def backchannel_paths(paths: SignInPaths) -> frozenset[str]:
    if paths.backchannel_logout is None:
        return frozenset()
    return frozenset({paths.backchannel_logout})
    return signed_out_post_paths(paths) - frozenset({paths.logout})


def _require_sign_in_path(name: str, path: str) -> None:
    problem = route_path_problem(path)
    if problem is not None:
        raise ValueError(f"SignInPaths.{name} {problem}: {path!r}")
