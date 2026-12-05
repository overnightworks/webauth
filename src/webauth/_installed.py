"""The record ``WebAuth.install`` publishes on the application, and the reads of it."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from starlette.applications import Starlette

    from webauth.admission import EverySubject, GroupPath
    from webauth.config import WebAuthConfig
    from webauth.languages import AppLanguages
    from webauth.policies import PathRules
    from webauth.ports import SessionTransaction, SignInTransaction

__all__ = ["InstalledWebAuth", "install_web_auth", "installed_web_auth"]

_WEB_AUTH_STATE_ATTRIBUTE: Final = "webauth"


@dataclass(frozen=True, kw_only=True)
class InstalledWebAuth:
    """What ``WebAuth.install`` puts on the application: its configuration, its sessions entry, its
    sign-in transaction and the facts the session opener and the people routes read.

    ``login_group`` is ``None`` for a handle built with ``oidc=None``. ``machine_paths`` is the
    bearer gate's machine paths, ``None`` without a gate or without machine paths.
    """

    config: WebAuthConfig
    sessions: SessionTransaction
    sign_in: SignInTransaction
    max_sessions: int | None
    login_group: GroupPath | EverySubject | None
    machine_paths: PathRules | None
    languages: AppLanguages | None = None

    @property
    def uses_oidc(self) -> bool:
        return self.login_group is not None


def install_web_auth(app: Starlette, installed: InstalledWebAuth) -> None:
    """Publish the installed record on ``app`` so every request can reach it."""
    setattr(app.state, _WEB_AUTH_STATE_ATTRIBUTE, installed)


def installed_web_auth(app: Starlette) -> InstalledWebAuth:
    installed = getattr(app.state, _WEB_AUTH_STATE_ATTRIBUTE, None)
    if installed is None:
        raise RuntimeError(
            "This application serves auth-protected requests without an installed WebAuth: "
            "call auth.install(app, bearer=...) after the last route.",
        )
    return installed
