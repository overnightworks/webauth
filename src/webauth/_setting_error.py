"""The error a refused host setting raises, a leaf every refusing module imports."""

from __future__ import annotations

__all__ = ["WebAuthSettingError", "require_rule_kept"]


class WebAuthSettingError(ValueError):
    """A setting the host handed to webauth is refused.

    ``field`` is the parameter path, in the host's composition, of the value refused: the
    parameter of the call that supplied it, dotted into a value that call checks. ``rule`` is the
    rule broken, worded as a ``must ...`` predicate after the field. For a rule over two values
    ``field`` names the dependent one, ``peer`` the other by the same kind of path, and ``rule``
    the relation alone; ``peer`` is ``None`` otherwise. None holds the value, and ``str(error)``
    is ``field``, ``rule`` and, when set, ``peer`` joined by spaces.
    """

    def __init__(self, field: str, rule: str, *, peer: str | None = None) -> None:
        super().__init__(field, rule)
        self._peer = peer

    @property
    def field(self) -> str:
        """The parameter path of the refused value."""
        return str(self.args[0])

    @property
    def rule(self) -> str:
        """The rule the value breaks, never the value."""
        return str(self.args[1])

    @property
    def peer(self) -> str | None:
        """The parameter path of the other value a rule over two values relates, else ``None``."""
        return self._peer

    def __str__(self) -> str:
        return " ".join(part for part in (self.field, self.rule, self.peer) if part is not None)


def require_rule_kept(field: str, broken_rule: str | None) -> None:
    """Refuse the value of ``field`` with the rule it breaks, when it breaks one."""
    if broken_rule is not None:
        raise WebAuthSettingError(field, broken_rule)
