"""The error a refused host setting raises, a leaf every refusing module imports."""

from __future__ import annotations

__all__ = ["WebAuthSettingError", "require_rule_kept"]


class WebAuthSettingError(ValueError):
    """A setting the host handed to webauth is refused.

    ``field`` is the parameter path, in the host's composition, of the value refused: the
    parameter of the call that supplied it, dotted into a value that call checks. For a rule
    over two values it names the dependent one and ``rule`` names the other. ``rule`` is the rule
    broken, worded as a ``must ...`` predicate after the field. Neither holds the value, and
    ``str(error)`` is ``field`` and ``rule`` joined by a space.
    """

    def __init__(self, field: str, rule: str) -> None:
        super().__init__(field, rule)

    @property
    def field(self) -> str:
        """The parameter path of the refused value."""
        return str(self.args[0])

    @property
    def rule(self) -> str:
        """The rule the value breaks, never the value."""
        return str(self.args[1])

    def __str__(self) -> str:
        return f"{self.field} {self.rule}"


def require_rule_kept(field: str, broken_rule: str | None) -> None:
    """Refuse the value of ``field`` with the rule it breaks, when it breaks one."""
    if broken_rule is not None:
        raise WebAuthSettingError(field, broken_rule)
