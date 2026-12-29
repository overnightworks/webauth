"""Parameter types for the lambdas a parametrized case hands to `pytest.param`."""

from __future__ import annotations


class LambdaTypedAs[Signature]:
    """Hands a lambda back unchanged, declaring the signature its parameters are read from:
    `pytest.param` takes any value, so nothing else declares them."""

    def __call__(self, build: Signature) -> Signature:
        return build
