"""The languages an app answers in: the shape of each offered tag and of the default.

The expected answers come from the host contract's LANGUAGE- sentences, never from the
implementation.
"""

from __future__ import annotations

import pytest

from tests.support.setting_refusal import assert_refused_naming
from webauth.languages import AppLanguages


@pytest.mark.parametrize(
    "bad_tag",
    [
        "",
        "pt_BR",
        "x-private",
        "i-klingon",
        "de-*",
        "de-",
        "-de",
        "1de",
        "d",
        "de-ä",
        "de\n",
        "en US",
    ],
)
def test_an_offered_tag_or_default_not_in_shape_is_refused_when_the_app_languages_are_built(
    bad_tag: str,
) -> None:
    """LANGUAGE-01, COMPOSE-31: each offered tag and the default is a tag in shape,
    else the refusal names `offered` and the entry, or `default`."""
    offered = assert_refused_naming(
        "offered", lambda: AppLanguages(offered=("en", bad_tag), default="en")
    )
    assert_refused_naming("default", lambda: AppLanguages(offered=("en",), default=bad_tag))

    assert "entry 2" in offered.rule


def test_a_refused_tag_is_not_shown() -> None:
    """COMPOSE-31"""
    assert_refused_naming(
        "offered", lambda: AppLanguages(offered=("en", "zz_probe"), default="en"), value="zz_probe"
    )


@pytest.mark.parametrize(
    ("offered", "default"),
    [(("en", "de"), "fr"), ((), "en"), (("en", "de"), "EN")],
    ids=["default-not-offered", "nothing-offered", "default-spelled-differently"],
)
def test_the_default_is_one_of_the_offered_tags_exactly_as_spelled(
    offered: tuple[str, ...], default: str
) -> None:
    """LANGUAGE-02, COMPOSE-31, COMPOSE-33: `default` is one of `offered` as spelled, else the
    refusal names `default`, even if none is offered."""
    error = assert_refused_naming(
        "default", lambda: AppLanguages(offered=offered, default=default), peer="offered"
    )

    assert str(error) == "default must be one of offered"


@pytest.mark.parametrize(
    "offered", [("de", "DE", "en"), ("de-CH", "de-ch", "en"), ("de", "de", "en")]
)
def test_two_offered_tags_equal_ignoring_case_are_refused_when_the_app_languages_are_built(
    offered: tuple[str, ...],
) -> None:
    """LANGUAGE-03, COMPOSE-31: offered tags equal ignoring case, one tag twice included, are
    refused naming `offered`."""
    assert_refused_naming("offered", lambda: AppLanguages(offered=offered, default="en"))
