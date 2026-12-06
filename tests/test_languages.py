"""The language a person's page is answered in: the account's tag, the browser's header and the
app's languages, resolved by one pure function.

The expected answers come from RFC 4647 section 3.4 (Lookup), RFC 9110 section 12.5.4
(Accept-Language) and the host contract's LANGUAGE- sentences, never from the implementation.
"""

from __future__ import annotations

import pytest

from tests.support.setting_refusal import assert_refused_naming
from webauth.languages import AppLanguages, resolve_language


@pytest.fixture
def app_languages() -> AppLanguages:
    return AppLanguages(offered=("en", "de", "fr"), default="en")


def _answer(
    languages: AppLanguages, *, account: str | None = None, header: str | None = None
) -> str:
    return resolve_language(languages, account_tag=account, accept_language=header)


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


@pytest.mark.parametrize(
    ("account", "header", "expected"),
    [("de", "fr", "de"), (None, "fr", "fr"), (None, None, "en")],
    ids=["account-beats-header", "header-beats-default", "default-when-nothing-answers"],
)
def test_the_account_tag_answers_before_the_header_and_the_header_before_the_default(
    app_languages: AppLanguages, account: str | None, header: str | None, expected: str
) -> None:
    """LANGUAGE-04: the account's tag, then the header's ranges, then the default answers."""
    assert _answer(app_languages, account=account, header=header) == expected


@pytest.mark.parametrize(
    ("header", "offered", "expected"),
    [
        ("de-DE-u-co-phonebk", ("de-DE-u-co", "en"), "de-DE-u-co"),
        ("de-DE-u-co-phonebk", ("de-DE", "de", "en"), "de-DE"),
        ("de-DE-u-co-phonebk", ("de", "en"), "de"),
        ("de-DE-u-co-phonebk", ("de-DE-u", "de", "en"), "de"),
        ("de-1-2996", ("de-1", "en"), "en"),
        ("de", ("de-CH", "en"), "en"),
        ("de-DE", ("de-CH", "en"), "en"),
        ("de-CH", ("de", "en"), "de"),
        ("DE", ("de", "en"), "de"),
        ("de-de", ("de-DE", "en"), "de-DE"),
        ("EN-us", ("en", "de"), "en"),
    ],
    ids=[
        "lookup-whole-range",
        "lookup-drops-subtags-to-a-match",
        "lookup-to-the-language",
        "lookup-singleton-goes-in-the-same-step",
        "lookup-digit-singleton-goes-too",
        "never-more-specific-less-specific-range",
        "never-more-specific-other-region",
        "never-more-specific-more-specific-range-finds-the-language",
        "spelling-upper-case-range",
        "spelling-lower-case-range",
        "spelling-upper-and-lower-case-range",
    ],
)
def test_a_range_is_matched_against_the_offered_tags_by_lookup_and_answered_in_the_apps_spelling(
    header: str, offered: tuple[str, ...], expected: str
) -> None:
    """LANGUAGE-05, LANGUAGE-06, LANGUAGE-07: Lookup drops the last subtag and any singleton left
    at the end and retries; a range never finds an offered tag more specific than itself; a tag
    given in another case is answered in the app's own spelling."""
    assert _answer(AppLanguages(offered=offered, default="en"), header=header) == expected


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("fr;q=0.5, de;q=0.9", "de"),
        ("fr;q=0.5, de", "de"),
        ("fr, de", "fr"),
        ("de;q=0.8, fr;q=0.8", "de"),
        ("fr;q=0.501, de;q=0.5", "fr"),
        ("de ; q=0.5, fr;q=0.4", "de"),
        ("fr;q=1.000, de;q=0.9", "fr"),
        ("de;q=0", "en"),
        ("de;q=0, de", "de"),
        ("de;q=0, fr", "fr"),
        ("*", "en"),
        ("*, fr;q=0.5", "fr"),
        ("*;q=0.9, de;q=0.1", "de"),
        ("de-*, fr", "fr"),
        ("pt_BR;q=0.9, fr;q=0.5", "fr"),
        ("de;q=2, fr", "fr"),
        ("de;q=x, fr", "fr"),
        ("de;q=1.5, fr", "fr"),
        ("de;q=0.1234, fr;q=0.5", "fr"),
        ("de;q=0.\u0665, fr;q=0.4", "fr"),
        ("de;level=1, fr", "fr"),
    ],
    ids=[
        "weight-heavier-later-wins",
        "weight-no-weight-is-one",
        "weight-tie-keeps-header-order",
        "weight-tie-later-weight-equal",
        "weight-three-decimals",
        "weight-whitespace-before-q",
        "weight-one-with-decimals",
        "zero-weight-alone-falls-to-default",
        "zero-weight-excludes-nothing-of-the-same-tag",
        "zero-weight-excludes-nothing-of-another-tag",
        "wildcard-alone-falls-to-default",
        "wildcard-after-a-lower-range",
        "wildcard-heavier-than-the-range",
        "malformed-bad-range",
        "malformed-bad-range-with-weight",
        "malformed-weight-above-one",
        "malformed-weight-not-a-number",
        "malformed-weight-above-one-decimal",
        "malformed-weight-four-decimals",
        "malformed-weight-not-ascii-digits",
        "malformed-parameter-not-weight",
    ],
)
def test_the_header_answers_by_weight_skipping_zero_weights_wildcards_and_malformed_elements(
    app_languages: AppLanguages, header: str, expected: str
) -> None:
    """LANGUAGE-08, LANGUAGE-09, LANGUAGE-10, LANGUAGE-11: the header's ranges answer by descending
    weight, ties in header order; an element with weight 0 or the range `*` is skipped and
    excludes no other element; one with a range not in shape or a malformed weight is dropped
    alone."""
    assert _answer(app_languages, header=header) == expected


@pytest.mark.parametrize(
    "account",
    [None, "", "pt_BR", "x-private", "i-klingon", "de-ä", " de", "es"],
    ids=[
        "none",
        "empty",
        "underscore",
        "private-use",
        "klingon",
        "non-ascii",
        "leading-space",
        "matches-nothing",
    ],
)
def test_an_account_tag_that_is_absent_or_matches_nothing_lets_the_header_decide(
    app_languages: AppLanguages, account: str | None
) -> None:
    """LANGUAGE-12: an account tag that is none, not in shape or unmatched counts as absent."""
    assert _answer(app_languages, account=account, header="fr") == "fr"
