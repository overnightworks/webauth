"""The admission vocabulary: what a config accepts and which role a set of groups carries."""

from __future__ import annotations

import pytest

from tests.support.oidc_login_host import (
    ADMIN_GROUP,
    ADMISSION,
    BOUND_ISSUER,
    EVERYONE,
    EVERYONE_WITH_ADMIN_GROUP,
    LOGIN_GROUP,
    NO_ADMINS,
    an_oidc_host,
)
from tests.support.setting_refusal import assert_refused_naming
from webauth.admission import (
    AdmissionConfig,
    AppRole,
    EverySubject,
    GroupPath,
    NoAdmins,
    app_role,
)


@pytest.mark.parametrize(
    ("login_group", "admin_group"),
    [
        pytest.param(
            GroupPath("/apps/lab"),
            GroupPath("/apps/lab/admin"),
            id="a path with an admin group below it",
        ),
        pytest.param(
            GroupPath("/apps/lab"),
            GroupPath("/apps/lab/ops/admin"),
            id="an admin group two levels below",
        ),
        pytest.param(
            GroupPath("/apps/Team A"),
            GroupPath("/apps/Team A/~admin"),
            id="a space and a tilde inside a segment",
        ),
        pytest.param(GroupPath("/apps/lab"), NoAdmins.IN_THIS_APP, id="no admins in this app"),
        pytest.param(
            EverySubject.OF_THE_BOUND_ISSUER, GroupPath("/apps/lab/admin"), id="every subject"
        ),
        pytest.param(
            EverySubject.OF_THE_BOUND_ISSUER,
            GroupPath("/admins"),
            id="every subject, any admin path",
        ),
        pytest.param(EverySubject.OF_THE_BOUND_ISSUER, NoAdmins.IN_THIS_APP, id="neither group"),
    ],
)
def test_a_well_formed_admission_config_is_accepted(
    login_group: GroupPath | EverySubject,
    admin_group: GroupPath | NoAdmins,
) -> None:
    assert AdmissionConfig(
        bound_issuer=BOUND_ISSUER,
        login_group=login_group,
        admin_group=admin_group,
    )


MALFORMED_GROUP_PATHS_BY_RULE = {
    "start or empty segment": {
        "empty": "",
        "no leading slash": "apps/lab",
        "a bare slash": "/",
        "a trailing slash": "/apps/lab/",
        "an empty segment": "/apps//lab",
    },
    "whitespace": {
        "leading whitespace on a segment": "/apps/ lab",
        "trailing whitespace on a segment": "/apps/lab ",
        "a tab at the start of a segment": "/apps/\tlab",
    },
    "character class": {
        "a control character": "/apps/la\x00b",
        "a newline": "/apps/la\nb",
        "a zero-width space": "/apps/la\u200bb",
        "a line separator": "/apps/la\u2028b",
        "a paragraph separator": "/apps/la\u2029b",
    },
}


def test_a_group_path_reads_back_as_the_text_it_was_built_from() -> None:
    """APP-43: `str()` of a group path is the text it was built from."""

    assert str(GroupPath("/apps/lab")) == "/apps/lab"


def test_group_paths_are_equal_by_value_and_never_equal_to_a_str() -> None:
    """APP-41: a group path is equal by value and never equal to a `str`."""

    twin = GroupPath("/apps/lab")

    assert twin == GroupPath("/apps/lab")
    assert hash(twin) == hash(GroupPath("/apps/lab"))
    assert twin != GroupPath("/apps/other")
    assert twin != "/apps/lab"
    assert "/apps/lab" != twin


@pytest.mark.parametrize(
    "path",
    [
        pytest.param(path, id=case)
        for paths in MALFORMED_GROUP_PATHS_BY_RULE.values()
        for case, path in paths.items()
    ],
)
def test_a_malformed_group_path_is_refused_naming_path(path: str) -> None:
    """APP-39, COMPOSE-36: a malformed path is a `WebAuthSettingError` naming `path`."""

    assert_refused_naming("path", lambda: GroupPath(path))


def test_a_malformed_group_path_refusal_names_the_rule_broken() -> None:
    """APP-39, COMPOSE-24: the rule is the rule broken, one per kind of malformation."""

    rules_by_kind = {
        kind: {
            assert_refused_naming("path", lambda path=path: GroupPath(path)).rule
            for path in paths.values()
        }
        for kind, paths in MALFORMED_GROUP_PATHS_BY_RULE.items()
    }

    assert all(len(rules) == 1 for rules in rules_by_kind.values())
    assert len({next(iter(rules)) for rules in rules_by_kind.values()}) == len(rules_by_kind)


@pytest.mark.parametrize(
    ("path", "segment"),
    [
        pytest.param("/apps/secret-team/", "secret-team", id="a trailing slash"),
        pytest.param("/apps/ secret-team", "secret-team", id="whitespace around a segment"),
        pytest.param("/apps/secret\x00team", "secret", id="a control character"),
    ],
)
def test_a_malformed_group_path_refusal_never_holds_the_value(path: str, segment: str) -> None:
    """APP-39: the refusal names the rule and never the value."""

    assert_refused_naming("path", lambda: GroupPath(path), value=segment)


@pytest.mark.parametrize(
    "path",
    [
        pytest.param(None, id="none"),
        pytest.param(7, id="an int"),
        pytest.param(b"/apps/lab", id="bytes"),
        pytest.param(GroupPath("/apps/lab"), id="a group path"),
    ],
)
def test_a_group_path_built_from_anything_but_a_str_is_a_type_error(path: object) -> None:
    """APP-40: a non-`str` is a `TypeError`."""

    with pytest.raises(TypeError, match="a group path is a str"):
        GroupPath(path)  # pyright: ignore[reportArgumentType] -- not a str on purpose


@pytest.mark.parametrize(
    ("path", "other", "lies_below"),
    [
        pytest.param("/apps/lab/admin", "/apps/lab", True, id="a child"),
        pytest.param("/apps/lab/ops/admin", "/apps/lab", True, id="a grandchild"),
        pytest.param("/apps/lab", "/apps/lab", False, id="itself"),
        pytest.param("/apps", "/apps/lab", False, id="its parent"),
        pytest.param("/apps/lab2", "/apps/lab", False, id="a sibling with a suffix"),
        pytest.param("/other/lab", "/apps/lab", False, id="an unrelated path"),
    ],
)
def test_a_group_path_lies_below_another_only_strictly_and_by_segment(
    path: str, other: str, lies_below: bool
) -> None:
    """APP-42: `lies_below` is true only strictly below, by segment."""
    assert GroupPath(path).lies_below(GroupPath(other)) is lies_below


@pytest.mark.parametrize(
    ("groups", "is_held"),
    [
        pytest.param(["/apps/notes"], True, id="the path itself"),
        pytest.param(["/apps/notes/admin"], True, id="a path below it"),
        pytest.param(["/apps/notes2"], False, id="a sibling that only shares its prefix"),
        pytest.param(["/apps"], False, id="its parent"),
        pytest.param([], False, id="no groups"),
    ],
)
def test_a_group_path_is_held_by_itself_or_a_path_below_among_the_groups(
    groups: list[str], is_held: bool
) -> None:
    """APP-38: `is_held_in` is true only when the path or a path below it is among the groups."""
    assert GroupPath("/apps/notes").is_held_in(groups) is is_held


NOT_A_GROUP_PATH = [
    pytest.param("/apps/lab", id="a plain str, well formed"),
    pytest.param(None, id="none"),
    pytest.param(7, id="an int"),
]


@pytest.mark.parametrize("login_group", NOT_A_GROUP_PATH)
def test_a_login_group_that_is_not_a_group_path_is_a_type_error(login_group: object) -> None:
    """APP-44: a login group that is not a `GroupPath` or `EverySubject` is a `TypeError`."""

    with pytest.raises(TypeError, match="login_group must be a GroupPath or EverySubject"):
        AdmissionConfig(
            bound_issuer=BOUND_ISSUER,
            login_group=login_group,  # pyright: ignore[reportArgumentType] -- not a GroupPath on purpose
            admin_group=NoAdmins.IN_THIS_APP,
        )


@pytest.mark.parametrize(
    "admin_group",
    [
        *NOT_A_GROUP_PATH,
        pytest.param(EverySubject.OF_THE_BOUND_ISSUER, id="the every-subject value"),
    ],
)
def test_an_admin_group_that_is_not_a_group_path_is_a_type_error(admin_group: object) -> None:
    """APP-44: an admin group that is not a `GroupPath` or `NoAdmins` is a `TypeError`."""

    with pytest.raises(TypeError, match="admin_group must be a GroupPath or NoAdmins"):
        AdmissionConfig(
            bound_issuer=BOUND_ISSUER,
            login_group=EverySubject.OF_THE_BOUND_ISSUER,
            admin_group=admin_group,  # pyright: ignore[reportArgumentType] -- not a GroupPath on purpose
        )


@pytest.mark.parametrize(
    "admin_group",
    [
        pytest.param(LOGIN_GROUP, id="the login group itself"),
        pytest.param(GroupPath("/apps"), id="the parent of the login group"),
        pytest.param(GroupPath("/apps/other/admin"), id="another app's admin group"),
        pytest.param(
            GroupPath(f"{LOGIN_GROUP}2/admin"),
            id="a group named like the login group with a suffix",
        ),
        pytest.param(GroupPath(str(LOGIN_GROUP).upper() + "/admin"), id="another case"),
    ],
)
def test_an_admin_group_outside_the_login_group_is_refused_naming_admin_group(
    admin_group: GroupPath,
) -> None:
    """APP-04, COMPOSE-36: an admin group not below the login group names `admin_group`."""

    refusal = assert_refused_naming(
        "admin_group",
        lambda: AdmissionConfig(
            bound_issuer=BOUND_ISSUER,
            login_group=LOGIN_GROUP,
            admin_group=admin_group,
        ),
    )

    assert str(refusal) == "admin_group must lie below login_group"


@pytest.mark.parametrize(
    "settings",
    [
        pytest.param({"login_group": LOGIN_GROUP}, id="without an admin group"),
        pytest.param({"admin_group": ADMIN_GROUP}, id="without a login group"),
        pytest.param({}, id="without either"),
    ],
)
def test_an_admission_config_missing_a_required_group_setting_fails_at_construction(
    settings: dict[str, GroupPath],
) -> None:
    with pytest.raises(TypeError):
        AdmissionConfig(bound_issuer=BOUND_ISSUER, **settings)


@pytest.mark.parametrize(
    ("groups", "admission", "role"),
    [
        pytest.param((str(ADMIN_GROUP),), ADMISSION, AppRole.ADMIN, id="the admin group"),
        pytest.param((f"{ADMIN_GROUP}/ops",), ADMISSION, AppRole.ADMIN, id="an admin subgroup"),
        pytest.param((str(LOGIN_GROUP),), ADMISSION, AppRole.USER, id="the login group"),
        pytest.param((f"{LOGIN_GROUP}/staff",), ADMISSION, AppRole.USER, id="a login subgroup"),
        pytest.param(
            (f"{LOGIN_GROUP}2",), ADMISSION, None, id="a group named like the login group"
        ),
        pytest.param((), ADMISSION, None, id="no groups"),
        pytest.param((), EVERYONE, AppRole.USER, id="no groups under every subject"),
        pytest.param(
            (str(ADMIN_GROUP),), EVERYONE, AppRole.ADMIN, id="the admin group under every subject"
        ),
        pytest.param(
            (str(LOGIN_GROUP),),
            EVERYONE_WITH_ADMIN_GROUP,
            AppRole.USER,
            id="every subject without the admin group",
        ),
        pytest.param(
            (str(ADMIN_GROUP),), NO_ADMINS, AppRole.USER, id="the admin path without admins"
        ),
    ],
)
def test_app_role_names_the_role_the_groups_carry(
    groups: tuple[str, ...],
    admission: AdmissionConfig,
    role: AppRole | None,
) -> None:
    """APP-19: app_role is the role sign-in admission stores, and refuses where sign-in refuses."""
    derived = app_role(groups, admission)
    host = an_oidc_host(groups_claim=list(groups), admission=admission)

    response = host.callback(host.sign_in_at_issuer())

    assert derived is role
    assert [account.role for account in host.accounts.list()] == (
        [] if derived is None else [derived.value]
    )
    assert (response.status_code == 303) is (derived is not None)
