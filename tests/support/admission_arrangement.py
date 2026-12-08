"""An admission configuration and the roles its groups carry, over no adapter."""

from __future__ import annotations

from dataclasses import replace

import pytest

from webauth.admission import AdmissionConfig, AppRole, EverySubject, GroupPath, NoAdmins

BOUND_ISSUER = "https://id.example/realms/lab"
LOGIN_GROUP = GroupPath("/apps/lab")
ADMIN_GROUP = GroupPath(f"{LOGIN_GROUP}/admin")
ADMISSION = AdmissionConfig(
    bound_issuer=BOUND_ISSUER,
    login_group=LOGIN_GROUP,
    admin_group=ADMIN_GROUP,
)
EVERYONE = replace(ADMISSION, login_group=EverySubject.OF_THE_BOUND_ISSUER)
NO_ADMINS = replace(ADMISSION, admin_group=NoAdmins.IN_THIS_APP)
EVERYONE_WITH_ADMIN_GROUP = replace(EVERYONE, admin_group=GroupPath("/apps/other/admin"))

APP_ROLE_CASES = [
    pytest.param((str(ADMIN_GROUP),), ADMISSION, AppRole.ADMIN, id="the admin group"),
    pytest.param((f"{ADMIN_GROUP}/ops",), ADMISSION, AppRole.ADMIN, id="an admin subgroup"),
    pytest.param((str(LOGIN_GROUP),), ADMISSION, AppRole.USER, id="the login group"),
    pytest.param((f"{LOGIN_GROUP}/staff",), ADMISSION, AppRole.USER, id="a login subgroup"),
    pytest.param((f"{LOGIN_GROUP}2",), ADMISSION, None, id="a group named like the login group"),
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
    pytest.param((str(ADMIN_GROUP),), NO_ADMINS, AppRole.USER, id="the admin path without admins"),
]
