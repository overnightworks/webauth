"""The store contract kit passes an adapter that keeps the ports' duties and refuses broken ones."""

from __future__ import annotations

import pickle
from collections.abc import Callable
from operator import attrgetter
from pathlib import Path

import pytest

from tests.support.store_contract_arrangement import (
    BROKEN_ADAPTERS,
    AnswersTrueForAMissingThemeRewrite,
    DropsTheRefreshTokenWithTheTheme,
    FailsOnExit,
    FailsToBuild,
    FailsToEnter,
    ForgetsAKindChange,
    KeepsAThemeItShouldRemove,
    RenewsTheSessionWithTheTheme,
    ReturnsAnotherAccountsKind,
    ReturnsAnotherAccountsRole,
    ReturnsTheOldRole,
    SummarisesWithoutTheTheme,
    a_file_locked_adapter,
    a_session_adapter_that_changes_the_row_before_refusing,
    a_single_process_adapter,
    an_adapter_over_the_suites_doubles,
    an_adapter_with_a_closed_role_type,
    an_adapter_with_columns_that_fit_only_webauths_ids,
    an_adapter_with_other_process,
    an_adapter_with_unique_usernames,
    with_accounts,
    with_sessions,
)
from webauth.ports import SignInTransaction
from webauth.testing.store_contract import STORE_CHECKS, StoreAdapter, StoreCheck

CROSS_PROCESS_CHECK_NAME = "sign_in_entries_serialise_across_processes"
CROSS_PROCESS_CHECKS = [check for check in STORE_CHECKS if check.name == CROSS_PROCESS_CHECK_NAME]
IN_PROCESS_CHECKS = [check for check in STORE_CHECKS if check.name != CROSS_PROCESS_CHECK_NAME]


def test_every_check_is_paired_with_one_broken_adapter() -> None:
    """STORECHECK-01: every check has a broken adapter it refuses."""
    names = [check.name for check in STORE_CHECKS]

    assert len(set(names)) == len(names)
    assert set(BROKEN_ADAPTERS) == set(names)


@pytest.mark.parametrize(
    "build_adapter",
    [
        a_single_process_adapter,
        an_adapter_with_unique_usernames,
        an_adapter_with_a_closed_role_type,
        an_adapter_with_columns_that_fit_only_webauths_ids,
        pytest.param(an_adapter_over_the_suites_doubles, id="the_suites_in_memory_doubles"),
    ],
)
@pytest.mark.parametrize("check", IN_PROCESS_CHECKS, ids=attrgetter("name"))
def test_a_correct_adapter_passes_every_in_process_check(
    check: StoreCheck, build_adapter: Callable[[], StoreAdapter]
) -> None:
    """STORECHECK-01, STORECHECK-02, STORECHECK-03, STORECHECK-07, STORECHECK-08, STORECHECK-09,
    STORECHECK-10, STORECHECK-11, STORECHECK-12, STORECHECK-13, STORECHECK-14, MEMSTORE-02,
    MEMSTORE-03, MEMSTORE-05, MEMSTORE-06, MEMSTORE-08, MEMSTORE-18, MEMSTORE-21, THEME-04:
    whatever a
    correct adapter arranges differently, a check gives each account a unique username and a role
    webauth writes, mints subjects of a uuid's length and session ids of sign-in's, and reads the
    sessions of an account oldest first in one order."""
    check.run(build_adapter())


def test_the_file_lock_adapter_passes_the_cross_process_check(tmp_path: Path) -> None:
    """STORECHECK-04, STORECHECK-05: a lock that spans processes passes the cross-process check."""
    (check,) = CROSS_PROCESS_CHECKS

    check.run(a_file_locked_adapter(tmp_path / "sign-in.lock"))


@pytest.mark.parametrize("check", STORE_CHECKS, ids=attrgetter("name"))
def test_each_check_refuses_its_broken_adapter(check: StoreCheck) -> None:
    """STORECHECK-01, STORECHECK-03, STORECHECK-04, STORECHECK-07, STORECHECK-08, STORECHECK-09,
    STORECHECK-10, STORECHECK-11, STORECHECK-12, STORECHECK-13, STORECHECK-14: a broken adapter
    fails it."""
    broken_adapter = BROKEN_ADAPTERS[check.name]()

    with pytest.raises(AssertionError):
        check.run(broken_adapter)


def test_a_refused_create_that_changed_any_field_of_the_row_fails_the_check() -> None:
    """STORECHECK-08: a refused create leaves the whole stored row unchanged."""
    (check,) = (c for c in IN_PROCESS_CHECKS if c.name == "a_stored_id_is_refused_and_its_row_kept")

    adapter = a_session_adapter_that_changes_the_row_before_refusing()

    with pytest.raises(AssertionError):
        check.run(adapter)


@pytest.mark.parametrize(
    ("check_name", "build_adapter"),
    [
        pytest.param(
            "set_role_returns_and_keeps_the_change",
            with_accounts(ReturnsAnotherAccountsRole),
            id="set_role_returns_another_accounts_record",
        ),
        pytest.param(
            "set_kind_returns_and_keeps_the_change",
            with_accounts(ReturnsAnotherAccountsKind),
            id="set_kind_returns_another_accounts_record",
        ),
        pytest.param(
            "set_role_returns_and_keeps_the_change",
            with_accounts(ReturnsTheOldRole),
            id="set_role_returns_the_old_role",
        ),
        pytest.param(
            "set_kind_returns_and_keeps_the_change",
            with_accounts(ForgetsAKindChange),
            id="set_kind_returns_the_new_kind_but_stores_the_old",
        ),
        pytest.param(
            "summaries_for_user_answer_oldest_first_without_id_or_token",
            with_sessions(SummarisesWithoutTheTheme),
            id="summaries_lose_the_theme",
        ),
        pytest.param(
            "replace_account_theme_changes_only_that_rows_theme",
            with_sessions(AnswersTrueForAMissingThemeRewrite),
            id="replace_account_theme_answers_true_for_a_missing_session",
        ),
        pytest.param(
            "replace_account_theme_changes_only_that_rows_theme",
            with_sessions(KeepsAThemeItShouldRemove),
            id="replace_account_theme_keeps_a_theme_it_should_remove",
        ),
        pytest.param(
            "replace_account_theme_changes_only_that_rows_theme",
            with_sessions(RenewsTheSessionWithTheTheme),
            id="replace_account_theme_changes_another_field",
        ),
        pytest.param(
            "replace_account_theme_changes_only_that_rows_theme",
            with_sessions(DropsTheRefreshTokenWithTheTheme),
            id="replace_account_theme_drops_the_refresh_token",
        ),
    ],
)
def test_a_write_that_returns_or_keeps_the_wrong_record_fails_the_check(
    check_name: str, build_adapter: Callable[[], StoreAdapter]
) -> None:
    """STORECHECK-07, STORECHECK-12, STORECHECK-14: a change returns the same account with the
    asked role or kind, a following get sees it, and a session write keeps what it was given."""
    (check,) = (c for c in IN_PROCESS_CHECKS if c.name == check_name)
    adapter = build_adapter()

    with pytest.raises(AssertionError):
        check.run(adapter)


@pytest.mark.parametrize(
    "factory",
    [FailsToBuild(), FailsToEnter()],
    ids=["cannot-build", "cannot-enter"],
)
def test_the_cross_process_check_fails_loud_when_the_other_process_cannot_serve(
    factory: Callable[[], SignInTransaction],
    tmp_path: Path,
) -> None:
    """STORECHECK-04: the second process must reach its entry and call the store."""
    (check,) = CROSS_PROCESS_CHECKS

    adapter = an_adapter_with_other_process(factory, tmp_path / "sign-in.lock")

    with pytest.raises(AssertionError):
        check.run(adapter)


def test_the_cross_process_check_fails_loud_when_the_other_process_cannot_leave_its_entry(
    tmp_path: Path,
) -> None:
    """STORECHECK-04: the second process must leave its entry cleanly."""
    (check,) = CROSS_PROCESS_CHECKS
    lock_path = tmp_path / "sign-in.lock"

    adapter = an_adapter_with_other_process(FailsOnExit(lock_path), lock_path)

    with pytest.raises(AssertionError):
        check.run(adapter)


def test_an_unpicklable_transaction_factory_surfaces_its_own_error(tmp_path: Path) -> None:
    """STORECHECK-04: a factory the second process cannot receive raises its own error."""
    (check,) = CROSS_PROCESS_CHECKS
    adapter = an_adapter_with_other_process(lambda: FailsToBuild()(), tmp_path / "sign-in.lock")

    with pytest.raises(pickle.PicklingError):
        check.run(adapter)
