# SPDX-FileCopyrightText: 2026 Vericto S.A.S.
# SPDX-License-Identifier: Apache-2.0

"""Statement approvals: the 403 that says a person was asked, and waiting on it.

The theme of every test here is that an approval is never permission. A blocked
statement stays blocked — through the exception, through an approved status, through a
wait that times out — and what the approval changes is only what the caller should do
next: wait, rather than rephrase.
"""

from __future__ import annotations

import time
from typing import Any

import pytest

from tests.conftest import API_KEY, DATABASE_ID, FakeVericto, approval_status, blocked, blocked_awaiting_approval
from vericto import (
    Approval,
    ApprovalStatus,
    RuntimeApiEvaluator,
    Vericto,
    VerictoApprovalRequired,
    VerictoBlocked,
    VerictoConfigError,
    VerictoUnavailable,
)
from vericto.verdict import Verdict

APPROVAL_ID = "11111111-1111-4111-8111-111111111111"


def guard_for(url: str) -> Vericto:
    return Vericto(RuntimeApiEvaluator(API_KEY, database_id=DATABASE_ID, api_url=url, backoff=0.0))


# -- the verdict ---------------------------------------------------------------------


def test_the_403_carries_the_approval(fake: FakeVericto, evaluator: RuntimeApiEvaluator) -> None:
    fake.on(lambda sql: sql.startswith("DELETE"), blocked_awaiting_approval(created=True))
    verdict = evaluator.evaluate("DELETE FROM t", "postgres")
    assert verdict.blocked
    assert verdict.awaiting_approval
    assert verdict.approval == Approval(approval_id=APPROVAL_ID, policy_mode="observe", created=True)


def test_a_block_with_nobody_asked_has_no_approval(fake: FakeVericto, evaluator: RuntimeApiEvaluator) -> None:
    fake.on(lambda sql: sql.startswith("DELETE"), blocked())
    verdict = evaluator.evaluate("DELETE FROM t", "postgres")
    assert verdict.blocked
    assert verdict.approval is None
    assert not verdict.awaiting_approval


def test_an_approval_without_an_id_is_dropped() -> None:
    # Every use of an approval needs the id. Half of one is worse than none, because
    # None already reads correctly as "nobody was asked".
    body: dict[str, Any] = {"decision": "BLOCKED", "rule_code": "VERICTO-010", "approval": {"policy_mode": "observe"}}
    assert Verdict.from_response(body, "DELETE FROM t", "postgres").approval is None


def test_an_approval_on_an_allowed_verdict_is_ignored() -> None:
    # The server contradicting itself: the safe reading drops the part that sounds
    # like a statement somebody is looking at.
    body: dict[str, Any] = {"decision": "ALLOWED", "approval": {"approval_id": APPROVAL_ID}}
    assert Verdict.from_response(body, "SELECT 1", "postgres").approval is None


# -- the exception -------------------------------------------------------------------


def test_the_guard_raises_the_subclass(fake: FakeVericto) -> None:
    fake.on(lambda sql: sql.startswith("DELETE"), blocked_awaiting_approval())
    guard = guard_for(fake.url)
    with pytest.raises(VerictoApprovalRequired) as caught:
        guard.enforce("DELETE FROM t", "postgres")
    err = caught.value
    assert err.approval_id == APPROVAL_ID
    assert err.policy_mode == "observe"
    assert err.created is True


def test_except_vericto_blocked_still_catches_it(fake: FakeVericto) -> None:
    # The compatibility guarantee: code written before approvals existed keeps working
    # and keeps being right, because the statement did not run either way.
    fake.on(lambda sql: sql.startswith("DELETE"), blocked_awaiting_approval())
    guard = guard_for(fake.url)
    with pytest.raises(VerictoBlocked):
        guard.enforce("DELETE FROM t", "postgres")
    assert issubclass(VerictoApprovalRequired, VerictoBlocked)


def test_a_plain_block_is_not_the_subclass(fake: FakeVericto) -> None:
    fake.on(lambda sql: sql.startswith("DELETE"), blocked())
    guard = guard_for(fake.url)
    with pytest.raises(VerictoBlocked) as caught:
        guard.enforce("DELETE FROM t", "postgres")
    assert not isinstance(caught.value, VerictoApprovalRequired)


def test_the_message_says_wait_and_names_the_approval(fake: FakeVericto) -> None:
    fake.on(lambda sql: sql.startswith("DELETE"), blocked_awaiting_approval())
    guard = guard_for(fake.url)
    with pytest.raises(VerictoApprovalRequired) as caught:
        guard.enforce("DELETE FROM t", "postgres")
    text = str(caught.value)
    assert "VERICTO-010" in text, "the rule is still in the message"
    assert APPROVAL_ID in text
    assert "rephrasing" in text
    assert "observe mode" in text, "observe mode is said out loud: approval will not release it"


def test_enforce_mode_drops_the_observe_note(fake: FakeVericto) -> None:
    fake.on(lambda sql: sql.startswith("DELETE"), blocked_awaiting_approval(policy_mode="enforce"))
    guard = guard_for(fake.url)
    with pytest.raises(VerictoApprovalRequired) as caught:
        guard.enforce("DELETE FROM t", "postgres")
    assert "observe mode" not in str(caught.value)
    assert caught.value.policy_mode == "enforce"


def test_a_retry_reads_as_already_asked(fake: FakeVericto) -> None:
    fake.on(lambda sql: sql.startswith("DELETE"), blocked_awaiting_approval(created=False))
    guard = guard_for(fake.url)
    with pytest.raises(VerictoApprovalRequired) as caught:
        guard.enforce("DELETE FROM t", "postgres")
    assert "was already asked" in str(caught.value)
    assert caught.value.created is False


# -- the status ----------------------------------------------------------------------


def test_the_status_is_read_and_approved_is_not_runnable(fake: FakeVericto, evaluator: RuntimeApiEvaluator) -> None:
    fake.approval_answers = [approval_status("approved", runnable=False, approved_rows=3, approved_bound="exact")]
    status = evaluator.approval_status(APPROVAL_ID)
    assert status.status == "approved"
    assert status.approved
    assert not status.pending
    assert not status.runnable, "approved is not permission: observe mode, or a spent grant"
    assert status.approved_rows == 3
    assert status.approved_bound == "exact"
    assert status.attempts_left == 3
    assert fake.approval_calls == [APPROVAL_ID]


def test_runnable_is_read_strictly() -> None:
    for value in ("true", 1, "yes", None):
        status = ApprovalStatus.from_response({"status": "approved", "runnable": value}, APPROVAL_ID)
        assert status is not None
        assert not status.runnable, f"{value!r} was read as permission"
    truthy = ApprovalStatus.from_response({"status": "approved", "runnable": True}, APPROVAL_ID)
    assert truthy is not None and truthy.runnable


def test_a_body_without_a_status_is_not_a_decision() -> None:
    assert ApprovalStatus.from_response({"runnable": True}, APPROVAL_ID) is None


def test_an_unknown_approval_is_a_config_error(fake: FakeVericto, evaluator: RuntimeApiEvaluator) -> None:
    fake.approval_answers = []  # the fake answers 404
    with pytest.raises(VerictoConfigError) as caught:
        evaluator.approval_status(APPROVAL_ID)
    assert APPROVAL_ID in str(caught.value)


def test_a_malformed_id_never_reaches_the_server(fake: FakeVericto, evaluator: RuntimeApiEvaluator) -> None:
    with pytest.raises(VerictoConfigError):
        evaluator.approval_status("not-an-id")
    assert fake.approval_calls == []


def test_a_server_that_cannot_be_asked_is_unavailable_not_decided(
    fake: FakeVericto, evaluator: RuntimeApiEvaluator
) -> None:
    # Not knowing what a person said is not the same as them having said no.
    fake.approval_answers = [{"status": 503, "body": {}}]
    with pytest.raises(VerictoUnavailable):
        evaluator.approval_status(APPROVAL_ID)


# -- waiting -------------------------------------------------------------------------


def test_waiting_returns_the_first_decision(fake: FakeVericto, evaluator: RuntimeApiEvaluator) -> None:
    fake.approval_answers = [
        approval_status("pending"),
        approval_status("pending"),
        approval_status("denied"),
    ]
    status = evaluator.wait_for_approval(APPROVAL_ID, timeout=5.0, poll_interval=0.01)
    assert status.status == "denied"
    assert len(fake.approval_calls) == 3


def test_waiting_returns_a_refusal_as_readily_as_an_approval(fake: FakeVericto, evaluator: RuntimeApiEvaluator) -> None:
    for decided in ("denied", "expired", "cancelled", "consumed", "approved"):
        fake.approval_calls.clear()
        fake.approval_answers = [approval_status(decided)]
        status = evaluator.wait_for_approval(APPROVAL_ID, timeout=1.0, poll_interval=0.01)
        assert status.status == decided
        assert len(fake.approval_calls) == 1, f"{decided} should not be polled twice"


def test_waiting_times_out_without_deciding_anything(fake: FakeVericto, evaluator: RuntimeApiEvaluator) -> None:
    fake.approval_answers = [approval_status("pending")]
    started = time.monotonic()
    with pytest.raises(TimeoutError) as caught:
        evaluator.wait_for_approval(APPROVAL_ID, timeout=0.05, poll_interval=0.01)
    assert "still open" in str(caught.value), "a timeout is not a decision"
    assert time.monotonic() - started < 2.0


def test_waiting_never_sleeps_past_the_deadline(fake: FakeVericto, evaluator: RuntimeApiEvaluator) -> None:
    # A 0.05 s wait with a 30 s poll interval must take 0.05 s, not 30.
    fake.approval_answers = [approval_status("pending")]
    started = time.monotonic()
    with pytest.raises(TimeoutError):
        evaluator.wait_for_approval(APPROVAL_ID, timeout=0.05, poll_interval=30.0)
    assert time.monotonic() - started < 2.0


def test_a_zero_poll_interval_is_refused(evaluator: RuntimeApiEvaluator) -> None:
    with pytest.raises(VerictoConfigError):
        evaluator.wait_for_approval(APPROVAL_ID, poll_interval=0)


def test_the_guard_delegates_waiting(fake: FakeVericto) -> None:
    fake.approval_answers = [approval_status("approved", runnable=True)]
    guard = guard_for(fake.url)
    status = guard.wait_for_approval(APPROVAL_ID, timeout=1.0, poll_interval=0.01)
    assert status.runnable
    assert guard.approval_status(APPROVAL_ID).approved


def test_offline_mode_cannot_wait_on_an_approval(offline_guard: Vericto) -> None:
    # The local engine evaluates rules; it holds no workspace's approval requests.
    with pytest.raises(VerictoConfigError) as caught:
        offline_guard.wait_for_approval(APPROVAL_ID)
    assert "offline mode" in str(caught.value)
