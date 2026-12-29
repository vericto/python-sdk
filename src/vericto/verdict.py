# SPDX-FileCopyrightText: 2026 Vericto S.A.S.
# SPDX-License-Identifier: Apache-2.0

"""The result of evaluating one SQL statement."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping, Optional


class Decision(str, Enum):
    """What Vericto decided for a statement.

    ``ALLOWED``, ``FLAGGED``, ``MONITORED``, ``PARSE_ERROR`` and ``BLOCKED`` come from
    the server. ``UNEVALUATED`` is local: Vericto could not answer and the guard runs
    with ``fail_mode="open"``, so the statement ran without a verdict.
    """

    ALLOWED = "ALLOWED"
    FLAGGED = "FLAGGED"
    MONITORED = "MONITORED"
    PARSE_ERROR = "PARSE_ERROR"
    BLOCKED = "BLOCKED"
    UNEVALUATED = "UNEVALUATED"


@dataclass(frozen=True)
class Finding:
    """A rule that matched the statement."""

    rule_code: str
    severity: Optional[str] = None
    rule_id: Optional[str] = None
    ast_node_path: Optional[str] = None
    suggested_fix: Optional[str] = None


@dataclass(frozen=True)
class Approval:
    """A person has been asked about this exact statement.

    Present on a block when an approval policy in the workspace covers every rule the
    statement broke. It does **not** mean the statement may run: it means somebody was
    asked, and the answer will arrive out of band.

    Attributes:
        approval_id: the request, to look it up or wait on it.
        policy_mode: ``"observe"`` while the workspace is only collecting evidence, or
            ``"enforce"`` once an approval can release a statement.
        created: False when the same statement was already pending, i.e. this is a retry.
            The request is per statement, so a retry joins the one already open rather
            than opening a second.
    """

    approval_id: str
    policy_mode: str = "observe"
    created: bool = False


@dataclass(frozen=True)
class ApprovalStatus:
    """Where an approval request stands (``GET /api/v1/approvals/<id>/status``).

    Carries no statement text: an approval id is not a way to read SQL back out of
    Vericto.

    Attributes:
        approval_id: the request this describes.
        status: ``pending``, ``approved``, ``denied``, ``expired``, ``cancelled`` or
            ``consumed``, as the server spells it.
        runnable: the **only** field that answers "may the statement run now". Approved
            is not enough: the grant has to be unspent, and in observe mode there is no
            grant at all.
        approved_rows: the row count a person approved, when they bounded it.
        approved_bound: how to read ``approved_rows``: ``exact``, ``at_most`` or
            ``estimate``.
        expires_at: when the request stops being decidable (ISO 8601).
        grant_expires_at: when an approval stops being spendable (ISO 8601).
        attempts_left: how many retries the grant still allows.
        raw: the response body, for fields this version does not model yet.
    """

    approval_id: str
    status: str
    runnable: bool = False
    approved_rows: Optional[int] = None
    approved_bound: Optional[str] = None
    expires_at: Optional[str] = None
    grant_expires_at: Optional[str] = None
    attempts_left: int = 0
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @property
    def pending(self) -> bool:
        """True while nobody has decided yet."""
        return self.status == "pending"

    @property
    def approved(self) -> bool:
        """True when a person approved it.

        Not the same as :attr:`runnable`: in observe mode an approved request still
        leaves the statement blocked.
        """
        return self.status == "approved"

    @classmethod
    def from_response(cls, body: Mapping[str, Any], approval_id: str) -> Optional[ApprovalStatus]:
        """Build a status from the response body, or ``None`` when it has no status.

        ``None`` rather than a guess: a body this SDK cannot read must not be reported
        as a decision, and least of all as an approval.
        """
        status = _opt_str(body.get("status"))
        if not status:
            return None
        rows = body.get("approved_rows")
        attempts = body.get("attempts_left")
        return cls(
            approval_id=_opt_str(body.get("approval_id")) or approval_id,
            status=status,
            # Read strictly: anything but a literal `true` is not permission.
            runnable=body.get("runnable") is True,
            approved_rows=int(rows) if isinstance(rows, (int, float)) and not isinstance(rows, bool) else None,
            approved_bound=_opt_str(body.get("approved_bound")),
            expires_at=_opt_str(body.get("expires_at")),
            grant_expires_at=_opt_str(body.get("grant_expires_at")),
            attempts_left=int(attempts) if isinstance(attempts, (int, float)) and not isinstance(attempts, bool) else 0,
            raw=dict(body),
        )


@dataclass(frozen=True)
class Verdict:
    """Vericto's answer for one statement.

    Attributes:
        decision: see :class:`Decision`.
        sql: the statement as submitted.
        dialect: the Vericto dialect it was evaluated as.
        rule_code: the deciding rule (``VERICTO-001``), when a rule matched.
        severity: that rule's severity (``critical``, ``high``, ``medium``, ``low``).
        message: the server's reason, when it adds one beyond the rule code; for
            ``UNEVALUATED``, why there is no verdict.
        suggested_fix: a safer statement Vericto proposes, when it has one.
        rewritten_query: when set, the statement to run **instead of** ``sql``: the
            sensitive columns it reads come back masked (Sensitive Column Protection).
        findings: the rules that matched (empty when allowed).
        sensitive_columns: tagged columns the statement reads.
        access_denied: what the API key's allowlist denied (agent access).
        parse_error: the parser's message, on ``PARSE_ERROR``.
        event_id: the audit-trail event id, to look the evaluation up in Vericto.
        ruleset_version: the ruleset the verdict was computed under, when the server
            reports it (the cache drops every entry when it changes). Offline:
            ``standard@engine-<version>``.
        mode: ``"online"`` (the Runtime API evaluated it) or ``"offline"`` (the local
            engine of the ``vericto`` CLI did, with the standard rules).
        engine_version: the vericto-engine version that evaluated it, when known
            (always set offline).
        cached: True when the verdict came from the guard's cache, not the server.
        approval: set when a person was asked about this exact statement; see
            :class:`Approval`. Only ever on a block, and never permission to run.
        raw: the response body, for fields this version does not model yet.
    """

    decision: Decision
    sql: str
    dialect: str
    rule_code: Optional[str] = None
    severity: Optional[str] = None
    message: Optional[str] = None
    suggested_fix: Optional[str] = None
    rewritten_query: Optional[str] = None
    parse_error: Optional[str] = None
    findings: tuple[Finding, ...] = ()
    sensitive_columns: tuple[Any, ...] = ()
    access_denied: tuple[Any, ...] = ()
    event_id: Optional[str] = None
    ruleset_version: Optional[str] = None
    mode: str = "online"
    engine_version: Optional[str] = None
    cached: bool = False
    approval: Optional[Approval] = None
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @property
    def blocked(self) -> bool:
        """True when Vericto blocked the statement: it must not run."""
        return self.decision is Decision.BLOCKED

    @property
    def awaiting_approval(self) -> bool:
        """True when the statement is blocked **and** a person has been asked about it.

        Never permission to run: a blocked statement stays blocked whatever this says.
        What it changes is what to do next — wait for the decision, not rephrase the
        statement, because a rephrased statement is a different statement and no
        approval covers it.
        """
        return self.approval is not None

    @property
    def masked(self) -> bool:
        """True when the statement must run as :attr:`rewritten_query`."""
        return bool(self.rewritten_query)

    @property
    def degraded(self) -> bool:
        """True when the statement ran without a verdict (fail-open)."""
        return self.decision is Decision.UNEVALUATED

    @property
    def sql_to_execute(self) -> str:
        """The statement the driver must run: the masked rewrite when there is one."""
        return self.rewritten_query or self.sql

    @classmethod
    def from_response(cls, body: Mapping[str, Any], sql: str, dialect: str) -> Verdict:
        """Build a verdict from a ``POST /api/v1/proxy/query`` response body (offline
        mode maps the local engine's result to the same shape first)."""
        raw_decision = str(body.get("decision") or "").upper()
        try:
            decision = Decision(raw_decision)
        except ValueError:
            # An unknown decision must never be read as "allowed".
            decision = Decision.BLOCKED
        if decision is Decision.UNEVALUATED:
            decision = Decision.BLOCKED

        rule_code = _opt_str(body.get("rule_code"))
        severity = _opt_str(body.get("severity"))
        suggested = _opt_str(body.get("suggested_safe_query"))
        findings = _findings(body, rule_code, severity, suggested)
        message = _opt_str(body.get("error"))
        if message and rule_code and message == f"Query blocked by rule {rule_code}":
            message = None
        return cls(
            decision=decision,
            sql=sql,
            dialect=dialect,
            rule_code=rule_code,
            severity=severity,
            message=message,
            suggested_fix=suggested,
            # A blocked statement never runs, so it has nothing to rewrite.
            rewritten_query=None if decision is Decision.BLOCKED else _opt_str(body.get("rewritten_query")),
            parse_error=_opt_str(body.get("parse_error")),
            findings=findings,
            sensitive_columns=tuple(body.get("sensitive_columns") or ()),
            access_denied=tuple(body.get("access_denied") or ()),
            event_id=_opt_str(body.get("event_id")),
            ruleset_version=_opt_str(body.get("ruleset_version")),
            mode=_opt_str(body.get("mode")) or "online",
            engine_version=_opt_str(body.get("engine_version")),
            # Only read on a block: an `approval` on anything else would be the server
            # contradicting itself, and the safe reading of a contradiction is to ignore
            # the part that sounds like permission.
            approval=_approval(body) if decision is Decision.BLOCKED else None,
            raw=dict(body),
        )

    @classmethod
    def unevaluated(cls, sql: str, dialect: str, reason: str, *, mode: str = "online") -> Verdict:
        """The verdict the guard records when Vericto gave none and ``fail_mode`` is ``"open"``."""
        return cls(decision=Decision.UNEVALUATED, sql=sql, dialect=dialect, message=reason, mode=mode)


def _opt_str(value: Any) -> Optional[str]:
    if value is None or value == "":
        return None
    return str(value)


def _approval(body: Mapping[str, Any]) -> Optional[Approval]:
    """The `approval` object of a 403, when the server sent a usable one.

    An approval without an id is dropped rather than half-built: every use of it — the
    message, the wait, the audit trail — needs the id, and `None` reads correctly as
    "nobody was asked", which is the state the SDK handled before this field existed.
    """
    raw = body.get("approval")
    if not isinstance(raw, Mapping):
        return None
    approval_id = _opt_str(raw.get("approval_id"))
    if not approval_id:
        return None
    mode = _opt_str(raw.get("policy_mode")) or "observe"
    return Approval(approval_id=approval_id, policy_mode=mode, created=bool(raw.get("created")))


def _findings(
    body: Mapping[str, Any], rule_code: Optional[str], severity: Optional[str], suggested: Optional[str]
) -> tuple[Finding, ...]:
    # The Runtime API reports the deciding rule; a later version may send the full list.
    listed = body.get("findings") or body.get("violations")
    if isinstance(listed, list) and listed:
        out = []
        for item in listed:
            if not isinstance(item, Mapping):
                continue
            code = _opt_str(item.get("rule_code") or item.get("code"))
            if not code:
                continue
            out.append(
                Finding(
                    rule_code=code,
                    severity=_opt_str(item.get("severity")),
                    rule_id=_opt_str(item.get("rule_id")),
                    ast_node_path=_opt_str(item.get("ast_node_path")),
                    suggested_fix=_opt_str(item.get("suggested_safe_query") or item.get("suggested_fix")),
                )
            )
        if out:
            return tuple(out)
    if rule_code:
        return (
            Finding(
                rule_code=rule_code,
                severity=severity,
                rule_id=_opt_str(body.get("rule_id")),
                ast_node_path=_opt_str(body.get("ast_node_path")),
                suggested_fix=suggested,
            ),
        )
    return ()
