"""Typed request bodies. Unknown fields, wrong types and oversized strings
are rejected with 422 before a route runs.

The models check shape and size only. Rules that need the stored state or
the caller (permissions, playbook task indexes, password policy, note
trimming) stay in the routes and keep their messages. Where a permission
check must answer before validation (a non-owner gets 403, not a 422 that
describes the data), the field is typed loosely and the route validates it.
"""
from __future__ import annotations
import ipaddress
import unicodedata
from typing import Any, ClassVar, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictFloat, StrictInt, StrictStr, model_validator

MAX_NAME = 100
MAX_SHORT = 64
MAX_PASSWORD = 256     # policy (12-72 bytes) is checked by users.password_problem
MAX_COMMAND = 1000     # the console answers "too long" past 100 itself
MAX_CONDITIONS = 20


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _Patch(_Body):
    """A partial update: send only what changes. An explicit null is refused
    for every field not listed in `nullable`."""
    nullable: ClassVar[frozenset[str]] = frozenset()

    @model_validator(mode="after")
    def _no_nulls(self):
        for name in self.model_fields_set:
            if getattr(self, name) is None and name not in self.nullable:
                raise ValueError(f"{name} cannot be null")
        return self

    def changes(self) -> dict:
        return self.model_dump(exclude_unset=True)


# ── Auth ──────────────────────────────────────────────────────

class LoginBody(BaseModel):
    """Loose on purpose: any malformed login gets the same 401 as a wrong
    password (the route checks types and sizes), never a 422 that tells a
    guesser what is wrong."""
    username: Any = ""
    password: Any = ""

    def credentials(self) -> tuple[str, str]:
        u, p = self.username, self.password
        if (not isinstance(u, str) or not isinstance(p, str)
                or len(u) > MAX_SHORT or len(p) > MAX_PASSWORD):
            return "", ""
        return u, p


class OwnPasswordBody(_Body):
    current_password: StrictStr = Field(max_length=MAX_PASSWORD)
    new_password: StrictStr = Field(max_length=MAX_PASSWORD)


# ── Alerts ────────────────────────────────────────────────────

ALERT_SUMMARY_MAX = 280      # characters (code points) after trimming
_ALERT_SUMMARY_RAW_MAX = 1000
# Refused in a summary: control characters (Cc), format characters (Cf:
# bidi marks, overrides and isolates, zero-width characters), which can
# hide text or make it display as other text, and the line and paragraph
# separators (Zl, Zp). The client mirrors this (permissions.ts).
_SUMMARY_FORBIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})
# The zero width joiner (Cf) joins emoji sequences, such as family emoji.
_SUMMARY_ALLOWED_FORMAT = frozenset("\u200d")


def _forbidden_in_summary(c: str) -> bool:
    return unicodedata.category(c) in _SUMMARY_FORBIDDEN_CATEGORIES and c not in _SUMMARY_ALLOWED_FORMAT


def alert_summary_problem(summary: str) -> Optional[str]:
    """Why a trimmed close summary is refused, or None."""
    if len(summary) > ALERT_SUMMARY_MAX:
        return f"summary is limited to {ALERT_SUMMARY_MAX} characters"
    if any(_forbidden_in_summary(c) for c in summary):
        return "summary cannot contain control characters"
    return None


Verdict = Literal["true_positive", "false_positive", "benign"]


def _trimmed_summary(summary: Optional[str]) -> Optional[str]:
    """A close summary trimmed and checked (alerts and cases share the rule);
    blank becomes None. Raises ValueError (422) when refused."""
    if summary is None:
        return None
    trimmed = summary.strip()
    problem = alert_summary_problem(trimmed)
    if problem:
        raise ValueError(problem)
    return trimmed or None


class AlertPatch(_Body):
    """Take ("acknowledged") or close ("dismissed"). A close may carry a
    verdict and a short summary; neither is allowed with any other status.
    The verdict is optional here (API clients may close without one); the UI
    always sends one.

    `expected_owner` is the owner the caller saw (null: unowned). When it is
    sent and differs from the alert's current owner the change is refused
    (409, authz.check_alert_patch). When it is left out nothing is checked."""
    status: Literal["acknowledged", "dismissed"]
    verdict: Optional[Verdict] = None
    summary: Optional[StrictStr] = Field(None, max_length=_ALERT_SUMMARY_RAW_MAX)
    expected_owner: Optional[StrictStr] = Field(None, max_length=MAX_SHORT)

    @property
    def expects_owner(self) -> bool:
        """True when the body names an expected owner, null included."""
        return "expected_owner" in self.model_fields_set

    @model_validator(mode="after")
    def _close_fields(self):
        if self.status != "dismissed" and (self.verdict is not None or self.summary is not None):
            raise ValueError("verdict and summary are allowed only with status dismissed")
        if self.summary is not None:
            self.summary = _trimmed_summary(self.summary)
        return self


# ── Behavioral settings ───────────────────────────────────────

class BehavioralPatch(_Patch):
    """Ranges (and "at least one field") are checked by the route against
    constants.BEHAVIORAL_LIMITS."""
    repeated_threshold: Optional[StrictInt] = None
    escalation_delta: Optional[StrictInt] = None
    cooldown_min: Optional[StrictInt] = None


# ── Hunting ───────────────────────────────────────────────────

class HuntQuery(_Body):
    ip: Optional[StrictStr] = Field(None, max_length=MAX_SHORT)
    attack_type: Optional[StrictStr] = Field(None, max_length=MAX_SHORT)
    region: Optional[StrictStr] = Field(None, max_length=MAX_SHORT)
    min_score: Optional[int] = Field(None, ge=0, le=100)
    max_score: Optional[int] = Field(None, ge=0, le=100)


class SavedHuntBody(_Body):
    name: StrictStr = Field("Unnamed hunt", max_length=MAX_NAME)
    query: HuntQuery = Field(default_factory=HuntQuery)
    result_count: StrictInt = Field(0, ge=0)


# ── Rules ─────────────────────────────────────────────────────
# Rules run on every event in the live stream: a malformed condition used
# to reach the evaluator. Field, operator and action are closed sets.

RuleField = Literal["score", "attack_type", "region", "ip"]
RuleOperator = Literal[">", "<", "=", "contains"]
RuleAction = Literal["alert", "incident", "block"]
RuleValue = Union[StrictInt, StrictFloat, StrictStr]

IP_EQUALS_MESSAGE = (
    "ip = needs one IP address, such as 203.0.113.7 "
    "(not a range or part of an address; use contains for part of an address)"
)


def _is_ip_address(value: object) -> bool:
    """One IPv4 or IPv6 address, written exactly (no spaces, no prefix length)."""
    if not isinstance(value, str) or value != value.strip():
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


class RuleCondition(_Body):
    field: RuleField
    operator: RuleOperator
    value: RuleValue

    @model_validator(mode="after")
    def _short_value(self):
        if isinstance(self.value, str) and len(self.value) > MAX_SHORT:
            raise ValueError(f"value is limited to {MAX_SHORT} characters")
        return self

    @model_validator(mode="after")
    def _single_address(self):
        # `=` is an exact match on the event's address, so a range such as
        # 192.168.0.0/16 or a partial address could never match (the stored
        # "Malware Indicator" rule, docs/DECISIONS.md).
        if self.field == "ip" and self.operator == "=" and not _is_ip_address(self.value):
            raise ValueError(IP_EQUALS_MESSAGE)
        return self


class RuleCreate(_Body):
    name: StrictStr = Field("Unnamed Rule", max_length=MAX_NAME)
    enabled: StrictBool = True
    conditions: list[RuleCondition] = Field(default_factory=list, max_length=MAX_CONDITIONS)
    logic: Literal["AND", "OR"] = "AND"
    actions: list[RuleAction] = Field(default_factory=lambda: ["alert"], max_length=3)


class RulePatch(_Patch):
    name: Optional[StrictStr] = Field(None, max_length=MAX_NAME)
    enabled: Optional[StrictBool] = None
    conditions: Optional[list[RuleCondition]] = Field(None, max_length=MAX_CONDITIONS)
    logic: Optional[Literal["AND", "OR"]] = None
    actions: Optional[list[RuleAction]] = Field(None, max_length=3)

    def changes(self) -> dict:
        # Conditions go back to plain dicts, as the evaluator expects.
        return self.model_dump(exclude_unset=True, mode="json")


# ── Incidents ─────────────────────────────────────────────────

IncidentStatus = Literal["open", "investigating", "contained", "closed"]


class IncidentPatch(_Patch):
    """Values are checked by authz.check_incident_patch, with the caller's
    permissions, so status is not a Literal here.

    Closing (status "closed") may carry a verdict and a short summary, with
    the alert close rules (280 code points after trimming, no control,
    format or separator characters except the zero width joiner). They are
    optional for API clients; the UI always sends a verdict. They are refused
    (422) with any other status or without one, before the incident is
    looked up, so an invalid body is a 422 even for an unknown incident.

    `expected_status` is the status the caller saw. When it is sent and
    differs from the case's current status the change is refused (409,
    authz.check_incident_patch). When it is left out nothing is checked.

    `expected_assignee` is the assignee the caller saw (null: unassigned),
    as `expected_owner` is for alerts. When it is sent and differs from the
    case's current assignee the change is refused (409). When it is left out
    nothing is checked."""
    # null unassigns; a null verdict or summary is the same as leaving it out;
    # a null expected_assignee means "I saw it unassigned".
    nullable: ClassVar[frozenset[str]] = frozenset({"assigned_to", "verdict", "summary", "expected_assignee"})
    status: Optional[StrictStr] = Field(None, max_length=MAX_SHORT)
    assigned_to: Optional[StrictStr] = Field(None, max_length=MAX_SHORT)
    verdict: Optional[Verdict] = None
    summary: Optional[StrictStr] = Field(None, max_length=_ALERT_SUMMARY_RAW_MAX)
    expected_status: Optional[IncidentStatus] = None
    expected_assignee: Optional[StrictStr] = Field(None, max_length=MAX_SHORT)

    @model_validator(mode="after")
    def _close_fields(self):
        if self.status != "closed" and (self.verdict is not None or self.summary is not None):
            raise ValueError("verdict and summary are allowed only with status closed")
        # Assigning marks a field as set, so only when one was sent: changes()
        # must not grow a summary the body did not have.
        if self.summary is not None:
            self.summary = _trimmed_summary(self.summary)
        return self


class IncidentFromIp(_Body):
    ip: StrictStr = Field(max_length=MAX_SHORT)


class TasksBody(_Body):
    # Any on purpose: a non-owner must get 403 before the value is judged.
    completed_tasks: Any


class NoteBody(BaseModel):
    # Unknown fields are ignored, not refused: a client-sent "author" is
    # dropped and the session user is the author (tests/test_security.py).
    # Length is checked after trimming (MAX_NOTE_LENGTH); the body limit
    # bounds the raw size.
    model_config = ConfigDict(extra="ignore")
    text: StrictStr


# ── Users ─────────────────────────────────────────────────────

class UserCreate(_Body):
    """Format and policy errors keep their messages (user_admin.create_user)."""
    username: StrictStr = Field(max_length=MAX_SHORT)
    display_name: StrictStr = Field(max_length=MAX_NAME * 2)
    role: StrictStr = Field(max_length=MAX_SHORT)
    password: StrictStr = Field(max_length=MAX_PASSWORD)


class UserPatch(_Patch):
    role: Optional[StrictStr] = Field(None, max_length=MAX_SHORT)
    password: Optional[StrictStr] = Field(None, max_length=MAX_PASSWORD)


# ── Console ───────────────────────────────────────────────────

class CommandBody(_Body):
    command: StrictStr = Field("", max_length=MAX_COMMAND)
