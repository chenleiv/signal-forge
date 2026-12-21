"""Authorization: the only place that decides who may do what (roles in
README; cases in testing/permission-matrix.json). Routers call these."""
from __future__ import annotations
from typing import Optional

from fastapi import Depends, HTTPException

from store import verify_token
from users import CurrentUser, get_user

INCIDENT_STATUSES = ("open", "investigating", "contained", "closed")

# Roles that work on and assign any incident.
INCIDENT_LEADS = ("admin", "manager")

MANAGER_RESET_ONLY = "Managers can only reset analysts' passwords"
ADMIN_ROLE_FIXED = "There is exactly one admin: the admin role cannot be granted or removed"
ADMIN_UNDELETABLE = "The admin account cannot be deleted"
OWN_PASSWORD_IN_SETTINGS = "Change your own password in Settings (it asks for your current password)"
HUNT_OWNER_ONLY = "Only the hunt's creator or an admin can delete this hunt"
ALERT_OWNER_ONLY = "Only the alert's owner, a manager or an admin can change this alert"
ALERT_CLOSED = "This alert is closed"
ALERT_OWNER_CHANGED = "This alert's owner changed since you loaded it"
# Past store.MAX_TAKEN_ALERTS a new take is refused, so no taken alert is
# ever dropped. The number matches the cap (tests check both).
INVESTIGATION_FULL = "100 alerts are under investigation; close some before taking more"
CASE_CLOSED = "This case is already closed"
CASE_STATUS_CHANGED = "This case's status changed since you loaded it"
CASE_ASSIGNEE_CHANGED = "This case's assignee changed since you loaded it"

_UNSET = object()


def require_admin(user: CurrentUser = Depends(verify_token)) -> CurrentUser:
    # verify_token runs first, so a missing/invalid session is still a 401.
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    return user


def can_work_on_incident(user: CurrentUser, incident: dict) -> bool:
    return user.role in INCIDENT_LEADS or incident.get("assigned_to") == user.username


def check_work_on_incident(user: CurrentUser, incident: dict) -> None:
    """Status, notes and tasks: the assignee, a manager or an admin."""
    if not can_work_on_incident(user, incident):
        raise HTTPException(
            status_code=403, detail="Only the assignee, a manager or an admin can change this incident"
        )


def check_assignment(user: CurrentUser, incident: dict, new_assignee: object) -> None:
    """Admins and managers assign anyone (or no one). Analysts only take
    unassigned incidents for themselves, or release their own."""
    if new_assignee is not None and (not isinstance(new_assignee, str) or get_user(new_assignee) is None):
        raise HTTPException(status_code=422, detail="assigned_to must be an existing user")
    if user.role in INCIDENT_LEADS:
        return
    current = incident.get("assigned_to")
    if current is None and new_assignee == user.username:
        return   # take
    if current == user.username and new_assignee is None:
        return   # release
    raise HTTPException(
        status_code=403, detail="Analysts can only take unassigned incidents for themselves"
    )


def check_incident_patch(user: CurrentUser, incident: dict, body: dict) -> dict:
    """Validate and authorize a PATCH /api/incidents/{id} body against the
    incident's CURRENT state. Every field is checked; if any check fails the
    whole request is rejected. Returns the fields to apply (status and
    assigned_to; the route adds the close fields).

    An `assigned_to` equal to the current value is a no-op (clients may send
    the whole object back) and needs no permission; other fields still do.

    After the 422 and 403 checks, the conflicts (409, nothing changes), in
    this order: an `expected_status` that differs from the case's status; an
    `expected_assignee` (null: unassigned) that differs from the case's
    assignee; closing a case that is already closed (it would overwrite the
    verdict); an analyst taking or releasing a closed case (managers and
    admins may still reassign it).
    """
    patch: dict = {}

    status = body.get("status", _UNSET)
    if status is not _UNSET:
        if status not in INCIDENT_STATUSES:
            raise HTTPException(
                status_code=422, detail=f"status must be one of: {', '.join(INCIDENT_STATUSES)}"
            )
        check_work_on_incident(user, incident)
        patch["status"] = status

    new_assignee = body.get("assigned_to", _UNSET)
    if new_assignee is not _UNSET and new_assignee != incident.get("assigned_to"):
        check_assignment(user, incident, new_assignee)
        patch["assigned_to"] = new_assignee

    expected_status = body.get("expected_status")
    if expected_status is not None and expected_status != incident.get("status"):
        raise HTTPException(status_code=409, detail=CASE_STATUS_CHANGED)
    if "expected_assignee" in body and body["expected_assignee"] != incident.get("assigned_to"):
        raise HTTPException(status_code=409, detail=CASE_ASSIGNEE_CHANGED)
    if status == "closed" and incident.get("status") == "closed":
        raise HTTPException(status_code=409, detail=CASE_CLOSED)
    # Closed before or after this request: an analyst cannot release and
    # close in one request either.
    closed_either_way = "closed" in (incident.get("status"), patch.get("status"))
    if "assigned_to" in patch and closed_either_way and user.role not in INCIDENT_LEADS:
        raise HTTPException(status_code=409, detail=CASE_CLOSED)

    return patch


def check_alert_work(user: CurrentUser, alert: dict) -> None:
    """Who may work on an alert. A dismissed alert is closed: 409 for
    everyone. An alert nobody owns, or one the caller owns: anyone. An alert
    someone else owns: only a manager or an admin; an analyst gets 403."""
    if alert.get("status") == "dismissed":
        raise HTTPException(status_code=409, detail=ALERT_CLOSED)
    owner = alert.get("owner")
    if owner is None or owner == user.username or user.role in INCIDENT_LEADS:
        return
    raise HTTPException(status_code=403, detail=ALERT_OWNER_ONLY)


def check_alert_patch(user: CurrentUser, alert: dict, *, expects_owner: bool = False,
                      expected_owner: Optional[str] = None) -> None:
    """PATCH /api/alerts/{id} (take, or close with an optional verdict and
    summary): check_alert_work first, so an analyst who may not change the
    alert still gets 403. Then, when the body names the owner the caller saw
    (null: unowned) and the alert's owner differs, 409 and nothing changes.
    The body's shape is checked earlier, by schemas.AlertPatch (422)."""
    check_alert_work(user, alert)
    if expects_owner and alert.get("owner") != expected_owner:
        raise HTTPException(status_code=409, detail=ALERT_OWNER_CHANGED)


def can_delete_hunt(user: CurrentUser, hunt: dict) -> bool:
    """The creator or the admin. A hunt with no recorded creator: the admin
    only. Managers have no extra rights over other users' hunts."""
    if user.role == "admin":
        return True
    creator = hunt.get("created_by")
    return creator is not None and creator == user.username


def check_delete_hunt(user: CurrentUser, hunt: dict) -> None:
    if not can_delete_hunt(user, hunt):
        raise HTTPException(status_code=403, detail=HUNT_OWNER_ONLY)


def check_user_update(actor: CurrentUser, target: Optional[dict], body: dict) -> dict:
    """PATCH /api/users/{username}: admins change anyone's role or password
    (never the admin role, never their own password); managers only reset an
    analyst's password; analysts nothing (refused before the lookup)."""
    if actor.role not in INCIDENT_LEADS:
        raise HTTPException(status_code=403, detail="Admin role required")
    if target is None or target.get("deleted_at"):
        raise HTTPException(status_code=404, detail="User not found")
    if target["username"] == actor.username and "password" in body:
        # Your own password changes only through PATCH /auth/me, which asks
        # for the current one: a stolen session must not be able to set it.
        raise HTTPException(status_code=403, detail=OWN_PASSWORD_IN_SETTINGS)
    if actor.role == "manager" and not (set(body) == {"password"} and target["role"] == "analyst"):
        raise HTTPException(status_code=403, detail=MANAGER_RESET_ONLY)
    new_role = body.get("role", target["role"])
    if new_role != target["role"] and "admin" in (new_role, target["role"]):
        raise HTTPException(status_code=403, detail=ADMIN_ROLE_FIXED)
    return target


def check_user_create(body: dict) -> None:
    """POST /api/users (already admin-only): nobody is created as an admin."""
    if body.get("role") == "admin":
        raise HTTPException(status_code=403, detail=ADMIN_ROLE_FIXED)


def check_user_delete(target: Optional[dict]) -> dict:
    """DELETE /api/users/{username} (already admin-only): never the admin."""
    if target is None or target.get("deleted_at"):
        raise HTTPException(status_code=404, detail="User not found")
    if target["role"] == "admin":
        raise HTTPException(status_code=403, detail=ADMIN_UNDELETABLE)
    return target
