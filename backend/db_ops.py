from __future__ import annotations
import json
from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import select, delete, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from constants import BEHAVIORAL_DEFAULTS
from models import Incident, Note, IncidentTask, Rule, BehavioralSettings, ThreatFeedSnapshot, User, RevokedSession


def _incident_to_dict(inc: Incident) -> dict:
    return {
        "id": inc.id,
        "title": inc.title,
        "status": inc.status,
        "severity": inc.severity,
        "attack_type": inc.attack_type,
        "source_ip": inc.source_ip,
        "source_region": inc.source_region,
        "event_count": inc.event_count,
        "mitre_tags": json.loads(inc.mitre_tags),
        "assigned_to": inc.assigned_to,
        "created_at": inc.created_at.isoformat()
        if isinstance(inc.created_at, datetime)
        else inc.created_at,
        "updated_at": inc.updated_at.isoformat()
        if isinstance(inc.updated_at, datetime)
        else inc.updated_at,
        "notes": [
            {
                "id": n.id,
                "text": n.text,
                "author": n.author,
                "at": n.created_at.isoformat()
                if isinstance(n.created_at, datetime)
                else n.created_at,
            }
            for n in inc.notes
        ],
        "completed_tasks": [t.task_index for t in inc.tasks],
        "verdict": inc.verdict,
        "summary": inc.summary,
        "closed_by": inc.closed_by,
        "closed_at": inc.closed_at.isoformat()
        if isinstance(inc.closed_at, datetime)
        else inc.closed_at,
    }


async def db_get_incidents(session: AsyncSession) -> list[dict]:
    result = await session.execute(
        select(Incident)
        .options(selectinload(Incident.notes), selectinload(Incident.tasks))
        .order_by(Incident.created_at.desc())
        .limit(200)
    )
    return [_incident_to_dict(inc) for inc in result.scalars()]


async def db_get_incident(session: AsyncSession, incident_id: str) -> dict | None:
    result = await session.execute(
        select(Incident)
        .options(selectinload(Incident.notes), selectinload(Incident.tasks))
        .where(Incident.id == incident_id)
    )
    inc = result.scalar_one_or_none()
    return _incident_to_dict(inc) if inc else None


async def db_create_incident(session: AsyncSession, data: dict) -> dict:
    created_at = data["created_at"]
    updated_at = data["updated_at"]
    if isinstance(created_at, str):
        created_at = datetime.fromisoformat(created_at)
    if isinstance(updated_at, str):
        updated_at = datetime.fromisoformat(updated_at)

    inc = Incident(
        id=data["id"],
        title=data["title"],
        status=data["status"],
        severity=data["severity"],
        attack_type=data["attack_type"],
        source_ip=data.get("source_ip"),
        source_region=data.get("source_region"),
        event_count=data.get("event_count", 0),
        mitre_tags=json.dumps(data.get("mitre_tags", [])),
        assigned_to=data.get("assigned_to"),
        created_at=created_at,
        updated_at=updated_at,
    )
    session.add(inc)
    await session.commit()
    await session.refresh(inc, ["notes", "tasks"])
    return _incident_to_dict(inc)


class StaleIncident(Exception):
    """The incident's assignee changed between the permission check and the write."""


INCIDENT_PATCH_FIELDS = ("status", "assigned_to", "verdict", "summary", "closed_by", "closed_at")


async def db_patch_incident(
    session: AsyncSession, incident_id: str, patch: dict, *, expected_assignee: str | None,
    expected_status: str | None = None,
) -> dict | None:
    """Apply `patch` only if the incident is still assigned to `expected_assignee`
    and, when given, still has `expected_status` (the values the permission
    check saw): a single conditional UPDATE, so two analysts cannot both take
    or both close the same incident. Raises StaleIncident if it moved."""
    values = {k: patch[k] for k in INCIDENT_PATCH_FIELDS if k in patch}
    if isinstance(values.get("closed_at"), str):
        values["closed_at"] = datetime.fromisoformat(values["closed_at"])
    values["updated_at"] = datetime.now(timezone.utc)
    conditions = [
        Incident.id == incident_id,
        Incident.assigned_to.is_(None) if expected_assignee is None
        else Incident.assigned_to == expected_assignee,
    ]
    if expected_status is not None:
        conditions.append(Incident.status == expected_status)
    result = await session.execute(
        update(Incident).where(*conditions).values(**values)
    )
    # ORM-enabled UPDATE: cached Incident objects are synchronized too.
    await session.commit()
    if result.rowcount == 0:
        if await db_get_incident(session, incident_id) is None:
            return None
        raise StaleIncident(incident_id)
    return await db_get_incident(session, incident_id)


async def db_add_note(
    session: AsyncSession, incident_id: str, text: str, author: str
) -> dict:
    now = datetime.now(timezone.utc)
    note = Note(
        id=str(uuid4()),
        incident_id=incident_id,
        text=text,
        author=author,
        created_at=now,
    )
    session.add(note)
    # bump incident updated_at
    result = await session.execute(select(Incident).where(Incident.id == incident_id))
    inc = result.scalar_one_or_none()
    if inc:
        inc.updated_at = now
    await session.commit()
    return {
        "id": note.id,
        "text": note.text,
        "author": note.author,
        "at": now.isoformat(),
    }


async def db_update_tasks(
    session: AsyncSession, incident_id: str, task_indices: list[int]
) -> list[int] | None:
    result = await session.execute(select(Incident).where(Incident.id == incident_id))
    inc = result.scalar_one_or_none()
    if inc is None:
        return None
    await session.execute(
        delete(IncidentTask).where(IncidentTask.incident_id == incident_id)
    )
    for idx in task_indices:
        session.add(IncidentTask(incident_id=incident_id, task_index=idx))
    inc.updated_at = datetime.now(timezone.utc)
    await session.commit()
    return task_indices


async def db_find_open_incident_by_ip(session: AsyncSession, ip: str) -> dict | None:
    result = await session.execute(
        select(Incident)
        .options(selectinload(Incident.notes), selectinload(Incident.tasks))
        .where(Incident.source_ip == ip, Incident.status != "closed")
        .order_by(Incident.created_at.desc())
        .limit(1)
    )
    inc = result.scalars().first()
    return _incident_to_dict(inc) if inc else None


# ── Rules CRUD ────────────────────────────────────────────────


def _rule_to_dict(rule: Rule) -> dict:
    return {
        "id": rule.id,
        "name": rule.name,
        "enabled": rule.enabled,
        "conditions": json.loads(rule.conditions),
        "logic": rule.logic,
        "actions": json.loads(rule.actions),
        "match_count": rule.match_count,
        "created_at": rule.created_at.isoformat()
        if isinstance(rule.created_at, datetime)
        else rule.created_at,
    }


async def db_get_rules(session: AsyncSession) -> list[dict]:
    result = await session.execute(select(Rule).order_by(Rule.created_at))
    return [_rule_to_dict(r) for r in result.scalars()]


async def db_create_rule(session: AsyncSession, data: dict) -> dict:
    rule = Rule(
        id=data["id"],
        name=data["name"],
        enabled=data.get("enabled", True),
        conditions=json.dumps(data.get("conditions", [])),
        logic=data.get("logic", "AND"),
        actions=json.dumps(data.get("actions", ["alert"])),
        match_count=0,
        created_at=datetime.fromisoformat(data["created_at"])
        if isinstance(data["created_at"], str)
        else data["created_at"],
    )
    session.add(rule)
    await session.commit()
    await session.refresh(rule)
    return _rule_to_dict(rule)


async def db_update_rule(
    session: AsyncSession, rule_id: str, patch: dict
) -> dict | None:
    result = await session.execute(select(Rule).where(Rule.id == rule_id))
    rule = result.scalar_one_or_none()
    if rule is None:
        return None
    if "name" in patch:
        rule.name = patch["name"]
    if "enabled" in patch:
        rule.enabled = patch["enabled"]
    if "conditions" in patch:
        rule.conditions = json.dumps(patch["conditions"])
    if "logic" in patch:
        rule.logic = patch["logic"]
    if "actions" in patch:
        rule.actions = json.dumps(patch["actions"])
    if "match_count" in patch:
        rule.match_count = patch["match_count"]
    await session.commit()
    await session.refresh(rule)
    return _rule_to_dict(rule)


async def db_delete_rule(session: AsyncSession, rule_id: str) -> None:
    await session.execute(delete(Rule).where(Rule.id == rule_id))
    await session.commit()


# ── Behavioral Settings ───────────────────────────────────────


def _behavioral_settings_to_dict(bs: BehavioralSettings) -> dict:
    return {
        "repeated_threshold": bs.repeated_threshold,
        "escalation_delta": bs.escalation_delta,
        "cooldown_min": bs.cooldown_min,
        "updated_at": bs.updated_at.isoformat()
        if isinstance(bs.updated_at, datetime)
        else bs.updated_at,
    }


async def _behavioral_row(session: AsyncSession) -> BehavioralSettings:
    """The single settings row, created with the defaults if missing."""
    bs = (await session.execute(select(BehavioralSettings).limit(1))).scalar_one_or_none()
    if bs is None:
        now = datetime.now(timezone.utc)
        bs = BehavioralSettings(**BEHAVIORAL_DEFAULTS, created_at=now, updated_at=now)
        session.add(bs)
    return bs


async def db_get_behavioral_settings(session: AsyncSession) -> dict:
    bs = await _behavioral_row(session)
    await session.commit()
    await session.refresh(bs)
    return _behavioral_settings_to_dict(bs)


async def db_update_behavioral_settings(session: AsyncSession, patch: dict) -> dict:
    bs = await _behavioral_row(session)
    for key in BEHAVIORAL_DEFAULTS:
        if key in patch:
            setattr(bs, key, patch[key])
    bs.updated_at = datetime.now(timezone.utc)
    await session.commit()
    await session.refresh(bs)
    return _behavioral_settings_to_dict(bs)


# ── Threat feed snapshot ──────────────────────────────────────
# Raw stored data: simulation.py validates it before streaming anything.

async def db_get_threat_feed_snapshot(session: AsyncSession) -> tuple[object, datetime] | None:
    row = (await session.execute(select(ThreatFeedSnapshot).limit(1))).scalar_one_or_none()
    if row is None:
        return None
    saved_at = row.saved_at if row.saved_at.tzinfo else row.saved_at.replace(tzinfo=timezone.utc)
    return json.loads(row.ips), saved_at


async def db_save_threat_feed_snapshot(session: AsyncSession, ips: dict[str, int]) -> None:
    row = (await session.execute(select(ThreatFeedSnapshot).limit(1))).scalar_one_or_none()
    if row is None:
        row = ThreatFeedSnapshot(id=1)
        session.add(row)
    row.ips = json.dumps(ips)
    row.saved_at = datetime.now(timezone.utc)
    await session.commit()


# ── Users ─────────────────────────────────────────────────────
# Internal only: these dicts carry password_hash. Routes expose users
# through users.public_user().

def _user_to_dict(u: User) -> dict:
    return {
        "username": u.username,
        "display_name": u.display_name,
        "role": u.role,
        "password_hash": u.password_hash,
        "session_key": u.session_key,
        "deleted_at": u.deleted_at.isoformat() if isinstance(u.deleted_at, datetime) else u.deleted_at,
    }


async def db_get_users(session: AsyncSession) -> list[dict]:
    result = await session.execute(select(User))
    return [_user_to_dict(u) for u in result.scalars().all()]


async def db_create_user(session: AsyncSession, data: dict) -> dict:
    user = User(
        username=data["username"],
        display_name=data["display_name"],
        role=data["role"],
        password_hash=data["password_hash"],
        session_key=data.get("session_key"),
        created_at=datetime.now(timezone.utc),
    )
    session.add(user)
    await session.commit()
    return _user_to_dict(user)


async def db_update_user(session: AsyncSession, username: str, fields: dict) -> None:
    """Set any of: password_hash, role, display_name, session_key, deleted_at (ISO string)."""
    user = await session.get(User, username)
    if user is None:
        return
    for key in ("password_hash", "role", "display_name", "session_key"):
        if key in fields:
            setattr(user, key, fields[key])
    if "deleted_at" in fields:
        user.deleted_at = datetime.fromisoformat(fields["deleted_at"]) if fields["deleted_at"] else None
    await session.commit()


async def db_unassign_open_incidents(session: AsyncSession, username: str) -> int:
    """Unassign every not-closed incident assigned to `username`."""
    result = await session.execute(
        update(Incident)
        .where(Incident.assigned_to == username, Incident.status != "closed")
        .values(assigned_to=None, updated_at=datetime.now(timezone.utc))
    )
    await session.commit()
    return result.rowcount


# ── Revoked sessions (logout) ─────────────────────────────────

async def db_revoke_session(session: AsyncSession, sid: str, expires_at: datetime) -> None:
    await session.merge(RevokedSession(sid=sid, expires_at=expires_at))
    await session.commit()


async def db_load_revoked_sessions(session: AsyncSession) -> list[tuple[str, datetime]]:
    """Delete expired revocations, return the rest."""
    now = datetime.now(timezone.utc)
    await session.execute(delete(RevokedSession).where(RevokedSession.expires_at <= now))
    await session.commit()
    result = await session.execute(select(RevokedSession))
    rows = []
    for r in result.scalars().all():
        exp = r.expires_at if r.expires_at.tzinfo else r.expires_at.replace(tzinfo=timezone.utc)
        rows.append((r.sid, exp))
    return rows
