from __future__ import annotations
import asyncio
import hashlib
import ipaddress
import os
import random
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException, Request
import jwt

from constants import (
    BEHAVIORAL_DEFAULTS,
    INCIDENT_TITLES, MITRE_MAP, GEO_DATA, COUNTRY_NAMES,
    ASSET_NAMES, ASSET_CRITICALITY, GEO_RISK_SCORES, DETECTION_SOURCES,
)
from database import AsyncSessionLocal
from endpoint_context import build_endpoint, mitre_fields
from db_ops import db_update_rule
from users import ROLES, CurrentUser, analyst_usernames, is_session_current, password_problem
from sessions import is_revoked
from simulated_pool import SIMULATED_GEO, is_simulated_ip

SECRET_KEY = os.environ.get("JWT_SECRET")
if not SECRET_KEY:
    raise RuntimeError("JWT_SECRET environment variable is required")
# HS256 needs a key of at least 32 bytes (RFC 7518 3.2); a short key can be
# brute-forced, and whoever has it can mint an admin session.
if len(SECRET_KEY.encode()) < 32:
    raise RuntimeError("JWT_SECRET must be at least 32 bytes (generate one: python -c \"import secrets; print(secrets.token_urlsafe(48))\")")

# Public demo: block every state-changing request server-side (see main.py).
# Fail closed: demo mode is ON unless DEMO_MODE is explicitly "false".
DEMO_MODE = os.environ.get("DEMO_MODE", "true").strip().lower() != "false"

# Outside demo mode the only seeded account is `admin`, and its password must
# come from the operator, never a public default. It only bootstraps the admin
# (see users.seed_users); main.py requires it when no admin can exist yet.
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
if not DEMO_MODE and ADMIN_PASSWORD and password_problem(ADMIN_PASSWORD):
    raise RuntimeError("ADMIN_PASSWORD must be 12-72 bytes")

_COOKIE = "sf_session"

USE_DB: bool = False  # set by main after engine check

# ── Mutable state ─────────────────────────────────────────────

ip_store: dict[str, deque] = defaultdict(lambda: deque(maxlen=200))

minute_buckets: deque = deque(maxlen=15)
_current_minute: str = ""
_current_bucket_count: int = 0

incidents_store: deque = deque(maxlen=50)
_incident_counter: int = 0

# Newest first. No maxlen: _store_alert and keep_taken_within_cap evict, so
# an alert someone took is never pushed out by newer alerts.
alerts_store: deque = deque()
_alert_counter: int = 0
# Alerts kept that are not taken (new or dismissed): the oldest goes first,
# a closed alert counted from when it was closed (_untaken_age_key).
MAX_UNTAKEN_ALERTS = 100
# Taken (acknowledged) alerts kept, so memory stays bounded: at this many a
# new take is refused with 409 (routers/alerts.py), never a silent drop.
# The message authz.INVESTIGATION_FULL names the number.
MAX_TAKEN_ALERTS = 100

_blocked_ips: set[str] = set()
MAX_BLOCKED_IPS = 1000
_ip_coords: dict[str, tuple[float, float]] = {}

_behavioral_flagged: dict[str, dict] = {}
_behavioral_config: dict = dict(BEHAVIORAL_DEFAULTS)

_rules: list[dict] = []
_saved_hunts: list[dict] = []


def block_ip(ip: str) -> bool:
    """Add a (validated) IP to the blocklist. False when the list is full:
    new entries are rejected rather than growing the set without bound."""
    if ip in _blocked_ips:
        return True
    if len(_blocked_ips) >= MAX_BLOCKED_IPS:
        return False
    _blocked_ips.add(ip)
    return True


# ── Auth helpers ──────────────────────────────────────────────

def session_claims_valid(claims: dict) -> bool:
    """The revocation checks shared by HTTP sessions and the WebSocket stream:
    the user is active and still has the role and session key in the claims
    (deletion, role change and password resets rotate it), and this session's
    id ("sid") has not been logged out."""
    username = claims.get("sub")
    role = claims.get("role")
    sid = claims.get("sid")
    return (
        isinstance(username, str) and bool(username)
        and role in ROLES
        and isinstance(sid, str) and bool(sid) and not is_revoked(sid)
        and is_session_current(username, role, claims.get("sk"))
    )


def usable_expiry(value: object) -> float | None:
    """A session expiry (epoch seconds) the WebSocket stream can enforce, else
    None. Shared by /auth/ws-ticket (which refuses to issue a ticket without
    one) and the stream handshake (which rejects such a ticket), so the two
    cannot disagree. A bool is not a number here."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def verify_session(request: Request) -> dict:
    """The verified session token's claims. Besides the signature, checks the
    token against the current user record and the logout list, so deletions,
    role changes, resets and logouts apply immediately."""
    token = request.cookies.get(_COOKIE)
    if not token:
        raise HTTPException(status_code=401, detail="Not authenticated")
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        if payload.get("typ") != "session":
            raise ValueError("wrong token type")
        if not session_claims_valid(payload):
            raise ValueError("session logged out or revoked")
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid or expired token") from None
    return payload


def verify_token(request: Request) -> CurrentUser:
    """The authenticated user: the only source of "who is acting"."""
    payload = verify_session(request)
    return CurrentUser(username=payload["sub"], role=payload["role"])


def _is_non_public(parsed: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return parsed.is_private or parsed.is_loopback or parsed.is_link_local or parsed.is_reserved or parsed.is_multicast


def is_public_ip(ip: object) -> bool:
    try:
        return isinstance(ip, str) and not _is_non_public(ipaddress.ip_address(ip))
    except ValueError:
        return False


def validate_ip(ip: str) -> str:
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid IP address format") from None
    if _is_non_public(parsed):
        raise HTTPException(status_code=422, detail="Private or reserved IP not allowed")
    return str(parsed)


DEMO_UNKNOWN_IP = "Demo mode: only IP addresses from the simulated feed can be looked up"


def validate_lookup_ip(ip: str) -> str:
    """The IP check for the lookup routes. Outside demo mode it is exactly
    validate_ip. In demo mode only an address of the simulated pool passes
    (documentation ranges, which validate_ip would refuse as reserved); any
    other address is a 404 before the route runs, so it never reaches
    AbuseIPDB, ipinfo or Groq. DEMO_MODE is read at call time."""
    if not DEMO_MODE:
        return validate_ip(ip)
    try:
        parsed = str(ipaddress.ip_address(ip))
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid IP address format") from None
    if not is_simulated_ip(parsed):
        raise HTTPException(status_code=404, detail=DEMO_UNKNOWN_IP)
    return parsed


def demo_visible(ip: object) -> bool:
    """Whether an item with this source IP may be shown. Outside demo mode,
    always. In demo mode only items from the simulated pool: stored data
    (incidents in the database) can predate demo mode and hold real IPs."""
    return not DEMO_MODE or is_simulated_ip(ip)


# ── Pure helpers ──────────────────────────────────────────────

def _score_to_level(avg: float) -> str:
    if avg >= 80: return "critical"
    if avg >= 60: return "high"
    if avg >= 40: return "medium"
    return "low"


def _current_minute_str() -> str:
    return datetime.now(timezone.utc).strftime("%H:%M")


def _find_incident(incident_id: str) -> dict | None:
    return next((inc for inc in incidents_store if inc["id"] == incident_id), None)


def _find_alert(alert_id: str) -> dict | None:
    return next((a for a in alerts_store if a["id"] == alert_id), None)


def _is_taken(alert: dict) -> bool:
    return alert.get("status") == "acknowledged"


def _untaken_age_key(alert: dict) -> datetime:
    """Where a new or closed alert stands in the eviction line: a closed
    alert by when it was closed, any other by when it was created. So an old
    alert closed just now is not the next to go with its verdict."""
    stamp = alert.get("closed_at") if alert.get("status") == "dismissed" else None
    try:
        return datetime.fromisoformat(stamp or alert["created_at"])
    except (KeyError, TypeError, ValueError):
        return datetime.min.replace(tzinfo=timezone.utc)


def _evict_oldest(taken: bool, keep: dict | None = None) -> None:
    """Remove one alert of the group, never `keep`. Taken alerts: the oldest
    (rightmost). New or closed alerts: the one with the oldest
    _untaken_age_key; on a tie the rightmost. Removing from the middle keeps
    the order of the rest (newest created first)."""
    victim: dict | None = None
    for a in reversed(alerts_store):
        if _is_taken(a) != taken or a is keep:
            continue
        if taken:
            victim = a
            break
        if victim is None or _untaken_age_key(a) < _untaken_age_key(victim):
            victim = a
    if victim is not None:
        alerts_store.remove(victim)


def _store_alert(alert: dict) -> None:
    """Add a new alert first. When MAX_UNTAKEN_ALERTS new or dismissed alerts
    are already kept, the oldest of them goes (a closed alert counts from
    its close time); taken alerts stay."""
    while sum(1 for a in alerts_store if not _is_taken(a)) >= MAX_UNTAKEN_ALERTS:
        _evict_oldest(taken=False)
    alerts_store.appendleft(alert)


def taken_cap_reached() -> bool:
    """MAX_TAKEN_ALERTS alerts are taken: a new take is refused (409, see
    routers/alerts.py), so the cap never drops one. A takeover of an
    already taken alert does not add one."""
    return sum(1 for a in alerts_store if _is_taken(a)) >= MAX_TAKEN_ALERTS


def keep_taken_within_cap(just_taken: dict) -> None:
    """After an alert is taken: over MAX_TAKEN_ALERTS taken alerts, the oldest
    taken alert goes (never the one just taken). A safety net only: the take
    route refuses a new take at the cap (taken_cap_reached), so through the
    API nothing is over it."""
    while sum(1 for a in alerts_store if _is_taken(a)) > MAX_TAKEN_ALERTS:
        _evict_oldest(taken=True, keep=just_taken)


# ── Creators ──────────────────────────────────────────────────

def _det_rng(seed: str) -> random.Random:
    h = hashlib.sha256(seed.encode()).digest()[:4]
    return random.Random(int.from_bytes(h, "big"))


def _build_alert_timeline(attack_type: str, now_dt: datetime, rng: random.Random) -> list[dict]:
    entries: list[dict] = []
    initial_dt = now_dt - timedelta(minutes=rng.randint(5, 15))
    entries.append({
        "event": "Initial Detection",
        "description": f"First suspicious activity observed matching {attack_type} pattern",
        "type": "detection",
        "at": initial_dt.isoformat(),
    })
    if attack_type in ("BruteForce", "SQLi", "PortScan", "RepeatedIP"):
        mid_dt = now_dt - timedelta(minutes=rng.randint(3, 8))
        count = rng.randint(12, 87)
        entries.append({
            "event": "Failed Attempts",
            "description": f"{count} failed attempts recorded against target",
            "type": "attempt",
            "at": mid_dt.isoformat(),
        })
    pre_dt = now_dt - timedelta(minutes=rng.randint(1, 3), seconds=rng.randint(0, 59))
    entries.append({
        "event": "Suspicious Behavior",
        "description": f"Threat score escalated — pattern consistent with {attack_type}",
        "type": "behavior",
        "at": pre_dt.isoformat(),
    })
    entries.append({
        "event": "Alert Triggered",
        "description": "Security alert generated and queued for analyst review",
        "type": "alert",
        "at": now_dt.isoformat(),
    })
    return entries


def _create_alert(source: str, type: str, severity: str, ip: str | None, message: str) -> dict:
    global _alert_counter
    _alert_counter += 1
    alert_id = f"ALT-{_alert_counter:04d}"
    now_dt = datetime.now(timezone.utc)
    now = now_dt.isoformat()

    rng = _det_rng(f"{ip or 'none'}-{alert_id}")

    if source == "behavioral":
        detection_source = "behavioral_detection"
    else:
        detection_source = rng.choice([s for s in DETECTION_SOURCES if s != "behavioral_detection"])

    confidence_score = rng.randint(55, 98)
    affected_asset = rng.choice(ASSET_NAMES)

    if is_simulated_ip(ip):
        # The same simulated country /api/ip/{ip}/geo returns for this address.
        country = SIMULATED_GEO[ip]["country"]
        country_code = SIMULATED_GEO[ip]["country_code"]
    elif ip and ip in GEO_DATA:
        country = GEO_DATA[ip].get("country", "Unknown")
        country_code = GEO_DATA[ip].get("country_code", "XX")
    else:
        country_code = rng.choice(list(COUNTRY_NAMES.keys()))
        country = COUNTRY_NAMES[country_code]

    mitre_tags = MITRE_MAP.get(type, ["T1071"])
    mitre_technique = rng.choice(mitre_tags)

    geo_risk = GEO_RISK_SCORES.get(country_code, 30)
    recent_count = min(len(ip_store.get(ip, [])) if ip else 0, 33)
    ip_rep = int(hashlib.sha256((ip or "0.0.0.0").encode()).digest()[0]) * 100 // 255
    asset_crit = ASSET_CRITICALITY.get(affected_asset, 50)
    risk_score = round(
        geo_risk * 0.20
        + recent_count * 3 * 0.20
        + ip_rep * 0.25
        + asset_crit * 0.15
        + confidence_score * 0.20
    )
    # The inputs of risk_score, so the UI can explain it. "simulated" marks a
    # factor that is not a lookup or a measurement in any mode: the country,
    # the asset and the confidence are random draws, and the reputation is a
    # byte of a hash of the address. Only recent_activity counts real stream
    # events. Same order and weights as the formula above.
    risk_factors = {
        "geo":             {"value": geo_risk,          "weight": 0.20, "simulated": True},
        "recent_activity": {"value": recent_count * 3,  "weight": 0.20, "simulated": False},
        "reputation":      {"value": ip_rep,            "weight": 0.25, "simulated": True},
        "asset":           {"value": asset_crit,        "weight": 0.15, "simulated": True},
        "confidence":      {"value": confidence_score,  "weight": 0.20, "simulated": True},
    }

    alert = {
        "id": alert_id,
        "source": source,
        "detection_source": detection_source,
        "type": type,
        "severity": severity,
        "ip": ip,
        "country": country,
        "country_code": country_code,
        "affected_asset": affected_asset,
        "mitre_technique": mitre_technique,
        **mitre_fields(mitre_technique),
        # Simulated in every mode (endpoint_context.py); drawn from its own
        # seed, so the draws above and the timeline below do not change.
        "endpoint": build_endpoint(alert_id, mitre_technique, affected_asset),
        "confidence_score": confidence_score,
        "risk_score": risk_score,
        "risk_factors": risk_factors,
        "message": message,
        "status": "new",
        "created_at": now,
        "acknowledged_at": None,
        "owner": None,
        "taken_at": None,
        "verdict": None,
        "summary": None,
        "closed_by": None,
        "closed_at": None,
        "event_timeline": _build_alert_timeline(type, now_dt, rng),
    }
    _store_alert(alert)
    return alert


def _create_incident(trigger: dict) -> None:
    global _incident_counter
    _incident_counter += 1
    attack_type = trigger["attack_type"]
    now = datetime.now(timezone.utc).isoformat()
    incidents_store.appendleft({
        "id": f"INC-{1000 + _incident_counter:04d}",
        "title": INCIDENT_TITLES.get(attack_type, "Unknown attack"),
        "severity": trigger["threat_level"],
        "status": random.choices(
            ["open", "investigating", "contained", "closed"],
            weights=[50, 30, 15, 5],
        )[0],
        "attack_type": attack_type,
        "source_ip": trigger.get("ip"),
        "source_region": trigger["region"],
        "event_count": random.randint(5, 50),
        "assigned_to": random.choice([*analyst_usernames(), None]),
        "created_at": now,
        "updated_at": now,
        "mitre_tags": MITRE_MAP.get(attack_type, []),
        "notes": [],
        "completed_tasks": [],
        # A rule-made case may start closed; it has no verdict ("No verdict").
        "verdict": None,
        "summary": None,
        "closed_by": None,
        "closed_at": None,
    })


# ── Rule evaluation ───────────────────────────────────────────

def _eval_condition(cond: dict, event: dict) -> bool:
    field = cond.get("field", "")
    op    = cond.get("operator", "=")
    val   = cond.get("value", "")
    ev    = event.get(field)
    if ev is None:
        return False
    if op in (">", "<"):
        try:
            a, b = float(ev), float(val)
            return a > b if op == ">" else a < b
        except (ValueError, TypeError):
            return False
    if op == "=":
        return str(ev).lower() == str(val).lower()
    if op == "contains":
        return str(val).lower() in str(ev).lower()
    return False


def _execute_actions(rule: dict, event: dict) -> None:
    if "incident" in rule["actions"]:
        _create_incident(event)
    if "alert" in rule["actions"]:
        _create_alert(
            source="rule",
            type=rule["name"],
            severity=event.get("threat_level", "medium"),
            ip=event.get("ip"),
            message=f"Rule '{rule['name']}' matched on {event.get('ip', 'unknown')}",
        )
    if "block" in rule["actions"]:
        block_ip(event["ip"])  # silently skipped when the blocklist is full


def _evaluate_rules(event: dict) -> None:
    for rule in _rules:
        if not rule["enabled"]:
            continue
        results = [_eval_condition(c, event) for c in rule["conditions"]]
        if not results:
            continue
        matched = all(results) if rule["logic"] == "AND" else any(results)
        if matched:
            rule["match_count"] += 1
            _execute_actions(rule, event)
            if USE_DB and AsyncSessionLocal is not None:
                async def _bump(rid: str = rule["id"], count: int = rule["match_count"]):
                    try:
                        async with AsyncSessionLocal() as session:
                            await db_update_rule(session, rid, {"match_count": count})
                    except Exception:
                        pass
                asyncio.create_task(_bump())


# ── Event recording ───────────────────────────────────────────

def record_backfill(event: dict, minute: str) -> None:
    """A past event, counted in its own minute. No rule evaluation: a startup
    backfill must not raise alerts. Call before the live stream starts, with
    minutes in ascending order."""
    ip_store[event["ip"]].append(event)
    if minute_buckets and minute_buckets[-1]["minute"] == minute:
        minute_buckets[-1]["count"] += 1
    else:
        minute_buckets.append({"minute": minute, "count": 1})


def _record_event(event: dict) -> None:
    global _current_minute, _current_bucket_count
    ip_store[event["ip"]].append(event)
    _evaluate_rules(event)
    minute = _current_minute_str()
    if minute != _current_minute:
        if _current_minute:
            minute_buckets.append({"minute": _current_minute, "count": _current_bucket_count})
        _current_minute = minute
        _current_bucket_count = 1
    else:
        _current_bucket_count += 1
