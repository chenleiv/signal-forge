from __future__ import annotations
import json
import logging
import os
import re
from typing import Optional

import httpx
from fastapi import APIRouter, Depends, HTTPException
from starlette.requests import Request

from constants import GEO_DATA, MITRE_MAP, MITRE_NAMES
from rate_limit import (
    AI_SUMMARY_GLOBAL, AI_SUMMARY_PER_USER_IP, GEO_PER_USER_IP, GLOBAL_KEY,
    HISTORY_PER_USER_IP, KeyedLimit, limiter, user_ip_key,
)
from schemas import CommandBody
from users import CurrentUser
import store as _store
from store import (
    ip_store, _blocked_ips, _ip_coords, _score_to_level, block_ip as _block_ip,
    validate_ip, validate_lookup_ip, verify_token, MAX_BLOCKED_IPS,
)
from simulated_pool import SIMULATED_GEO
from simulation import fetch_ipinfo, IPINFO_TOKEN

ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY", "")
GROQ_API_KEY      = os.environ.get("GROQ_API_KEY", "")
# Groq retires models over time; override without a code change via GROQ_MODEL.
GROQ_MODEL        = os.environ.get("GROQ_MODEL") or "openai/gpt-oss-20b"  # empty = default
GROQ_TIMEOUT_SECONDS = 10.0
# Low, so a summary run again (after a restart, for example) reads much the
# same; the provider default (1.0) let the wording and the claims drift.
# Not 0: gpt-oss is a reasoning model, and fully greedy decoding can repeat
# itself. Lower randomness does not make a summary correct (docs/DECISIONS.md).
GROQ_TEMPERATURE = 0.2

# Per-IP lookup caches. Bounded: any public IP can be looked up, so an
# unbounded cache grows without limit on a long-running server.
MAX_CACHED_IPS = 5000
_abuse_cache: dict[str, dict] = {}
_geo_cache: dict[str, dict] = {}
_ai_summary_cache: dict[str, str] = {}


def _cache_put(cache: dict, key: str, value) -> None:
    """Insert, evicting the oldest entries (dicts keep insertion order) past the cap."""
    cache.pop(key, None)
    cache[key] = value
    while len(cache) > MAX_CACHED_IPS:
        del cache[next(iter(cache))]

router = APIRouter()
logger = logging.getLogger("uvicorn.error")


def _take(*quotas: tuple[KeyedLimit, str]) -> int:
    """All or nothing: 0 after counting one on every quota, or the seconds to
    wait (Retry-After) when any is used up, counting none. No await between
    the check and the count, so concurrent requests cannot overshoot."""
    for limit, key in quotas:
        if limit.exceeded(key):
            return limit.retry_after(key)
    for limit, key in quotas:
        limit.hit(key)
    return 0


def _take_or_429(detail: str, *quotas: tuple[KeyedLimit, str]) -> None:
    wait = _take(*quotas)
    if wait:
        raise HTTPException(status_code=429, detail=detail, headers={"Retry-After": str(wait)})


_SAFE_CODE = re.compile(r"^[a-z0-9_]{1,64}$")


def _safe_error_fields(exc: Exception) -> tuple[str, Optional[int], Optional[str]]:
    """Allowlisted, log-safe fields from an external API error.

    Never logs the free-text message: third-party errors may echo secrets
    (CWE-532) or contain newlines that forge log lines (CWE-117).
    """
    status = getattr(exc, "status_code", None)
    status = status if isinstance(status, int) else None
    body = getattr(exc, "body", None)
    err = body.get("error", body) if isinstance(body, dict) else None
    code = err.get("code") if isinstance(err, dict) else None
    code = code if isinstance(code, str) and _SAFE_CODE.match(code) else None
    return type(exc).__name__, status, code


async def enrich_ip(ip: str) -> Optional[dict]:
    if ip in _abuse_cache:
        return _abuse_cache[ip]
    if not ABUSEIPDB_API_KEY:
        return None
    try:
        async with httpx.AsyncClient() as client:
            r = await client.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip, "maxAgeInDays": 90},
                headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
                timeout=5.0,
            )
            r.raise_for_status()   # a 429 (quota) or 401 must not be cached as "no data"
            data = r.json().get("data", {})
            result = {
                "abuse_confidence": data.get("abuseConfidenceScore"),
                "country_code":     data.get("countryCode"),
                "isp":              data.get("isp"),
                "total_reports":    data.get("totalReports"),
            }
            _cache_put(_abuse_cache, ip, result)
            return result
    except Exception:
        return None


@router.get("/api/ip/{ip}/history")
@limiter.limit("30/minute")
async def get_ip_history(
    request: Request, ip: str = Depends(validate_lookup_ip), user: CurrentUser = Depends(verify_token)
):
    events = list(ip_store.get(ip, []))
    if not events:
        return {"ip": ip, "score": 0, "threat_level": "low", "events": [], "regions": [], "mitre_tags": []}

    avg = sum(e["score"] for e in events) / len(events)
    regions   = list({e.get("region", "US") for e in events})
    mitre_tags = list({tag for e in events for tag in MITRE_MAP.get(e.get("attack_type", ""), [])})
    # Demo mode: simulated addresses have no AbuseIPDB record, so no lookup.
    # Otherwise a used-up quota skips only the AbuseIPDB lookup: the events
    # are the main content of the panel and come from memory.
    lookup_allowed = not _store.DEMO_MODE and (
        ip in _abuse_cache or not ABUSEIPDB_API_KEY
        or not _take((HISTORY_PER_USER_IP, user_ip_key(user.username, request)))
    )
    enrichment = (await enrich_ip(ip) or {}) if lookup_allowed else {}

    return {
        "ip": ip,
        "score": int(avg),
        "threat_level": _score_to_level(avg),
        "events": list(reversed(events))[:50],
        # All stored events; "events" holds only the newest 50.
        "total_events": len(events),
        "regions": regions,
        "mitre_tags": mitre_tags,
        **enrichment,
    }


@router.get("/api/ip/{ip}/ai-summary")
@limiter.limit("10/minute")
async def get_ip_ai_summary(
    request: Request, ip: str = Depends(validate_lookup_ip), user: CurrentUser = Depends(verify_token)
):
    # In demo mode validate_lookup_ip admits only simulated-pool addresses, and
    # the context below holds only their simulated events: nothing real is sent.
    if ip in _ai_summary_cache:
        return {"summary": _ai_summary_cache[ip]}
    if not GROQ_API_KEY:
        return {"summary": None}
    _take_or_429(
        "AI summary limit reached, try again later",
        (AI_SUMMARY_PER_USER_IP, user_ip_key(user.username, request)),
        (AI_SUMMARY_GLOBAL, GLOBAL_KEY),
    )

    events = list(ip_store.get(ip, []))
    context = {
        "ip": ip,
        "total_events": len(events),
        "max_score": max((e["score"] for e in events), default=0),
        "attack_types": list({e["attack_type"] for e in events}),
        "regions": list({e["region"] for e in events}),
        # IDs with their official names: given bare IDs the model guessed
        # (T1499, Endpoint Denial of Service, was called data exfiltration).
        "mitre_techniques": [
            {"id": t, "name": MITRE_NAMES.get(t, "Unknown technique")}
            for t in sorted({t for e in events for t in MITRE_MAP.get(e["attack_type"], [])})
        ],
    }
    try:
        from groq import AsyncGroq
        # The client's defaults are a 60 s timeout and 2 retries, so one slow
        # request could hold a worker for minutes; fail fast instead.
        client = AsyncGroq(api_key=GROQ_API_KEY, timeout=GROQ_TIMEOUT_SECONDS, max_retries=0)
        response = await client.chat.completions.create(
            model=GROQ_MODEL,
            # gpt-oss is a reasoning model: keep reasoning short and leave
            # room in the budget for the actual answer.
            reasoning_effort="low",
            max_tokens=500,
            temperature=GROQ_TEMPERATURE,
            # The summary is cached while events keep arriving, so it must not
            # quote counts the page will soon contradict. No braces after the
            # JSON: tests read the context between the first and last brace.
            messages=[{"role": "user", "content": (
                "You are a SOC analyst. Write a 2-sentence threat intelligence summary for this IP activity: "
                f"{json.dumps(context)}. Be specific and technical. "
                "Name MITRE techniques only with the names given in mitre_techniques. "
                "Do not quote exact event counts, and do not describe attack stages or goals that are not in the data."
            )}],
        )
        summary = (response.choices[0].message.content or "").strip()
        if not summary:
            raise ValueError("empty completion")
    except Exception as exc:
        # Server-side log with allowlisted fields only; the client just gets "no summary".
        name, status, code = _safe_error_fields(exc)
        logger.warning("AI summary failed for %s: %s status=%s code=%s", ip, name, status, code)
        return {"summary": None}
    _cache_put(_ai_summary_cache, ip, summary)
    return {"summary": summary}


@router.get("/api/ip/{ip}/geo")
@limiter.limit("30/minute")
async def get_ip_geo(
    request: Request, ip: str = Depends(validate_lookup_ip), user: CurrentUser = Depends(verify_token)
):
    if _store.DEMO_MODE:
        return dict(SIMULATED_GEO[ip])  # simulated geolocation, no ipinfo call
    if ip in _geo_cache:
        return _geo_cache[ip]

    if IPINFO_TOKEN:
        _take_or_429(
            "Geolocation limit reached, try again later",
            (GEO_PER_USER_IP, user_ip_key(user.username, request)),
        )
        async with httpx.AsyncClient() as client:
            data = await fetch_ipinfo(client, ip)
        if data:
            _cache_put(_geo_cache, ip, data)
            if "lat" in data:
                _cache_put(_ip_coords, ip, (data["lat"], data["lng"]))
            return data

    fallback = GEO_DATA.get(ip, {"country": "Unknown", "country_code": "??", "city": "Unknown", "org": "Unknown", "asn": "Unknown", "timezone": "UTC"})
    if not IPINFO_TOKEN:
        _cache_put(_geo_cache, ip, fallback)   # with a token the failure may be temporary: retry next time
    return fallback


@router.get("/api/ip/{ip}/related")
@limiter.limit("30/minute")
async def get_related_ips(
    request: Request, ip: str = Depends(validate_lookup_ip), _=Depends(verify_token)
):
    target_events = list(ip_store.get(ip, []))
    if not target_events:
        return {"related": []}

    target_types = {e["attack_type"] for e in target_events}
    related = []
    for other_ip, events in ip_store.items():
        if other_ip == ip or not events:
            continue
        overlap = target_types & {e["attack_type"] for e in events}
        if not overlap:
            continue
        avg = sum(e["score"] for e in events) / len(events)
        related.append({"ip": other_ip, "shared_attacks": sorted(overlap), "score": int(avg), "threat_level": _score_to_level(avg), "event_count": len(events)})
    related.sort(key=lambda x: x["score"], reverse=True)
    return {"related": related[:5]}


@router.get("/api/ip/{ip}/block")
@limiter.limit("30/minute")
async def get_block_status(request: Request, ip: str = Depends(validate_lookup_ip), _=Depends(verify_token)):
    return {"blocked": ip in _blocked_ips, "ip": ip}


@router.post("/api/ip/{ip}/block")
@limiter.limit("20/minute")
async def block_ip(request: Request, ip: str = Depends(validate_ip), _=Depends(verify_token)):
    if not _block_ip(ip):
        raise HTTPException(status_code=409, detail=f"Blocklist is full ({MAX_BLOCKED_IPS} entries)")
    return {"blocked": True, "ip": ip}


@router.delete("/api/ip/{ip}/block")
@limiter.limit("20/minute")
async def unblock_ip(request: Request, ip: str = Depends(validate_ip), _=Depends(verify_token)):
    _blocked_ips.discard(ip)
    return {"blocked": False, "ip": ip}


@router.post("/api/command")
@limiter.limit("20/minute")
async def run_command(request: Request, body: CommandBody, _=Depends(verify_token)):
    from collections import deque
    cmd = body.command.strip().lower()
    if len(cmd) > 100:
        return {"output": "Error: command too long"}
    # "clear" is not here: the console clears its own screen and never sends it.
    ALLOWED_COMMANDS = {"help", "status"}
    ALLOWED_PREFIXES = ("block ip ", "unblock ip ", "scan ")
    if cmd not in ALLOWED_COMMANDS and not cmd.startswith(ALLOWED_PREFIXES):
        return {"output": f"Unknown command: '{cmd}'. Type 'help' for available commands."}

    if cmd == "help":
        return {"output": "Commands: help | status | block ip <ip> | unblock ip <ip> | scan <ip> | clear"}
    if cmd == "status":
        total = sum(len(v) for v in ip_store.values())
        return {"output": f"Tracked IPs: {len(ip_store)} | Blocked: {len(_blocked_ips)} | Total Events: {total}"}
    # Targets get the same SSRF/format check as /api/ip/{ip}; errors are
    # console output lines, like the other console errors.
    if cmd.startswith(ALLOWED_PREFIXES):
        prefix = next(p for p in ALLOWED_PREFIXES if cmd.startswith(p))
        try:
            target = validate_ip(cmd[len(prefix):].strip())
        except HTTPException as e:
            return {"output": f"Error: {e.detail}"}
    if cmd.startswith("block ip "):
        if not _block_ip(target):
            return {"output": f"Error: blocklist is full ({MAX_BLOCKED_IPS} entries)"}
        return {"output": f"[BLOCKED] {target} added to blocklist"}
    if cmd.startswith("unblock ip "):
        _blocked_ips.discard(target)
        return {"output": f"[OK] {target} removed from blocklist"}
    if cmd.startswith("scan "):
        events = ip_store.get(target, deque())
        blocked = "BLOCKED" if target in _blocked_ips else "active"
        score = max((e["score"] for e in events), default=0)
        return {"output": f"{target} | {len(events)} events | max score: {score} | status: {blocked}"}
