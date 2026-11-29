"""Demo mode's source IP addresses: simulated only, never a real third party.

Every address is in one of the three IPv4 documentation ranges (RFC 5737),
which are never routed on the internet, so no real host can be shown as an
attacker. Each one gets a fixed score and simulated geolocation: a real city
(so the map spreads out), the organisation "Simulated network" and an ASN from
the documentation range AS64496-AS64511 (RFC 5398).

The pool is generated once from a fixed seed, so it is the same on every start.
"""
from __future__ import annotations

import ipaddress
import random

from constants import COUNTRY_NAMES

SIMULATED_NETWORKS = tuple(
    ipaddress.ip_network(net) for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)
IPS_PER_NETWORK = 12
SIMULATED_ORG = "Simulated network"
_FIRST_DOC_ASN, _LAST_DOC_ASN = 64496, 64511
_SEED = 5737

# (country code, city, latitude, longitude, timezone). Only countries that
# belong to one of the event regions (constants.REGIONS), so an address's
# events, alerts and geolocation can all name the same place.
_CITIES: tuple[tuple[str, str, float, float, str], ...] = (
    ("US", "Chicago",          41.88,  -87.63, "America/Chicago"),
    ("US", "Ashburn",          39.04,  -77.49, "America/New_York"),
    ("DE", "Frankfurt",        50.11,    8.68, "Europe/Berlin"),
    ("NL", "Amsterdam",        52.37,    4.90, "Europe/Amsterdam"),
    ("RO", "Bucharest",        44.43,   26.10, "Europe/Bucharest"),
    ("UA", "Kyiv",             50.45,   30.52, "Europe/Kyiv"),
    ("RU", "Moscow",           55.76,   37.62, "Europe/Moscow"),
    ("RU", "Saint Petersburg", 59.94,   30.31, "Europe/Moscow"),
    ("CN", "Beijing",          39.90,  116.40, "Asia/Shanghai"),
    ("CN", "Shanghai",         31.23,  121.47, "Asia/Shanghai"),
    ("BR", "Sao Paulo",       -23.55,  -46.63, "America/Sao_Paulo"),
    ("IL", "Tel Aviv",         32.09,   34.78, "Asia/Jerusalem"),
)

# Event region of each country above. "EU" is the event model's region for
# Europe outside Russia; the others are the country itself.
_REGION_OF_COUNTRY: dict[str, str] = {
    "US": "US", "RU": "RU", "CN": "CN", "BR": "BR", "IL": "IL",
    "DE": "EU", "NL": "EU", "RO": "EU", "UA": "EU",
}


def _build() -> tuple[dict[str, int], dict[str, dict]]:
    rng = random.Random(_SEED)
    scores: dict[str, int] = {}
    geo: dict[str, dict] = {}
    for network in SIMULATED_NETWORKS:
        hosts = list(network.hosts())
        for host in sorted(rng.sample(hosts, IPS_PER_NETWORK)):
            ip = str(host)
            scores[ip] = rng.randint(40, 100)
            code, city, lat, lng, tz = rng.choice(_CITIES)
            geo[ip] = {
                "country": COUNTRY_NAMES.get(code, code),
                "country_code": code,
                "city": city,
                "org": SIMULATED_ORG,
                "asn": f"AS{rng.randint(_FIRST_DOC_ASN, _LAST_DOC_ASN)}",
                "timezone": tz,
                "lat": lat,
                "lng": lng,
            }
    return scores, geo


SIMULATED_IPS, SIMULATED_GEO = _build()


def is_simulated_ip(ip: object) -> bool:
    """True only for an address of the simulated pool."""
    return isinstance(ip, str) and ip in SIMULATED_IPS


def simulated_region(ip: str) -> str:
    """The event region of a pool address, from its simulated country."""
    return _REGION_OF_COUNTRY[SIMULATED_GEO[ip]["country_code"]]
