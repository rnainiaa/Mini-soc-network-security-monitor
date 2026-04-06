"""
enrichment.py — Enrichissement IP : GeoIP, ASN, WHOIS, rDNS
Utilise ip-api.com (gratuit, 45 req/min) + socket reverse DNS.
"""

import time
import socket
import logging
import threading
from typing import Dict, Optional

import requests

from config import CACHE_TTL, API_RATE_LIMIT

logger = logging.getLogger(__name__)

_EMPTY: Dict[str, object] = {
    "country": "Unknown", "country_code": "XX",
    "city": "Unknown",    "isp": "Unknown",
    "org": "Unknown",     "asn": "Unknown",
    "as_name": "Unknown", "hostname": "",
    "lat": 0, "lon": 0,
}


class _Cache:
    """Cache thread-safe avec TTL et rate-limiting intégré."""

    def __init__(self):
        self._data: Dict[str, dict]  = {}
        self._lock = threading.Lock()
        self._last_call = 0.0
        self._interval  = 60.0 / API_RATE_LIMIT

    # ---------- cache ----------
    def get(self, ip: str) -> Optional[dict]:
        with self._lock:
            entry = self._data.get(ip)
            if entry and time.time() - entry["ts"] < CACHE_TTL:
                return entry["val"]
            self._data.pop(ip, None)
        return None

    def put(self, ip: str, val: dict):
        with self._lock:
            self._data[ip] = {"val": val, "ts": time.time()}

    # ---------- rate-limit ----------
    def throttle(self):
        now = time.time()
        wait = self._interval - (now - self._last_call)
        if wait > 0:
            time.sleep(wait)
        self._last_call = time.time()


_cache = _Cache()


def enrich_ip(ip: str) -> dict:
    """Renvoie un dict enrichi pour l'IP donnée (cache-aware)."""
    cached = _cache.get(ip)
    if cached:
        return cached

    result = dict(_EMPTY)

    # 1) reverse DNS
    try:
        result["hostname"] = socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        result["hostname"] = ""

    # 2) ip-api.com
    try:
        _cache.throttle()
        resp = requests.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": "status,country,countryCode,city,isp,org,as,asname,lat,lon"},
            timeout=5,
        )
        if resp.status_code == 200:
            d = resp.json()
            if d.get("status") == "success":
                result["country"]      = d.get("country",     "Unknown")
                result["country_code"] = d.get("countryCode", "XX")
                result["city"]         = d.get("city",        "Unknown")
                result["isp"]          = d.get("isp",         "Unknown")
                result["org"]          = d.get("org",         "Unknown")
                as_raw = d.get("as", "")
                if as_raw:
                    parts = as_raw.split(" ", 1)
                    result["asn"]     = parts[0]
                    result["as_name"] = parts[1] if len(parts) > 1 else d.get("asname", "Unknown")
                else:
                    result["as_name"] = d.get("asname", "Unknown")
                result["lat"] = d.get("lat", 0)
                result["lon"] = d.get("lon", 0)
    except requests.RequestException as exc:
        logger.warning("ip-api request failed for %s: %s", ip, exc)
    except Exception as exc:
        logger.error("enrichment error for %s: %s", ip, exc)

    _cache.put(ip, result)
    return result


def enrich_ips(ips: list[str], max_missing: int = 50, resolve_rdns: bool = False) -> dict[str, dict]:
    if not ips:
        return {}

    out: dict[str, dict] = {}
    missing: list[str] = []
    for ip in ips:
        ip = (ip or "").strip()
        if not ip:
            continue
        cached = _cache.get(ip)
        if cached:
            out[ip] = cached
        else:
            missing.append(ip)

    if max_missing is not None:
        max_missing = max(0, int(max_missing))
    if max_missing is not None and len(missing) > max_missing:
        missing = missing[:max_missing]

    for ip in missing:
        out[ip] = dict(_EMPTY)

    if resolve_rdns:
        for ip in missing[: min(10, len(missing))]:
            try:
                out[ip]["hostname"] = socket.gethostbyaddr(ip)[0]
            except (socket.herror, socket.gaierror, OSError):
                out[ip]["hostname"] = ""

    if missing:
        try:
            _cache.throttle()
            resp = requests.post(
                "http://ip-api.com/batch",
                params={"fields": "status,country,countryCode,city,isp,org,as,asname,lat,lon"},
                json=missing,
                timeout=8,
            )
            if resp.status_code == 200:
                data = resp.json()
                if isinstance(data, list) and len(data) == len(missing):
                    for ip, d in zip(missing, data, strict=False):
                        if isinstance(d, dict) and d.get("status") == "success":
                            out[ip]["country"] = d.get("country", "Unknown")
                            out[ip]["country_code"] = d.get("countryCode", "XX")
                            out[ip]["city"] = d.get("city", "Unknown")
                            out[ip]["isp"] = d.get("isp", "Unknown")
                            out[ip]["org"] = d.get("org", "Unknown")
                            as_raw = d.get("as", "")
                            if as_raw:
                                parts = as_raw.split(" ", 1)
                                out[ip]["asn"] = parts[0]
                                out[ip]["as_name"] = parts[1] if len(parts) > 1 else d.get("asname", "Unknown")
                            else:
                                out[ip]["as_name"] = d.get("asname", "Unknown")
                            out[ip]["lat"] = d.get("lat", 0)
                            out[ip]["lon"] = d.get("lon", 0)
        except requests.RequestException as exc:
            logger.warning("ip-api batch request failed: %s", exc)
        except Exception as exc:
            logger.error("batch enrichment error: %s", exc)

    for ip, val in out.items():
        _cache.put(ip, val)

    return out
