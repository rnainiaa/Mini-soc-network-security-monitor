"""
detector.py — Moteur de détection de comportements suspects
"""

import logging
from collections import Counter
from typing import List

from config import (
    RISKY_COUNTRIES, COMMON_PORTS, SUSPICIOUS_PORTS,
    MAX_CONNECTIONS_PER_IP, KNOWN_SAFE_ASNS,
)
from modules.network_parser import Connection

logger = logging.getLogger(__name__)


def detect_threats(connections: List[Connection]) -> List[Connection]:
    """Applique les règles de détection et remplit risk_reasons."""

    ip_counts = Counter(c.remote_ip for c in connections)

    for c in connections:
        reasons: list[str] = []

        # R1 — Pays à risque
        if c.country_code in RISKY_COUNTRIES:
            reasons.append(f"High-risk country ({c.country})")

        # R2 — ASN inconnu
        if c.asn in ("Unknown", ""):
            reasons.append("Unknown ASN")
        elif c.asn not in KNOWN_SAFE_ASNS:
            reasons.append(f"Unverified ASN ({c.asn})")

        # R3 — Port inhabituel
        if c.remote_port > 0 and c.remote_port not in COMMON_PORTS:
            reasons.append(f"Unusual port ({c.remote_port})")

        # R4 — Port suspect connu
        if c.remote_port in SUSPICIOUS_PORTS:
            reasons.append(f"Known suspicious port ({c.remote_port})")

        # R5 — Trop de connexions vers la même IP
        if ip_counts[c.remote_ip] > MAX_CONNECTIONS_PER_IP:
            reasons.append(f"Multiple connections ({ip_counts[c.remote_ip]}×)")

        # R6 — Pas de DNS inverse
        if not c.hostname:
            reasons.append("No reverse DNS")

        # R7 — État de connexion suspect
        if c.state in ("SYN_SENT", "SYN_RECEIVED"):
            reasons.append(f"Suspicious state ({c.state})")

        # R8 — Organisation inconnue
        if c.org in ("Unknown", ""):
            reasons.append("Unknown organization")

        # R9 — Port éphémère ↔ port éphémère (P2P / C2)
        if c.local_port > 49152 and c.remote_port > 49152:
            reasons.append("Ephemeral ↔ Ephemeral (potential C2)")

        c.risk_reasons = reasons

    return connections
