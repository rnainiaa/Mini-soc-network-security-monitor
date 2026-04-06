"""
scorer.py — Calcul du score de risque (0-100) et catégorisation
"""

import logging
from collections import Counter
from typing import List

from config import (
    RISK_SAFE, RISK_SUSPICIOUS,
    RISKY_COUNTRIES, SUSPICIOUS_PORTS,
    KNOWN_SAFE_ASNS, MAX_CONNECTIONS_PER_IP, COMMON_PORTS,
)
from modules.network_parser import Connection

logger = logging.getLogger(__name__)


def calculate_risk_scores(connections: List[Connection]) -> List[Connection]:
    """Attribue un score de risque et un niveau à chaque connexion."""

    ip_counts = Counter(c.remote_ip for c in connections)

    for c in connections:
        score = 0

        # Pays à risque                          +25
        if c.country_code in RISKY_COUNTRIES:
            score += 25

        # ASN
        if c.asn in ("Unknown", ""):
            score += 15                           # inconnu +15
        elif c.asn not in KNOWN_SAFE_ASNS:
            score += 5                            # non vérifié +5

        # Port
        if c.remote_port in SUSPICIOUS_PORTS:
            score += 20                           # suspect +20
        elif c.remote_port > 0 and c.remote_port not in COMMON_PORTS:
            score += 8                            # inhabituel +8

        # Connexions multiples
        cnt = ip_counts[c.remote_ip]
        if cnt > MAX_CONNECTIONS_PER_IP * 2:
            score += 20
        elif cnt > MAX_CONNECTIONS_PER_IP:
            score += 10

        # DNS inverse absent                     +10
        if not c.hostname:
            score += 10

        # Organisation inconnue                  +10
        if c.org in ("Unknown", ""):
            score += 10

        # État suspect                           +10
        if c.state in ("SYN_SENT", "SYN_RECEIVED"):
            score += 10

        # Éphémère ↔ éphémère                    +5
        if c.local_port > 49152 and c.remote_port > 49152:
            score += 5

        # Bonus ASN sûr                          -15
        if c.asn in KNOWN_SAFE_ASNS:
            score = max(0, score - 15)

        c.risk_score = min(100, score)

        # Catégorisation
        if c.risk_score <= RISK_SAFE:
            c.risk_level = "Safe"
        elif c.risk_score <= RISK_SUSPICIOUS:
            c.risk_level = "Suspicious"
        else:
            c.risk_level = "Malicious"

    return connections