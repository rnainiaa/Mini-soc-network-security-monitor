"""
network_parser.py — Parse les connexions réseau (Windows + Linux)
"""

import platform
import socket
import subprocess
import ipaddress
import logging
from dataclasses import dataclass, field
from typing import List, Optional

logger = logging.getLogger(__name__)
_last_collection_mode = "psutil"


# ─────────────────────── Data Model ───────────────────────
@dataclass
class Connection:
    protocol:     str
    local_ip:     str
    local_port:   int
    remote_ip:    str
    remote_port:  int
    state:        str
    pid:          int
    process_name: str  = ""
    # enrichissement
    country:      str  = ""
    country_code: str  = ""
    city:         str  = ""
    isp:          str  = ""
    org:          str  = ""
    asn:          str  = ""
    as_name:      str  = ""
    hostname:     str  = ""
    # risque
    risk_score:   int  = 0
    risk_level:   str  = "Safe"
    risk_reasons: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "protocol":     self.protocol,
            "local_ip":     self.local_ip,
            "local_port":   self.local_port,
            "remote_ip":    self.remote_ip,
            "remote_port":  self.remote_port,
            "state":        self.state,
            "pid":          self.pid,
            "process_name": self.process_name,
            "country":      self.country,
            "country_code": self.country_code,
            "city":         self.city,
            "isp":          self.isp,
            "org":          self.org,
            "asn":          self.asn,
            "as_name":      self.as_name,
            "hostname":     self.hostname,
            "risk_score":   self.risk_score,
            "risk_level":   self.risk_level,
            "risk_reasons": self.risk_reasons,
        }


# ─────────────────────── Helpers ──────────────────────────
def _is_private(ip: str) -> bool:
    """True si l'IP est privée / loopback / réservée."""
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_reserved or a.is_multicast
    except ValueError:
        return True


def _process_name(pid: int) -> str:
    """Résout le nom du processus à partir du PID."""
    if pid <= 0:
        return "Unknown"
    try:
        import psutil
        return psutil.Process(pid).name()
    except Exception:
        pass
    try:
        r = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
            capture_output=True, text=True, timeout=5,
        )
        if r.stdout.strip():
            return r.stdout.strip().split(",")[0].strip('"')
    except Exception:
        pass
    return "Unknown"


def _parse_address(addr: str):
    """'10.0.0.1:443'  → ('10.0.0.1', 443)
       '[::1]:443'     → ('::1', 443)"""
    try:
        if addr.startswith("["):
            i = addr.rindex("]")
            ip   = addr[1:i]
            port = int(addr[i + 2:]) if i + 2 < len(addr) else 0
        else:
            i    = addr.rindex(":")
            ip   = addr[:i]
            port = int(addr[i + 1:]) if addr[i + 1:] not in ("*", "") else 0
        return ip, port
    except (ValueError, IndexError):
        return addr, 0


def _addr_from_psutil(addr):
    if not addr:
        return "0.0.0.0", 0
    if hasattr(addr, "ip") and hasattr(addr, "port"):
        ip = str(getattr(addr, "ip", "0.0.0.0"))
        port = int(getattr(addr, "port", 0) or 0)
        return ip, port
    if isinstance(addr, tuple):
        ip = str(addr[0]) if len(addr) >= 1 else "0.0.0.0"
        port = int(addr[1]) if len(addr) >= 2 and addr[1] else 0
        return ip, port
    return "0.0.0.0", 0


def _state_from_psutil(proto: str, status: str) -> str:
    if proto == "UDP":
        return "STATELESS"
    st = (status or "").upper()
    if not st or st == "NONE":
        return "UNKNOWN"
    return st


def _parse_line(line: str) -> Optional[Connection]:
    """Parse une ligne de sortie netstat -ano."""
    parts = line.split()
    if len(parts) < 4:
        return None

    proto = parts[0].upper()
    if proto not in ("TCP", "UDP"):
        return None

    local_ip,  local_port  = _parse_address(parts[1])
    remote_ip, remote_port = _parse_address(parts[2])

    if proto == "TCP":
        state = parts[3] if not parts[3].isdigit() else ""
        pid   = int(parts[4]) if len(parts) >= 5 else int(parts[-1])
    else:
        state = "STATELESS"
        pid   = int(parts[-1])

    return Connection(
        protocol=proto,
        local_ip=local_ip,   local_port=local_port,
        remote_ip=remote_ip, remote_port=remote_port,
        state=state, pid=pid,
    )


def _parse_with_psutil() -> List[Connection]:
    import psutil

    connections: List[Connection] = []
    for item in psutil.net_connections(kind="inet"):
        if item.type == socket.SOCK_STREAM:
            proto = "TCP"
        elif item.type == socket.SOCK_DGRAM:
            proto = "UDP"
        else:
            continue

        local_ip, local_port = _addr_from_psutil(item.laddr)
        remote_ip, remote_port = _addr_from_psutil(item.raddr)
        pid = int(item.pid or 0)

        conn = Connection(
            protocol=proto,
            local_ip=local_ip,
            local_port=local_port,
            remote_ip=remote_ip,
            remote_port=remote_port,
            state=_state_from_psutil(proto, item.status),
            pid=pid,
        )
        conn.process_name = _process_name(pid)
        connections.append(conn)
    return connections


def _parse_with_windows_netstat() -> List[Connection]:
    connections: List[Connection] = []
    result = subprocess.run(
        ["netstat", "-ano"],
        capture_output=True, text=True,
        timeout=30, encoding="utf-8", errors="ignore",
    )
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line or line.startswith("Active") or line.startswith("Proto"):
            continue
        conn = _parse_line(line)
        if conn:
            conn.process_name = _process_name(conn.pid)
            connections.append(conn)
    return connections


# ─────────────────────── API publique ─────────────────────
def parse_netstat() -> List[Connection]:
    """Récupère les connexions réseau avec un fallback Windows."""
    global _last_collection_mode
    try:
        connections = _parse_with_psutil()
        if connections:
            _last_collection_mode = "psutil"
            return connections
    except Exception as exc:
        logger.warning("psutil collection failed: %s", exc)

    if platform.system().lower().startswith("win"):
        try:
            connections = _parse_with_windows_netstat()
            _last_collection_mode = "netstat"
            return connections
        except subprocess.TimeoutExpired:
            logger.error("netstat timeout")
        except Exception as exc:
            logger.error("netstat error: %s", exc)

    _last_collection_mode = "unknown"
    return []


def get_collection_mode() -> str:
    return _last_collection_mode
