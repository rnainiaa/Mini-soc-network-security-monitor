"""
app.py — Point d'entrée du Mini SOC
  • Lance le scanner réseau en tâche de fond
  • Sert le dashboard Flask + WebSocket (SocketIO)
"""

import os
import time
import logging
import threading
import platform
import queue
import ipaddress
from datetime import datetime, timezone, timedelta
from collections import Counter

from flask import Flask, render_template, jsonify, request
from flask_socketio import SocketIO

from config import (
    SCAN_INTERVAL,
    FLASK_HOST,
    FLASK_PORT,
    FLASK_DEBUG,
    DB_PATH,
    DATA_RETENTION_DAYS,
    INCIDENT_DEDUP_WINDOW_SEC,
    STORE_CONNECTION_HISTORY,
    PHASE2_ENABLE,
    PHASE2_BEACON_WINDOW_MIN,
    PHASE2_BEACON_MIN_HITS,
    PHASE2_BEACON_MAX_JITTER,
    PHASE2_BEACON_MIN_INTERVAL_SEC,
    PHASE2_BEACON_MAX_INTERVAL_SEC,
    PHASE2_FANOUT_WINDOW_MIN,
    PHASE2_FANOUT_DISTINCT_IP_THRESHOLD,
    PHASE2_NEW_DEST_WINDOW_DAYS,
)
from modules.network_parser import parse_netstat, get_collection_mode
from modules.enrichment import enrich_ips
from modules.detector import detect_threats
from modules.scorer import calculate_risk_scores
from modules.storage import Storage

# ───────────────────── Logging ────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("SOC")

# ───────────────────── Flask + SocketIO ───────────────────
app = Flask(__name__)
app.config["SECRET_KEY"] = os.urandom(24)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

# ───────────────────── État global ────────────────────────
_lock = threading.Lock()
current_connections = []
alert_history: list[dict] = []
scan_count = 0
last_scan_ts_full = ""
history_timeline: list[dict] = []        # pour le graphe temporel
_incident_last_emit: dict[str, float] = {}
_seen_external_destinations: set[str] = set()
storage = Storage(DB_PATH)
_analysis_queue: queue.Queue = queue.Queue(maxsize=3)


# ═════════════════════ SCANNER ════════════════════════════
def _normalize_ip(ip: str) -> str:
    ip = (ip or "").strip()
    if ip.startswith("[") and "]" in ip:
        ip = ip[1:ip.index("]")]
    if "%" in ip:
        ip = ip.split("%", 1)[0]
    return ip


def _is_public_ip(ip: str) -> bool:
    ip = _normalize_ip(ip)
    if not ip or ip in ("*", "0.0.0.0", "::"):
        return False
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if (
        a.is_private or a.is_loopback or a.is_reserved or a.is_multicast
        or a.is_link_local or a.is_unspecified
    ):
        return False
    return True


def _prepare_dashboard(connections, ts_full: str | None = None):
    """Prépare le payload JSON envoyé au frontend."""
    ts_value = ts_full or last_scan_ts_full or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    conn_list = []
    for c in connections:
        d = c.to_dict()
        d["ts"] = ts_value
        conn_list.append(d)

    total      = len(connections)
    safe       = sum(1 for c in connections if c.risk_level == "Safe")
    suspicious = sum(1 for c in connections if c.risk_level == "Suspicious")
    malicious  = sum(1 for c in connections if c.risk_level == "Malicious")

    chart_conns = [c for c in connections if c.remote_port > 0 and _is_public_ip(c.remote_ip)]
    country_c = Counter(c.country for c in chart_conns if c.country != "Unknown")
    ip_c      = Counter(c.remote_ip for c in chart_conns)
    port_c    = Counter(c.remote_port for c in chart_conns)

    return {
        "timestamp":   ts_value,
        "scan_number": scan_count,
        "system": {
            "os": platform.system() or "Unknown",
            "collector_mode": get_collection_mode(),
        },
        "connections":  conn_list,
        "stats": {
            "total": total, "safe": safe,
            "suspicious": suspicious, "malicious": malicious,
        },
        "countries":         dict(country_c.most_common(10)),
        "top_ips":           dict(ip_c.most_common(10)),
        "risk_distribution": {"Safe": safe, "Suspicious": suspicious, "Malicious": malicious},
        "top_ports":         dict(port_c.most_common(10)),
        "alerts":            alert_history[-30:],
        "timeline":          history_timeline[-30:],
    }

def _risk_rank(level: str) -> int:
    if level == "Malicious":
        return 3
    if level == "Suspicious":
        return 2
    return 1


def _incident_key(c) -> str:
    ip = _normalize_ip(getattr(c, "remote_ip", "") or "")
    port = int(getattr(c, "remote_port", 0) or 0)
    proc = (getattr(c, "process_name", "") or "").strip().lower()
    return f"{ip}|{port}|{proc}"


def _normalize_case_status(status: str) -> str:
    s = (status or "").strip().lower()
    allowed = {"open", "triaged", "in-progress", "closed"}
    if s not in allowed:
        return "open"
    return s


def _parse_incident_key(key: str) -> tuple[str, int, str]:
    parts = (key or "").split("|", 2)
    if len(parts) != 3:
        return "", 0, ""
    ip = _normalize_ip(parts[0])
    try:
        port = int(parts[1] or 0)
    except ValueError:
        port = 0
    proc = (parts[2] or "").strip()
    return ip, port, proc


def _to_dt_utc(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)


def _mean(values: list[float]) -> float:
    if not values:
        return 0.0
    return sum(values) / float(len(values))


def _stdev(values: list[float]) -> float:
    if len(values) < 2:
        return 0.0
    m = _mean(values)
    var = sum((x - m) ** 2 for x in values) / float(len(values) - 1)
    return var ** 0.5


def _phase2_analyze_incident(key: str, now_ts: str) -> None:
    incident = storage.get_incident(key)
    if not incident:
        return
    if (incident.get("status") or "").lower() == "closed":
        return

    remote_ip, remote_port, proc = _parse_incident_key(key)
    if not remote_ip or remote_port <= 0 or not proc:
        return

    now_dt = _to_dt_utc(now_ts)
    window_dt = now_dt - timedelta(minutes=int(PHASE2_BEACON_WINDOW_MIN))
    window_ts = window_dt.strftime("%Y-%m-%d %H:%M:%S")
    ts_list = storage.fetch_alert_timestamps_for_incident(incident_key=key, since_ts=window_ts, limit=120)
    ts_list = list(reversed(ts_list))
    dts = []
    for t in ts_list:
        try:
            dts.append(_to_dt_utc(t))
        except Exception:
            continue
    dts.sort()

    best = None

    if len(dts) >= int(PHASE2_BEACON_MIN_HITS):
        intervals = []
        for a, b in zip(dts, dts[1:]):
            intervals.append((b - a).total_seconds())
        if intervals:
            avg = _mean(intervals)
            sd = _stdev(intervals)
            jitter = (sd / avg) if avg > 0 else 1.0
            if (
                float(PHASE2_BEACON_MIN_INTERVAL_SEC) <= avg <= float(PHASE2_BEACON_MAX_INTERVAL_SEC)
                and jitter <= float(PHASE2_BEACON_MAX_JITTER)
            ):
                best = {
                    "use_case": "beaconing",
                    "severity": "high",
                    "confidence": "high",
                    "evidence": {
                        "hits": len(dts),
                        "window_min": int(PHASE2_BEACON_WINDOW_MIN),
                        "avg_interval_sec": round(avg, 2),
                        "stdev_interval_sec": round(sd, 2),
                        "jitter": round(jitter, 3),
                        "first": dts[0].strftime("%Y-%m-%d %H:%M:%S"),
                        "last": dts[-1].strftime("%Y-%m-%d %H:%M:%S"),
                    },
                    "actions": [
                        "Identify the binary (path, signature, hash) and its parent process",
                        "Verify whether the destination is expected (owner/tags/allowlist)",
                        "Look for additional connections to the same IP/ASN with similar periodicity",
                    ],
                }

    fanout_dt = now_dt - timedelta(minutes=int(PHASE2_FANOUT_WINDOW_MIN))
    fanout_ts = fanout_dt.strftime("%Y-%m-%d %H:%M:%S")
    distinct_ips = storage.count_distinct_remote_ips_for_process_alerts(proc, since_ts=fanout_ts)
    if distinct_ips >= int(PHASE2_FANOUT_DISTINCT_IP_THRESHOLD):
        cand = {
            "use_case": "high-fanout",
            "severity": "medium",
            "confidence": "medium",
            "evidence": {"window_min": int(PHASE2_FANOUT_WINDOW_MIN), "distinct_remote_ips": distinct_ips},
            "actions": [
                "Identify the process (cmdline, signature) and verify whether it is a legitimate browser/agent",
                "Compare against the normal baseline (frequent destinations and ASNs)",
                "Look for DNS/proxy errors or scanning behavior (unexpected ports/destinations)",
            ],
        }
        if not best:
            best = cand

    new_dt = now_dt - timedelta(days=int(PHASE2_NEW_DEST_WINDOW_DAYS))
    new_ts = new_dt.strftime("%Y-%m-%d %H:%M:%S")
    seen = storage.count_alert_events_for_incident(key, since_ts=new_ts)
    if seen <= 2:
        cand = {
            "use_case": "new-destination",
            "severity": "low",
            "confidence": "low",
            "evidence": {"window_days": int(PHASE2_NEW_DEST_WINDOW_DAYS), "seen_count": seen},
            "actions": [
                "Validate context (owner, project, application) and tag the incident if legitimate",
                "Check IP/ASN reputation (TI) and internal history when available",
            ],
        }
        if not best:
            best = cand

    if best:
        storage.update_incident_analysis(
            incident_key=key,
            use_case=best["use_case"],
            severity=best["severity"],
            confidence=best["confidence"],
            evidence=best["evidence"],
            actions=best["actions"],
            ts=now_ts,
        )


def _analysis_worker():
    while True:
        payload = _analysis_queue.get()
        try:
            if not payload:
                continue
            keys, now_ts = payload
            if not keys:
                continue
            for key in keys:
                try:
                    _phase2_analyze_incident(key, now_ts)
                except Exception as exc:
                    logger.debug("phase2 analysis error for %s: %s", key, exc)
        finally:
            try:
                _analysis_queue.task_done()
            except Exception:
                pass


def _scanner():
    """Boucle de scan exécutée dans un thread daemon."""
    global current_connections, scan_count
    global last_scan_ts_full

    while True:
        try:
            scan_count += 1
            logger.info("⏳ Scan #%d …", scan_count)
            ts_full = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

            # 1) Parse
            conns = parse_netstat()

            with _lock:
                last_scan_ts_full = ts_full
                current_connections = conns
            socketio.emit("update", _prepare_dashboard(conns, ts_full=ts_full))

            # 2) Enrichissement
            ip_to_conns: dict[str, list] = {}
            for c in conns:
                if c.remote_port <= 0:
                    if not c.country:
                        c.country = "Listening"
                    if not c.country_code:
                        c.country_code = "XX"
                    if not c.org:
                        c.org = "—"
                    if not c.asn:
                        c.asn = "—"
                    continue

                if not _is_public_ip(c.remote_ip):
                    if not c.country:
                        c.country = "Local"
                    if not c.country_code:
                        c.country_code = "XX"
                    if not c.org:
                        c.org = "Local"
                    if not c.asn:
                        c.asn = "Private"
                    continue

                ip = _normalize_ip(c.remote_ip)
                ip_to_conns.setdefault(ip, []).append(c)

            socketio.emit("update", _prepare_dashboard(conns, ts_full=ts_full))

            enrich_map = enrich_ips(sorted(ip_to_conns.keys()))
            for ip, e in enrich_map.items():
                for c in ip_to_conns.get(ip, []):
                    c.country      = e.get("country", "Unknown")
                    c.country_code = e.get("country_code", "XX")
                    c.city         = e.get("city", "Unknown")
                    c.isp          = e.get("isp", "Unknown")
                    c.org          = e.get("org", "Unknown")
                    c.asn          = e.get("asn", "Unknown")
                    c.as_name      = e.get("as_name", "Unknown")
                    c.hostname     = e.get("hostname", "")

            # 3) Détection
            external_conns = [c for c in conns if c.remote_port > 0 and _is_public_ip(c.remote_ip)]
            external_conns = detect_threats(external_conns)

            # 4) Scoring
            external_conns = calculate_risk_scores(external_conns)

            # 5) Mise à jour état global
            with _lock:
                current_connections = conns

                # timeline
                now_str = datetime.now().strftime("%H:%M:%S")
                history_timeline.append({
                    "time": now_str,
                    "total": len(conns),
                    "suspicious": sum(1 for c in conns if c.risk_level == "Suspicious"),
                    "malicious":  sum(1 for c in conns if c.risk_level == "Malicious"),
                })
                if len(history_timeline) > 60:
                    del history_timeline[:-60]

                now_epoch = time.time()
                phase2_keys: list[str] = []
                new_info_alerts_added = 0
                alert_events_for_db: list[dict] = []
                for c in conns:
                    if (
                        new_info_alerts_added < 12
                        and c.risk_level == "Safe"
                        and c.remote_port > 0
                        and _is_public_ip(c.remote_ip)
                    ):
                        k = _incident_key(c)
                        if k and k not in _seen_external_destinations:
                            _seen_external_destinations.add(k)
                            new_info_alerts_added += 1
                            alert_history.append(
                                {
                                    "timestamp": now_str,
                                    "ip": c.remote_ip,
                                    "port": c.remote_port,
                                    "country": c.country,
                                    "risk_score": c.risk_score,
                                    "risk_level": "Info",
                                    "reasons": ["New external destination"],
                                    "process": c.process_name,
                                    "pid": c.pid,
                                    "org": c.org,
                                    "asn": c.asn,
                                    "hostname": c.hostname,
                                }
                            )
                            alert_events_for_db.append(
                                {
                                    "incident_key": k,
                                    "remote_ip": _normalize_ip(c.remote_ip),
                                    "remote_port": int(c.remote_port or 0),
                                    "process_name": (c.process_name or "").strip().lower(),
                                    "pid": int(c.pid or 0),
                                    "country": c.country or "",
                                    "org": c.org or "",
                                    "asn": c.asn or "",
                                    "hostname": c.hostname or "",
                                    "risk_score": int(c.risk_score or 0),
                                    "risk_level": "Info",
                                    "reasons": ["New external destination"],
                                }
                            )

                    if c.risk_level not in ("Suspicious", "Malicious"):
                        continue
                    key = _incident_key(c)
                    phase2_keys.append(key)
                    alert_events_for_db.append(
                        {
                            "incident_key": key,
                            "remote_ip": _normalize_ip(c.remote_ip),
                            "remote_port": int(c.remote_port or 0),
                            "process_name": (c.process_name or "").strip().lower(),
                            "pid": int(c.pid or 0),
                            "country": c.country or "",
                            "org": c.org or "",
                            "asn": c.asn or "",
                            "hostname": c.hostname or "",
                            "risk_score": int(c.risk_score or 0),
                            "risk_level": c.risk_level or "",
                            "reasons": list(c.risk_reasons or []),
                        }
                    )
                    last = _incident_last_emit.get(key, 0.0)
                    should_emit = (now_epoch - last) >= float(INCIDENT_DEDUP_WINDOW_SEC)
                    if should_emit:
                        _incident_last_emit[key] = now_epoch
                        alert_history.append({
                            "timestamp":  now_str,
                            "ip":         c.remote_ip,
                            "port":       c.remote_port,
                            "country":    c.country,
                            "risk_score": c.risk_score,
                            "risk_level": c.risk_level,
                            "reasons":    c.risk_reasons,
                            "process":    c.process_name,
                            "pid":        c.pid,
                            "org":        c.org,
                            "asn":        c.asn,
                            "hostname":   c.hostname,
                        })

                    try:
                        storage.upsert_incident(
                            incident_key=key,
                            ts=ts_full,
                            remote_ip=_normalize_ip(c.remote_ip),
                            remote_port=int(c.remote_port or 0),
                            process_name=c.process_name or "",
                            pid=int(c.pid or 0),
                            country=c.country or "",
                            org=c.org or "",
                            asn=c.asn or "",
                            hostname=c.hostname or "",
                            risk_score=int(c.risk_score or 0),
                            risk_level=c.risk_level or "Safe",
                            reasons=list(c.risk_reasons or []),
                            status="open",
                        )
                    except Exception as exc:
                        logger.warning("incident upsert failed: %s", exc)

                if len(alert_history) > 200:
                    del alert_history[:-200]
                if len(_seen_external_destinations) > 10000:
                    _seen_external_destinations.clear()

                if PHASE2_ENABLE and phase2_keys:
                    try:
                        _analysis_queue.put_nowait((sorted(set(phase2_keys)), ts_full))
                    except Exception:
                        pass

            try:
                storage.insert_alert_events(ts_full, scan_count, alert_events_for_db)
                if scan_count % 20 == 0:
                    storage.prune_alerts(DATA_RETENTION_DAYS)
                    if STORE_CONNECTION_HISTORY:
                        storage.prune(DATA_RETENTION_DAYS)
            except Exception as exc:
                logger.warning("alerts write failed: %s", exc)

            # 6) Push WebSocket
            data = _prepare_dashboard(conns, ts_full=ts_full)
            socketio.emit("update", data)
            logger.info("✅ Scan #%d terminé — %d connexions", scan_count, len(conns))

        except Exception as exc:
            logger.error("Scanner error: %s", exc, exc_info=True)

        time.sleep(SCAN_INTERVAL)


# ═════════════════════ ROUTES ═════════════════════════════
@app.route("/")
def index():
    return render_template("dashboard.html")


@app.route("/api/status")
def api_status():
    with _lock:
        return jsonify({
            "status": "running",
            "system": {
                "os": platform.system() or "Unknown",
                "collector_mode": get_collection_mode(),
            },
            "scan_count": scan_count,
            "connections": len(current_connections),
            "alerts": len(alert_history),
        })


@app.route("/api/health")
def api_health():
    return jsonify(
        {
            "ok": True,
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
            "system": {
                "os": platform.system() or "Unknown",
                "collector_mode": get_collection_mode(),
            },
            "phase2": {
                "enabled": bool(PHASE2_ENABLE),
                "beacon_window_min": int(PHASE2_BEACON_WINDOW_MIN),
                "beacon_min_hits": int(PHASE2_BEACON_MIN_HITS),
                "beacon_max_jitter": float(PHASE2_BEACON_MAX_JITTER),
                "fanout_window_min": int(PHASE2_FANOUT_WINDOW_MIN),
                "fanout_distinct_ip_threshold": int(PHASE2_FANOUT_DISTINCT_IP_THRESHOLD),
                "new_dest_window_days": int(PHASE2_NEW_DEST_WINDOW_DAYS),
            },
        }
    )


@app.route("/api/connections")
def api_connections():
    limit = request.args.get("limit", type=int, default=200)
    offset = request.args.get("offset", type=int, default=0)
    level = request.args.get("level", default="all")
    q = (request.args.get("q") or "").strip().lower()

    limit = max(1, min(int(limit or 200), 1000))
    offset = max(0, int(offset or 0))

    with _lock:
        conns = list(current_connections)
        ts_value = last_scan_ts_full or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    items = []
    for c in conns:
        if level and level != "all" and (getattr(c, "risk_level", "") or "") != level:
            continue

        if q:
            fields = [
                getattr(c, "remote_ip", "") or "",
                getattr(c, "process_name", "") or "",
                getattr(c, "country", "") or "",
                getattr(c, "org", "") or "",
                getattr(c, "hostname", "") or "",
                getattr(c, "asn", "") or "",
            ]
            hay = " ".join(fields).lower()
            if q not in hay:
                continue

        d = c.to_dict()
        d["ts"] = ts_value
        items.append(d)

    items.sort(key=lambda d: (_risk_rank(d.get("risk_level")), int(d.get("risk_score") or 0)), reverse=True)
    total = len(items)
    return jsonify({"total": total, "items": items[offset: offset + limit], "limit": limit, "offset": offset})


@app.route("/api/incidents")
def api_incidents():
    limit = request.args.get("limit", type=int, default=100)
    offset = request.args.get("offset", type=int, default=0)
    status = request.args.get("status", default="open")
    owner = request.args.get("owner")
    q = request.args.get("q")
    return jsonify(storage.query_incidents(limit=limit, offset=offset, status=status, query=q, owner=owner))


@app.route("/api/incidents/<path:incident_key>")
def api_incident_get(incident_key: str):
    incident = storage.get_incident(incident_key)
    if not incident:
        return jsonify({"error": "not_found"}), 404
    comments = storage.list_incident_comments(incident_key, limit=50, offset=0)
    incident["comments"] = comments["items"]
    return jsonify(incident)


@app.route("/api/incidents/<path:incident_key>", methods=["PATCH"])
def api_incident_patch(incident_key: str):
    body = request.get_json(silent=True) or {}
    status = body.get("status")
    owner = body.get("owner")
    tags = body.get("tags")

    if status is not None:
        status = _normalize_case_status(status)
    if owner is not None:
        owner = (owner or "").strip()

    ok = storage.update_incident_case(incident_key, status=status, owner=owner, tags=tags)
    if not ok:
        return jsonify({"ok": False, "error": "not_found_or_no_change"}), 400
    incident = storage.get_incident(incident_key)
    return jsonify({"ok": True, "incident": incident})


@app.route("/api/incidents/<path:incident_key>/comments", methods=["POST"])
def api_incident_comment_add(incident_key: str):
    body = request.get_json(silent=True) or {}
    author = (body.get("author") or "").strip()
    text = (body.get("body") or "").strip()
    ok = storage.add_incident_comment(incident_key, author=author, body=text)
    if not ok:
        return jsonify({"ok": False, "error": "not_found_or_empty"}), 400
    return jsonify({"ok": True})


@socketio.on("connect")
def on_connect():
    logger.info("🔌 Client connecté")
    with _lock:
        if current_connections:
            socketio.emit("update", _prepare_dashboard(current_connections, ts_full=last_scan_ts_full))


@socketio.on("disconnect")
def on_disconnect():
    logger.info("❌ Client déconnecté")


# ═════════════════════ MAIN ═══════════════════════════════
if __name__ == "__main__":
    t = threading.Thread(target=_scanner, daemon=True)
    t.start()
    if PHASE2_ENABLE:
        t2 = threading.Thread(target=_analysis_worker, daemon=True)
        t2.start()
    logger.info("🛡️  Mini SOC démarré → http://%s:%s", FLASK_HOST, FLASK_PORT)
    socketio.run(app, host=FLASK_HOST, port=FLASK_PORT,
                 debug=FLASK_DEBUG, allow_unsafe_werkzeug=True)
