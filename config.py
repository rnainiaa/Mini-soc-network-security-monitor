"""
config.py — Configuration centrale du Mini SOC
"""

# ────────────────────────── Scan ──────────────────────────
SCAN_INTERVAL = 12          # secondes entre chaque scan
CACHE_TTL     = 3600        # durée du cache enrichissement (1 h)
API_RATE_LIMIT = 42         # requêtes/min max vers ip-api.com
DB_PATH = "soc.db"
DATA_RETENTION_DAYS = 7
INCIDENT_DEDUP_WINDOW_SEC = 600
STORE_CONNECTION_HISTORY = False

# ────────────────────────── Phase 2 (détection avancée) ────
PHASE2_ENABLE = True
PHASE2_BEACON_WINDOW_MIN = 30
PHASE2_BEACON_MIN_HITS = 6
PHASE2_BEACON_MAX_JITTER = 0.20
PHASE2_BEACON_MIN_INTERVAL_SEC = 10
PHASE2_BEACON_MAX_INTERVAL_SEC = 600
PHASE2_FANOUT_WINDOW_MIN = 10
PHASE2_FANOUT_DISTINCT_IP_THRESHOLD = 30
PHASE2_NEW_DEST_WINDOW_DAYS = 7

# ────────────────────────── Seuils de risque ──────────────
RISK_SAFE       = 30
RISK_SUSPICIOUS = 60

# ────────────────────────── Pays à risque (ISO 3166) ─────
RISKY_COUNTRIES = [
    "CN", "RU", "KP", "IR", "SY", "CU", "VE",
    "BY", "MM", "LY", "SO", "YE", "SD",
]

# ────────────────────────── Ports ─────────────────────────
COMMON_PORTS = [
    80, 443, 53, 22, 21, 25, 110, 143, 993, 995,
    587, 465, 8080, 8443, 3389, 5900, 3306, 5432,
    27017, 6379, 11211, 9200, 8888, 8000,
]

SUSPICIOUS_PORTS = [
    4444, 5555, 6666, 7777, 1337, 31337, 12345,
    54321, 65535, 1234, 9999,
    6667, 6668, 6669,           # IRC
    4443, 8444, 9001, 9030,     # Tor
    9050, 9051, 2222, 3333,
]

# ────────────────────────── Connexions suspectes ──────────
MAX_CONNECTIONS_PER_IP = 5

# ────────────────────────── ASN connus sûrs ───────────────
KNOWN_SAFE_ASNS = [
    "AS13335",  # Cloudflare
    "AS8075",   # Microsoft
    "AS15169",  # Google
    "AS14618",  # Amazon
    "AS16509",  # Amazon
    "AS20940",  # Akamai
    "AS54113",  # Fastly
    "AS13414",  # Twitter / X
    "AS32934",  # Facebook / Meta
    "AS2906",   # Netflix
    "AS36459",  # GitHub
    "AS8068",   # Microsoft
    "AS8069",   # Microsoft
]

# ────────────────────────── Flask ─────────────────────────
FLASK_HOST  = "0.0.0.0"
FLASK_PORT  = 5000
FLASK_DEBUG = False
