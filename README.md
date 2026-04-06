# Mini SOC — Network Security Monitor

**Languages:** [Français](#français) · [English](#english)

## Français

Mini SOC est un tableau de bord local qui surveille en continu les connexions réseau de la machine (via `netstat -ano`), enrichit les IP publiques (pays/ASN/organisation/hostname), calcule un score de risque, et affiche le tout en temps réel.

### Fonctionnalités

- Scan périodique des connexions (Windows) avec `netstat -ano`
- Barre de navigation sticky en haut (Dashboard / Active Connections / Incidents / Real-Time Alerts) avec scroll fluide et section active
- Table live des connexions (IP/port/état/processus/PID)
- Enrichissement IP publiques (GeoIP + ASN + Org) via ip-api.com + reverse DNS
- Score et niveau de risque (Safe / Suspicious / Malicious)
- Graphiques (répartition du risque, connexions par pays, timeline)
- Alertes live (Socket.IO) : Suspicious/Malicious + événements “Info” (ex: nouvelle destination externe)
- Persistance locale SQLite (`soc.db`) :
  - alerts (événements) + incidents (case management) + commentaires
- Vue “Incidents” (alert-first) : statut (open/triaged/in-progress/closed), owner, tags, notes
- Phase 2 (détection avancée sur incidents) : use case + severity/confidence + actions recommandées

### Captures d’écran

Ajoute tes images dans `assets/screenshots/` puis elles s’afficheront automatiquement ici :

![Dashboard](assets/screenshots/dashboard.png)
![Active Connections](assets/screenshots/active-connections.png)
![Incidents](assets/screenshots/incidents.png)
![Real-Time Alerts](assets/screenshots/real-time-alerts.png)

### Prérequis

- Windows (le parsing actuel est basé sur la sortie de `netstat -ano` Windows)
- Python 3.10+ (testé sur Python 3.13)

### Compatibilité Linux (état actuel)

- Le frontend, Flask et SQLite fonctionnent sur Linux.
- La collecte réseau actuelle est implémentée pour Windows (`netstat -ano` + fallback `tasklist`).
- Pour un support Linux complet de la collecte, il faut adapter `modules/network_parser.py` (ex: via `psutil.net_connections()` ou parser `ss`/`netstat` Linux).

### Installation

Dans le dossier du projet :

```powershell
python -m pip install -r requirements.txt --upgrade
```

### Lancer l’application

```powershell
python app.py
```

Ouvre ensuite :

- http://127.0.0.1:5000

### Configuration

Les réglages se trouvent dans [config.py](config.py) :

- `SCAN_INTERVAL` : intervalle entre scans (secondes)
- `API_RATE_LIMIT` : limite de requêtes/min vers ip-api.com (le code applique un throttling)
- `DB_PATH` : chemin de la base SQLite
- `DATA_RETENTION_DAYS` : durée de conservation (prune)
- `STORE_CONNECTION_HISTORY` : si `True`, conserve aussi l’historique de toutes les connexions (sinon, uniquement alerts + incidents)
- Seuils de risque (`RISK_SAFE`, `RISK_SUSPICIOUS`)
- Listes de pays/ports/ASN considérés à risque ou “connus sûrs”
- `FLASK_HOST`, `FLASK_PORT`
- Paramètres Phase 2 : `PHASE2_*` (beaconing/fanout/new-destination)

### Comment ça marche

- Le scanner tourne dans un thread (daemon) et :
  1. Récupère les connexions via `parse_netstat()` ([modules/network_parser.py](modules/network_parser.py))
  2. Enrichit uniquement les IP publiques (GeoIP/ASN/Org) via [modules/enrichment.py](modules/enrichment.py)
  3. Applique des règles de détection ([modules/detector.py](modules/detector.py))
  4. Calcule un score de risque ([modules/scorer.py](modules/scorer.py))
  5. Enregistre en local (SQLite) : alerts + incidents + commentaires (optionnel : historique complet des connexions)
  6. Envoie un payload live au navigateur via Socket.IO (`event: update`)

### Incidents (case management)

- Un incident est créé/actualisé automatiquement dès qu’une connexion est classée `Suspicious` ou `Malicious`.
- Dans la vue “Incidents”, clique sur une carte pour ouvrir le drawer :
  - modifie `Status`, `Owner`, `Tags` puis clique “Enregistrer” pour persister
  - ajoute des notes via “Ajouter”
- La Phase 2 peut ajouter automatiquement `use_case`, `severity`, `confidence` et des `actions` (reco triage) sur les incidents.

### API (endpoints)

- `GET /api/status` : état global (scan_count, nb connexions, nb alertes)
- `GET /api/health` : healthcheck + paramètres Phase 2
- `GET /api/connections?limit=&offset=&level=&q=` : snapshot live (mémoire) + pagination/filtre
- `GET /api/incidents?limit=&offset=&status=&owner=&q=` : pagination/recherche serveur
- `GET /api/incidents/<incident_key>` : détail incident + commentaires
- `PATCH /api/incidents/<incident_key>` : mise à jour case (status/owner/tags)
- `POST /api/incidents/<incident_key>/comments` : ajout d’un commentaire

### Notes importantes

- Les lignes `LISTENING` / `0.0.0.0:0` et les IP privées (LAN) ne sont pas géolocalisables : elles apparaissent avec des valeurs “Local/Listening”.
- Le champ `Hostname` dépend du reverse DNS : beaucoup d’IP n’en ont pas, donc il peut rester vide.
- ip-api.com a des limites (gratuit) : l’enrichissement est mis en cache et throttlé.
- Par défaut, la base SQLite ne stocke pas toutes les connexions actives (pour éviter une croissance rapide) : elle conserve surtout les alerts + incidents. Tu peux réactiver l’historique complet via `STORE_CONNECTION_HISTORY = True`.

### Dépannage

#### Erreur “Invalid async_mode specified”

Cette erreur survient quand le driver Engine.IO ne peut pas importer ses dépendances WebSocket.

Solution :

```powershell
python -m pip install -r requirements.txt --upgrade
```

#### `net::ERR_CONNECTION_REFUSED .../socket.io`

- Vérifie que `python app.py` tourne toujours et écoute sur `http://127.0.0.1:5000`.
- Si tu ouvres l’UI depuis un autre PC, `localhost` pointe vers ton PC (pas vers la machine SOC) : utilise `http://IP_DE_LA_MACHINE_SOC:5000`.

### Sécurité / Production

Ce projet est prévu pour une utilisation locale (lab/learning). Le serveur affiché est celui de développement Werkzeug. Pour un usage production, il faut utiliser un serveur WSGI/ASGI adapté et revoir les paramètres de sécurité.

## English

Mini SOC is a local dashboard that continuously monitors the machine’s network connections (via `netstat -ano`), enriches public IPs (country/ASN/organization/hostname), computes a risk score, and displays everything in real time.

### Features

- Periodic connection scan (Windows) using `netstat -ano`
- Sticky top navigation bar (Dashboard / Active Connections / Incidents / Real-Time Alerts) with smooth scroll and active section state
- Live connections table (IP/port/state/process/PID)
- Public IP enrichment (GeoIP + ASN + Org) via ip-api.com + reverse DNS
- Risk score and level (Safe / Suspicious / Malicious)
- Charts (risk distribution, connections by country, timeline)
- Live alerts (Socket.IO): Suspicious/Malicious + “Info” events (e.g., new external destination)
- Local SQLite persistence (`soc.db`):
  - alerts (events) + incidents (case management) + comments
- “Incidents” view (alert-first): status (open/triaged/in-progress/closed), owner, tags, notes
- Phase 2 (advanced incident detection): use case + severity/confidence + recommended actions

### Screenshots

Add your images in `assets/screenshots/` and they will be rendered here:

![Dashboard](assets/screenshots/dashboard.png)
![Active Connections](assets/screenshots/active-connections.png)
![Incidents](assets/screenshots/incidents.png)
![Real-Time Alerts](assets/screenshots/real-time-alerts.png)

### Requirements

- Windows (current parsing is based on Windows `netstat -ano` output)
- Python 3.10+ (tested on Python 3.13)

### Linux compatibility (current status)













.

- Frontend, Flask, and SQLite run on Linux.
- The current network collector is Windows-oriented (`netstat -ano` + `tasklist` fallback).
- For full Linux collection support, `modules/network_parser.py` must be adapted (for example using `psutil.net_connections()` or Linux `ss`/`netstat` parsing).

### Install

From the project folder:

```powershell
python -m pip install -r requirements.txt --upgrade
```

### Run

```powershell
python app.py
```

Then open:

- http://127.0.0.1:5000

### Configuration

Settings are in [config.py](config.py):

- `SCAN_INTERVAL`: scan interval (seconds)
- `API_RATE_LIMIT`: max requests/min to ip-api.com (throttling is applied)
- `DB_PATH`: SQLite database path
- `DATA_RETENTION_DAYS`: retention (prune)
- `STORE_CONNECTION_HISTORY`: if `True`, also stores full connection history (otherwise, alerts + incidents only)
- Risk thresholds (`RISK_SAFE`, `RISK_SUSPICIOUS`)
- Country/port/ASN allow/block lists
- `FLASK_HOST`, `FLASK_PORT`
- Phase 2 parameters: `PHASE2_*` (beaconing/fanout/new-destination)

### How it works

- The scanner runs in a daemon thread and:
  1. Collects connections via `parse_netstat()` ([modules/network_parser.py](modules/network_parser.py))
  2. Enriches public IPs only (GeoIP/ASN/Org) via [modules/enrichment.py](modules/enrichment.py)
  3. Applies detection rules ([modules/detector.py](modules/detector.py))
  4. Computes risk score ([modules/scorer.py](modules/scorer.py))
  5. Stores locally (SQLite): alerts + incidents + comments (optional: full connection history)
  6. Pushes live payload to the browser via Socket.IO (`event: update`)

### Incidents (case management)

- An incident is created/updated automatically whenever a connection is classified as `Suspicious` or `Malicious`.
- In the “Incidents” view, click a card to open the drawer:
  - edit `Status`, `Owner`, `Tags`, then click “Enregistrer” to persist
  - add notes via “Ajouter”
- Phase 2 can automatically add `use_case`, `severity`, `confidence`, and recommended `actions` to incidents.

### API (endpoints)

- `GET /api/status`: global status (scan_count, connection count, alert count)
- `GET /api/health`: healthcheck + Phase 2 parameters
- `GET /api/connections?limit=&offset=&level=&q=`: live in-memory snapshot + pagination/filter
- `GET /api/incidents?limit=&offset=&status=&owner=&q=`: paginated incident search
- `GET /api/incidents/<incident_key>`: incident details + comments
- `PATCH /api/incidents/<incident_key>`: update case fields (status/owner/tags)
- `POST /api/incidents/<incident_key>/comments`: add a comment

### Notes

- `LISTENING` / `0.0.0.0:0` rows and private (LAN) IPs cannot be geolocated: they appear with “Local/Listening” values.
- `Hostname` depends on reverse DNS: many IPs don’t have it, so it may stay empty.
- ip-api.com has free-tier limits: enrichment is cached and throttled.
- By default, SQLite does not store all active connections (to avoid fast growth): it mainly keeps alerts + incidents. You can re-enable full history with `STORE_CONNECTION_HISTORY = True`.

### Troubleshooting

#### “Invalid async_mode specified”

This happens when Engine.IO cannot import its WebSocket dependencies.

Fix:

```powershell
python -m pip install -r requirements.txt --upgrade
```

#### `net::ERR_CONNECTION_REFUSED .../socket.io`

- Make sure `python app.py` is still running and listening on `http://127.0.0.1:5000`.
- If you open the UI from another PC, `localhost` points to that PC (not the SOC machine): use `http://SOC_MACHINE_IP:5000`.

### Security / Production

This project is intended for local use (lab/learning). The server shown is Werkzeug’s development server. For production usage, use a proper WSGI/ASGI server and review security settings.
