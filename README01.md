# Mini SOC — Network Security Monitor

Mini SOC est un petit tableau de bord local qui surveille en continu les connexions réseau de la machine (via `netstat -ano`), enrichit les IP publiques (pays/ASN/organisation/hostname), calcule un score de risque, et affiche le tout en temps réel.

## Fonctionnalités

- Scan périodique des connexions (Windows) avec `netstat -ano`
- Table live des connexions (IP/port/état/processus/PID)
- Enrichissement IP publiques (GeoIP + ASN + Org) via ip-api.com + reverse DNS
- Score et niveau de risque (Safe / Suspicious / Malicious)
- Graphiques (répartition du risque, connexions par pays, timeline)
- Alertes live (Socket.IO) : Suspicious/Malicious + événements “Info” (ex: nouvelle destination externe)
- Persistance locale SQLite (`soc.db`) :
  - alerts (événements) + incidents (case management) + commentaires
- Vue “Incidents” (alert-first) : statut (open/triaged/in-progress/closed), owner, tags, notes
- Phase 2 (détection avancée sur incidents) : use case + severity/confidence + actions recommandées

## Prérequis

- Windows (le parsing actuel est basé sur la sortie de `netstat -ano` Windows)
- Python 3.10+ (testé sur Python 3.13)

## Installation

Dans le dossier du projet :

```powershell
python -m pip install -r requirements.txt --upgrade
```

## Lancer l’application

```powershell
python app.py
```

Ouvre ensuite :

- http://127.0.0.1:5000

## Configuration

Les réglages se trouvent dans [config.py](file:///f:/Scripts/Mini%20SOC%20%E2%80%94%20Network%20Security%20Monitor/config.py) :

- `SCAN_INTERVAL` : intervalle entre scans (secondes)
- `API_RATE_LIMIT` : limite de requêtes/min vers ip-api.com (le code applique un throttling)
- `DB_PATH` : chemin de la base SQLite
- `DATA_RETENTION_DAYS` : durée de conservation (prune)
- `STORE_CONNECTION_HISTORY` : si `True`, conserve aussi l’historique de toutes les connexions (sinon, uniquement alerts + incidents)
- Seuils de risque (`RISK_SAFE`, `RISK_SUSPICIOUS`)
- Listes de pays/ports/ASN considérés à risque ou “connus sûrs”
- `FLASK_HOST`, `FLASK_PORT`
- Paramètres Phase 2 : `PHASE2_*` (beaconing/fanout/new-destination)

## Comment ça marche

- Le scanner tourne dans un thread (daemon) et :
  1. Récupère les connexions via [parse_netstat()](file:///f:/Scripts/Mini%20SOC%20%E2%80%94%20Network%20Security%20Monitor/modules/network_parser.py)
  2. Enrichit uniquement les IP publiques (GeoIP/ASN/Org) via [modules/enrichment.py](file:///f:/Scripts/Mini%20SOC%20%E2%80%94%20Network%20Security%20Monitor/modules/enrichment.py)
  3. Applique des règles de détection ([modules/detector.py](file:///f:/Scripts/Mini%20SOC%20%E2%80%94%20Network%20Security%20Monitor/modules/detector.py))
  4. Calcule un score de risque ([modules/scorer.py](file:///f:/Scripts/Mini%20SOC%20%E2%80%94%20Network%20Security%20Monitor/modules/scorer.py))
  5. Enregistre en local (SQLite) : alerts + incidents + commentaires (optionnel : historique complet des connexions)
  6. Envoie un payload live au navigateur via Socket.IO (`event: update`)

## Incidents (case management)

- Un incident est créé/actualisé automatiquement dès qu’une connexion est classée `Suspicious` ou `Malicious`.
- Dans la vue “Incidents”, clique sur une carte pour ouvrir le drawer :
  - modifie `Status`, `Owner`, `Tags` puis clique “Enregistrer” pour persister
  - ajoute des notes via “Ajouter”
- La Phase 2 peut ajouter automatiquement `use_case`, `severity`, `confidence` et des `actions` (reco triage) sur les incidents.

## API (endpoints)

- `GET /api/status` : état global (scan_count, nb connexions, nb alertes)
- `GET /api/health` : healthcheck + paramètres Phase 2
- `GET /api/connections?limit=&offset=&level=&q=` : snapshot live (mémoire) + pagination/filtre
- `GET /api/incidents?limit=&offset=&status=&owner=&q=` : pagination/recherche serveur
- `GET /api/incidents/<incident_key>` : détail incident + commentaires
- `PATCH /api/incidents/<incident_key>` : mise à jour case (status/owner/tags)
- `POST /api/incidents/<incident_key>/comments` : ajout d’un commentaire

## Notes importantes

- Les lignes `LISTENING` / `0.0.0.0:0` et les IP privées (LAN) ne sont pas géolocalisables : elles apparaissent avec des valeurs “Local/Listening”.
- Le champ `Hostname` dépend du reverse DNS : beaucoup d’IP n’en ont pas, donc il peut rester vide.
- ip-api.com a des limites (gratuit) : l’enrichissement est mis en cache et throttlé.
- Par défaut, la base SQLite ne stocke pas toutes les connexions actives (pour éviter une croissance rapide) : elle conserve surtout les alerts + incidents. Tu peux réactiver l’historique complet via `STORE_CONNECTION_HISTORY = True`.

## Dépannage

### Erreur “Invalid async_mode specified”

Cette erreur survient quand le driver Engine.IO ne peut pas importer ses dépendances WebSocket.

Solution :

```powershell
python -m pip install -r requirements.txt --upgrade
```

### Aucune connexion affichée

- Vérifier la sortie de `netstat -ano` :
  ```powershell
  netstat -ano
  ```
- Lancer l’API status :
  ```powershell
  powershell -NoProfile -Command "Invoke-RestMethod http://127.0.0.1:5000/api/status | ConvertTo-Json -Depth 3"
  ```
- Si tu ne vois pas d’alertes :
  - c’est normal s’il n’y a aucune connexion `Suspicious/Malicious`
  - le panneau Alerts affiche aussi des événements “Info” (ex : nouvelle destination externe) pour valider le temps réel

## Sécurité / Production

Ce projet est prévu pour une utilisation locale (lab/learning). Le serveur affiché est celui de développement Werkzeug. Pour un usage production, il faut utiliser un serveur WSGI/ASGI adapté et revoir les paramètres de sécurité.
