# Ameliorations — Mini SOC (Network Security Monitor)

## Objectif produit

Transformer le Mini SOC en un outil “analyste-first”, exploitable en conditions réelles (environnement d’entreprise), capable de :

- détecter et corréler des signaux pertinents (réseau + endpoint + identité),
- réduire drastiquement le bruit (alert fatigue),
- accélérer le triage et l’investigation (MTTD/MTTR),
- s’intégrer proprement à l’écosystème SOC (SIEM/SOAR/EDR/TI),
- rester léger et fiable sur le poste (performance, stabilité, sécurité).

Le document ci-dessous propose une feuille de route d’améliorations détaillées, orientée produit (commercialisable), structurée par axes.

---

## 1) Performance & Scalabilité (agent + UI)

### 1.1 Acquisition réseau : passer de `netstat` à une source d’événements fiable

**Constat**
`netstat -ano` est un snapshot coûteux, non incrémental, et fragile selon locales/format.

**Améliorations**
- **Windows ETW (Event Tracing for Windows) / WFP (Windows Filtering Platform)** :
  - écouter les événements réseau en continu (création/fin de connexion, process, PID, 5-tuple).
  - bénéfices : faible overhead, données riches et fiables, quasi temps réel.
- **Fallback multi-plateforme** :
  - Windows : ETW/WFP, sinon `psutil.net_connections(kind="inet")` en dernier recours.
  - Linux : eBPF (option premium) ou `conntrack`/`ss` (fallback).

**Impact**
- baisse CPU/latence, meilleur temps réel, données plus complètes (ex : connexions éphémères).

### 1.2 Enrichissement : batching, cache multi-niveaux, et asynchronisme

**Constat**
Les enrichissements externes (GeoIP/TI) deviennent rapidement le goulot d’étranglement.

**Améliorations**
- **Pipeline asynchrone** :
  - acquisition (rapide) → file (queue) → enrichissement (workers) → scoring → push UI.
- **Cache multi-niveaux** :
  - L1 mémoire (TTL court) + L2 disque (SQLite) + L3 cache partagé (Redis en option).
  - clé : IP/ASN/hostname, normalisation IPv6, versionnement des schémas.
- **Batching systématique** :
  - regrouper requêtes vers TI/GeoIP (batch endpoints) et dédupliquer par IP.
- **Dégradation gracieuse** :
  - si provider indisponible, conserver l’analyse locale (process/port/fréquence), marquer l’état d’enrichissement (“pending/partial/stale”).

**KPIs à viser**
- “Time to first data” < 2s
- enrichissement complet d’une IP < 1s (cache hit), < 5s (cache miss)

### 1.3 Stockage & requêtes : introduire un datastore local optimisé

**Améliorations**
- **SQLite** (mode WAL) comme base locale :
  - tables : `connections`, `flows`, `alerts`, `entities` (ip/asn/process), `timeline`.
  - index : `remote_ip`, `asn`, `process_name`, `risk_level`, `ts`.
- **Agrégations incrémentales** :
  - maintenir des compteurs/rollups (per minute/per hour) au fil de l’eau.

**Bénéfices**
- UI plus rapide (pagination/recherche), historisation robuste, export simplifié.

### 1.4 UI : rendre le dashboard “snappy”

**Améliorations**
- Virtualisation de table (rendu des lignes visibles uniquement).
- Pagination serveur + recherche serveur (évite de tout pousser en WebSocket).
- Diff streaming (patchs) au lieu de renvoyer toute la liste à chaque scan.

---

## 2) Détection & Corrélation (de “règles” à “cas d’usage SOC”)

### 2.1 Modèle de détection orienté “use cases”

Structurer la détection autour de cas d’usage standards SOC :

- **C2 / Beaconing** (périodicité régulière, jitter faible, destinations rares)
- **Exfiltration** (volume sortant anormal, destinations nouvelles, protocoles inhabituels)
- **Discovery/Lateral Movement** (scan ports internes, SMB/RDP atypiques, spike de connexions)
- **Malware staging** (connexions vers services anonymisants, domaines fraîchement créés)
- **Credential access** (corrélation identité + process + réseau)

Chaque use case doit produire :
- une **alerte** (titre + résumé),
- des **preuves** (features calculées),
- des **actions** recommandées (triage/playbook),
- une **sévérité** et une **confiance**.

### 2.2 Enrichissements “SOC-grade”

**Enrichissements recommandés**
- **DNS** : resolver interne + cache, historique DNS (domain → IP), TTL, NXDOMAIN.
- **TLS** : JA3/JA4 (si capture possible), SNI, certificat (issuer, validity), ALPN.
- **WHOIS** / RDAP : âge du domaine, registrar, dates clés.
- **Reputation** : IP/Domain reputation, ASN reputation, Tor exit, VPN/proxy detection.
- **Process lineage** : parent process, cmdline, hash (SHA256), signer, path, intégrité.

**Sources TI (intégrations)**
- MISP (IOCs), OpenCTI (knowledge graph), AbuseIPDB, AlienVault OTX, VirusTotal (premium), GreyNoise (IP context).

### 2.3 Corrélation multi-signal (réseau + endpoint + identité)

**Approche**
Introduire un moteur de corrélation qui relie :

- **Entités** : IP, ASN, domain, process, utilisateur, machine, PID, hash.
- **Événements** : connexion, résolution DNS, lancement process, logon, alerte EDR.

**Corrélations prioritaires**
- Connexion réseau ↔ process (PID) ↔ utilisateur (session).
- Connexion ↔ domaine (DNS) ↔ réputation ↔ “first seen”.
- Spike réseau ↔ nouveaux processus ↔ binaire non signé.

### 2.4 Détection statistique & baselines

**Améliorations**
- Baseline par machine/utilisateur (heures de travail, destinations habituelles, ports habituels).
- Détection d’anomalies simples, explicables :
  - z-score/percentiles pour volumes, cardinalité destinations, nouveaux ASN.
- Fenêtres temporelles : 1 min / 15 min / 24 h.

**Objectif**
Augmenter la pertinence sans boîte noire, garder des explications claires.

---

## 3) Précision des alertes (réduire le bruit, augmenter la confiance)

### 3.1 Scoring : séparer Sévérité vs Confiance

**Proposition**
Deux scores :
- **Severity** (impact potentiel)
- **Confidence** (qualité/solidité des signaux)

**Exemples**
- IP dans TI + binaire non signé + beaconing : severity high, confidence high.
- Port inhabituel seul : severity low, confidence low.

### 3.2 Déduplication, regroupement, et suppression du bruit

**Améliorations**
- Dédup sur fenêtre (ex : 10 min) par signature d’alerte (use case + entités clés).
- Groupement par “incident” (case) :
  - un incident = plusieurs alertes liées.
- Suppression contextuelle :
  - allowlist par ASN, domaine, process signer, chemin binaire, tags.
- “Noisy patterns” :
  - règles de bruit (navigateur vers CDN, update Windows, Teams, etc.) gérées via profils.

### 3.3 Explicabilité et “evidence pack”

Chaque alerte doit inclure :
- pourquoi elle se déclenche (features + seuils),
- liens vers événements associés,
- timeline d’activité,
- recommandations de triage (en 3 étapes),
- commandes utiles (ex : `netstat`, `tasklist`, `Get-Process`, `Get-NetTCPConnection`).

---

## 4) Ergonomie (analyste SOC : triage rapide)

### 4.1 Vue “Alert-first”

**Écrans recommandés**
- **Inbox alertes** :
  - filtres (sev/confidence), tags, statut (new/triaged/in-progress/closed), assignation.
- **Incident view** :
  - graphe entités (IP ↔ domain ↔ process ↔ user), timeline, preuves.
- **Entity view** :
  - historique d’une IP/ASN/process, “first seen”, “last seen”, occurrences.

### 4.2 Recherche et pivot

**Fonctions**
- barre de recherche globale (IP, domaine, ASN, hash, PID, process).
- pivot en 1 clic (depuis une alerte vers entité/historique).
- “copy as” : IOC, Sigma-like rule, ticket template, JSON export.

### 4.3 Qualité UX

**Détails qui comptent**
- tri et pagination “server-side”.
- colonnes configurables, vues sauvegardées (profils analyste).
- mode sombre, densité d’affichage, raccourcis clavier.
- badges et labels cohérents (sev/confidence, tags, état d’enrichissement).

---

## 5) Automatisation & SOAR (playbooks)

### 5.1 Actions rapides (one-click)

Actions (selon droits) :
- isoler hôte (via EDR) / couper réseau
- bloquer IP/domaine (Firewall Windows, proxy, DNS sinkhole)
- tuer process / quarantaine binaire (EDR)
- collecter artefacts (prefetch, logs, scheduled tasks, autoruns)

### 5.2 Playbooks standardisés

Playbooks à fournir :
- “Suspicious outbound connection”
- “Beaconing suspected”
- “Possible exfiltration”
- “Tor/VPN egress detected”

Chaque playbook : conditions, étapes, commandes, décisions, artefacts, critères de clôture.

### 5.3 Exports & intégration ticketing

- Webhook (JSON) vers Jira/ServiceNow/TheHive.
- Export STIX2 (IOC) vers MISP/OpenCTI.
- Export CSV/JSON pour reporting.

---

## 6) Intégrations sécurité (SIEM/EDR/TI)

### 6.1 SIEM

**Objectif**
Envoyer des événements normalisés et corrélables.

**Options**
- Syslog (RFC5424)
- Elastic (ECS), Splunk HEC, Sentinel (CEF/AMA)
- JSON Lines vers agent (Filebeat/Vector)

**Normalisation**
Adopter une structure proche ECS/OCSF :
- `event.*`, `source.*`, `destination.*`, `process.*`, `user.*`, `host.*`, `threat.*`.

### 6.2 EDR / Endpoint telemetry

Intégrations (selon parc) :
- Microsoft Defender for Endpoint
- CrowdStrike
- SentinelOne

Fonctions :
- enrichir alertes avec device risk, detections, isolation capability.

### 6.3 Threat Intelligence

- MISP : pull (feeds) + push (IOC).
- OpenCTI : enrichissement contexte (campaigns, malware families).
- Providers réputation : score + catégorie + “confidence”.

---

## 7) Sécurité, robustesse, et conformité

### 7.1 Sécurité applicative

- authentification locale (au minimum) + RBAC (viewer/analyst/admin).
- CSRF/CORS strict en mode non-local.
- limiter l’exposition réseau (bind localhost par défaut).
- journalisation structurée (sans secrets) et rotation logs.

### 7.2 Résilience

- supervision interne (health endpoints, watchdog).
- gestion des erreurs providers (retry/backoff/circuit breaker).
- “offline mode” : continuer sans Internet (enrichissements différés).

### 7.3 Packaging et distribution

- mode “agent” (service Windows) + “console UI”/“web UI”.
- installateur (MSI) + mise à jour auto (option).
- signature du binaire (si packaging).

---

## 8) Roadmap recommandée (priorisée)

### Phase 1 — “SOC-ready” (fondations)

- datastore SQLite + pagination/recherche serveur
- pipeline asynchrone (acquisition/enrichissement/scoring)
- enrichissement batch + cache disque
- vue alert-first + dédup + incident grouping

### Phase 2 — “Detection maturity”

- use cases (beaconing/exfil/lateral)
- baselines locales + anomalies explicables
- enrichissements DNS/TLS + entités + pivots

### Phase 3 — “Ecosystem integration”

- exports SIEM (ECS/OCSF), webhooks ticketing
- intégration TI (MISP/OpenCTI) + reputation providers
- actions SOAR (bloquage/quarantaine) selon connecteurs

---

## 9) Spécification produit (exemples de features “commercialisables”)

### 9.1 “Smart Triage”

- Inbox priorisée (severity/confidence) + suggestions d’actions
- regroupement automatique en incidents
- résumé auto (facts clés) + checklist investigation

### 9.2 “Entity Intelligence”

- pages entités (IP/domain/process/user) avec historique, first/last seen, graph
- scoring entités (pas seulement connexions)

### 9.3 “SOC Integrations Pack”

- packs connecteurs : SIEM (Elastic/Splunk/Sentinel), TI (MISP/OpenCTI), ticketing (TheHive/Jira)
- profils d’environnement : “Home Lab”, “SMB”, “Enterprise”

