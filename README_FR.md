# PermGraph IAM

**Auditeur de Graphe IAM Cloud : Moindre Privilège & Détection d'Escalade de Privilèges (Zéro Dépendance)**

PermGraph IAM modélise les identités cloud, rôles, politiques, permissions et ressources sensibles sous forme d'un graphe d'accès orienté (`Identité -> Rôle -> Politique -> Permission -> Ressource`) afin de détecter les rôles sur-privilégiés, les permissions inutilisées sur 90 jours, les combinaisons toxiques et les chaînes d'escalade de privilèges.

---

## Fonctionnalités Clés

- **Architecture Strictement Zéro Dépendance** :
  - Backend : uniquement la bibliothèque standard Python 3 (`http.server`, `sqlite3`, `json`, `collections`, `threading`, `argparse`, `urllib`, `pathlib`).
  - Frontend : HTML5, CSS3 et JavaScript ES6+ natifs avec un moteur de graphe interactif `<svg>`.
  - Persistance : base SQLite locale (`permgraph.db`) initialisée et pré-remplie automatiquement au démarrage.
- **Détection d'Escalade de Privilèges & Combinaisons Toxiques (`iam_analyzer.py`)** :
  - **Pass-Role + Exécution Compute (`ESC-PASSROLE-COMPUTE`)** : Détecte les identités combinant `iam.roles.pass` / `iam.serviceAccounts.actAs` avec `compute.instances.create` ou `compute.jobs.run`.
  - **Auto-Mutation de Politique IAM (`ESC-POLICY-SELF-MUTATION`)** : Signale les identités non-breakglass possédant `iam.policies.setIamPolicy` ou `iam.roles.update`.
  - **Déchiffrement KMS + Exfiltration DB (`TOXIC-KMS-DATA-EXFIL`)** : Repère les identités pouvant à la fois déchiffrer des clés KMS et lire/exporter des bases de production.
  - **Aveuglement des Journaux d'Audit (`TOXIC-AUDIT-BLINDING`)** : Signale la combinaison d'actions privilégiées et de `logging.sinks.delete`.
  - **Dérive des Permissions Inutilisées (`OVERPRIV-UNUSED-90D`)** : Mesure le ratio d'inutilisation sur 90 jours et classe les suppressions d'arêtes par réduction du rayon d'impact (*blast exposure*).
- **Simulateur What-If de Moindre Privilège** :
  - Supprime des arêtes `identité -> rôle` ou `politique -> permission` en mémoire via `POST /api/policies/simulate-tighten` sans modifier `permgraph.db`, en comparant instantanément avant/après les actions à haut privilège atteignables, les chemins d'escalade éliminés et la baisse du score d'exposition.

---

## Structure du Projet

```text
.
├── run.py                    # Schéma SQLite, jeu de données réaliste, --self-test et serveur
├── server.py                 # API REST ThreadingHTTPServer + fichiers statiques
├── iam_analyzer.py           # Parcours BFS, détection d'escalade, score d'exposition et simulation
├── web/
│   ├── index.html            # Console Web IAM
│   ├── css/style.css         # Thème sombre orienté Cloud Security Operations
│   └── js/app.js             # Graphe <svg> interactif, traçage de chemins et simulateur
├── README.md                 # Documentation anglaise
├── README_FR.md              # Documentation française
└── INTERVIEW_GUIDE_EN_FR.md  # Guide d'entretien bilingue Cloud IAM & Moindre Privilège
```

---

## Démarrage Rapide

### 1. Compiler et exécuter l'auto-test intégré
```bash
python3 -m py_compile run.py server.py iam_analyzer.py
python3 run.py --self-test
```

### 2. Lancer le serveur PermGraph IAM (`127.0.0.1:8106`)
```bash
python3 run.py
```
Ouvrez ensuite `http://127.0.0.1:8106` dans votre navigateur.

### Options CLI
- `--host 127.0.0.1` — Adresse d'écoute (défaut : `127.0.0.1`)
- `--port 8106` — Port HTTP (défaut : `8106`)
- `--db permgraph.db` — Chemin de la base SQLite
- `--reset-db` — Réinitialiser et re-peupler la base SQLite

---

## Référence API REST

| Méthode | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/health` | État du service, connectivité SQLite et compteurs d'entités |
| `GET` | `/api/graph` | Nœuds/arêtes du graphe (filtres `identity_id`, `severity`), findings et recommandations |
| `GET` | `/api/findings` | Chaînes d'escalade, combinaisons toxiques et permissions inutilisées priorisées |
| `GET` | `/api/analytics/blast-exposure` | Score d'exposition 0–100 par identité, exposition des ressources et dérive des rôles |
| `POST` | `/api/policies/simulate-tighten` | Reçoit `{"remove_edges": ["ir-2", "pp-13"], "identity_id": null}` et retourne le comparatif avant/après |

---

## Scénarios Pré-chargés

1. **`sa-github-deploy` (Runner CI/CD)** : Cumule `roles/ci.deployer` (`compute.jobs.run`) et `roles/iam.serviceAccountUser` (`iam.roles.pass`) &rarr; **Escalade Critique Pass-Role**.
2. **`sa-etl-nightly` (Compte de service)** : Rôle historique trop large combinant `db.snapshots.export`, `kms.cryptoKeys.decrypt` inutilisé et `logging.sinks.delete` inutilisé &rarr; **Exfiltration Toxique + Suppression d'Audit**.
3. **`usr-alex-sre` (SRE)** : Détient `compute.instances.create` avec un reliquat `iam.policies.setIamPolicy` &rarr; **Auto-Mutation de Politique IAM**.
4. **`usr-maya-analyst` (Analyste)** : Conserve un rôle `roles/billing.operator` inutilisé &rarr; **Rupture de séparation des tâches (Facturation)**.
5. **`usr-root-breakglass` (Admin Breakglass)** : Référence d'administration protégée par MFA.
6. **`sa-metrics-reader` (Observabilité)** : Référence propre au moindre privilège (0 alerte, 0 % de permissions inutilisées).
