# Cloud IAM & Least-Privilege Interview Guide (EN & FR)

A bilingual technical interview guide grounded in **PermGraph IAM** architecture, graph-based access analysis, toxic permission combinations, and cloud privilege-escalation defense.

---

## Part 1 — English Technical Q&A

### Q1. Why model Cloud IAM as a directed graph instead of evaluating flat role lists?
Flat role lists hide **transitive reachability** and **cross-policy interactions**. An identity might hold two seemingly benign custom roles (`ci.deployer` and `iam.serviceAccountUser`), neither of which is `Admin` alone, yet together they create a two-hop escalation path (`Identity -> Role A -> compute.jobs.run` + `Identity -> Role B -> iam.roles.pass -> Admin Workload`). Graph traversal (BFS/DFS over `Identity -> Role -> Policy -> Permission -> Resource`) surfaces both direct reachability and multi-permission escalation primitives.

### Q2. Explain a `PassRole + Compute` privilege-escalation attack and how to mitigate it.
- **Mechanism**: An identity has permission to delegate a service identity (`iam:PassRole` in AWS, `iam.serviceAccounts.actAs` / `iam.roles.pass` in GCP) **and** permission to launch compute or serverless jobs (`ec2:RunInstances`, `lambda:CreateFunction`, `compute.instances.create`, `compute.jobs.run`). The attacker starts a workload attached to an existing over-privileged service account and queries the instance metadata service (IMDS) to obtain that privileged account's short-lived token.
- **Mitigation**:
  1. Scope `PassRole` / `actAs` strictly with resource conditions (`iam:PassedToService`, specific target service account ARNs/emails) rather than `*`.
  2. Apply **Permission Boundaries** (AWS) or **Deny Policies** (GCP) capping the maximum privileges any spawned workload can exercise.
  3. Separate CI/CD deployment identities from IAM delegation roles and monitor unused `PassRole` grants via 90-day telemetry.

### Q3. What are "Toxic Permission Combinations" in Cloud Security (CIEM)?
A toxic combination occurs when a single identity aggregates permissions across distinct security planes that enable an end-to-end attack chain when combined:
- **KMS Decrypt + Prod Data Export**: Defeats encryption-at-rest controls by allowing plaintext exfiltration.
- **Mutating Access + Audit Log Deletion (`logging.sinks.delete`)**: Enables post-exploitation defense evasion.
- **CI/CD Build Trigger + Production Secret Read**: Turns repository PR compromise into production secret leakage.

### Q4. How do you operationalize Least Privilege safely without breaking production workloads?
1. **Observe actual usage telemetry** (CloudTrail / Cloud Audit Logs / IAM Access Analyzer) over a 60–90 day window to identify unused high-privilege bindings (`used_last_90d = 0`).
2. **Simulate before enforcing** (as implemented in `POST /api/policies/simulate-tighten`): compute the exact delta in reachable sensitive resources and eliminated escalation paths in-memory before touching live IAM bindings.
3. **Prioritize risk-weighted cuts**: remove unused escalation primitives (`iam.roles.pass`, `iam.policies.setIamPolicy`) first, then split monolithic legacy roles (`data.powerUser`) into narrow task-scoped roles.

### Q5. How is Blast Exposure quantified in PermGraph IAM?
`iam_analyzer.py` scores each identity from `0` to `100` by combining:
- Weighted sum of reachable permissions (`low=1`, `medium=3`, `high=7`, `critical=12`),
- Weighted sum of reachable resource sensitivities (`low=1` to `critical=10`),
- Escalation & toxic-combo penalties (`+22` for critical escalation chains, `+14` for toxic combinations),
- Hygiene penalties (e.g., `+10` for human identities without MFA).

---

## Partie 2 — Guide d'Entretien Technique en Français

### Q1. Pourquoi modéliser l'IAM Cloud sous forme de graphe orienté plutôt qu'en listes de rôles ?
Une liste plate de rôles masque la **joignabilité transitive** et les **interactions inter-politiques**. Une identité peut détenir deux rôles séparés sans être `Admin` directement, mais leur combinaison (`compute.jobs.run` + `iam.roles.pass`) ouvre un chemin d'escalade critique vers un rôle administrateur. Le parcours de graphe (`Identité -> Rôle -> Politique -> Permission -> Ressource`) révèle immédiatement les chemins complets jusqu'aux ressources sensibles.

### Q2. Expliquez l'escalade de privilèges `PassRole + Compute` et ses parades.
- **Mécanisme** : Une identité peut déléguer un compte de service (`iam:PassRole` sur AWS, `iam.serviceAccounts.actAs` sur GCP) **et** exécuter une charge de calcul (`ec2:RunInstances`, `compute.jobs.run`). Un attaquant lance un conteneur ou une VM avec un compte privilégié attaché, puis récupère le jeton d'accès via le service de métadonnées (IMDS).
- **Remédiation** :
  1. Restreindre `PassRole`/`actAs` à une liste explicite de comptes de service cibles (jamais `*`) et au service consommateur attendu.
  2. Mettre en place des **Permission Boundaries** ou **Deny Policies** pour plafonner les droits effectifs.
  3. Supprimer les rôles de délégation inutilisés détectés par la télémétrie sur 90 jours.

### Q3. Qu'est-ce qu'une « combinaison toxique » en sécurité Cloud (CIEM) ?
C'est l'accumulation sur une même identité de droits issus de plans différents permettant un scénario d'attaque complet :
- **Déchiffrement KMS + Export de base de production** : annule la protection du chiffrement au repos.
- **Droits de modification + Suppression des journaux d'audit (`logging.sinks.delete`)** : permet l'évasion de détection après compromission.

### Q4. Comment appliquer le moindre privilège sans provoquer d'incident en production ?
1. **Corréler avec l'usage réel** sur 60 à 90 jours (CloudTrail / Cloud Audit Logs) pour repérer les permissions dormantes (`used_last_90d = 0`).
2. **Simuler l'impact avant déploiement** (comme `POST /api/policies/simulate-tighten` dans PermGraph IAM) afin de vérifier les chemins d'escalade éliminés et les ressources impactées sans modifier la configuration active.
3. **Procéder par étapes priorisées** : couper d'abord les primitives d'escalade inutilisées (`setIamPolicy`, `PassRole`), puis scinder les rôles monolithiques historiques.

### Q5. Comment mesurer le « Blast Radius / Blast Exposure » d'une identité ?
Dans `iam_analyzer.py`, le score d'exposition (0–100) agrège :
- La criticité des permissions atteignables,
- La sensibilité des ressources cibles (`prod_db`, `kms_secrets`, `iam_control_plane`, `audit_logs`),
- Les pénalités liées aux chaînes d'escalade et combinaisons toxiques,
- Les facteurs d'hygiène (absence de MFA sur les comptes humains).
