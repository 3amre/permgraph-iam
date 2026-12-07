# PermGraph IAM

**Zero-Dependency Cloud IAM Least-Privilege & Privilege-Escalation Graph Auditor**

PermGraph IAM models cloud identities, roles, policies, permissions, and sensitive resources as a directed access graph (`Identity -> Role -> Policy -> Permission -> Resource`) to detect over-privileged assignments, unused 90-day permission drift, toxic permission combinations, and multi-step privilege-escalation chains.

---

## Key Features

- **Strict Zero-Dependency Stack**:
  - Backend: Python 3 standard library only (`http.server`, `sqlite3`, `json`, `collections`, `threading`, `argparse`, `urllib`, `pathlib`).
  - Frontend: Vanilla HTML5, CSS3, and ES6+ JavaScript with an interactive `<svg>` graph engine.
  - Persistence: Local SQLite (`permgraph.db`) automatically initialized and seeded on startup.
- **Privilege-Escalation & Toxic-Combo Detection (`iam_analyzer.py`)**:
  - **Pass-Role + Workload Execution (`ESC-PASSROLE-COMPUTE`)**: Detects identities combining `iam.roles.pass` / `iam.serviceAccounts.actAs` with `compute.instances.create` or `compute.jobs.run`.
  - **IAM Policy Self-Mutation (`ESC-POLICY-SELF-MUTATION`)**: Flags non-breakglass identities holding `iam.policies.setIamPolicy` or `iam.roles.update`.
  - **KMS Decrypt + Prod Data Exfiltration (`TOXIC-KMS-DATA-EXFIL`)**: Identifies identities able to both decrypt KMS keys and read/export production databases.
  - **Audit-Log Blinding (`TOXIC-AUDIT-BLINDING`)**: Flags `logging.sinks.delete` combined with high-privilege resource access.
  - **Unused Privilege Drift (`OVERPRIV-UNUSED-90D`)**: Tracks permissions unused over the last 90 days and ranks edge removals by blast-exposure reduction.
- **What-If Least-Privilege Simulator**:
  - Remove `identity -> role` or `policy -> permission` edges in-memory via `POST /api/policies/simulate-tighten` without mutating `permgraph.db`, immediately comparing before/after reachable high-privilege actions, eliminated escalation paths, and blast-exposure deltas.

---

## Project Structure

```text
.
├── run.py                    # SQLite schema, realistic seed data, --self-test & server bootstrap
├── server.py                 # ThreadingHTTPServer REST API + static file server
├── iam_analyzer.py           # Graph traversal, escalation detection, blast scoring & simulator
├── web/
│   ├── index.html            # IAM Graph Console UI
│   ├── css/style.css         # Dark CloudSec UI styling
│   └── js/app.js             # Interactive <svg> graph, path tracer & simulation client
├── README.md                 # English documentation
├── README_FR.md              # French documentation
└── INTERVIEW_GUIDE_EN_FR.md  # Bilingual Cloud IAM & Least-Privilege interview guide
```

---

## Quickstart

### 1. Verify syntax & run automated self-test
```bash
python3 -m py_compile run.py server.py iam_analyzer.py
python3 run.py --self-test
```

### 2. Start the PermGraph IAM server (`127.0.0.1:8106`)
```bash
python3 run.py
```
Then open `http://127.0.0.1:8106` in your browser.

### Optional CLI flags
- `--host 127.0.0.1` — Bind address (default: `127.0.0.1`)
- `--port 8106` — Port number (default: `8106`)
- `--db permgraph.db` — SQLite file path
- `--reset-db` — Drop and re-seed the SQLite database

---

## REST API Reference

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Service status, DB connectivity, and entity counts |
| `GET` | `/api/graph` | Graph nodes/edges (`identity_id`, `severity` optional query filters), findings, and recommendations |
| `GET` | `/api/findings` | Prioritized escalation chains, toxic combinations, and unused-privilege findings |
| `GET` | `/api/analytics/blast-exposure` | Per-identity 0–100 blast scores, resource sensitivity exposure, and role unused drift |
| `POST` | `/api/policies/simulate-tighten` | Accepts `{"remove_edges": ["ir-2", "pp-13"], "identity_id": null}` and returns before/after metrics and updated graph |

### Example Simulation Request
```bash
curl -s -X POST http://127.0.0.1:8106/api/policies/simulate-tighten \
  -H "Content-Type: application/json" \
  -d '{"remove_edges": ["ir-2", "pp-13", "pp-7", "pp-8"]}'
```

---

## Seeded Scenarios

1. **`sa-github-deploy` (CI/CD Runner)**: Combines `roles/ci.deployer` (`compute.jobs.run`) with accidentally attached `roles/iam.serviceAccountUser` (`iam.roles.pass`) &rarr; **Critical Pass-Role Escalation**.
2. **`sa-etl-nightly` (Service Account)**: Over-broad legacy role mixing `db.snapshots.export`, unused `kms.cryptoKeys.decrypt`, and unused `logging.sinks.delete` &rarr; **Toxic Exfiltration + Audit Blinding**.
3. **`usr-alex-sre` (SRE)**: Holds `compute.instances.create` plus leftover `iam.policies.setIamPolicy` &rarr; **Critical IAM Policy Self-Mutation**.
4. **`usr-maya-analyst` (Analyst)**: Retains unused `roles/billing.operator` alongside read-only analytics &rarr; **Separation-of-Duties / Billing Exposure**.
5. **`usr-root-breakglass` (Breakglass Admin)**: MFA-enforced baseline admin for blast-radius comparison.
6. **`sa-metrics-reader` (Observability)**: Clean least-privilege baseline (0 findings, 0% unused permissions).
