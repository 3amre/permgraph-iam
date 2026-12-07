"""
PermGraph IAM - Database Bootstrap, Realistic Seed Dataset, Self-Test & Server Entrypoint.

Zero-dependency entrypoint using Python 3 standard library only.
Default bind: http://127.0.0.1:8106
"""

import argparse
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import urllib.request

from iam_analyzer import IAMGraphAnalyzer, load_snapshot, simulate_tighten
from server import create_server

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "permgraph.db"

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS identities (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    department TEXT NOT NULL,
    mfa_enabled INTEGER NOT NULL DEFAULT 0,
    last_active_days INTEGER NOT NULL DEFAULT 0,
    description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS roles (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    tier TEXT NOT NULL,
    is_custom INTEGER NOT NULL DEFAULT 0,
    description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS policies (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    scope TEXT NOT NULL,
    managed_by TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS permissions (
    id TEXT PRIMARY KEY,
    action TEXT NOT NULL UNIQUE,
    privilege_level TEXT NOT NULL,
    category TEXT NOT NULL,
    is_escalation_primitive INTEGER NOT NULL DEFAULT 0,
    description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS resources (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    sensitivity TEXT NOT NULL,
    environment TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS identity_roles (
    id TEXT PRIMARY KEY,
    identity_id TEXT NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    granted_by TEXT NOT NULL,
    granted_days_ago INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS role_policies (
    id TEXT PRIMARY KEY,
    role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    policy_id TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS policy_permissions (
    id TEXT PRIMARY KEY,
    policy_id TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    permission_id TEXT NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    condition_expr TEXT NOT NULL DEFAULT '',
    used_last_90d INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS permission_resources (
    id TEXT PRIMARY KEY,
    permission_id TEXT NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    resource_id TEXT NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
    access_mode TEXT NOT NULL
);
"""

DROP_SQL = """
DROP TABLE IF EXISTS permission_resources;
DROP TABLE IF EXISTS policy_permissions;
DROP TABLE IF EXISTS role_policies;
DROP TABLE IF EXISTS identity_roles;
DROP TABLE IF EXISTS resources;
DROP TABLE IF EXISTS permissions;
DROP TABLE IF EXISTS policies;
DROP TABLE IF EXISTS roles;
DROP TABLE IF EXISTS identities;
"""


def init_and_seed_db(db_path: Path, reset: bool = False) -> None:
    """Initialize SQLite schema and populate realistic cloud IAM dataset if empty."""
    conn = sqlite3.connect(str(db_path))
    try:
        if reset:
            conn.executescript(DROP_SQL)
        conn.executescript(SCHEMA_SQL)

        existing = conn.execute("SELECT COUNT(*) FROM identities").fetchone()[0]
        if existing > 0 and not reset:
            return

        identities = [
            (
                "id-ci-runner",
                "sa-github-deploy",
                "ci_runner",
                "Platform",
                0,
                0,
                "GitHub Actions OIDC runner deploying application containers and batch jobs.",
            ),
            (
                "id-etl-sa",
                "sa-etl-nightly",
                "service_account",
                "DataEng",
                0,
                1,
                "Legacy nightly ETL worker extracting warehouse tables and staging snapshots.",
            ),
            (
                "id-analyst",
                "usr-maya-analyst",
                "analyst",
                "Analytics",
                1,
                2,
                "Senior BI analyst with read access plus temporary billing role left attached.",
            ),
            (
                "id-sre",
                "usr-alex-sre",
                "analyst",
                "SRE",
                1,
                0,
                "On-call reliability engineer managing compute fleets and incident remediation.",
            ),
            (
                "id-admin",
                "usr-root-breakglass",
                "admin",
                "Platform",
                1,
                14,
                "Hardware-MFA breakglass organization administrator (audited emergency access).",
            ),
            (
                "id-metrics-sa",
                "sa-metrics-reader",
                "service_account",
                "Observability",
                0,
                0,
                "Least-privilege Prometheus / OpenTelemetry scraper reading metrics only.",
            ),
        ]

        roles = [
            ("role-ci-deployer", "roles/ci.deployer", "operator", 1, "Deploys containers and batch workloads."),
            ("role-iam-helper", "roles/iam.serviceAccountUser", "privileged", 0, "Allows passing service account roles to compute."),
            ("role-data-poweruser", "roles/data.powerUser", "privileged", 1, "Over-broad legacy ETL role mixing DB, KMS, and logging."),
            ("role-analytics-viewer", "roles/analytics.viewer", "read", 0, "Read-only analytical query access."),
            ("role-billing-operator", "roles/billing.operator", "privileged", 0, "Modifies cloud billing budgets and account links."),
            ("role-sre-responder", "roles/sre.responder", "privileged", 1, "Incident response compute + leftover IAM binding policy."),
            ("role-org-admin", "roles/org.admin", "admin", 0, "Full breakglass organizational control plane."),
            ("role-telemetry-reader", "roles/monitoring.viewer", "read", 0, "Scoped read-only observability role."),
        ]

        policies = [
            ("pol-ci-workload", "policy-ci-workload-deploy", "project", "terraform", "Workload execution and artifact publish permissions."),
            ("pol-iam-pass", "policy-iam-role-delegation", "project", "manual-console", "Delegation policy permitting iam.roles.pass."),
            ("pol-etl-broad", "policy-etl-legacy-wildcard", "org", "legacy-script", "Legacy data engineering policy with unpruned KMS/audit rights."),
            ("pol-bi-read", "policy-analytics-readonly", "project", "terraform", "Read-only analytical dataset queries."),
            ("pol-billing-ops", "policy-billing-account-admin", "org", "manual-console", "Billing account and quota modification policy."),
            ("pol-sre-compute", "policy-sre-fleet-ops", "project", "terraform", "Compute provisioning and inspection for SREs."),
            ("pol-sre-iam-drift", "policy-sre-migration-leftover", "project", "manual-console", "Temporary IAM binding edit policy never revoked."),
            ("pol-org-breakglass", "policy-org-admin-full", "org", "bootstrap", "Breakglass full platform administration."),
            ("pol-metrics-min", "policy-metrics-least-priv", "project", "terraform", "Minimal read-only telemetry scrape policy."),
        ]

        permissions = [
            ("perm-iam-pass", "iam.roles.pass", "critical", "iam", 1, "Attach privileged IAM role to a newly launched workload."),
            ("perm-iam-setpolicy", "iam.policies.setIamPolicy", "critical", "iam", 1, "Modify IAM policy bindings across project or org."),
            ("perm-compute-create", "compute.instances.create", "high", "compute", 1, "Provision VM instances with attached service accounts."),
            ("perm-compute-job", "compute.jobs.run", "high", "compute", 1, "Submit serverless/batch compute jobs executing arbitrary code."),
            ("perm-compute-list", "compute.instances.list", "low", "compute", 0, "List running compute instances and metadata."),
            ("perm-kms-decrypt", "kms.cryptoKeys.decrypt", "critical", "kms", 1, "Decrypt data encryption keys and customer secrets."),
            ("perm-db-export", "db.snapshots.export", "high", "data", 0, "Export production database snapshots to external buckets."),
            ("perm-db-read", "db.instances.read", "medium", "data", 0, "Read analytical replica and production schema records."),
            ("perm-storage-get", "storage.objects.get", "medium", "data", 0, "Download objects from cloud storage buckets."),
            ("perm-logs-delete", "logging.sinks.delete", "critical", "logging", 1, "Delete or disable centralized cloud audit log sinks."),
            ("perm-billing-upd", "billing.accounts.update", "high", "billing", 0, "Modify billing accounts, payment links, and spend limits."),
            ("perm-metrics-read", "monitoring.timeSeries.list", "low", "logging", 0, "Read time-series observability metrics."),
        ]

        resources = [
            ("res-prod-db", "prod-postgres-customers", "prod_db", "critical", "prod", "Primary production customer & transaction database."),
            ("res-kms-secrets", "prod-kms-vault-keys", "kms_secrets", "critical", "prod", "Hardware-backed KMS master keys & application secrets."),
            ("res-billing", "org-billing-account-01", "billing", "high", "shared", "Corporate cloud billing account & quota controller."),
            ("res-audit-logs", "central-siem-audit-logs", "audit_logs", "critical", "shared", "Immutable-intended SIEM & CloudTrail/Audit log sinks."),
            ("res-compute-fleet", "prod-k8s-compute-fleet", "compute_fleet", "high", "prod", "Production Kubernetes nodes and batch worker pool."),
            ("res-iam-plane", "org-iam-control-plane", "iam_control_plane", "critical", "shared", "Organization-wide IAM roles, policies, and bindings."),
            ("res-ci-artifacts", "ci-artifact-registry", "ci_artifacts", "medium", "shared", "Container image registry and build cache."),
        ]

        identity_roles = [
            ("ir-1", "id-ci-runner", "role-ci-deployer", "terraform", 120),
            ("ir-2", "id-ci-runner", "role-iam-helper", "admin-hotfix", 45),
            ("ir-3", "id-etl-sa", "role-data-poweruser", "legacy-bootstrap", 410),
            ("ir-4", "id-analyst", "role-analytics-viewer", "okta-scim", 210),
            ("ir-5", "id-analyst", "role-billing-operator", "ticket-fin-884", 98),
            ("ir-6", "id-sre", "role-sre-responder", "terraform", 180),
            ("ir-7", "id-admin", "role-org-admin", "bootstrap", 730),
            ("ir-8", "id-metrics-sa", "role-telemetry-reader", "terraform", 90),
        ]

        role_policies = [
            ("rp-1", "role-ci-deployer", "pol-ci-workload"),
            ("rp-2", "role-iam-helper", "pol-iam-pass"),
            ("rp-3", "role-data-poweruser", "pol-etl-broad"),
            ("rp-4", "role-analytics-viewer", "pol-bi-read"),
            ("rp-5", "role-billing-operator", "pol-billing-ops"),
            ("rp-6", "role-sre-responder", "pol-sre-compute"),
            ("rp-7", "role-sre-responder", "pol-sre-iam-drift"),
            ("rp-8", "role-org-admin", "pol-org-breakglass"),
            ("rp-9", "role-telemetry-reader", "pol-metrics-min"),
        ]

        policy_permissions = [
            # CI Deployer
            ("pp-1", "pol-ci-workload", "perm-compute-job", "", 1),
            ("pp-2", "pol-ci-workload", "perm-storage-get", "", 1),
            ("pp-3", "pol-ci-workload", "perm-compute-create", "", 0),
            # IAM Helper (escalation enabler)
            ("pp-4", "pol-iam-pass", "perm-iam-pass", "", 0),
            # ETL Broad Legacy
            ("pp-5", "pol-etl-broad", "perm-db-export", "", 1),
            ("pp-6", "pol-etl-broad", "perm-storage-get", "", 1),
            ("pp-7", "pol-etl-broad", "perm-kms-decrypt", "", 0),
            ("pp-8", "pol-etl-broad", "perm-logs-delete", "", 0),
            # Analytics Viewer
            ("pp-9", "pol-bi-read", "perm-db-read", "env == 'prod-replica'", 1),
            # Billing Operator (left attached to analyst)
            ("pp-10", "pol-billing-ops", "perm-billing-upd", "", 0),
            # SRE Responder
            ("pp-11", "pol-sre-compute", "perm-compute-list", "", 1),
            ("pp-12", "pol-sre-compute", "perm-compute-create", "", 1),
            ("pp-13", "pol-sre-iam-drift", "perm-iam-setpolicy", "", 0),
            # Org Admin Breakglass
            ("pp-14", "pol-org-breakglass", "perm-iam-setpolicy", "mfa == true", 1),
            ("pp-15", "pol-org-breakglass", "perm-iam-pass", "mfa == true", 1),
            ("pp-16", "pol-org-breakglass", "perm-kms-decrypt", "mfa == true", 1),
            ("pp-17", "pol-org-breakglass", "perm-billing-upd", "mfa == true", 1),
            ("pp-18", "pol-org-breakglass", "perm-logs-delete", "mfa == true", 0),
            # Metrics Collector (clean)
            ("pp-19", "pol-metrics-min", "perm-metrics-read", "", 1),
        ]

        permission_resources = [
            ("pr-1", "perm-iam-pass", "res-iam-plane", "delegate"),
            ("pr-2", "perm-iam-setpolicy", "res-iam-plane", "admin"),
            ("pr-3", "perm-compute-create", "res-compute-fleet", "write"),
            ("pr-4", "perm-compute-job", "res-compute-fleet", "execute"),
            ("pr-5", "perm-compute-list", "res-compute-fleet", "read"),
            ("pr-6", "perm-kms-decrypt", "res-kms-secrets", "decrypt"),
            ("pr-7", "perm-db-export", "res-prod-db", "export"),
            ("pr-8", "perm-db-read", "res-prod-db", "read"),
            ("pr-9", "perm-storage-get", "res-ci-artifacts", "read"),
            ("pr-10", "perm-logs-delete", "res-audit-logs", "delete"),
            ("pr-11", "perm-billing-upd", "res-billing", "write"),
            ("pr-12", "perm-metrics-read", "res-compute-fleet", "read"),
        ]

        conn.executemany(
            "INSERT INTO identities VALUES (?, ?, ?, ?, ?, ?, ?)",
            identities,
        )
        conn.executemany(
            "INSERT INTO roles VALUES (?, ?, ?, ?, ?)",
            roles,
        )
        conn.executemany(
            "INSERT INTO policies VALUES (?, ?, ?, ?, ?)",
            policies,
        )
        conn.executemany(
            "INSERT INTO permissions VALUES (?, ?, ?, ?, ?, ?)",
            permissions,
        )
        conn.executemany(
            "INSERT INTO resources VALUES (?, ?, ?, ?, ?, ?)",
            resources,
        )
        conn.executemany(
            "INSERT INTO identity_roles VALUES (?, ?, ?, ?, ?)",
            identity_roles,
        )
        conn.executemany(
            "INSERT INTO role_policies VALUES (?, ?, ?)",
            role_policies,
        )
        conn.executemany(
            "INSERT INTO policy_permissions VALUES (?, ?, ?, ?, ?)",
            policy_permissions,
        )
        conn.executemany(
            "INSERT INTO permission_resources VALUES (?, ?, ?, ?)",
            permission_resources,
        )
        conn.commit()
    finally:
        conn.close()


def run_self_test() -> None:
    """Execute end-to-end SQLite, graph analyzer, simulation, and HTTP API verification."""
    print("[PermGraph IAM] Running zero-dependency self-test suite...")
    with tempfile.TemporaryDirectory() as tmpdir:
        test_db = Path(tmpdir) / "self_test_permgraph.db"
        init_and_seed_db(test_db, reset=True)

        conn = sqlite3.connect(str(test_db))
        try:
            snapshot = load_snapshot(conn)
        finally:
            conn.close()

        analyzer = IAMGraphAnalyzer(snapshot)
        analysis = analyzer.analyze_all()
        summary = analysis["summary"]

        assert summary["total_identities"] == 6, f"Expected 6 identities, got {summary['total_identities']}"
        assert summary["escalation_paths_count"] >= 2, (
            f"Expected >= 2 privilege escalation chains, got {summary['escalation_paths_count']}"
        )
        assert summary["toxic_combos_count"] >= 2, (
            f"Expected >= 2 toxic combos, got {summary['toxic_combos_count']}"
        )
        rule_ids = {f["rule_id"] for f in analysis["findings"]}
        assert "ESC-PASSROLE-COMPUTE" in rule_ids, "Missing ESC-PASSROLE-COMPUTE finding"
        assert "ESC-POLICY-SELF-MUTATION" in rule_ids, "Missing ESC-POLICY-SELF-MUTATION finding"
        assert "TOXIC-KMS-DATA-EXFIL" in rule_ids, "Missing TOXIC-KMS-DATA-EXFIL finding"
        assert "TOXIC-AUDIT-BLINDING" in rule_ids, "Missing TOXIC-AUDIT-BLINDING finding"

        # Verify least-privilege simulation removes Pass-Role escalation for sa-github-deploy
        sim = simulate_tighten(snapshot, remove_edges=["ir-2", "pp-13", "pp-7", "pp-8", "ir-5"])
        assert sim["delta"]["escalations_eliminated"] >= 2, "Simulation failed to eliminate escalation paths"
        assert sim["delta"]["high_priv_actions_reduced"] > 0, "Simulation failed to reduce high-priv actions"

        # Verify HTTP server endpoints over loopback
        srv = create_server(db_path=test_db, host="127.0.0.1", port=0, quiet=True)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{port}"

            with urllib.request.urlopen(f"{base}/api/health", timeout=5) as resp:
                assert resp.status == 200
                health = json.loads(resp.read().decode("utf-8"))
                assert health["status"] == "ok"

            with urllib.request.urlopen(f"{base}/api/graph", timeout=5) as resp:
                assert resp.status == 200
                graph = json.loads(resp.read().decode("utf-8"))
                assert len(graph["nodes"]) > 10 and len(graph["edges"]) > 10

            with urllib.request.urlopen(f"{base}/api/findings", timeout=5) as resp:
                assert resp.status == 200
                findings_res = json.loads(resp.read().decode("utf-8"))
                assert findings_res["total"] >= 5

            with urllib.request.urlopen(f"{base}/api/analytics/blast-exposure", timeout=5) as resp:
                assert resp.status == 200
                blast = json.loads(resp.read().decode("utf-8"))
                assert len(blast["identities"]) == 6

            req = urllib.request.Request(
                f"{base}/api/policies/simulate-tighten",
                data=json.dumps({"remove_edges": ["ir-2", "pp-13"]}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                assert resp.status == 200
                sim_res = json.loads(resp.read().decode("utf-8"))
                assert sim_res["delta"]["escalations_eliminated"] >= 2

            with urllib.request.urlopen(f"{base}/", timeout=5) as resp:
                assert resp.status == 200
                html = resp.read().decode("utf-8")
                assert "PermGraph IAM" in html
        finally:
            srv.shutdown()
            srv.server_close()

    print(
        "[PermGraph IAM] SELF-TEST PASSED: "
        f"identities={summary['total_identities']}, "
        f"findings={summary['total_findings']}, "
        f"escalations={summary['escalation_paths_count']}, "
        f"sim_escalations_eliminated={sim['delta']['escalations_eliminated']}, "
        f"sim_high_priv_reduced={sim['delta']['high_priv_actions_reduced']}."
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="PermGraph IAM - Zero-Dependency Permission Graph Auditor")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8106, help="Bind port (default: 8106)")
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH), help="SQLite database path")
    parser.add_argument("--reset-db", action="store_true", help="Drop and re-seed SQLite database")
    parser.add_argument("--self-test", action="store_true", help="Run automated verification suite and exit")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return

    db_path = Path(args.db).resolve()
    init_and_seed_db(db_path, reset=args.reset_db)

    srv = create_server(db_path=db_path, host=args.host, port=args.port, quiet=False)
    print(f"[PermGraph IAM] Database ready: {db_path}")
    print(f"[PermGraph IAM] Listening on http://{args.host}:{args.port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[PermGraph IAM] Shutting down cleanly.")
    finally:
        srv.shutdown()
        srv.server_close()


if __name__ == "__main__":
    main()
