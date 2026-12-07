"""
PermGraph IAM - Core Graph Traversal, Privilege-Escalation & Least-Privilege Engine.

Zero-dependency implementation using only Python 3 standard library.
Traverses:
    Identity -> Role -> Policy -> Permission -> Resource
Detects:
    - Multi-step privilege-escalation chains (e.g., pass-role + compute/job execution)
    - IAM policy self-mutation primitives
    - Toxic permission combinations (KMS decrypt + DB export, audit log blinding)
    - Over-privileged roles & unused permission bloat (90-day telemetry)
Simulates:
    - Removing role/policy/permission edges and recomputing reachable high-privilege
      actions, escalation chains, and blast-exposure deltas without mutating SQLite.
"""

from collections import defaultdict, deque
import sqlite3
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

PRIV_WEIGHTS = {
    "low": 1,
    "medium": 3,
    "high": 7,
    "critical": 12,
}

SENSITIVITY_WEIGHTS = {
    "low": 1,
    "medium": 3,
    "high": 6,
    "critical": 10,
}

HIGH_PRIV_LEVELS = {"high", "critical"}
SENSITIVE_RESOURCE_LEVELS = {"high", "critical"}


def load_snapshot(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Load the full IAM graph snapshot from SQLite into memory."""
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    def fetch_all(query: str) -> List[Dict[str, Any]]:
        return [dict(row) for row in cur.execute(query).fetchall()]

    return {
        "identities": {r["id"]: r for r in fetch_all("SELECT * FROM identities ORDER BY id")},
        "roles": {r["id"]: r for r in fetch_all("SELECT * FROM roles ORDER BY id")},
        "policies": {r["id"]: r for r in fetch_all("SELECT * FROM policies ORDER BY id")},
        "permissions": {r["id"]: r for r in fetch_all("SELECT * FROM permissions ORDER BY id")},
        "resources": {r["id"]: r for r in fetch_all("SELECT * FROM resources ORDER BY id")},
        "identity_roles": fetch_all("SELECT * FROM identity_roles ORDER BY id"),
        "role_policies": fetch_all("SELECT * FROM role_policies ORDER BY id"),
        "policy_permissions": fetch_all("SELECT * FROM policy_permissions ORDER BY id"),
        "permission_resources": fetch_all("SELECT * FROM permission_resources ORDER BY id"),
    }


def _normalize_removals(remove_edges: Optional[Iterable[Any]]) -> Dict[str, Set[str]]:
    """
    Normalize edge removal specifications into ID sets and composite keys.
    Accepts:
      - string edge IDs: 'ir-1', 'rp-2', 'pp-3', 'pr-4', or 'role_perm:<role_id>:<perm_id>'
      - dicts: {'edge_id': ...} or {'edge_type': ..., 'source_id': ..., 'target_id': ...}
    """
    removed_ids: Set[str] = set()
    removed_pairs: Set[Tuple[str, str, str]] = set()

    if not remove_edges:
        return {"ids": removed_ids, "pairs": removed_pairs}

    for item in remove_edges:
        if isinstance(item, str):
            val = item.strip()
            if not val:
                continue
            if val.startswith("role_perm:") and val.count(":") >= 2:
                _, src, tgt = val.split(":", 2)
                removed_pairs.add(("role_permission", src, tgt))
            else:
                removed_ids.add(val)
        elif isinstance(item, dict):
            edge_id = item.get("edge_id") or item.get("id")
            if edge_id:
                edge_id_str = str(edge_id).strip()
                if edge_id_str.startswith("role_perm:") and edge_id_str.count(":") >= 2:
                    _, src, tgt = edge_id_str.split(":", 2)
                    removed_pairs.add(("role_permission", src, tgt))
                else:
                    removed_ids.add(edge_id_str)
            edge_type = item.get("edge_type")
            src_id = item.get("source_id")
            tgt_id = item.get("target_id")
            if edge_type and src_id and tgt_id:
                removed_pairs.add((str(edge_type), str(src_id), str(tgt_id)))

    return {"ids": removed_ids, "pairs": removed_pairs}


class IAMGraphAnalyzer:
    """In-memory graph analyzer over a PermGraph IAM snapshot."""

    def __init__(self, snapshot: Dict[str, Any], remove_edges: Optional[Iterable[Any]] = None):
        self.snapshot = snapshot
        self.identities: Dict[str, Dict[str, Any]] = snapshot["identities"]
        self.roles: Dict[str, Dict[str, Any]] = snapshot["roles"]
        self.policies: Dict[str, Dict[str, Any]] = snapshot["policies"]
        self.permissions: Dict[str, Dict[str, Any]] = snapshot["permissions"]
        self.resources: Dict[str, Dict[str, Any]] = snapshot["resources"]

        removals = _normalize_removals(remove_edges)
        self.removed_ids = removals["ids"]
        self.removed_pairs = removals["pairs"]

        # Track active vs removed edges for simulation visualization
        self.identity_roles_all = snapshot["identity_roles"]
        self.role_policies_all = snapshot["role_policies"]
        self.policy_permissions_all = snapshot["policy_permissions"]
        self.permission_resources_all = snapshot["permission_resources"]

        self.active_identity_roles = [
            e for e in self.identity_roles_all
            if not self._is_removed("identity_role", e["id"], e["identity_id"], e["role_id"])
        ]
        self.active_role_policies = [
            e for e in self.role_policies_all
            if not self._is_removed("role_policy", e["id"], e["role_id"], e["policy_id"])
        ]
        self.active_policy_permissions = [
            e for e in self.policy_permissions_all
            if not self._is_removed("policy_permission", e["id"], e["policy_id"], e["permission_id"])
        ]
        self.active_permission_resources = [
            e for e in self.permission_resources_all
            if not self._is_removed("permission_resource", e["id"], e["permission_id"], e["resource_id"])
        ]

        # Build adjacency indices for active graph
        self.id_to_roles: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for e in self.active_identity_roles:
            self.id_to_roles[e["identity_id"]].append(e)

        self.role_to_policies: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for e in self.active_role_policies:
            self.role_to_policies[e["role_id"]].append(e)

        self.policy_to_perms: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for e in self.active_policy_permissions:
            self.policy_to_perms[e["policy_id"]].append(e)

        self.perm_to_resources: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for e in self.active_permission_resources:
            self.perm_to_resources[e["permission_id"]].append(e)

        # Also map active role -> permission edges (considering role_permission pair removals)
        self.role_to_perm_bindings: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for role_id, rp_edges in self.role_to_policies.items():
            for rp in rp_edges:
                policy_id = rp["policy_id"]
                for pp in self.policy_to_perms.get(policy_id, []):
                    perm_id = pp["permission_id"]
                    if ("role_permission", role_id, perm_id) in self.removed_pairs:
                        continue
                    self.role_to_perm_bindings[role_id].append({
                        "role_id": role_id,
                        "policy_id": policy_id,
                        "permission_id": perm_id,
                        "rp_id": rp["id"],
                        "pp_id": pp["id"],
                        "used_last_90d": bool(pp["used_last_90d"]),
                        "condition_expr": pp.get("condition_expr") or "",
                    })

    def _is_removed(self, edge_type: str, edge_id: str, src: str, tgt: str) -> bool:
        if edge_id in self.removed_ids:
            return True
        if (edge_type, src, tgt) in self.removed_pairs:
            return True
        return False

    def traverse_identity(self, identity_id: str) -> Dict[str, Any]:
        """
        Perform BFS traversal from an identity through Roles -> Policies -> Permissions -> Resources.
        Returns reachable sets, witness paths, usage telemetry, and high-privilege action pairs.
        """
        identity = self.identities[identity_id]
        reachable_roles: Set[str] = set()
        reachable_policies: Set[str] = set()
        reachable_perms: Set[str] = set()
        reachable_resources: Set[str] = set()

        perm_witness_paths: Dict[str, List[List[str]]] = defaultdict(list)
        perm_usage: Dict[str, bool] = {}
        perm_binding_edges: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        high_priv_action_pairs: Set[Tuple[str, str]] = set()
        resource_access_paths: List[Dict[str, Any]] = []

        # BFS queue items: (layer, node_id, path_nodes, edge_chain)
        queue: deque = deque()
        for ir in self.id_to_roles.get(identity_id, []):
            role_id = ir["role_id"]
            if role_id not in self.roles:
                continue
            reachable_roles.add(role_id)
            queue.append(("role", role_id, [identity_id, role_id], [{"edge_type": "identity_role", "edge_id": ir["id"]}]))

        while queue:
            layer, node_id, path_nodes, edge_chain = queue.popleft()
            if layer == "role":
                for binding in self.role_to_perm_bindings.get(node_id, []):
                    pol_id = binding["policy_id"]
                    perm_id = binding["permission_id"]
                    if pol_id in self.policies:
                        reachable_policies.add(pol_id)
                    if perm_id not in self.permissions:
                        continue
                    reachable_perms.add(perm_id)
                    used = binding["used_last_90d"]
                    perm_usage[perm_id] = perm_usage.get(perm_id, False) or used
                    new_path = path_nodes + [pol_id, perm_id]
                    if len(perm_witness_paths[perm_id]) < 4:
                        perm_witness_paths[perm_id].append(new_path)
                    perm_binding_edges[perm_id].append({
                        **edge_chain[0],
                        "rp_id": binding["rp_id"],
                        "pp_id": binding["pp_id"],
                        "role_id": node_id,
                        "policy_id": pol_id,
                        "used_last_90d": used,
                    })
                    queue.append((
                        "permission",
                        perm_id,
                        new_path,
                        edge_chain + [
                            {"edge_type": "role_policy", "edge_id": binding["rp_id"]},
                            {"edge_type": "policy_permission", "edge_id": binding["pp_id"]},
                        ],
                    ))
            elif layer == "permission":
                perm_obj = self.permissions[node_id]
                for pr in self.perm_to_resources.get(node_id, []):
                    res_id = pr["resource_id"]
                    if res_id not in self.resources:
                        continue
                    res_obj = self.resources[res_id]
                    reachable_resources.add(res_id)
                    if (
                        perm_obj["privilege_level"] in HIGH_PRIV_LEVELS
                        or res_obj["sensitivity"] in SENSITIVE_RESOURCE_LEVELS
                    ):
                        high_priv_action_pairs.add((node_id, res_id))
                    resource_access_paths.append({
                        "path": path_nodes + [res_id],
                        "permission_id": node_id,
                        "action": perm_obj["action"],
                        "privilege_level": perm_obj["privilege_level"],
                        "resource_id": res_id,
                        "resource_name": res_obj["name"],
                        "resource_sensitivity": res_obj["sensitivity"],
                        "access_mode": pr["access_mode"],
                        "edges": edge_chain + [{"edge_type": "permission_resource", "edge_id": pr["id"]}],
                    })

        # Compute usage statistics over active role->policy->permission bindings
        total_bindings = 0
        used_bindings = 0
        unused_bindings = 0
        unused_high_priv_perms = []

        for perm_id in sorted(reachable_perms):
            total_bindings += 1
            if perm_usage.get(perm_id, False):
                used_bindings += 1
            else:
                unused_bindings += 1
                if self.permissions[perm_id]["privilege_level"] in HIGH_PRIV_LEVELS:
                    unused_high_priv_perms.append(perm_id)

        unused_ratio = round((unused_bindings / total_bindings) * 100.0, 1) if total_bindings else 0.0

        return {
            "identity": identity,
            "reachable_roles": sorted(reachable_roles),
            "reachable_policies": sorted(reachable_policies),
            "reachable_permissions": sorted(reachable_perms),
            "reachable_resources": sorted(reachable_resources),
            "perm_witness_paths": dict(perm_witness_paths),
            "perm_usage": perm_usage,
            "perm_binding_edges": dict(perm_binding_edges),
            "high_priv_action_pairs": sorted(high_priv_action_pairs),
            "reachable_high_priv_actions": len(high_priv_action_pairs),
            "resource_access_paths": resource_access_paths,
            "total_permissions": total_bindings,
            "used_permissions": used_bindings,
            "unused_permissions": unused_bindings,
            "unused_ratio": unused_ratio,
            "unused_high_priv_perms": unused_high_priv_perms,
        }

    def detect_findings_for_identity(self, trav: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Detect privilege-escalation chains, toxic combinations, and excessive permissions for an identity."""
        identity = trav["identity"]
        id_id = identity["id"]
        is_breakglass_admin = identity["kind"] == "admin"
        perms_by_action: Dict[str, Dict[str, Any]] = {
            self.permissions[pid]["action"]: self.permissions[pid]
            for pid in trav["reachable_permissions"]
        }
        findings: List[Dict[str, Any]] = []

        def witness_for(action: str) -> List[str]:
            perm = perms_by_action.get(action)
            if not perm:
                return []
            paths = trav["perm_witness_paths"].get(perm["id"], [])
            return paths[0] if paths else [id_id, perm["id"]]

        def binding_remediation_for(action: str) -> List[Dict[str, str]]:
            perm = perms_by_action.get(action)
            if not perm:
                return []
            edges = trav["perm_binding_edges"].get(perm["id"], [])
            rems = []
            seen = set()
            for e in edges:
                pp_id = e["pp_id"]
                if pp_id not in seen:
                    seen.add(pp_id)
                    rems.append({
                        "edge_id": pp_id,
                        "edge_type": "policy_permission",
                        "label": f"Remove {action} from {self.policies[e['policy_id']]['name']}",
                        "role_edge_id": e["edge_id"],
                        "role_label": f"Detach {self.roles[e['role_id']]['name']} from {identity['name']}",
                    })
            return rems

        # 1. Pass-Role + Compute/Job Execution Escalation
        pass_actions = [a for a in ("iam.roles.pass", "iam.serviceAccounts.actAs") if a in perms_by_action]
        exec_actions = [
            a for a in ("compute.instances.create", "compute.jobs.run", "serverless.functions.deploy")
            if a in perms_by_action
        ]
        if pass_actions and exec_actions and not is_breakglass_admin:
            p_act = pass_actions[0]
            e_act = exec_actions[0]
            p_id = perms_by_action[p_act]["id"]
            e_id = perms_by_action[e_act]["id"]
            findings.append({
                "id": f"FIND-ESC-PASSROLE-{id_id}",
                "rule_id": "ESC-PASSROLE-COMPUTE",
                "category": "privilege_escalation",
                "severity": "critical",
                "title": f"Pass-Role + Workload Execution Escalation ({identity['name']})",
                "identity_id": id_id,
                "identity_name": identity["name"],
                "description": (
                    f"{identity['name']} combines `{p_act}` with `{e_act}`, enabling an attacker "
                    f"to launch a privileged workload carrying an admin or KMS service account and "
                    f"mint elevated credentials via metadata token exchange."
                ),
                "trigger_actions": [p_act, e_act],
                "trigger_permission_ids": [p_id, e_id],
                "witness_paths": [witness_for(p_act), witness_for(e_act)],
                "escalation_target": "role-org-admin / iam_control_plane",
                "remediations": binding_remediation_for(p_act) + binding_remediation_for(e_act),
            })

        # 2. Direct IAM Policy Self-Mutation
        mutate_actions = [a for a in ("iam.policies.setIamPolicy", "iam.roles.update") if a in perms_by_action]
        if mutate_actions and not is_breakglass_admin:
            m_act = mutate_actions[0]
            m_id = perms_by_action[m_act]["id"]
            findings.append({
                "id": f"FIND-ESC-SELFMOD-{id_id}",
                "rule_id": "ESC-POLICY-SELF-MUTATION",
                "category": "privilege_escalation",
                "severity": "critical",
                "title": f"IAM Policy Self-Mutation Path ({identity['name']})",
                "identity_id": id_id,
                "identity_name": identity["name"],
                "description": (
                    f"{identity['name']} can invoke `{m_act}`, allowing direct modification of "
                    f"IAM bindings to grant itself Owner/Admin privileges."
                ),
                "trigger_actions": [m_act],
                "trigger_permission_ids": [m_id],
                "witness_paths": [witness_for(m_act)],
                "escalation_target": "iam_control_plane (Arbitrary Admin Grant)",
                "remediations": binding_remediation_for(m_act),
            })

        # 3. Toxic Combination: KMS Decrypt + Production Data Export/Read
        kms_actions = [a for a in ("kms.cryptoKeys.decrypt", "secrets.versions.access") if a in perms_by_action]
        data_actions = [a for a in ("db.snapshots.export", "storage.objects.get", "db.instances.read") if a in perms_by_action]
        if kms_actions and data_actions and not is_breakglass_admin:
            k_act = kms_actions[0]
            d_act = data_actions[0]
            findings.append({
                "id": f"FIND-TOXIC-EXFIL-{id_id}",
                "rule_id": "TOXIC-KMS-DATA-EXFIL",
                "category": "toxic_combination",
                "severity": "high",
                "title": f"Toxic Combo: KMS Decrypt + Prod Data Access ({identity['name']})",
                "identity_id": id_id,
                "identity_name": identity["name"],
                "description": (
                    f"{identity['name']} holds both `{k_act}` and `{d_act}`. Compromise of this "
                    f"identity enables reading and decrypting sensitive production datasets in plaintext."
                ),
                "trigger_actions": [k_act, d_act],
                "trigger_permission_ids": [perms_by_action[k_act]["id"], perms_by_action[d_act]["id"]],
                "witness_paths": [witness_for(k_act), witness_for(d_act)],
                "escalation_target": "prod_db + kms_secrets (Plaintext Exfiltration)",
                "remediations": binding_remediation_for(k_act) + binding_remediation_for(d_act),
            })

        # 4. Toxic Combination: Audit Log Blinding + Privileged Access
        audit_blind_actions = [a for a in ("logging.sinks.delete",) if a in perms_by_action]
        if audit_blind_actions and trav["reachable_high_priv_actions"] > 0 and not is_breakglass_admin:
            a_act = audit_blind_actions[0]
            findings.append({
                "id": f"FIND-TOXIC-AUDIT-{id_id}",
                "rule_id": "TOXIC-AUDIT-BLINDING",
                "category": "toxic_combination",
                "severity": "high",
                "title": f"Audit-Log Blinding Capability ({identity['name']})",
                "identity_id": id_id,
                "identity_name": identity["name"],
                "description": (
                    f"{identity['name']} can invoke `{a_act}` alongside privileged resource actions, "
                    f"enabling an attacker to suppress forensic telemetry during lateral movement."
                ),
                "trigger_actions": [a_act],
                "trigger_permission_ids": [perms_by_action[a_act]["id"]],
                "witness_paths": [witness_for(a_act)],
                "escalation_target": "audit_logs (Telemetry Suppression)",
                "remediations": binding_remediation_for(a_act),
            })

        # 5. Non-Finance Billing Hijack Exposure
        if "billing.accounts.update" in perms_by_action and identity["department"] not in ("Finance", "Platform"):
            b_act = "billing.accounts.update"
            findings.append({
                "id": f"FIND-OVERPRIV-BILLING-{id_id}",
                "rule_id": "EXCESS-BILLING-CONTROL",
                "category": "over_privileged",
                "severity": "medium",
                "title": f"Non-Platform Billing Modification Access ({identity['name']})",
                "identity_id": id_id,
                "identity_name": identity["name"],
                "description": (
                    f"{identity['name']} ({identity['department']}) has `{b_act}` on billing accounts, "
                    f"violating separation of duties and increasing quota/spend abuse exposure."
                ),
                "trigger_actions": [b_act],
                "trigger_permission_ids": [perms_by_action[b_act]["id"]],
                "witness_paths": [witness_for(b_act)],
                "escalation_target": "billing (Financial / Quota Manipulation)",
                "remediations": binding_remediation_for(b_act),
            })

        # 6. Excessive Unused High-Privilege Permissions (90-day drift)
        if trav["unused_high_priv_perms"]:
            unused_actions = [self.permissions[pid]["action"] for pid in trav["unused_high_priv_perms"]]
            rems = []
            for act in unused_actions:
                rems.extend(binding_remediation_for(act))
            findings.append({
                "id": f"FIND-UNUSED-PRIV-{id_id}",
                "rule_id": "OVERPRIV-UNUSED-90D",
                "category": "unused_privilege",
                "severity": "high" if len(unused_actions) >= 2 else "medium",
                "title": f"Unused High-Privilege Permissions ({identity['name']})",
                "identity_id": id_id,
                "identity_name": identity["name"],
                "description": (
                    f"{identity['name']} holds {len(unused_actions)} high/critical permission(s) unused "
                    f"in the last 90 days ({', '.join(unused_actions)}). Removing them shrinks blast radius "
                    f"without impacting observed workloads."
                ),
                "trigger_actions": unused_actions,
                "trigger_permission_ids": list(trav["unused_high_priv_perms"]),
                "witness_paths": [witness_for(a) for a in unused_actions[:3]],
                "escalation_target": "Least-Privilege Drift Reduction",
                "remediations": rems,
            })

        return findings

    def compute_blast_exposure_score(
        self, trav: Dict[str, Any], findings: List[Dict[str, Any]]
    ) -> float:
        """Compute normalized 0-100 blast-exposure score for an identity."""
        identity = trav["identity"]
        perm_score = sum(
            PRIV_WEIGHTS.get(self.permissions[pid]["privilege_level"], 1)
            for pid in trav["reachable_permissions"]
        )
        res_score = sum(
            SENSITIVITY_WEIGHTS.get(self.resources[rid]["sensitivity"], 1)
            for rid in trav["reachable_resources"]
        )
        esc_penalty = 0
        for f in findings:
            if f["category"] == "privilege_escalation":
                esc_penalty += 22 if f["severity"] == "critical" else 14
            elif f["category"] == "toxic_combination":
                esc_penalty += 14
            elif f["category"] == "over_privileged":
                esc_penalty += 7
            elif f["category"] == "unused_privilege":
                esc_penalty += 6

        mfa_penalty = 0
        if identity["kind"] in ("analyst", "admin") and not identity["mfa_enabled"]:
            mfa_penalty = 10

        raw = perm_score * 0.8 + res_score * 0.9 + esc_penalty + mfa_penalty
        return round(min(100.0, raw), 1)

    def analyze_all(self, include_recommendations: bool = True) -> Dict[str, Any]:
        """Run full graph traversal, finding detection, blast-exposure scoring, and recommendations."""
        identity_summaries: List[Dict[str, Any]] = []
        all_findings: List[Dict[str, Any]] = []
        traversals: Dict[str, Dict[str, Any]] = {}

        for id_id in sorted(self.identities.keys()):
            trav = self.traverse_identity(id_id)
            findings = self.detect_findings_for_identity(trav)
            blast_score = self.compute_blast_exposure_score(trav, findings)
            traversals[id_id] = trav
            all_findings.extend(findings)

            identity_summaries.append({
                "id": id_id,
                "name": trav["identity"]["name"],
                "kind": trav["identity"]["kind"],
                "department": trav["identity"]["department"],
                "mfa_enabled": bool(trav["identity"]["mfa_enabled"]),
                "last_active_days": trav["identity"]["last_active_days"],
                "roles_count": len(trav["reachable_roles"]),
                "role_ids": trav["reachable_roles"],
                "total_permissions": trav["total_permissions"],
                "used_permissions": trav["used_permissions"],
                "unused_permissions": trav["unused_permissions"],
                "unused_ratio": trav["unused_ratio"],
                "reachable_high_priv_actions": trav["reachable_high_priv_actions"],
                "reachable_resources": trav["reachable_resources"],
                "escalation_count": sum(1 for f in findings if f["category"] == "privilege_escalation"),
                "toxic_combo_count": sum(1 for f in findings if f["category"] == "toxic_combination"),
                "findings_count": len(findings),
                "blast_exposure_score": blast_score,
            })

        severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        all_findings.sort(key=lambda f: (severity_rank.get(f["severity"], 9), f["id"]))

        # Aggregate totals
        total_high_priv_actions = sum(s["reachable_high_priv_actions"] for s in identity_summaries)
        total_perms_granted = sum(s["total_permissions"] for s in identity_summaries)
        total_unused_perms = sum(s["unused_permissions"] for s in identity_summaries)
        overall_unused_ratio = (
            round((total_unused_perms / total_perms_granted) * 100.0, 1)
            if total_perms_granted
            else 0.0
        )
        avg_blast_score = (
            round(sum(s["blast_exposure_score"] for s in identity_summaries) / len(identity_summaries), 1)
            if identity_summaries
            else 0.0
        )
        escalation_paths_count = sum(1 for f in all_findings if f["category"] == "privilege_escalation")
        toxic_combos_count = sum(1 for f in all_findings if f["category"] == "toxic_combination")

        # Role over-privilege breakdown
        role_metrics = self._compute_role_metrics()

        # Resource exposure breakdown
        resource_metrics = self._compute_resource_metrics(traversals)

        recommendations = (
            self._compute_recommendations(all_findings, total_high_priv_actions, avg_blast_score)
            if include_recommendations
            else []
        )

        return {
            "summary": {
                "total_identities": len(self.identities),
                "total_roles": len(self.roles),
                "total_policies": len(self.policies),
                "total_permissions": len(self.permissions),
                "total_resources": len(self.resources),
                "reachable_high_priv_actions": total_high_priv_actions,
                "escalation_paths_count": escalation_paths_count,
                "toxic_combos_count": toxic_combos_count,
                "total_findings": len(all_findings),
                "total_granted_permissions": total_perms_granted,
                "total_unused_permissions": total_unused_perms,
                "unused_permission_ratio": overall_unused_ratio,
                "avg_blast_exposure_score": avg_blast_score,
            },
            "identities": identity_summaries,
            "roles": role_metrics,
            "resources": resource_metrics,
            "findings": all_findings,
            "recommendations": recommendations,
            "traversals": traversals,
        }

    def _compute_role_metrics(self) -> List[Dict[str, Any]]:
        metrics = []
        role_holders: Dict[str, List[str]] = defaultdict(list)
        for ir in self.active_identity_roles:
            role_holders[ir["role_id"]].append(ir["identity_id"])

        for role_id, role in sorted(self.roles.items()):
            bindings = self.role_to_perm_bindings.get(role_id, [])
            high_priv = sum(
                1 for b in bindings
                if self.permissions[b["permission_id"]]["privilege_level"] in HIGH_PRIV_LEVELS
            )
            unused = sum(1 for b in bindings if not b["used_last_90d"])
            metrics.append({
                "id": role_id,
                "name": role["name"],
                "tier": role["tier"],
                "is_custom": bool(role["is_custom"]),
                "assigned_identities": role_holders.get(role_id, []),
                "permission_count": len(bindings),
                "high_priv_permission_count": high_priv,
                "unused_permission_count": unused,
                "unused_ratio": round((unused / len(bindings)) * 100.0, 1) if bindings else 0.0,
            })
        return metrics

    def _compute_resource_metrics(self, traversals: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
        res_identities: Dict[str, Set[str]] = defaultdict(set)
        res_high_priv_identities: Dict[str, Set[str]] = defaultdict(set)

        for id_id, trav in traversals.items():
            for rid in trav["reachable_resources"]:
                res_identities[rid].add(id_id)
            for _, rid in trav["high_priv_action_pairs"]:
                res_high_priv_identities[rid].add(id_id)

        metrics = []
        for res_id, res in sorted(self.resources.items()):
            metrics.append({
                "id": res_id,
                "name": res["name"],
                "kind": res["kind"],
                "sensitivity": res["sensitivity"],
                "environment": res["environment"],
                "reachable_identity_count": len(res_identities.get(res_id, set())),
                "high_priv_identity_count": len(res_high_priv_identities.get(res_id, set())),
                "identity_ids": sorted(res_identities.get(res_id, set())),
            })
        return metrics

    def _compute_recommendations(
        self,
        findings: List[Dict[str, Any]],
        baseline_high_priv: int,
        baseline_blast: float,
    ) -> List[Dict[str, Any]]:
        """Rank single-edge removals by blast-exposure and high-privilege reduction."""
        candidates: Dict[str, Dict[str, Any]] = {}

        # Collect candidate edges from findings remediations
        for f in findings:
            for rem in f.get("remediations", []):
                pp_id = rem["edge_id"]
                if pp_id not in candidates:
                    candidates[pp_id] = {
                        "edge_id": pp_id,
                        "edge_type": "policy_permission",
                        "label": rem["label"],
                        "finding_ids": [f["id"]],
                    }
                else:
                    if f["id"] not in candidates[pp_id]["finding_ids"]:
                        candidates[pp_id]["finding_ids"].append(f["id"])

                ir_id = rem.get("role_edge_id")
                if ir_id and ir_id not in candidates:
                    # Only recommend detaching non-primary roles if the identity has >1 role
                    ir_row = next((e for e in self.active_identity_roles if e["id"] == ir_id), None)
                    if ir_row and len(self.id_to_roles.get(ir_row["identity_id"], [])) > 1:
                        candidates[ir_id] = {
                            "edge_id": ir_id,
                            "edge_type": "identity_role",
                            "label": rem["role_label"],
                            "finding_ids": [f["id"]],
                        }

        baseline_findings_count = len(findings)
        baseline_esc = sum(1 for f in findings if f["category"] == "privilege_escalation")

        ranked: List[Dict[str, Any]] = []
        for edge_id, cand in candidates.items():
            sim = IAMGraphAnalyzer(self.snapshot, remove_edges=[edge_id]).analyze_all(
                include_recommendations=False
            )
            sim_sum = sim["summary"]
            hp_delta = baseline_high_priv - sim_sum["reachable_high_priv_actions"]
            esc_delta = baseline_esc - sim_sum["escalation_paths_count"]
            blast_delta = round(baseline_blast - sim_sum["avg_blast_exposure_score"], 1)
            findings_delta = baseline_findings_count - sim_sum["total_findings"]
            if hp_delta <= 0 and esc_delta <= 0 and findings_delta <= 0:
                continue
            ranked.append({
                "edge_id": edge_id,
                "edge_type": cand["edge_type"],
                "label": cand["label"],
                "high_priv_reduction": hp_delta,
                "escalations_resolved": esc_delta,
                "findings_resolved": findings_delta,
                "avg_blast_reduction": blast_delta,
                "related_findings": cand["finding_ids"],
            })

        ranked.sort(
            key=lambda r: (
                -r["escalations_resolved"],
                -r["findings_resolved"],
                -r["high_priv_reduction"],
                -r["avg_blast_reduction"],
                r["edge_id"],
            )
        )
        return ranked[:12]

    def build_graph_payload(
        self,
        analysis: Optional[Dict[str, Any]] = None,
        identity_filter: Optional[str] = None,
        severity_filter: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Build structured nodes & edges payload suitable for interactive SVG rendering."""
        if analysis is None:
            analysis = self.analyze_all()

        findings = analysis["findings"]
        if severity_filter:
            findings = [f for f in findings if f["severity"] == severity_filter]

        # Determine which identities to include
        target_identities = (
            {identity_filter}
            if identity_filter and identity_filter in self.identities
            else set(self.identities.keys())
        )

        # Collect nodes & edges with escalation tagging
        escalation_perm_ids: Set[str] = set()
        escalation_identity_ids: Set[str] = set()
        for f in analysis["findings"]:
            if f["category"] in ("privilege_escalation", "toxic_combination"):
                escalation_identity_ids.add(f["identity_id"])
                for pid in f.get("trigger_permission_ids", []):
                    escalation_perm_ids.add(pid)

        id_summary_map = {item["id"]: item for item in analysis["identities"]}

        nodes: List[Dict[str, Any]] = []
        edges: List[Dict[str, Any]] = []

        active_role_ids: Set[str] = set()
        active_perm_ids: Set[str] = set()
        active_res_ids: Set[str] = set()

        # 1. Identity -> Role edges (include removed ones flagged as simulated_removed for visual diff)
        for ir in self.identity_roles_all:
            if ir["identity_id"] not in target_identities:
                continue
            is_removed = self._is_removed("identity_role", ir["id"], ir["identity_id"], ir["role_id"])
            active_role_ids.add(ir["role_id"])
            edges.append({
                "id": ir["id"],
                "edge_type": "identity_role",
                "source": ir["identity_id"],
                "target": ir["role_id"],
                "label": f"assigned ({ir['granted_days_ago']}d ago)",
                "removable": True,
                "simulated_removed": is_removed,
                "is_escalation": (
                    not is_removed
                    and ir["identity_id"] in escalation_identity_ids
                ),
                "used_last_90d": True,
            })

        # 2. Role -> Permission edges (projected through Role -> Policy -> Permission)
        seen_role_perm: Set[Tuple[str, str, str]] = set()
        for rp in self.role_policies_all:
            if rp["role_id"] not in active_role_ids:
                continue
            rp_removed = self._is_removed("role_policy", rp["id"], rp["role_id"], rp["policy_id"])
            for pp in self.policy_permissions_all:
                if pp["policy_id"] != rp["policy_id"]:
                    continue
                perm_id = pp["permission_id"]
                key = (rp["role_id"], pp["policy_id"], perm_id)
                if key in seen_role_perm:
                    continue
                seen_role_perm.add(key)
                pp_removed = (
                    rp_removed
                    or self._is_removed("policy_permission", pp["id"], pp["policy_id"], perm_id)
                    or ("role_permission", rp["role_id"], perm_id) in self.removed_pairs
                )
                active_perm_ids.add(perm_id)
                pol_name = self.policies[pp["policy_id"]]["name"]
                edges.append({
                    "id": pp["id"],
                    "rp_id": rp["id"],
                    "policy_id": pp["policy_id"],
                    "policy_name": pol_name,
                    "edge_type": "policy_permission",
                    "source": rp["role_id"],
                    "target": perm_id,
                    "label": pol_name,
                    "removable": True,
                    "simulated_removed": pp_removed,
                    "used_last_90d": bool(pp["used_last_90d"]),
                    "is_escalation": (not pp_removed and perm_id in escalation_perm_ids),
                })

        # 3. Permission -> Resource edges
        for pr in self.permission_resources_all:
            if pr["permission_id"] not in active_perm_ids:
                continue
            pr_removed = self._is_removed("permission_resource", pr["id"], pr["permission_id"], pr["resource_id"])
            active_res_ids.add(pr["resource_id"])
            edges.append({
                "id": pr["id"],
                "edge_type": "permission_resource",
                "source": pr["permission_id"],
                "target": pr["resource_id"],
                "label": pr["access_mode"],
                "removable": False,
                "simulated_removed": pr_removed,
                "used_last_90d": True,
                "is_escalation": (not pr_removed and pr["permission_id"] in escalation_perm_ids),
            })

        # Build node records by layer
        for id_id in sorted(target_identities):
            ident = self.identities[id_id]
            s = id_summary_map[id_id]
            nodes.append({
                "id": id_id,
                "layer": "identity",
                "column": 0,
                "label": ident["name"],
                "sublabel": f"{ident['kind']} | {ident['department']}",
                "risk_score": s["blast_exposure_score"],
                "severity": "critical" if s["escalation_count"] > 0 else ("high" if s["toxic_combo_count"] > 0 else "low"),
                "meta": s,
            })

        role_metrics_map = {r["id"]: r for r in analysis["roles"]}
        for role_id in sorted(active_role_ids):
            role = self.roles[role_id]
            rm = role_metrics_map[role_id]
            nodes.append({
                "id": role_id,
                "layer": "role",
                "column": 1,
                "label": role["name"],
                "sublabel": f"tier: {role['tier']} | unused: {rm['unused_ratio']}%",
                "severity": "high" if role["tier"] in ("admin", "privileged") else "medium",
                "meta": rm,
            })

        for perm_id in sorted(active_perm_ids):
            perm = self.permissions[perm_id]
            nodes.append({
                "id": perm_id,
                "layer": "permission",
                "column": 2,
                "label": perm["action"],
                "sublabel": f"{perm['category']} | {perm['privilege_level']}",
                "severity": perm["privilege_level"],
                "is_escalation_primitive": bool(perm["is_escalation_primitive"]),
                "meta": perm,
            })

        res_metrics_map = {r["id"]: r for r in analysis["resources"]}
        for res_id in sorted(active_res_ids):
            res = self.resources[res_id]
            nodes.append({
                "id": res_id,
                "layer": "resource",
                "column": 3,
                "label": res["name"],
                "sublabel": f"{res['environment']} | {res['sensitivity']}",
                "severity": res["sensitivity"],
                "meta": res_metrics_map[res_id],
            })

        return {
            "nodes": nodes,
            "edges": edges,
            "summary": analysis["summary"],
            "findings": findings,
            "recommendations": analysis["recommendations"],
            "removed_edge_ids": sorted(self.removed_ids),
        }


def simulate_tighten(
    snapshot: Dict[str, Any],
    remove_edges: Optional[Iterable[Any]] = None,
    identity_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Compare baseline graph metrics against a simulated graph with specified
    role/policy/permission edges removed.
    """
    baseline_analyzer = IAMGraphAnalyzer(snapshot)
    baseline_analysis = baseline_analyzer.analyze_all(include_recommendations=False)

    sim_analyzer = IAMGraphAnalyzer(snapshot, remove_edges=remove_edges)
    sim_analysis = sim_analyzer.analyze_all(include_recommendations=True)
    sim_graph = sim_analyzer.build_graph_payload(sim_analysis, identity_filter=identity_id)

    before_sum = baseline_analysis["summary"]
    after_sum = sim_analysis["summary"]

    # Identity-scoped comparison if identity_id provided, else global
    if identity_id and identity_id in snapshot["identities"]:
        b_ident = next(i for i in baseline_analysis["identities"] if i["id"] == identity_id)
        a_ident = next(i for i in sim_analysis["identities"] if i["id"] == identity_id)
        before_hp = b_ident["reachable_high_priv_actions"]
        after_hp = a_ident["reachable_high_priv_actions"]
        before_esc = b_ident["escalation_count"]
        after_esc = a_ident["escalation_count"]
        before_blast = b_ident["blast_exposure_score"]
        after_blast = a_ident["blast_exposure_score"]
    else:
        before_hp = before_sum["reachable_high_priv_actions"]
        after_hp = after_sum["reachable_high_priv_actions"]
        before_esc = before_sum["escalation_paths_count"]
        after_esc = after_sum["escalation_paths_count"]
        before_blast = before_sum["avg_blast_exposure_score"]
        after_blast = after_sum["avg_blast_exposure_score"]

    before_finding_ids = {f["id"] for f in baseline_analysis["findings"]}
    after_finding_ids = {f["id"] for f in sim_analysis["findings"]}
    resolved_findings = [
        f for f in baseline_analysis["findings"] if f["id"] not in after_finding_ids
    ]

    return {
        "scope_identity_id": identity_id,
        "removed_edges": sorted(sim_analyzer.removed_ids),
        "before": {
            "reachable_high_priv_actions": before_hp,
            "escalation_paths_count": before_esc,
            "blast_exposure_score": before_blast,
            "total_findings": before_sum["total_findings"],
            "unused_permission_ratio": before_sum["unused_permission_ratio"],
        },
        "after": {
            "reachable_high_priv_actions": after_hp,
            "escalation_paths_count": after_esc,
            "blast_exposure_score": after_blast,
            "total_findings": after_sum["total_findings"],
            "unused_permission_ratio": after_sum["unused_permission_ratio"],
        },
        "delta": {
            "high_priv_actions_reduced": before_hp - after_hp,
            "escalations_eliminated": before_esc - after_esc,
            "blast_exposure_reduced": round(before_blast - after_blast, 1),
            "findings_resolved_count": len(before_finding_ids - after_finding_ids),
        },
        "resolved_findings": resolved_findings,
        "graph": sim_graph,
        "identities": sim_analysis["identities"],
    }
