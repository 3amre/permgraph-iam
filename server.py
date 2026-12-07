"""
PermGraph IAM - Zero-Dependency HTTP REST API & Static Asset Server.

Uses only Python 3 standard library (`http.server`, `sqlite3`, `json`, `urllib`, `pathlib`, `datetime`).
Endpoints:
    GET  /api/health
    GET  /api/graph
    POST /api/policies/simulate-tighten
    GET  /api/findings
    GET  /api/analytics/blast-exposure
"""

from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
from pathlib import Path
import sqlite3
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, urlparse

from iam_analyzer import IAMGraphAnalyzer, load_snapshot, simulate_tighten

WEB_DIR = Path(__file__).resolve().parent / "web"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class PermGraphContext:
    """Shared server configuration holding SQLite DB path and web root."""

    def __init__(self, db_path: Path, web_dir: Path = WEB_DIR):
        self.db_path = Path(db_path)
        self.web_dir = Path(web_dir)

    def get_snapshot(self) -> Dict[str, Any]:
        conn = sqlite3.connect(str(self.db_path))
        try:
            return load_snapshot(conn)
        finally:
            conn.close()


class PermGraphRequestHandler(BaseHTTPRequestHandler):
    """Thread-safe HTTP handler serving REST JSON APIs and static frontend files."""

    server_version = "PermGraphIAM/1.0"

    @property
    def ctx(self) -> PermGraphContext:
        return self.server.context  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress noisy default stderr access logs during self-tests; keep concise output.
        if getattr(self.server, "quiet", False):
            return
        super().log_message(format, *args)

    def _send_json(self, status_code: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, status_code: int, content_type: str, data: bytes) -> None:
        self.send_response(status_code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_json_body(self) -> Optional[Dict[str, Any]]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        return parsed if isinstance(parsed, dict) else None

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if path == "/api/health":
            self._handle_health()
            return
        if path == "/api/graph":
            self._handle_graph(query)
            return
        if path == "/api/findings":
            self._handle_findings(query)
            return
        if path == "/api/analytics/blast-exposure":
            self._handle_blast_exposure()
            return
        if path.startswith("/api/"):
            self._send_json(404, {"error": f"Unknown API endpoint: {path}"})
            return

        self._serve_static(path)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/policies/simulate-tighten":
            self._handle_simulate_tighten()
            return
        self._send_json(404, {"error": f"Unknown POST endpoint: {parsed.path}"})

    def _handle_health(self) -> None:
        try:
            snapshot = self.ctx.get_snapshot()
            counts = {
                "identities": len(snapshot["identities"]),
                "roles": len(snapshot["roles"]),
                "policies": len(snapshot["policies"]),
                "permissions": len(snapshot["permissions"]),
                "resources": len(snapshot["resources"]),
            }
            self._send_json(200, {
                "status": "ok",
                "service": "PermGraph IAM",
                "version": "1.0.0",
                "database": str(self.ctx.db_path.name),
                "counts": counts,
                "timestamp": _utc_now_iso(),
            })
        except Exception as exc:
            self._send_json(500, {"status": "error", "error": str(exc)})

    def _handle_graph(self, query: Dict[str, Any]) -> None:
        identity_id = (query.get("identity_id") or [None])[0]
        severity = (query.get("severity") or [None])[0]
        snapshot = self.ctx.get_snapshot()
        analyzer = IAMGraphAnalyzer(snapshot)
        analysis = analyzer.analyze_all(include_recommendations=True)
        payload = analyzer.build_graph_payload(
            analysis=analysis,
            identity_filter=identity_id,
            severity_filter=severity,
        )
        payload["generated_at"] = _utc_now_iso()
        self._send_json(200, payload)

    def _handle_findings(self, query: Dict[str, Any]) -> None:
        severity = (query.get("severity") or [None])[0]
        category = (query.get("category") or [None])[0]
        identity_id = (query.get("identity_id") or [None])[0]

        snapshot = self.ctx.get_snapshot()
        analyzer = IAMGraphAnalyzer(snapshot)
        analysis = analyzer.analyze_all(include_recommendations=True)

        findings = analysis["findings"]
        if severity:
            findings = [f for f in findings if f["severity"] == severity]
        if category:
            findings = [f for f in findings if f["category"] == category]
        if identity_id:
            findings = [f for f in findings if f["identity_id"] == identity_id]

        counts_by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in findings:
            sev = f["severity"]
            counts_by_severity[sev] = counts_by_severity.get(sev, 0) + 1

        self._send_json(200, {
            "total": len(findings),
            "counts_by_severity": counts_by_severity,
            "findings": findings,
            "recommendations": analysis["recommendations"],
            "generated_at": _utc_now_iso(),
        })

    def _handle_blast_exposure(self) -> None:
        snapshot = self.ctx.get_snapshot()
        analyzer = IAMGraphAnalyzer(snapshot)
        analysis = analyzer.analyze_all(include_recommendations=True)

        identities_sorted = sorted(
            analysis["identities"],
            key=lambda item: (-item["blast_exposure_score"], -item["reachable_high_priv_actions"]),
        )
        resources_sorted = sorted(
            analysis["resources"],
            key=lambda item: (-item["high_priv_identity_count"], -item["reachable_identity_count"]),
        )
        roles_sorted = sorted(
            analysis["roles"],
            key=lambda item: (-item["unused_ratio"], -item["high_priv_permission_count"]),
        )

        self._send_json(200, {
            "summary": analysis["summary"],
            "identities": identities_sorted,
            "resources": resources_sorted,
            "roles": roles_sorted,
            "top_reductions": analysis["recommendations"],
            "generated_at": _utc_now_iso(),
        })

    def _handle_simulate_tighten(self) -> None:
        body = self._read_json_body()
        if body is None:
            self._send_json(400, {"error": "Invalid JSON request body."})
            return

        remove_edges = body.get("remove_edges", [])
        if not isinstance(remove_edges, list):
            self._send_json(400, {"error": "'remove_edges' must be a list of edge IDs or edge specs."})
            return

        identity_id = body.get("identity_id")
        if identity_id is not None and not isinstance(identity_id, str):
            self._send_json(400, {"error": "'identity_id' must be a string if provided."})
            return

        snapshot = self.ctx.get_snapshot()
        if identity_id and identity_id not in snapshot["identities"]:
            self._send_json(404, {"error": f"Unknown identity_id: {identity_id}"})
            return

        result = simulate_tighten(
            snapshot=snapshot,
            remove_edges=remove_edges,
            identity_id=identity_id,
        )
        result["generated_at"] = _utc_now_iso()
        self._send_json(200, result)

    def _serve_static(self, req_path: str) -> None:
        rel = "index.html" if req_path in ("", "/") else req_path.lstrip("/")
        target = (self.ctx.web_dir / rel).resolve()
        web_root = self.ctx.web_dir.resolve()

        # Prevent path traversal outside web_dir
        if web_root not in target.parents and target != web_root:
            self._send_json(403, {"error": "Forbidden"})
            return

        if not target.exists() or not target.is_file():
            self._send_json(404, {"error": f"Static asset not found: {req_path}"})
            return

        ctype, _ = mimetypes.guess_type(str(target))
        if target.suffix == ".js":
            ctype = "application/javascript; charset=utf-8"
        elif target.suffix == ".css":
            ctype = "text/css; charset=utf-8"
        elif target.suffix == ".html":
            ctype = "text/html; charset=utf-8"
        elif not ctype:
            ctype = "application/octet-stream"

        self._send_bytes(200, ctype, target.read_bytes())


def create_server(
    db_path: Path,
    host: str = "127.0.0.1",
    port: int = 8106,
    quiet: bool = False,
) -> ThreadingHTTPServer:
    """Create and configure the PermGraph IAM ThreadingHTTPServer."""
    httpd = ThreadingHTTPServer((host, port), PermGraphRequestHandler)
    httpd.context = PermGraphContext(db_path=db_path)  # type: ignore[attr-defined]
    httpd.quiet = quiet  # type: ignore[attr-defined]
    return httpd
