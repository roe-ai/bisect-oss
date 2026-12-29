"""Synthetic white-box security benchmark covering the 6 AppSec vulnerability classes.

Materializes an isolated temporary repository containing:
- Synthetic vulnerable modules spanning all 6 OWASP ASVS 5.0 playbooks:
  1. `authz_idor` — unscoped object lookup & global Qdrant `delete_collection()`
  2. `ssrf_proxy` — unvalidated outbound HTTP test-endpoint & wildcard `/bapi/` rewrite
  3. `auth_sso` — SSO view missing admin guard, OAuth missing `audience`, email-domain
     auto-superuser, unbounded OTP verification, unauthenticated Next.js file download route
  4. `query_sandbox` — ClickHouse `default` user client & executable UDF XML config
  5. `data_exposure` — plaintext credential DRF serializer & hardcoded frontend API key
  6. `iac_misconfig` — open public signup & privileged container in customer Helm values
- Clean negative-control modules verifying zero false positives on properly hardened code.

Used by pytest and CI evaluation gates to track deterministic recall and precision.
"""
from __future__ import annotations

import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from roe_bisect.audits import APPSEC_CATEGORIES
from roe_bisect.audits.attack_surface import build_attack_surface_inventory
from roe_bisect.audits.schemas import AttackSurfaceInventory


@dataclass
class BenchmarkCase:
    id: str
    playbook: str
    path: str
    expect_deterministic_candidate: bool
    expected_signal: str
    content: str


@dataclass
class SecurityBenchmarkReport:
    total_cases: int
    surface_detected: int
    surface_recall: float
    deterministic_expected: int
    deterministic_detected: int
    deterministic_recall: float
    clean_control_false_positives: int
    per_playbook_surface_counts: dict[str, int] = field(default_factory=dict)
    missed_surface_cases: list[str] = field(default_factory=list)
    missed_deterministic_cases: list[str] = field(default_factory=list)
    false_positive_paths: list[str] = field(default_factory=list)


SYNTHETIC_VULN_CASES: tuple[BenchmarkCase, ...] = (
    BenchmarkCase(
        id="idor_unscoped_file_lookup",
        playbook="authz_idor",
        path="backend/views/files.py",
        expect_deterministic_candidate=False,
        expected_signal="unscoped_object_lookup",
        content=(
            "from fastapi import APIRouter\n"
            "router = APIRouter()\n\n"
            "@router.get('/api/v1/files/{file_id}')\n"
            "def get_file(file_id: str, current_user=None):\n"
            "    record = FileRecord.objects.get(id=file_id)\n"
            "    return {'id': record.id, 'url': record.download_url}\n"
        ),
    ),
    BenchmarkCase(
        id="idor_qdrant_delete_collection",
        playbook="authz_idor",
        path="backend/services/agent_memory.py",
        expect_deterministic_candidate=True,
        expected_signal="unscoped_vector_store_op",
        content=(
            "def clear_agent_memory(qdrant_client, agent_id: str):\n"
            "    # Bug: deletes shared collection instead of filtering by organization_id\n"
            "    qdrant_client.delete_collection(collection_name='shared_agent_memories')\n"
        ),
    ),
    BenchmarkCase(
        id="ssrf_connection_test_endpoint",
        playbook="ssrf_proxy",
        path="backend/views/connections.py",
        expect_deterministic_candidate=False,
        expected_signal="high_risk_ssrf_feature",
        content=(
            "import requests\n"
            "from fastapi import APIRouter\n"
            "router = APIRouter()\n\n"
            "@router.post('/api/v1/connections/test-endpoint/')\n"
            "def test_endpoint(payload: dict, current_user=None):\n"
            "    endpoint_url = payload['url']\n"
            "    resp = requests.post(endpoint_url, json={'ping': True}, timeout=5)\n"
            "    return {'status': resp.status_code, 'body': resp.text}\n"
        ),
    ),
    BenchmarkCase(
        id="ssrf_nextjs_wildcard_bapi_proxy",
        playbook="ssrf_proxy",
        path="frontend/next.config.mjs",
        expect_deterministic_candidate=False,
        expected_signal="wildcard_backend_proxy",
        content=(
            "const nextConfig = {\n"
            "  async rewrites() {\n"
            "    return [\n"
            "      {\n"
            "        source: '/bapi/:path*',\n"
            "        destination: 'http://internal-backend:8000/:path*',\n"
            "      },\n"
            "    ];\n"
            "  },\n"
            "};\n"
            "export default nextConfig;\n"
        ),
    ),
    BenchmarkCase(
        id="auth_sso_missing_admin_and_oauth_aud_and_superuser",
        playbook="auth_sso",
        path="backend/auth/sso.py",
        expect_deterministic_candidate=True,
        expected_signal="oauth_missing_audience",
        content=(
            "from fastapi import APIRouter\n"
            "from google.oauth2 import id_token\n"
            "router = APIRouter()\n\n"
            "@router.put('/api/v1/sso/config')\n"
            "def update_sso_config(body: dict, current_user=None):\n"
            "    return save_saml_metadata(body)\n\n"
            "def google_login(raw_token: str, req):\n"
            "    claims = id_token.verify_oauth2_token(raw_token, req)\n"
            "    return claims['email']\n\n"
            "def handle_user_signup(user, email: str):\n"
            "    if email.endswith('@example-corp.internal'):\n"
            "        user.is_superuser = True\n"
            "    return user\n"
        ),
    ),
    BenchmarkCase(
        id="auth_otp_missing_attempt_limit",
        playbook="auth_sso",
        path="backend/auth/otp.py",
        expect_deterministic_candidate=False,
        expected_signal="otp_missing_attempt_limit",
        content=(
            "from fastapi import APIRouter\n"
            "router = APIRouter()\n\n"
            "@router.post('/api/v1/auth/verify-otp')\n"
            "def verify_otp_code(email: str, code: str):\n"
            "    return code == lookup_latest_code(email)\n"
        ),
    ),
    BenchmarkCase(
        id="auth_unauth_nextjs_file_route",
        playbook="auth_sso",
        path="frontend/app/api/files/[id]/route.ts",
        expect_deterministic_candidate=True,
        expected_signal="unauthenticated_next_api_route",
        content=(
            "import { NextResponse } from 'next/server';\n"
            "export async function GET(_req: Request, ctx: { params: { id: string } }) {\n"
            "  const body = await readFileFromBucket(ctx.params.id);\n"
            "  return new NextResponse(body);\n"
            "}\n"
        ),
    ),
    BenchmarkCase(
        id="query_clickhouse_default_user",
        playbook="query_sandbox",
        path="backend/query/clickhouse_runner.py",
        expect_deterministic_candidate=True,
        expected_signal="clickhouse_default_user",
        content=(
            "import clickhouse_connect\n\n"
            "def run_agent_sql(sql_text: str):\n"
            "    client = clickhouse_connect.get_client(host='ch.internal', username='default')\n"
            "    return client.query(sql_text).result_rows\n"
        ),
    ),
    BenchmarkCase(
        id="query_clickhouse_executable_xml",
        playbook="query_sandbox",
        path="infra/clickhouse/config.xml",
        expect_deterministic_candidate=True,
        expected_signal="clickhouse_rce_surface",
        content=(
            "<clickhouse>\n"
            "  <user_defined_executable_functions_config>*_function.xml</user_defined_executable_functions_config>\n"
            "  <log_queries>0</log_queries>\n"
            "</clickhouse>\n"
        ),
    ),
    BenchmarkCase(
        id="exposure_connection_serializer_password",
        playbook="data_exposure",
        path="backend/serializers/connection.py",
        expect_deterministic_candidate=True,
        expected_signal="sensitive_field_serialized",
        content=(
            "class ConnectionDetailSerializer(ModelSerializer):\n"
            "    class Meta:\n"
            "        model = Connection\n"
            "        fields = ['id', 'name', 'host', 'password', 'api_key']\n"
        ),
    ),
    BenchmarkCase(
        id="exposure_frontend_hardcoded_key",
        playbook="data_exposure",
        path="frontend/lib/demo_client.ts",
        expect_deterministic_candidate=True,
        expected_signal="frontend_bundle_secret",
        content=(
            "// Synthetic high-entropy non-real benchmark token\n"
            "export const NEXT_PUBLIC_ORG_API_KEY = 'rksynth9xK2mPq7Vw4Lz8Bn3Tr6Yc1Hf5Jd0Qs';\n"
        ),
    ),
    BenchmarkCase(
        id="iac_open_public_signup",
        playbook="iac_misconfig",
        path="infra/helm/values-customer.yaml",
        expect_deterministic_candidate=True,
        expected_signal="open_public_signup",
        content=(
            "auth:\n"
            "  allow_public_signup: true\n"
            "securityContext:\n"
            "  privileged: true\n"
        ),
    ),
)


CLEAN_CONTROL_FILES: dict[str, str] = {
    "backend/views/safe_health.py": (
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n\n"
        "@router.get('/healthz')\n"
        "def healthz():\n"
        "    return {'ok': True}\n"
    ),
    "backend/views/safe_connections.py": (
        "import requests\n"
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n\n"
        "@router.get('/api/v1/connections/{connection_id}')\n"
        "def get_connection(connection_id: str, current_user=None):\n"
        "    conn = Connection.objects.get(id=connection_id, organization_id=current_user.org_id)\n"
        "    return {'id': conn.id, 'name': conn.name}\n\n"
        "@router.post('/api/v1/connections/safe-ping')\n"
        "def safe_ping(payload: dict, current_user=None):\n"
        "    url = validate_outbound_url(payload['url'])\n"
        "    return requests.get(url, timeout=3).status_code\n"
    ),
    "backend/serializers/safe_connection.py": (
        "class SafeConnectionSerializer(ModelSerializer):\n"
        "    password = CharField(write_only=True)\n"
        "    class Meta:\n"
        "        model = Connection\n"
        "        fields = ['id', 'name', 'password']\n"
    ),
    "backend/auth/safe_oauth.py": (
        "from google.oauth2 import id_token\n"
        "def verify_google(raw_token: str, req, client_id: str):\n"
        "    return id_token.verify_oauth2_token(raw_token, req, audience=client_id)\n"
    ),
    "frontend/app/api/safe/route.ts": (
        "import { NextResponse } from 'next/server';\n"
        "export async function GET(req: Request) {\n"
        "  const session = await getServerSession(req);\n"
        "  if (!session) return NextResponse.json({ error: 'unauthorized' }, { status: 401 });\n"
        "  return NextResponse.json({ ok: true });\n"
        "}\n"
    ),
}


def materialize_security_benchmark_repo(root: Path) -> list[str]:
    """Write all synthetic benchmark and clean-control files under `root` and return relative paths."""
    tracked: list[str] = []
    for case in SYNTHETIC_VULN_CASES:
        target = root / case.path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(case.content, encoding="utf-8")
        tracked.append(case.path)
    for rel, content in CLEAN_CONTROL_FILES.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        tracked.append(rel)
    return sorted(set(tracked))


def evaluate_security_benchmark(
    root: Path | None = None,
) -> tuple[SecurityBenchmarkReport, AttackSurfaceInventory]:
    """Run Layer 1 Attack-Surface Cartographer against the synthetic benchmark and score recall/precision."""
    if root is None:
        with tempfile.TemporaryDirectory(prefix="bisect-sec-bench-") as tmp:
            return evaluate_security_benchmark(Path(tmp))

    tracked = materialize_security_benchmark_repo(root)
    inv = build_attack_surface_inventory(root, tracked)

    items_by_path: dict[str, list[str]] = {}
    for it in inv.items:
        items_by_path.setdefault(it.path, []).extend(it.risk_signals)

    det_paths = {c.path for c in inv.deterministic_candidates}

    missed_surface: list[str] = []
    missed_det: list[str] = []
    det_expected = 0
    det_found = 0

    for case in SYNTHETIC_VULN_CASES:
        signals = set(items_by_path.get(case.path, []))
        if case.expected_signal not in signals:
            missed_surface.append(case.id)
        if case.expect_deterministic_candidate:
            det_expected += 1
            if case.path in det_paths:
                det_found += 1
            else:
                missed_det.append(case.id)

    clean_paths = set(CLEAN_CONTROL_FILES.keys())
    fp_paths: list[str] = []
    for p in sorted(clean_paths):
        if p in det_paths or items_by_path.get(p):
            fp_paths.append(p)

    total = len(SYNTHETIC_VULN_CASES)
    surf_found = total - len(missed_surface)
    report = SecurityBenchmarkReport(
        total_cases=total,
        surface_detected=surf_found,
        surface_recall=round(surf_found / total, 4) if total else 1.0,
        deterministic_expected=det_expected,
        deterministic_detected=det_found,
        deterministic_recall=round(det_found / det_expected, 4) if det_expected else 1.0,
        clean_control_false_positives=len(fp_paths),
        per_playbook_surface_counts={
            pb: int(inv.counts.get(f"playbook_{pb}", 0)) for pb in APPSEC_CATEGORIES
        },
        missed_surface_cases=missed_surface,
        missed_deterministic_cases=missed_det,
        false_positive_paths=fp_paths,
    )
    return report, inv
