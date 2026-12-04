"""Tests for One Unified SPA & Clean URL Architecture (Stage 3).

Validates:
- All primary clean path routes (/overview, /terminal, /settings, /workbench/*, /soc)
- Direct entry and refresh return 200 OK and unified SPA shell
- Legacy route compatibility (/workbench, /chat, /performance)
- Security header preservation across routes
- Absence of mandatory hash-based routing in shell navigation
"""

import os
import pytest
from starlette.testclient import TestClient

from redloop.dashboard import create_app


@pytest.fixture
def app_client(tmp_path):
    db_file = str(tmp_path / "nav_test.sqlite")
    app = create_app(db_file)
    client = TestClient(app)
    return client


CLEAN_SPA_PATHS = [
    "/",
    "/overview",
    "/command-center",
    "/soc",
    "/evidence",
    "/reports",
    "/terminal",
    "/settings",
    "/workbench/copilot",
    "/workbench/assessment",
    "/workbench/security",
    "/workbench/recon",
    "/workbench/web-security",
    "/workbench/api-security",
    "/workbench/osint",
    "/workbench/forensics",
    "/workbench/evidence",
    "/workbench/reporting",
]


@pytest.mark.parametrize("path", CLEAN_SPA_PATHS)
def test_clean_path_routes_return_unified_spa(app_client, path):
    response = app_client.get(path)
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    body = response.text

    # Verify single unified shell elements
    assert 'class="sidebar-nav"' in body
    assert 'id="section-overview"' in body
    assert 'id="section-terminal"' in body
    assert 'id="section-chat"' in body
    assert 'id="section-settings"' in body

    # Verify clean navigation links are present
    assert 'href="/overview"' in body
    assert 'href="/terminal"' in body
    assert 'href="/workbench/security"' in body


def test_legacy_routes_remain_functional(app_client):
    # /workbench legacy endpoint
    wb_resp = app_client.get("/workbench")
    assert wb_resp.status_code == 200

    # /chat legacy endpoint
    chat_resp = app_client.get("/chat")
    assert chat_resp.status_code == 200

    # /performance legacy endpoint redirects to /?view=performance
    perf_resp = app_client.get("/performance", follow_redirects=False)
    assert perf_resp.status_code in (301, 302)
    assert perf_resp.headers["location"] == "/?view=performance"

    # Following redirect returns 200 with Performance dashboard
    perf_followed = app_client.get("/performance", follow_redirects=True)
    assert perf_followed.status_code == 200
    assert "Performance" in perf_followed.text
    assert 'id="section-system-health"' in perf_followed.text


def test_root_renders_performance_dashboard(app_client):
    """Verify / returns 200 and renders Performance & Telemetry as the active section."""
    resp = app_client.get("/")
    assert resp.status_code == 200
    body = resp.text
    assert 'id="section-system-health" class="spa-section active"' in body
    assert "Performance" in body
    assert "Lifetime Chat Tokens" in body
    assert "Persisted Chat Token Usage" in body
    assert 'data-section="system-health" href="/"' in body


def test_view_performance_query_param(app_client):
    """Verify /?view=performance returns 200 and activates Performance."""
    resp = app_client.get("/?view=performance")
    assert resp.status_code == 200
    body = resp.text
    assert 'id="section-system-health" class="spa-section active"' in body
    assert "Performance" in body


def test_overview_clean_route(app_client):
    """Verify /overview returns 200 and activates Operations Overview."""
    resp = app_client.get("/overview")
    assert resp.status_code == 200
    body = resp.text
    assert 'id="section-overview" class="spa-section active"' in body
    assert "OPERATIONS OVERVIEW" in body or "Overview" in body


def test_performance_summary_api_telemetry(app_client):
    """Verify /api/performance/summary continues to return valid JSON telemetry."""
    resp = app_client.get("/api/performance/summary")
    assert resp.status_code == 200
    data = resp.json()
    assert "summary" in data
    assert "modes" in data
    assert "recent" in data
    assert "token_usage" in data
    assert "p50_latency_ms" in data["summary"]
    assert "total_tokens" in data["token_usage"]


def test_security_headers_preserved_on_clean_paths(app_client):
    for path in ["/", "/overview", "/terminal", "/settings"]:
        resp = app_client.get(path)
        assert resp.status_code == 200
        assert "Content-Security-Policy" in resp.headers
        assert "X-Content-Type-Options" in resp.headers
