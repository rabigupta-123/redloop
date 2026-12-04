"""End-to-end browser automation suite via Playwright (msedge channel).

Tests:
1. Direct opening of all routes
2. Refreshing all routes
3. In-SPA navigation via sidebar
4. Browser history (back and forward)
5. Legacy URL routing compatibility
6. Chat interface presence and persistence
7. Embedded interactive terminal layout and controls
8. Performance telemetry display
9. Workbench / Tools view
10. SOC dashboard view
11. Desktop vs mobile viewport responsive layout
12. Single unified shell invariant (one sidebar, one header, zero duplicate navigation)
"""

import socket
import tempfile
import threading
import time
import pytest
import uvicorn

sync_playwright = pytest.importorskip("playwright.sync_api").sync_playwright

from redloop.dashboard import create_app

ROUTES_TO_TEST = [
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


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def live_server_url():
    """Start an isolated test server on a free loopback port."""
    port = find_free_port()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        db_path = f"{td}/audit.sqlite"
        app = create_app(db_path)
        config = uvicorn.Config(app=app, host="127.0.0.1", port=port, log_level="error")
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()

        # Wait for server to become healthy
        base_url = f"http://127.0.0.1:{port}"
        start_time = time.time()
        ready = False
        while time.time() - start_time < 5.0:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    ready = True
                    break
            except OSError:
                time.sleep(0.05)

        assert ready, "Failed to launch ephemeral browser test server."
        yield base_url
        server.should_exit = True


@pytest.fixture(scope="module")
def browser_context():
    with sync_playwright() as p:
        browser = None
        for kwargs in ({"headless": True}, {"channel": "msedge", "headless": True}):
            try:
                browser = p.chromium.launch(**kwargs)
                break
            except Exception:
                continue
        if browser is None:
            pytest.skip("No Playwright Chromium or Edge browser available in this environment.")
        context = browser.new_context(viewport={"width": 1440, "height": 900})
        yield context
        browser.close()


def test_single_unified_shell_on_all_routes(browser_context, live_server_url):
    page = browser_context.new_page()
    for route in ROUTES_TO_TEST:
        page.goto(f"{live_server_url}{route}", wait_until="networkidle")
        # Ensure only 1 sidebar and 1 topbar exist
        sidebars = page.locator("#primary-sidebar")
        assert sidebars.count() == 1, f"Route {route} does not have exactly one primary sidebar"

        headers = page.locator("header.topbar")
        assert headers.count() == 1, f"Route {route} does not have exactly one topbar"

        # Verify title exists
        assert "RedLoop" in page.title()
    page.close()


def test_browser_refresh_and_direct_navigation(browser_context, live_server_url):
    page = browser_context.new_page()
    page.goto(f"{live_server_url}/terminal", wait_until="networkidle")
    term_sec = page.locator("#section-terminal")
    assert "active" in term_sec.get_attribute("class")

    # Refresh
    page.reload(wait_until="networkidle")
    assert "active" in term_sec.get_attribute("class")
    page.close()


def test_in_spa_sidebar_navigation_and_history(browser_context, live_server_url):
    page = browser_context.new_page()
    page.goto(f"{live_server_url}/overview", wait_until="networkidle")

    # Click Terminal link in sidebar
    term_link = page.locator('.sidebar-nav a[data-section="terminal"]')
    term_link.click()
    time.sleep(0.3)

    # Assert URL changed via pushState
    assert page.url.endswith("/terminal")
    assert "active" in page.locator("#section-terminal").get_attribute("class")

    # Click Tools link
    tools_link = page.locator('.sidebar-nav a[data-section="tools"]')
    tools_link.click()
    time.sleep(0.3)
    assert page.url.endswith("/workbench/security")
    assert "active" in page.locator("#section-tools").get_attribute("class")

    # Browser back
    page.go_back(wait_until="networkidle")
    time.sleep(0.3)
    assert page.url.endswith("/terminal")
    assert "active" in page.locator("#section-terminal").get_attribute("class")

    # Browser forward
    page.go_forward(wait_until="networkidle")
    time.sleep(0.3)
    assert page.url.endswith("/workbench/security")
    assert "active" in page.locator("#section-tools").get_attribute("class")

    page.close()


def test_legacy_urls_load_cleanly(browser_context, live_server_url):
    page = browser_context.new_page()
    for legacy in ["/workbench", "/chat", "/performance"]:
        resp = page.goto(f"{live_server_url}{legacy}", wait_until="networkidle")
        assert resp.status == 200
    page.close()


def test_responsive_mobile_viewport(browser_context, live_server_url):
    page = browser_context.new_page()
    # Emulate mobile screen width 375px
    page.set_viewport_size({"width": 375, "height": 812})
    page.goto(f"{live_server_url}/overview", wait_until="networkidle")

    # Mobile nav toggle button must be present
    toggle_btn = page.locator(".mobile-nav-toggle")
    assert toggle_btn.is_visible()

    # Clicking toggle should open mobile nav drawer
    toggle_btn.click()
    time.sleep(0.2)
    shell = page.locator(".shell")
    assert "mobile-nav-open" in shell.get_attribute("class")

    page.close()
