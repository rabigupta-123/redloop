import os
import shutil
import socket
import threading
import time
import uvicorn
from playwright.sync_api import sync_playwright
from redloop.unified_app import get_app

ARTIFACT_DIR = r"C:\Users\rabig\.gemini\antigravity\brain\c614c735-73e3-4d48-9efd-cc534bf6ad50"

def wait_for_port(port: int, host: str = "127.0.0.1", timeout: float = 10.0):
    start = time.time()
    while time.time() - start < timeout:
        try:
            with socket.create_connection((host, port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.1)
    return False

def main():
    os.makedirs("artifacts", exist_ok=True)
    os.makedirs(ARTIFACT_DIR, exist_ok=True)
    port = 8765
    app = get_app()
    config = uvicorn.Config(app=app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    t = threading.Thread(target=server.run, daemon=True)
    t.start()

    if not wait_for_port(port):
        raise RuntimeError("Server failed to start on 8765")
    print("Server ready on port 8765.")

    with sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        context = browser.new_context(viewport={"width": 1440, "height": 900})
        page = context.new_page()

        # 1. Root Performance Dashboard (http://127.0.0.1:8765/)
        print("Navigating to http://127.0.0.1:8765/...")
        page.goto("http://127.0.0.1:8765/", wait_until="networkidle")
        page.wait_for_selector("#section-system-health.active", timeout=5000)
        time.sleep(0.5)
        path1 = "artifacts/master_root_performance.png"
        page.screenshot(path=path1, full_page=False)
        shutil.copy2(path1, os.path.join(ARTIFACT_DIR, "master_root_performance.png"))
        print("Captured master_root_performance.png")

        # 2. Operations Overview (http://127.0.0.1:8765/overview)
        print("Navigating to http://127.0.0.1:8765/overview...")
        page.goto("http://127.0.0.1:8765/overview", wait_until="networkidle")
        page.wait_for_selector("#section-overview.active", timeout=5000)
        time.sleep(0.5)
        path2 = "artifacts/master_operations_overview.png"
        page.screenshot(path=path2, full_page=False)
        shutil.copy2(path2, os.path.join(ARTIFACT_DIR, "master_operations_overview.png"))
        print("Captured master_operations_overview.png")

        # 3. Security Workbench (http://127.0.0.1:8765/workbench)
        print("Navigating to http://127.0.0.1:8765/workbench...")
        page.goto("http://127.0.0.1:8765/workbench", wait_until="networkidle")
        page.wait_for_selector("#section-investigations.active", timeout=5000)
        time.sleep(0.5)
        path3 = "artifacts/master_security_workbench.png"
        page.screenshot(path=path3, full_page=False)
        shutil.copy2(path3, os.path.join(ARTIFACT_DIR, "master_security_workbench.png"))
        print("Captured master_security_workbench.png")

        # 4. Terminal Section (http://127.0.0.1:8765/terminal)
        print("Navigating to http://127.0.0.1:8765/terminal...")
        page.goto("http://127.0.0.1:8765/terminal", wait_until="networkidle")
        page.wait_for_selector("#section-terminal.active", timeout=5000)
        time.sleep(0.5)
        path4 = "artifacts/master_terminal_console.png"
        page.screenshot(path=path4, full_page=False)
        shutil.copy2(path4, os.path.join(ARTIFACT_DIR, "master_terminal_console.png"))
        print("Captured master_terminal_console.png")

        browser.close()

    server.should_exit = True
    print("All master consolidation screenshots successfully captured.")

if __name__ == "__main__":
    main()
