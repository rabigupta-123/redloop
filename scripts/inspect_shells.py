import re
from fastapi.testclient import TestClient
from redloop.dashboard import create_app

app = create_app("data/test_inspect.sqlite")
client = TestClient(app)

paths = [
    "/",
    "/overview",
    "/workbench",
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
    "/terminal",
    "/soc",
    "/evidence",
    "/reports",
    "/settings",
]

print(f"{'Path':30} | {'Status':6} | {'Title':45} | {'Unified Shell':13} | {'Active Section'}")
print("-" * 125)

for path in paths:
    res = client.get(path)
    content = res.text
    has_primary_sidebar = 'id="primary-sidebar"' in content
    has_topbar = '<header class="topbar">' in content
    title_match = re.search(r'<title>([^<]+)</title>', content)
    title = title_match.group(1) if title_match else 'NO_TITLE'
    active_sec_match = re.search(r'<section id="([^"]+)" class="[^"]*active[^"]*"', content)
    active_sec = active_sec_match.group(1) if active_sec_match else 'NONE'
    is_unified = has_primary_sidebar and has_topbar
    print(f"{path:30} | {res.status_code:<6} | {title[:45]:45} | {str(is_unified):13} | {active_sec}")
