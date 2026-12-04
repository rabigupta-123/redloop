import time
import threading
import uvicorn
from playwright.sync_api import sync_playwright
from redloop.unified_app import get_app

server = uvicorn.Server(uvicorn.Config(app=get_app(), host='127.0.0.1', port=8765, log_level='error'))
t = threading.Thread(target=server.run, daemon=True)
t.start()
time.sleep(1.5)

test_urls = [
    'http://127.0.0.1:8765/',
    'http://127.0.0.1:8765/?view=performance',
    'http://127.0.0.1:8765/overview',
    'http://127.0.0.1:8765/performance'
]

results = []

with sync_playwright() as p:
    browser = p.chromium.launch(channel="msedge", headless=True)
    context = browser.new_context()
    page = context.new_page()

    for u in test_urls:
        redirect_chain = []
        def on_response(res):
            if res.status in (301, 302, 303, 307, 308):
                redirect_chain.append(f"{res.url} -> {res.status} (Location: {res.headers.get('location')})")

        page.on("response", on_response)
        resp = page.goto(u, wait_until="networkidle")
        time.sleep(0.3)
        final_url = page.url
        title = page.title()
        
        # Check active section
        active_sections = page.eval_on_selector_all(".spa-section.active", "els => els.map(e => e.id)")
        
        results.append({
            "requested_url": u,
            "status": resp.status,
            "final_url": final_url,
            "redirect_chain": redirect_chain,
            "title": title,
            "active_sections": active_sections
        })
        page.remove_listener("response", on_response)

    browser.close()

server.should_exit = True

print("--- PHASE 1 REDIRECT & HYDRATION REPORT ---")
for r in results:
    print(f"\nRequest: {r['requested_url']}")
    print(f"  Final URL: {r['final_url']}")
    print(f"  HTTP Status: {r['status']}")
    print(f"  Redirects: {r['redirect_chain'] if r['redirect_chain'] else 'NONE'}")
    print(f"  Title: {r['title']}")
    print(f"  Active Sections: {r['active_sections']}")
