---
name: burp-suite-workflow
description: Complete Burp Suite Pro equivalent workflow in RedLoop using the :8788 MITM proxy, HTTP Repeater, Intruder fuzzing (ffuf), Active Scanner (nuclei/dalfox/sqlmap), and Passive Audit.
---

# Burp Suite Pro Workflow in RedLoop

RedLoop includes a built-in Burp Suite-equivalent interception, replay, fuzzing, and active/passive scanning stack.

## 1. Proxy & Traffic Capture (Burp Proxy)
- Recording MITM proxy runs on `:8788` (`HTTP_PROXY=http://127.0.0.1:8788`).
- Use `traffic_search` / `traffic_get` (via `SearchExtraTools`) to inspect captured requests, headers, cookies, tokens, and responses.
- Use `browser` MCP for authenticated flows (login/2FA/SSO) — all browser traffic automatically routes through `:8788`.

## 2. Repeater & Race Testing (Burp Repeater / Turbo Intruder)
- Replay and tamper requests with `curl -x http://127.0.0.1:8788 -k` or `RawHTTP` (`waf_differential`, `desync_probe`) and `RaceHTTP` for race conditions.
- Always bind confirmed request/response evidence to findings (`bind_finding_traffic`).

## 3. Intruder Fuzzing (Burp Intruder)
- Run `rl_burp_intruder_fuzz` or `ffuf` with `/opt/wordlists/` (`common.txt`, `api.txt`, `params.txt`, `subdomains.txt`) for directory, parameter, header, and IDOR/fuzzing sweeps.

## 4. Active & Passive Scanner (Burp Scanner)
- **Active Scan:** `rl_burp_active_scan` (runs `nuclei` + `dalfox` + `sqlmap` on discovered endpoints).
- **Passive Audit:** `rl_burp_passive_audit` (runs `httpx` to inspect missing security headers, CORS misconfigurations, exposed server/tech banners, cookies without `HttpOnly`/`Secure`/`SameSite`).
