"""ARTEX-inspired Agents, MCP Servers, Skills & Plugins Registry for REDLOOP.

Provides persistent, loopback-only management of:
- Custom & Built-in Cybersecurity Agents (role, system prompt, LLM profile, tools)
- External & Built-in MCP Servers (stdio / HTTP / SSE with live probe)
- Cybersecurity Skills (Markdown playbooks injected into agent context)
- Universal Plugins (tool, connector, webhook, mcp, skill_pack, ui_panel)
"""

from __future__ import annotations

import json
import os
import re
import shutil
import time
from pathlib import Path
from typing import Any

import httpx

DEFAULT_EXTENSIONS_PATH = Path("redloop_extensions.json")


def _slugify(value: str, fallback: str = "item") -> str:
    slug = re.sub(r"[^a-z0-9_-]+", "-", (value or "").strip().lower()).strip("-")
    return slug or fallback


def _default_agents() -> list[dict[str, Any]]:
    return [
        {
            "key": "artex",
            "name": "Main Agent (ARTEX)",
            "description": "Autonomous security planner: decomposes pentest & audit goals into scoped tool steps, correlates evidence, and maps findings.",
            "system_prompt": (
                "Operate like ARTEX — an autonomous senior penetration tester and security architect. "
                "Decompose every objective into concrete reconnaissance, enumeration, validation, and remediation phases. "
                "Cite exact scoped diagnostic commands, map findings to OWASP/CWE/MITRE ATT&CK, and never fabricate tool output."
            ),
            "llm_profile_id": "auto",
            "max_turns": 25,
            "allowed_tools": ["nmap", "curl", "openssl", "sslyze", "whois", "nslookup", "yara"],
            "mcp_servers": ["redloop-core"],
            "skills": ["owasp-api-checklist", "tls-csp-hardening", "incident-triage-playbook"],
            "interactive_shell": True,
            "web_search": False,
            "enabled": True,
            "builtin": True,
        },
        {
            "key": "pentestgpt",
            "name": "PentestGPT",
            "description": "Interactive step-by-step penetration testing copilot for authorized targets (Recon -> Enumeration -> Audit -> Report).",
            "system_prompt": (
                "Operate in PentestGPT structured workflow mode: Track target state, propose the single highest-signal next diagnostic step, "
                "explain what output to look for, and keep all commands strictly within authorized scope."
            ),
            "llm_profile_id": "auto",
            "max_turns": 20,
            "allowed_tools": ["nmap", "curl", "openssl", "sslyze", "whois"],
            "enabled": True,
            "builtin": True,
        },
        {
            "key": "soc",
            "name": "SOC & Threat Hunter",
            "description": "Incident response, log triage, IOC enrichment, Sigma/YARA detection engineering, and MITRE ATT&CK mapping.",
            "system_prompt": (
                "Operate as a Tier-3 SOC Threat Hunter and Detection Engineer. Analyze logs, PCAPs, and IOCs; "
                "produce actionable Sigma/YARA rules, containment steps, and MITRE ATT&CK technique IDs."
            ),
            "llm_profile_id": "auto",
            "max_turns": 15,
            "allowed_tools": ["yara", "strings", "exiftool", "shodan", "virustotal"],
            "enabled": True,
            "builtin": True,
        },
        {
            "key": "webaudit",
            "name": "Web & API Auditor",
            "description": "OWASP Top 10 & API Security Top 10 specialist for HTTP headers, TLS/CSP, auth flows, and endpoint hardening.",
            "system_prompt": (
                "Operate as an Application & API Security Auditor. Evaluate HTTP security headers, CSP, CORS, TLS ciphers, "
                "authentication/session controls, and rate-limiting against OWASP ASVS and API Security Top 10."
            ),
            "llm_profile_id": "auto",
            "max_turns": 15,
            "allowed_tools": ["curl", "openssl", "sslyze"],
            "enabled": True,
            "builtin": True,
        },
        {
            "key": "blueteam",
            "name": "Blue Team / Fix",
            "description": "Defensive architecture, OS/container hardening, patch verification, and compliance remediation.",
            "system_prompt": (
                "Operate as a Blue Team Security Architect. Provide concrete, copy-pasteable hardening configurations, "
                "least-privilege IAM policies, and verification commands for Linux, Windows, Docker, and cloud services."
            ),
            "llm_profile_id": "auto",
            "max_turns": 15,
            "allowed_tools": ["powershell", "bash", "openssl"],
            "enabled": True,
            "builtin": True,
        },
    ]


def _default_mcp_servers() -> list[dict[str, Any]]:
    return [
        {
            "id": "redloop-core",
            "name": "REDLOOP Core MCP",
            "transport": "stdio",
            "command": "python",
            "args": ["-m", "redloop.connectors.mcp_server"],
            "url": "",
            "description": "Built-in MCP server exposing scope_check, list_targets, run_recon, osint_lookup, get_findings, get_evidence, create_report.",
            "enabled": True,
            "builtin": True,
            "tools_count": 7,
        }
    ]


def _default_skills() -> list[dict[str, Any]]:
    return [
        {
            "id": "owasp-api-checklist",
            "name": "OWASP API Top 10 Audit",
            "category": "web-api",
            "description": "Systematic BOLA, broken auth, SSRF, and rate-limit verification checklist for REST/GraphQL APIs.",
            "content": "Verify object-level authorization (BOLA), JWT/session validation, SSRF egress controls, and rate limits on all mutating endpoints.",
            "enabled": True,
            "builtin": True,
        },
        {
            "id": "tls-csp-hardening",
            "name": "TLS & CSP Hardening",
            "category": "defense",
            "description": "Checks TLS 1.2/1.3 cipher suites, HSTS, X-Frame-Options, and strict Content-Security-Policy hashes.",
            "content": "Prefer TLS 1.3, disable weak CBC/RC4 ciphers, enforce HSTS, nosniff, DENY framing, and script-src SHA-256 hashes.",
            "enabled": True,
            "builtin": True,
        },
        {
            "id": "incident-triage-playbook",
            "name": "SOC Incident Triage & YARA",
            "category": "soc",
            "description": "Rapid triage workflow for suspicious logs, binaries, and indicators with Sigma/YARA rule generation.",
            "content": "Correlate timestamps, extract IOCs (IP/domain/SHA-256), check persistence artifacts, and draft YARA/Sigma detections.",
            "enabled": True,
            "builtin": True,
        },
    ]


def _default_plugins() -> list[dict[str, Any]]:
    return [
        {
            "id": "redloop-terminal-pty",
            "name": "Kali Zsh Interactive PTY",
            "kind": "ui_panel",
            "version": "3.0.0",
            "description": "Bidirectional WebSocket PTY + Scoped Shell execution engine.",
            "endpoint": "/api/terminal/sessions",
            "enabled": True,
            "builtin": True,
        },
        {
            "id": "redloop-osint-suite",
            "name": "Deep OSINT & Threat Intel",
            "kind": "connector",
            "version": "1.5.0",
            "description": "Email (28 platforms), Username (85 platforms), E.164 Phone, Shodan & VirusTotal connectors.",
            "endpoint": "/api/osint",
            "enabled": True,
            "builtin": True,
        },
    ]


def _default_intercept_rules() -> list[dict[str, Any]]:
    return [
        {
            "id": "allow-safe-recon",
            "pattern": "nmap -sT|curl -sI|whois|nslookup|ping",
            "action": "ALLOW",
            "scope": "all",
            "reason": "Read-only reconnaissance and header inspection on authorized scope.",
            "enabled": True,
            "builtin": True,
        },
        {
            "id": "ask-active-scan",
            "pattern": "sqlmap|nikto|gobuster|ffuf|sslyze",
            "action": "ASK_APPROVAL",
            "scope": "all",
            "reason": "Active vulnerability probing requires operator confirmation.",
            "enabled": True,
            "builtin": True,
        },
        {
            "id": "deny-destructive",
            "pattern": "rm -rf|mkfs|dd if=|shutdown|reboot",
            "action": "DENY",
            "scope": "all",
            "reason": "Destructive host commands are permanently blocked.",
            "enabled": True,
            "builtin": True,
        },
    ]


class ExtensionsStore:
    """Manages Agents, MCP Servers, Skills, and Plugins in local JSON."""

    def __init__(self, path: Path | str | None = None):
        self.path = Path(path) if path else DEFAULT_EXTENSIONS_PATH

    def _load(self) -> dict[str, Any]:
        if not self.path.exists():
            data = {
                "agents": _default_agents(),
                "mcp_servers": _default_mcp_servers(),
                "skills": _default_skills(),
                "plugins": _default_plugins(),
                "intercept_rules": _default_intercept_rules(),
            }
            self._save(data)
            return data
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                raw.setdefault("agents", _default_agents())
                raw.setdefault("mcp_servers", _default_mcp_servers())
                raw.setdefault("skills", _default_skills())
                raw.setdefault("plugins", _default_plugins())
                raw.setdefault("intercept_rules", _default_intercept_rules())
                return raw
        except Exception:
            pass
        return {
            "agents": _default_agents(),
            "mcp_servers": _default_mcp_servers(),
            "skills": _default_skills(),
            "plugins": _default_plugins(),
            "intercept_rules": _default_intercept_rules(),
        }

    def _save(self, data: dict[str, Any]) -> None:
        self.path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    # ---- AGENTS ----
    def list_agents(self) -> list[dict[str, Any]]:
        return list(self._load()["agents"])

    def get_agent(self, key: str) -> dict[str, Any] | None:
        return next((a for a in self.list_agents() if a.get("key") == key), None)

    def upsert_agent(self, payload: dict[str, Any]) -> dict[str, Any]:
        data = self._load()
        agents = data["agents"]
        name = str(payload.get("name") or "Custom Agent").strip()
        key = _slugify(str(payload.get("key") or name), "custom-agent")
        existing = next((a for a in agents if a.get("key") == key), None)
        tools_raw = payload.get("allowed_tools")
        if isinstance(tools_raw, str):
            tools = [t.strip() for t in tools_raw.split(",") if t.strip()]
        elif isinstance(tools_raw, list):
            tools = [str(t).strip() for t in tools_raw if str(t).strip()]
        else:
            tools = existing.get("allowed_tools", []) if existing else []

        mcp_raw = payload.get("mcp_servers")
        mcp_servers = (
            [str(m).strip() for m in mcp_raw if str(m).strip()]
            if isinstance(mcp_raw, list)
            else (existing.get("mcp_servers", ["redloop-core"]) if existing else ["redloop-core"])
        )
        skills_raw = payload.get("skills")
        skills_list = (
            [str(s).strip() for s in skills_raw if str(s).strip()]
            if isinstance(skills_raw, list)
            else (existing.get("skills", []) if existing else [])
        )

        record = {
            "key": key,
            "name": name,
            "description": str(payload.get("description") or "").strip(),
            "system_prompt": str(payload.get("system_prompt") or "").strip(),
            "llm_profile_id": str(payload.get("llm_profile_id") or "auto").strip(),
            "max_turns": max(1, min(100, int(payload.get("max_turns") or 20))),
            "allowed_tools": tools,
            "mcp_servers": mcp_servers,
            "skills": skills_list,
            "interactive_shell": bool(payload.get("interactive_shell", existing.get("interactive_shell", True) if existing else True)),
            "web_search": bool(payload.get("web_search", existing.get("web_search", False) if existing else False)),
            "enabled": bool(payload.get("enabled", True)),
            "builtin": existing.get("builtin", False) if existing else False,
        }
        if existing:
            agents[agents.index(existing)] = record
        else:
            agents.append(record)
        self._save(data)
        return record

    def toggle_agent(self, key: str) -> dict[str, Any] | None:
        data = self._load()
        for a in data["agents"]:
            if a.get("key") == key:
                a["enabled"] = not bool(a.get("enabled", True))
                self._save(data)
                return a
        return None

    def delete_agent(self, key: str) -> bool:
        data = self._load()
        before = len(data["agents"])
        data["agents"] = [a for a in data["agents"] if not (a.get("key") == key and not a.get("builtin"))]
        if len(data["agents"]) != before:
            self._save(data)
            return True
        return False

    # ---- MCP SERVERS ----
    def list_mcp_servers(self) -> list[dict[str, Any]]:
        return list(self._load()["mcp_servers"])

    def upsert_mcp_server(self, payload: dict[str, Any]) -> dict[str, Any]:
        data = self._load()
        servers = data["mcp_servers"]
        name = str(payload.get("name") or "Custom MCP").strip()
        sid = _slugify(str(payload.get("id") or name), "mcp-server")
        existing = next((s for s in servers if s.get("id") == sid), None)
        args_raw = payload.get("args")
        if isinstance(args_raw, str):
            args = [a for a in args_raw.split() if a]
        elif isinstance(args_raw, list):
            args = [str(a) for a in args_raw if str(a)]
        else:
            args = existing.get("args", []) if existing else []

        env_raw = payload.get("env")
        env_dict: dict[str, str] = {}
        if isinstance(env_raw, dict):
            env_dict = {str(k): str(v) for k, v in env_raw.items() if str(k).strip()}
        elif isinstance(env_raw, str):
            for line in env_raw.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    if k.strip():
                        env_dict[k.strip()] = v.strip()
        elif existing:
            env_dict = dict(existing.get("env") or {})

        vis_raw = payload.get("visible_agents")
        vis_agents = (
            [str(a).strip() for a in vis_raw if str(a).strip()]
            if isinstance(vis_raw, list)
            else (existing.get("visible_agents", []) if existing else [])
        )

        record = {
            "id": sid,
            "name": name,
            "transport": str(payload.get("transport") or "stdio").strip().lower(),
            "command": str(payload.get("command") or "").strip(),
            "args": args,
            "url": str(payload.get("url") or "").strip(),
            "env": env_dict,
            "visible_agents": vis_agents,
            "description": str(payload.get("description") or "").strip(),
            "enabled": bool(payload.get("enabled", True)),
            "builtin": existing.get("builtin", False) if existing else False,
            "tools_count": int(payload.get("tools_count") or (existing.get("tools_count", 0) if existing else 0)),
        }
        if existing:
            servers[servers.index(existing)] = record
        else:
            servers.append(record)
        self._save(data)
        return record

    def delete_mcp_server(self, sid: str) -> bool:
        data = self._load()
        before = len(data["mcp_servers"])
        data["mcp_servers"] = [s for s in data["mcp_servers"] if not (s.get("id") == sid and not s.get("builtin"))]
        if len(data["mcp_servers"]) != before:
            self._save(data)
            return True
        return False

    async def test_mcp_server(self, sid: str) -> dict[str, Any]:
        srv = next((s for s in self.list_mcp_servers() if s.get("id") == sid), None)
        if not srv:
            return {"ok": False, "status": "NOT_FOUND"}
        t0 = time.monotonic()
        if srv.get("transport") == "stdio":
            cmd = srv.get("command") or ""
            exe = shutil.which(cmd) if cmd else None
            ms = round((time.monotonic() - t0) * 1000, 1)
            if exe:
                return {"ok": True, "status": "READY", "detail": exe, "latency_ms": ms}
            return {"ok": False, "status": "COMMAND_NOT_FOUND", "detail": cmd, "latency_ms": ms}
        url = (srv.get("url") or "").strip()
        if not url:
            return {"ok": False, "status": "NO_URL"}
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                r = await client.get(url)
            ms = round((time.monotonic() - t0) * 1000, 1)
            return {"ok": r.status_code < 500, "status": f"HTTP_{r.status_code}", "latency_ms": ms}
        except Exception as exc:
            return {"ok": False, "status": "UNREACHABLE", "detail": type(exc).__name__}

    # ---- SKILLS ----
    def list_skills(self) -> list[dict[str, Any]]:
        return list(self._load()["skills"])

    def active_skills_prompt(self) -> str:
        enabled = [s for s in self.list_skills() if s.get("enabled") and s.get("content")]
        if not enabled:
            return ""
        lines = ["Active Cybersecurity Skills:"]
        for s in enabled[:12]:
            lines.append(f"- [{s['name']}]: {s['content'][:400]}")
        return "\n".join(lines)

    def upsert_skill(self, payload: dict[str, Any]) -> dict[str, Any]:
        data = self._load()
        skills = data["skills"]
        name = str(payload.get("name") or "Custom Skill").strip()
        sid = _slugify(str(payload.get("id") or name), "custom-skill")
        existing = next((s for s in skills if s.get("id") == sid), None)
        record = {
            "id": sid,
            "name": name,
            "category": str(payload.get("category") or "custom").strip(),
            "description": str(payload.get("description") or "").strip(),
            "content": str(payload.get("content") or "").strip(),
            "enabled": bool(payload.get("enabled", True)),
            "builtin": existing.get("builtin", False) if existing else False,
        }
        if existing:
            skills[skills.index(existing)] = record
        else:
            skills.append(record)
        self._save(data)
        return record

    def toggle_skill(self, sid: str) -> dict[str, Any] | None:
        data = self._load()
        for s in data["skills"]:
            if s.get("id") == sid:
                s["enabled"] = not bool(s.get("enabled", True))
                self._save(data)
                return s
        return None

    def delete_skill(self, sid: str) -> bool:
        data = self._load()
        before = len(data["skills"])
        data["skills"] = [s for s in data["skills"] if not (s.get("id") == sid and not s.get("builtin"))]
        if len(data["skills"]) != before:
            self._save(data)
            return True
        return False

    # ---- PLUGINS ----
    def list_plugins(self) -> list[dict[str, Any]]:
        return list(self._load()["plugins"])

    def upsert_plugin(self, payload: dict[str, Any]) -> dict[str, Any]:
        data = self._load()
        plugins = data["plugins"]
        # Support raw JSON manifest import
        manifest_raw = payload.get("manifest_json")
        if isinstance(manifest_raw, str) and manifest_raw.strip():
            try:
                parsed = json.loads(manifest_raw)
                if isinstance(parsed, dict):
                    payload = {**payload, **parsed}
            except Exception:
                pass
        name = str(payload.get("name") or "Custom Plugin").strip()
        pid = _slugify(str(payload.get("id") or name), "custom-plugin")
        existing = next((p for p in plugins if p.get("id") == pid), None)
        record = {
            "id": pid,
            "name": name,
            "kind": str(payload.get("kind") or "tool").strip(),
            "version": str(payload.get("version") or "1.0.0").strip(),
            "description": str(payload.get("description") or "").strip(),
            "endpoint": str(payload.get("endpoint") or payload.get("url") or "").strip(),
            "enabled": bool(payload.get("enabled", True)),
            "builtin": existing.get("builtin", False) if existing else False,
        }
        if existing:
            plugins[plugins.index(existing)] = record
        else:
            plugins.append(record)
        self._save(data)
        return record

    def toggle_plugin(self, pid: str) -> dict[str, Any] | None:
        data = self._load()
        for p in data["plugins"]:
            if p.get("id") == pid:
                p["enabled"] = not bool(p.get("enabled", True))
                self._save(data)
                return p
        return None

    def delete_plugin(self, pid: str) -> bool:
        data = self._load()
        before = len(data["plugins"])
        data["plugins"] = [p for p in data["plugins"] if not (p.get("id") == pid and not p.get("builtin"))]
        if len(data["plugins"]) != before:
            self._save(data)
            return True
        return False

    # ---- INTERCEPTION RULES (ARTEX Autonomy with Brakes) ----
    def list_intercept_rules(self) -> list[dict[str, Any]]:
        return list(self._load()["intercept_rules"])

    def upsert_intercept_rule(self, payload: dict[str, Any]) -> dict[str, Any]:
        data = self._load()
        rules = data["intercept_rules"]
        pattern = str(payload.get("pattern") or "").strip()
        rid = _slugify(str(payload.get("id") or pattern[:24]), "intercept-rule")
        existing = next((r for r in rules if r.get("id") == rid), None)
        action = str(payload.get("action") or "ASK_APPROVAL").strip().upper()
        if action not in ("ALLOW", "DENY", "ASK_APPROVAL"):
            action = "ASK_APPROVAL"
        record = {
            "id": rid,
            "pattern": pattern,
            "action": action,
            "scope": str(payload.get("scope") or "all").strip(),
            "reason": str(payload.get("reason") or "").strip(),
            "enabled": bool(payload.get("enabled", True)),
            "builtin": existing.get("builtin", False) if existing else False,
        }
        if existing:
            rules[rules.index(existing)] = record
        else:
            rules.append(record)
        self._save(data)
        return record

    def toggle_intercept_rule(self, rid: str) -> dict[str, Any] | None:
        data = self._load()
        for r in data["intercept_rules"]:
            if r.get("id") == rid:
                r["enabled"] = not bool(r.get("enabled", True))
                self._save(data)
                return r
        return None

    def delete_intercept_rule(self, rid: str) -> bool:
        data = self._load()
        before = len(data["intercept_rules"])
        data["intercept_rules"] = [r for r in data["intercept_rules"] if not (r.get("id") == rid and not r.get("builtin"))]
        if len(data["intercept_rules"]) != before:
            self._save(data)
            return True
        return False
