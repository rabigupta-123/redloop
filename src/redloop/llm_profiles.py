"""ARTEX-style LLM Profile & API Key Management for REDLOOP.

Provides safe, loopback-only management of LLM provider profiles and API keys:
- Stores profile metadata in a local JSON file (`redloop_llm_profiles.json`).
- Updates live process environment variables (`os.environ`) and optionally `.env`
  without ever returning raw API keys in API responses or logs.
"""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any

import httpx

DEFAULT_PROFILES_PATH = Path("redloop_llm_profiles.json")

PROVIDER_PRESETS: dict[str, dict[str, str]] = {
    "groq": {
        "label": "Groq Cloud",
        "format": "openai",
        "env_key": "GROQ_API_KEY",
        "base_url": "https://api.groq.com/openai/v1",
        "default_model": "qwen/qwen3.8-27b",
    },
    "openrouter": {
        "label": "OpenRouter",
        "format": "openai",
        "env_key": "OPENROUTER_API_KEY",
        "base_url": "https://openrouter.ai/api/v1",
        "default_model": "meta-llama/llama-3.3-70b-instruct",
    },
    "openai": {
        "label": "OpenAI",
        "format": "openai",
        "env_key": "OPENAI_API_KEY",
        "base_url": "https://api.openai.com/v1",
        "default_model": "gpt-4o-mini",
    },
    "anthropic": {
        "label": "Anthropic Claude",
        "format": "anthropic",
        "env_key": "ANTHROPIC_API_KEY",
        "base_url": "https://api.anthropic.com/v1",
        "default_model": "claude-3-7-sonnet-latest",
    },
    "gemini": {
        "label": "Google Gemini",
        "format": "openai",
        "env_key": "GEMINI_API_KEY",
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
        "default_model": "gemini-2.0-flash",
    },
    "nvidia": {
        "label": "NVIDIA NIM",
        "format": "openai",
        "env_key": "NVIDIA_API_KEY",
        "base_url": "https://integrate.api.nvidia.com/v1",
        "default_model": "meta/llama-3.2-11b-vision-instruct",
    },
    "ollama": {
        "label": "Ollama (Local)",
        "format": "ollama",
        "env_key": "",
        "base_url": "http://127.0.0.1:11434/v1",
        "default_model": "qwen2.5:0.5b",
    },
    "local_openai": {
        "label": "Custom OpenAI-Compatible",
        "format": "openai",
        "env_key": "LOCAL_OPENAI_API_KEY",
        "base_url": "http://127.0.0.1:8080/v1",
        "default_model": "local-model",
    },
    "virustotal": {
        "label": "VirusTotal Threat Intel",
        "format": "intel",
        "env_key": "VT_API_KEY",
        "base_url": "https://www.virustotal.com/api/v3",
        "default_model": "",
    },
    "shodan": {
        "label": "Shodan Recon Intel",
        "format": "intel",
        "env_key": "SHODAN_API_KEY",
        "base_url": "https://api.shodan.io",
        "default_model": "",
    },
}


def mask_secret(secret: str | None) -> str:
    """Return a non-reversible masked hint for display only."""
    if not secret:
        return ""
    s = secret.strip()
    if len(s) <= 8:
        return "*" * len(s)
    return f"{s[:4]}...{s[-4:]}"


def _persist_env_var(env_name: str, value: str, env_file: Path | None = None) -> None:
    """Update live os.environ and upsert into .env safely without logging secrets."""
    if not env_name:
        return
    os.environ[env_name] = value
    target = env_file or Path(".env")
    if not target.exists():
        return
    try:
        lines = target.read_text(encoding="utf-8").splitlines()
        pattern = re.compile(rf"^\s*{re.escape(env_name)}\s*=")
        updated = False
        new_lines: list[str] = []
        for line in lines:
            if pattern.match(line):
                new_lines.append(f"{env_name}={value}")
                updated = True
            else:
                new_lines.append(line)
        if not updated:
            new_lines.append(f"{env_name}={value}")
        target.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
    except Exception:
        # Live os.environ is already updated; never fail if .env is read-only.
        pass


class LLMProfileStore:
    """Manages ARTEX-style LLM & API profiles backed by local JSON + env."""

    def __init__(self, path: Path | str | None = None):
        self.path = Path(path) if path else DEFAULT_PROFILES_PATH

    def _load_raw(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"profiles": [], "default_id": ""}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("profiles"), list):
                return data
        except Exception:
            pass
        return {"profiles": [], "default_id": ""}

    def _save_raw(self, data: dict[str, Any]) -> None:
        self.path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def list_profiles(self) -> dict[str, Any]:
        """Return sanitized profile list + built-in preset availability."""
        data = self._load_raw()
        profiles = list(data.get("profiles", []))
        default_id = str(data.get("default_id") or "")

        # Seed built-in profiles from current environment if store is empty
        if not profiles:
            for pid in ("groq", "openrouter", "openai", "anthropic", "gemini", "ollama"):
                preset = PROVIDER_PRESETS[pid]
                env_key = preset["env_key"]
                key_val = os.environ.get(env_key, "") if env_key else ""
                profiles.append({
                    "id": pid,
                    "provider": pid,
                    "name": preset["label"],
                    "format": preset["format"],
                    "base_url": preset["base_url"],
                    "model": preset["default_model"],
                    "env_key": env_key,
                    "api_key_hint": mask_secret(key_val),
                    "has_key": bool(key_val) or preset["format"] == "ollama",
                    "effort": "auto",
                    "builtin": True,
                })
            if not default_id:
                default_id = "groq" if os.environ.get("GROQ_API_KEY") else "ollama"
            self._save_raw({"profiles": profiles, "default_id": default_id})
        else:
            # Refresh live env key hints for built-in profiles
            for p in profiles:
                env_key = p.get("env_key") or ""
                if env_key and os.environ.get(env_key):
                    p["api_key_hint"] = mask_secret(os.environ.get(env_key))
                    p["has_key"] = True
                elif p.get("format") == "ollama":
                    p["has_key"] = True
                p["is_default"] = (p.get("id") == default_id)

        for p in profiles:
            p["is_default"] = (p.get("id") == default_id)
            p.pop("api_key", None)

        return {
            "profiles": profiles,
            "default_id": default_id,
            "presets": {
                k: {
                    "label": v["label"],
                    "format": v["format"],
                    "base_url": v["base_url"],
                    "default_model": v["default_model"],
                }
                for k, v in PROVIDER_PRESETS.items()
            },
        }

    def upsert_profile(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Create or update an LLM/API profile and apply its API key safely."""
        data = self.list_profiles()
        profiles: list[dict[str, Any]] = data["profiles"]
        default_id = data["default_id"]

        provider = str(payload.get("provider") or "local_openai").strip().lower()
        preset = PROVIDER_PRESETS.get(provider, PROVIDER_PRESETS["local_openai"])
        pid = str(payload.get("id") or "").strip() or re.sub(
            r"[^a-z0-9_-]+", "-", f"{provider}-{payload.get('name') or 'custom'}".lower()
        ).strip("-")

        name = str(payload.get("name") or preset["label"]).strip()
        fmt = str(payload.get("format") or preset["format"]).strip()
        base_url = str(payload.get("base_url") or preset["base_url"]).strip()
        model = str(payload.get("model") or preset["default_model"]).strip()
        effort = str(payload.get("effort") or "auto").strip()
        api_key = str(payload.get("api_key") or "").strip()
        env_key = str(payload.get("env_key") or preset["env_key"] or "").strip()
        set_default = bool(payload.get("is_default"))

        if api_key and env_key:
            _persist_env_var(env_key, api_key)
        if provider == "local_openai" and base_url:
            _persist_env_var("REDLOOP_LOCAL_OPENAI_BASE_URL", base_url)
            if api_key:
                _persist_env_var("LOCAL_OPENAI_API_KEY", api_key)

        existing = next((p for p in profiles if p.get("id") == pid), None)
        hint = mask_secret(api_key) if api_key else (existing.get("api_key_hint", "") if existing else "")
        has_key = bool(hint) or fmt == "ollama"

        record = {
            "id": pid,
            "provider": provider,
            "name": name,
            "format": fmt,
            "base_url": base_url,
            "model": model,
            "env_key": env_key,
            "api_key_hint": hint,
            "has_key": has_key,
            "effort": effort,
            "builtin": existing.get("builtin", False) if existing else (pid in PROVIDER_PRESETS),
        }

        if existing:
            idx = profiles.index(existing)
            profiles[idx] = record
        else:
            profiles.append(record)

        if set_default or not default_id:
            default_id = pid

        for p in profiles:
            p["is_default"] = (p.get("id") == default_id)

        self._save_raw({"profiles": profiles, "default_id": default_id})
        return {"status": "saved", "profile": record, "default_id": default_id}

    def set_default(self, profile_id: str) -> dict[str, Any]:
        data = self.list_profiles()
        profiles = data["profiles"]
        if not any(p.get("id") == profile_id for p in profiles):
            raise KeyError(f"Profile '{profile_id}' not found")
        for p in profiles:
            p["is_default"] = (p.get("id") == profile_id)
        self._save_raw({"profiles": profiles, "default_id": profile_id})
        return {"status": "updated", "default_id": profile_id}

    def delete_profile(self, profile_id: str) -> dict[str, Any]:
        data = self.list_profiles()
        profiles = [p for p in data["profiles"] if p.get("id") != profile_id]
        default_id = data["default_id"]
        if default_id == profile_id:
            default_id = profiles[0]["id"] if profiles else ""
        self._save_raw({"profiles": profiles, "default_id": default_id})
        return {"status": "deleted", "profile_id": profile_id, "default_id": default_id}

    async def test_profile(self, profile_id: str) -> dict[str, Any]:
        """Run a truthful live connectivity probe against the profile endpoint."""
        data = self.list_profiles()
        prof = next((p for p in data["profiles"] if p.get("id") == profile_id), None)
        if not prof:
            return {"ok": False, "status": "NOT_FOUND", "detail": "Profile not found"}

        fmt = prof.get("format", "openai")
        base_url = (prof.get("base_url") or "").rstrip("/")
        env_key = prof.get("env_key") or ""
        api_key = os.environ.get(env_key, "") if env_key else ""

        if fmt != "ollama" and not api_key:
            return {"ok": False, "status": "NO_KEY", "detail": f"No API key configured ({env_key or 'custom'})"}

        t0 = time.monotonic()
        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                if fmt == "ollama":
                    url = base_url.replace("/v1", "") + "/api/tags"
                    resp = await client.get(url)
                elif fmt == "anthropic":
                    resp = await client.get(
                        f"{base_url}/models",
                        headers={"x-api-key": api_key, "anthropic-version": "2023-06-01"},
                    )
                else:
                    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
                    resp = await client.get(f"{base_url}/models", headers=headers)

            ms = round((time.monotonic() - t0) * 1000, 1)
            if 200 <= resp.status_code < 300:
                return {"ok": True, "status": "HEALTHY", "latency_ms": ms, "http_status": resp.status_code}
            if resp.status_code in (401, 403):
                return {"ok": False, "status": "AUTH_FAILED", "latency_ms": ms, "http_status": resp.status_code}
            return {"ok": False, "status": f"HTTP_{resp.status_code}", "latency_ms": ms, "http_status": resp.status_code}
        except Exception as exc:
            ms = round((time.monotonic() - t0) * 1000, 1)
            return {"ok": False, "status": "UNREACHABLE", "latency_ms": ms, "detail": type(exc).__name__}
