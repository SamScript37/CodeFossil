"""AI integration service for dependency migration advice."""

from __future__ import annotations

import os
import sys
from typing import Any

import httpx

SUPPORTED_PROVIDERS = (
    "openai",
    "anthropic",
    "groq",
    "gemini",
    "mistral",
    "openrouter",
    "ollama",
)

DEFAULT_MODELS = {
    "openai": "gpt-4o-mini",
    "anthropic": "claude-3-5-haiku-latest",
    "groq": "llama-3.1-8b-instant",
    "gemini": "gemini-2.5-flash",
    "mistral": "mistral-small-latest",
    "openrouter": "openai/gpt-4o-mini",
    "ollama": "llama3.2",
}


class AIProviderError(RuntimeError):
    """Raised when an AI provider request fails or is misconfigured."""


class BaseProvider:
    """Base provider interface."""

    provider_id: str = ""
    requires_api_key: bool = True

    def __init__(
        self,
        api_key: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
    ) -> None:
        self.api_key = (api_key or "").strip()
        self.model = (model or "").strip() or DEFAULT_MODELS.get(self.provider_id, "")
        self.base_url = (base_url or "").strip().rstrip("/")
        if self.requires_api_key and not self.api_key:
            raise AIProviderError(
                f"API key is required for provider '{self.provider_id}'."
            )

    def generate_migration_advice(self, dependency: dict[str, Any]) -> str:
        raise NotImplementedError


class OpenAICompatibleProvider(BaseProvider):
    """Shared implementation for OpenAI-compatible chat completions APIs."""

    default_base_url: str = ""

    def extra_headers(self) -> dict[str, str]:
        return {}

    def generate_migration_advice(self, dependency: dict[str, Any]) -> str:
        prompt = _build_prompt(dependency)
        endpoint_base = self.base_url or self.default_base_url
        url = f"{endpoint_base}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            **self.extra_headers(),
        }
        body = {
            "model": self.model,
            "messages": [
                {
                    "role": "system",
                    "content": "You generate concise, actionable migration advice for software dependencies.",
                },
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.2,
        }

        with httpx.Client(timeout=25.0) as client:
            resp = client.post(url, headers=headers, json=body)
            resp.raise_for_status()
            data = resp.json()
        return str(data["choices"][0]["message"]["content"]).strip()


class OpenAIProvider(OpenAICompatibleProvider):
    provider_id = "openai"
    default_base_url = "https://api.openai.com/v1"


class GroqProvider(OpenAICompatibleProvider):
    provider_id = "groq"
    default_base_url = "https://api.groq.com/openai/v1"


class MistralProvider(OpenAICompatibleProvider):
    provider_id = "mistral"
    default_base_url = "https://api.mistral.ai/v1"


class OpenRouterProvider(OpenAICompatibleProvider):
    provider_id = "openrouter"
    default_base_url = "https://openrouter.ai/api/v1"

    def extra_headers(self) -> dict[str, str]:
        return {
            "HTTP-Referer": "https://github.com/SamScript37/codefossil",
            "X-Title": "CodeFossil",
        }


class AnthropicProvider(BaseProvider):
    provider_id = "anthropic"

    def generate_migration_advice(self, dependency: dict[str, Any]) -> str:
        prompt = _build_prompt(dependency)
        endpoint_base = self.base_url or "https://api.anthropic.com"
        headers = {
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
        }
        body = {
            "model": self.model,
            "max_tokens": 500,
            "messages": [{"role": "user", "content": prompt}],
        }

        with httpx.Client(timeout=25.0) as client:
            resp = client.post(
                f"{endpoint_base}/v1/messages", headers=headers, json=body
            )
            resp.raise_for_status()
            data = resp.json()
        return str(data["content"][0]["text"]).strip()


class GeminiProvider(BaseProvider):
    provider_id = "gemini"

    def generate_migration_advice(self, dependency: dict[str, Any]) -> str:
        prompt = _build_prompt(dependency)
        endpoint_base = (
            self.base_url or "https://generativelanguage.googleapis.com/v1beta"
        )
        url = f"{endpoint_base}/models/{self.model}:generateContent"
        headers = {"x-goog-api-key": self.api_key}
        body = {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0.2},
        }

        with httpx.Client(timeout=25.0) as client:
            resp = client.post(url, headers=headers, json=body)
            resp.raise_for_status()
            data = resp.json()

        candidates = data.get("candidates") or []
        parts = (candidates[0].get("content") or {}).get("parts") or []
        return str(parts[0]["text"]).strip()


class OllamaProvider(BaseProvider):
    """Local Ollama chat provider (no API key required)."""

    provider_id = "ollama"
    requires_api_key = False

    def generate_migration_advice(self, dependency: dict[str, Any]) -> str:
        prompt = _build_prompt(dependency)
        endpoint_base = self.base_url or os.environ.get(
            "OLLAMA_HOST", "http://localhost:11434"
        ).rstrip("/")
        url = f"{endpoint_base}/api/chat"
        headers: dict[str, str] = {}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        body = {
            "model": self.model,
            "stream": False,
            "messages": [
                {
                    "role": "system",
                    "content": "You generate concise, actionable migration advice for software dependencies.",
                },
                {"role": "user", "content": prompt},
            ],
            "options": {"temperature": 0.2},
        }

        with httpx.Client(timeout=60.0) as client:
            resp = client.post(url, headers=headers, json=body)
            resp.raise_for_status()
            data = resp.json()
        return str((data.get("message") or {}).get("content", "")).strip()


_PROVIDER_CLASSES: dict[str, type[BaseProvider]] = {
    "openai": OpenAIProvider,
    "anthropic": AnthropicProvider,
    "groq": GroqProvider,
    "gemini": GeminiProvider,
    "mistral": MistralProvider,
    "openrouter": OpenRouterProvider,
    "ollama": OllamaProvider,
}


def provider_requires_api_key(provider_name: str) -> bool:
    """Return whether a provider requires an API key."""
    normalized = provider_name.lower().strip()
    cls = _PROVIDER_CLASSES.get(normalized)
    if cls is None:
        return True
    return cls.requires_api_key


def get_provider(
    provider_name: str,
    api_key: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
) -> BaseProvider:
    """Return provider implementation by name."""
    normalized = provider_name.lower().strip()
    provider_cls = _PROVIDER_CLASSES.get(normalized)
    if provider_cls is None:
        supported = ", ".join(SUPPORTED_PROVIDERS)
        raise AIProviderError(
            f"Unsupported AI provider: {provider_name}. Supported: {supported}"
        )
    return provider_cls(api_key=api_key, model=model, base_url=base_url)


def generate_advice_for_dependencies(
    deps: list[dict[str, Any]],
    provider_name: str,
    api_key: str | None,
    top_n: int,
    model: str | None = None,
    base_url: str | None = None,
) -> list[dict[str, Any]]:
    """Generate migration advice for top-N prioritized dependencies and inject ai_advice."""
    if top_n <= 0 or not deps:
        return deps

    provider = get_provider(provider_name, api_key, model=model, base_url=base_url)
    ranked = sorted(
        deps,
        key=lambda row: int(row.get("priority_score", row.get("risk_score", 0))),
        reverse=True,
    )
    selected = ranked[:top_n]

    for dep in selected:
        if dep.get("ai_advice"):
            continue

        try:
            dep["ai_advice"] = provider.generate_migration_advice(dep)
        except Exception as exc:  # pragma: no cover - network/provider failures
            print(
                f"Warning: failed to generate AI advice for {dep.get('name')}: {exc}",
                file=sys.stderr,
            )

    return deps


def _build_prompt(dependency: dict[str, Any]) -> str:
    vulns = dependency.get("vulnerabilities") or []
    vuln_lines = []
    for vuln in vulns[:5]:
        if not isinstance(vuln, dict):
            continue
        vid = vuln.get("cve") or vuln.get("id")
        sev = vuln.get("severity")
        fixed = vuln.get("fixed_version") or "unknown"
        vuln_lines.append(f"- {vid} ({sev}, fixed in {fixed}): {vuln.get('summary')}")

    vuln_block = "\n".join(vuln_lines) if vuln_lines else "None reported"
    maint_signals = ", ".join(dependency.get("maintenance_signals") or []) or "N/A"
    compat_signals = ", ".join(dependency.get("compatibility_signals") or []) or "N/A"

    return (
        "Provide practical migration advice for this npm dependency. "
        "Respond in Markdown with: why it's risky, recommended upgrade/replacement path, "
        "potential breaking changes & compatibility notes, and quick validation steps.\n\n"
        f"Package: {dependency.get('name')}\n"
        f"Current version: {dependency.get('version')}\n"
        f"Latest version: {dependency.get('latest_version') or 'unknown'}\n"
        f"Priority score: {dependency.get('priority_score', dependency.get('risk_score'))}/100 "
        f"({dependency.get('priority_level', dependency.get('risk_label'))})\n"
        f"Years since update: {dependency.get('last_update_years')}\n"
        f"Maintenance status: {dependency.get('maintenance_status', 'UNKNOWN')} ({maint_signals})\n"
        f"Compatibility signals: {compat_signals}\n"
        f"Estimated migration effort: {dependency.get('migration_effort_label', 'UNKNOWN')}\n"
        f"Known vulnerabilities:\n{vuln_block}"
    )
