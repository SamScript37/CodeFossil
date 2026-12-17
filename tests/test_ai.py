"""AI integration and secret-handling tests."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from codefossil.ai.service import (
    AIProviderError,
    OllamaProvider,
    generate_advice_for_dependencies,
    get_provider,
    provider_requires_api_key,
)
from codefossil.core import pipeline


def test_generate_advice_skips_dependencies_with_cached_advice(monkeypatch) -> None:
    """Existing advice should be reused without calling the provider again."""

    class ExplodingProvider:
        def generate_migration_advice(self, dependency: dict[str, object]) -> str:
            raise AssertionError("provider should not be called")

    monkeypatch.setattr(
        "codefossil.ai.service.get_provider",
        lambda *_args, **_kwargs: ExplodingProvider(),
    )

    deps = [
        {
            "name": "legacy-lib",
            "version": "1.0.0",
            "risk_score": 90,
            "ai_advice": "Already cached.",
        }
    ]

    assert (
        generate_advice_for_dependencies(deps, "openai", "secret-key", top_n=1) == deps
    )


def test_analyze_project_advanced_survives_ai_provider_error_without_persisting_api_key(
    tmp_path: Path,
    monkeypatch,
) -> None:
    """AI failures should not break scans or write user secrets to cache."""
    (tmp_path / "package.json").write_text(
        '{"dependencies": {"legacy-lib": "1.0.0"}}',
        encoding="utf-8",
    )

    def fake_analyze_dependency_versions(
        _dependency_versions: dict[str, str],
    ) -> list[dict[str, object]]:
        return [
            {
                "name": "legacy-lib",
                "version": "1.0.0",
                "last_update_years": 3.4,
                "risk_score": 70,
            }
        ]

    def raise_ai_provider_error(*_args, **_kwargs):
        raise AIProviderError("provider unavailable")

    monkeypatch.setattr(
        pipeline,
        "analyze_dependency_versions",
        fake_analyze_dependency_versions,
    )
    monkeypatch.setattr(
        pipeline,
        "generate_advice_for_dependencies",
        raise_ai_provider_error,
    )

    results = pipeline.analyze_project_advanced(
        tmp_path,
        ai_provider_name="openai",
        api_key="super-secret-api-key",
        ai_top=1,
    )

    assert results == [
        {
            "name": "legacy-lib",
            "version": "1.0.0",
            "last_update_years": 3.4,
            "risk_score": 70,
            "risk_label": "HIGH",
        }
    ]

    cache_text = (tmp_path / ".codefossil_cache.json").read_text(encoding="utf-8")
    assert "super-secret-api-key" not in cache_text
    assert "api_key" not in cache_text


def test_expanded_providers_and_ollama_no_api_key_required(monkeypatch) -> None:
    """Ollama works without an API key, while cloud providers enforce API keys."""
    assert provider_requires_api_key("ollama") is False
    for cloud in ("openai", "anthropic", "groq", "gemini", "mistral", "openrouter"):
        assert provider_requires_api_key(cloud) is True
        with pytest.raises(AIProviderError, match="API key is required"):
            get_provider(cloud, api_key=None)

    ollama = get_provider(
        "ollama",
        api_key=None,
        model="qwen2.5-coder",
        base_url="http://localhost:11434/",
    )
    assert isinstance(ollama, OllamaProvider)
    assert ollama.model == "qwen2.5-coder"
    assert ollama.base_url == "http://localhost:11434"

    captured: dict[str, Any] = {}

    class DummyResponse:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, Any]:
            return {"message": {"content": "Upgrade lodash to 4.17.21."}}

    class DummyClient:
        def __init__(self, timeout: float) -> None:
            self.timeout = timeout

        def __enter__(self) -> DummyClient:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def post(
            self, url: str, headers: dict[str, str], json: dict[str, Any]
        ) -> DummyResponse:
            captured["url"] = url
            captured["headers"] = headers
            captured["json"] = json
            return DummyResponse()

    monkeypatch.setattr("httpx.Client", DummyClient)

    advice = ollama.generate_migration_advice(
        {
            "name": "lodash",
            "version": "4.17.11",
            "priority_score": 90,
            "priority_level": "CRITICAL",
            "last_update_years": 2.0,
        }
    )
    assert advice == "Upgrade lodash to 4.17.21."
    assert captured["url"] == "http://localhost:11434/api/chat"
    assert captured["headers"] == {}
    assert captured["json"]["model"] == "qwen2.5-coder"
    assert captured["json"]["stream"] is False
