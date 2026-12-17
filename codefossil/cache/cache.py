"""Local persistent cache for CodeFossil analysis results."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

CACHE_SCHEMA_VERSION = 2

_CACHED_FIELDS = (
    "risk_score",
    "last_update_years",
    "risk_label",
    "latest_version",
    "resolved_version",
    "deprecated_message",
    "maintainers_count",
    "releases_last_12m",
    "releases_last_24m",
    "repository_url",
    "maintenance_status",
    "maintenance_score",
    "maintenance_signals",
    "compatibility_score",
    "compatibility_signals",
    "upgrade_type",
    "major_versions_behind",
    "esm_transition",
    "vulnerability_coverage",
    "vulnerability_source",
    "vulnerabilities",
    "vulnerability_count",
    "highest_severity",
    "security_score",
    "migration_effort_score",
    "migration_effort_label",
    "migration_effort_factors",
    "priority_score",
    "priority_level",
    "priority_rank",
    "action_strategy",
    "priority_breakdown",
    "ai_advice",
)


def compute_project_hash(path: Path) -> str:
    """Compute a stable hash from package.json (and package-lock.json if present)."""
    hasher = hashlib.sha256()
    package_json = path / "package.json"
    hasher.update(package_json.read_bytes())
    lockfile = path / "package-lock.json"
    if lockfile.exists():
        hasher.update(lockfile.read_bytes())
    return hasher.hexdigest()


def load_cache(path: Path) -> dict[str, Any]:
    """Load cache data from disk, returning a safe default on failure or version mismatch."""
    default = {
        "schema_version": CACHE_SCHEMA_VERSION,
        "project_hash": "",
        "dependencies": {},
    }
    if not path.exists():
        return default

    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default

    if not isinstance(payload, dict):
        return default

    if payload.get("schema_version") != CACHE_SCHEMA_VERSION:
        return default

    dependencies = payload.get("dependencies", {})
    if not isinstance(dependencies, dict):
        dependencies = {}

    project_hash = payload.get("project_hash", "")
    if not isinstance(project_hash, str):
        project_hash = ""

    return {
        "schema_version": CACHE_SCHEMA_VERSION,
        "project_hash": project_hash,
        "dependencies": dependencies,
    }


def save_cache(path: Path, data: dict[str, Any]) -> None:
    """Persist cache data to disk."""
    serializable = {
        "schema_version": CACHE_SCHEMA_VERSION,
        "project_hash": str(data.get("project_hash", "")),
        "dependencies": data.get("dependencies", {}),
    }
    path.write_text(
        json.dumps(serializable, indent=2, sort_keys=True), encoding="utf-8"
    )


def get_cached_dependency(
    cache: dict[str, Any], name: str, version: str
) -> dict[str, Any] | None:
    """Retrieve cached dependency result by package name and version."""
    key = f"{name}@{version}"
    dependencies = cache.get("dependencies", {})
    if not isinstance(dependencies, dict):
        return None

    value = dependencies.get(key)
    return value if isinstance(value, dict) else None


def update_cache(cache: dict[str, Any], dependency: dict[str, Any]) -> None:
    """Update in-memory cache with a dependency analysis result."""
    dependencies = cache.setdefault("dependencies", {})
    if not isinstance(dependencies, dict):
        cache["dependencies"] = {}
        dependencies = cache["dependencies"]

    key = f"{dependency['name']}@{dependency['version']}"
    entry: dict[str, Any] = {
        "last_analyzed": datetime.now(tz=UTC).isoformat(),
    }
    for field in _CACHED_FIELDS:
        if field in dependency:
            entry[field] = dependency[field]
    dependencies[key] = entry
