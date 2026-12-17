"""NPM dependency scanner with maintenance and compatibility signals."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

from codefossil.utils.cache import CacheStore

NPM_REGISTRY_URL = "https://registry.npmjs.org"

MAINTENANCE_CRITERIA = {
    "DEPRECATED": "Latest version carries an explicit npm deprecation notice.",
    "ABANDONED": "No release in >= 4.0 years, or >= 3.0 years with 0 releases in 24 months and <= 1 maintainer.",
    "STALE": "No release in >= 1.5 years, or 0 releases in 24 months, or <= 1 maintainer with >= 1.0 year inactivity.",
    "ACTIVE": "Released within < 1.5 years without deprecation.",
    "UNKNOWN": "npm registry metadata could not be retrieved.",
}

_SEMVER_PARTS_RE = re.compile(r"^\s*(?:v|=|\^|~)?\s*(\d+)\.(\d+)\.(\d+)")
_NODE_MAJOR_RE = re.compile(r"(\d+)")


class PackageJsonError(ValueError):
    """Raised when package.json content is invalid."""


def score_risk(years_since_update: float) -> int:
    """Map years-since-update to a fixed risk score."""
    if years_since_update >= 5:
        return 90
    if years_since_update >= 3:
        return 70
    if years_since_update >= 2:
        return 50
    if years_since_update >= 1:
        return 30
    return 10


def load_package_json(path: Path) -> dict[str, Any]:
    """Safely load and validate package.json."""
    if not path.exists():
        raise FileNotFoundError(f"package.json not found: {path}")

    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PackageJsonError(f"Unable to read package.json: {exc}") from exc

    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise PackageJsonError(f"Invalid package.json JSON: {exc}") from exc

    if not isinstance(payload, dict):
        raise PackageJsonError("package.json root must be an object")

    for field in ("dependencies", "devDependencies"):
        if field in payload and not isinstance(payload[field], dict):
            raise PackageJsonError(f"{field} must be an object when present")

    if "dependencies" not in payload and "devDependencies" not in payload:
        raise PackageJsonError(
            "package.json must include dependencies or devDependencies"
        )

    return payload


def collect_dependencies(payload: dict[str, Any], include_dev: bool) -> dict[str, str]:
    """Return dependencies from package.json payload."""
    dependencies = dict(payload.get("dependencies", {}))
    if include_dev:
        dependencies.update(payload.get("devDependencies", {}))
    return {name: str(version) for name, version in dependencies.items()}


def _parse_semver_tuple(version: str | None) -> tuple[int, int, int] | None:
    if not version:
        return None
    match = _SEMVER_PARTS_RE.match(version)
    if not match:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def _parse_node_min_major(engine_spec: str | None) -> int | None:
    if not engine_spec or "*" in engine_spec:
        return None
    matches = _NODE_MAJOR_RE.findall(engine_spec)
    if not matches:
        return None
    try:
        return int(matches[0])
    except ValueError:
        return None


def _parse_timestamp(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed


def _extract_repository_url(data: dict[str, Any]) -> str | None:
    repo = data.get("repository")
    if isinstance(repo, str):
        return repo.strip() or None
    if isinstance(repo, dict):
        url = repo.get("url")
        if isinstance(url, str) and url.strip():
            cleaned = url.strip()
            for prefix in ("git+",):
                if cleaned.startswith(prefix):
                    cleaned = cleaned[len(prefix) :]
            if cleaned.startswith("github:"):
                cleaned = "https://github.com/" + cleaned.removeprefix("github:")
            if cleaned.endswith(".git"):
                cleaned = cleaned[:-4]
            return cleaned
    return None


def _compute_years_from_registry(data: dict[str, Any], now: datetime) -> float:
    time_data = data.get("time") or {}
    latest_version = (data.get("dist-tags") or {}).get("latest")
    latest_timestamp = time_data.get(latest_version) if latest_version else None
    if not latest_timestamp:
        latest_timestamp = time_data.get("modified")

    updated_at = _parse_timestamp(
        latest_timestamp if isinstance(latest_timestamp, str) else None
    )
    if updated_at is None:
        return 99.0

    elapsed_days = max((now - updated_at).total_seconds(), 0.0) / 86_400
    return elapsed_days / 365.25


def _count_recent_releases(time_data: dict[str, Any], now: datetime) -> tuple[int, int]:
    cutoff_12m = now - timedelta(days=365)
    cutoff_24m = now - timedelta(days=730)
    count_12m = 0
    count_24m = 0
    for key, raw_ts in time_data.items():
        if key in ("created", "modified") or not isinstance(raw_ts, str):
            continue
        ts = _parse_timestamp(raw_ts)
        if ts is None:
            continue
        if ts >= cutoff_24m:
            count_24m += 1
        if ts >= cutoff_12m:
            count_12m += 1
    return count_12m, count_24m


def analyze_registry_metadata(
    data: dict[str, Any] | None,
    current_version: str,
    now: datetime,
    project_node_engine: str | None = None,
) -> dict[str, Any]:
    """Derive maintenance, abandonment, and compatibility signals from npm metadata."""
    if data is None:
        return {
            "last_update_years": 99.0,
            "latest_version": None,
            "deprecated_message": None,
            "maintainers_count": 0,
            "releases_last_12m": 0,
            "releases_last_24m": 0,
            "repository_url": None,
            "maintenance_status": "UNKNOWN",
            "maintenance_score": 75,
            "maintenance_signals": [
                "npm registry metadata unavailable; maintenance state cannot be verified"
            ],
            "compatibility_score": 40,
            "compatibility_signals": [
                "Target version metadata unavailable for compatibility check"
            ],
            "upgrade_type": "unknown",
            "major_versions_behind": 0,
            "esm_transition": False,
        }

    years = _compute_years_from_registry(data, now)
    time_data = data.get("time") or {}
    dist_tags = data.get("dist-tags") or {}
    latest_version = dist_tags.get("latest")
    if not isinstance(latest_version, str):
        latest_version = None

    versions_map = data.get("versions") or {}
    cur_tuple = _parse_semver_tuple(current_version)
    clean_cur = f"{cur_tuple[0]}.{cur_tuple[1]}.{cur_tuple[2]}" if cur_tuple else None
    cur_meta = (
        versions_map.get(clean_cur, {})
        if isinstance(versions_map, dict) and clean_cur
        else {}
    )
    latest_meta = (
        versions_map.get(latest_version, {})
        if isinstance(versions_map, dict) and latest_version
        else {}
    )
    if not isinstance(cur_meta, dict):
        cur_meta = {}
    if not isinstance(latest_meta, dict):
        latest_meta = {}

    latest_deprecated_raw = latest_meta.get("deprecated")
    cur_deprecated_raw = cur_meta.get("deprecated")
    latest_deprecated_msg = (
        str(latest_deprecated_raw).strip()
        if isinstance(latest_deprecated_raw, str) and latest_deprecated_raw.strip()
        else None
    )
    cur_deprecated_msg = (
        str(cur_deprecated_raw).strip()
        if isinstance(cur_deprecated_raw, str) and cur_deprecated_raw.strip()
        else None
    )
    package_deprecated = latest_deprecated_msg is not None
    deprecated_message = latest_deprecated_msg or cur_deprecated_msg

    maintainers = data.get("maintainers")
    maintainers_count = len(maintainers) if isinstance(maintainers, list) else 0
    releases_12m, releases_24m = (
        _count_recent_releases(time_data, now)
        if isinstance(time_data, dict)
        else (0, 0)
    )
    repository_url = _extract_repository_url(data)

    # Maintenance & abandonment evaluation with transparent criteria.
    maintenance_signals: list[str] = []
    if package_deprecated:
        maintenance_status = "DEPRECATED"
        maintenance_signals.append(f"Deprecated on npm: {latest_deprecated_msg}")
    elif years >= 4.0 or (
        years >= 3.0 and releases_24m == 0 and maintainers_count <= 1
    ):
        maintenance_status = "ABANDONED"
        maintenance_signals.append(
            f"No release for {years:.1f} years (threshold >= 4.0y or >= 3.0y with single maintainer)"
        )
    elif years >= 1.5 or releases_24m == 0 or (maintainers_count <= 1 and years >= 1.0):
        maintenance_status = "STALE"
        if years >= 1.5:
            maintenance_signals.append(
                f"Low release activity: {years:.1f} years since latest release (threshold >= 1.5y)"
            )
    else:
        maintenance_status = "ACTIVE"
        maintenance_signals.append(
            f"Active release cadence: updated {years:.1f} years ago"
        )

    if not package_deprecated and cur_deprecated_msg:
        maintenance_signals.append(
            f"Installed version {clean_cur or current_version} is deprecated: {cur_deprecated_msg}"
        )

    if releases_24m == 0:
        maintenance_signals.append("0 releases in the last 24 months")
    elif releases_12m > 0:
        maintenance_signals.append(f"{releases_12m} release(s) in the last 12 months")

    if maintainers_count == 0:
        maintenance_signals.append("No maintainers listed in npm metadata")
    elif maintainers_count == 1:
        maintenance_signals.append("Single maintainer on npm (bus-factor risk)")
    else:
        maintenance_signals.append(f"{maintainers_count} maintainers listed on npm")

    maintenance_score = score_risk(years)
    if maintenance_status == "DEPRECATED":
        maintenance_score = max(maintenance_score, 95 if years >= 3.0 else 90)
    elif maintenance_status == "ABANDONED":
        maintenance_score = max(maintenance_score, 85)
    elif (
        maintenance_status == "ACTIVE" and releases_12m >= 2 and maintainers_count >= 2
    ):
        maintenance_score = min(maintenance_score, 5)

    if maintainers_count <= 1 and years >= 1.0:
        maintenance_score = min(100, maintenance_score + 10)

    # Compatibility evaluation comparing current vs latest metadata.
    compatibility_signals: list[str] = []
    lat_tuple = _parse_semver_tuple(latest_version)
    major_behind = 0
    upgrade_type = "unknown"
    compatibility_score = 0

    if package_deprecated:
        upgrade_type = "replace"
        compatibility_score = 90
        compatibility_signals.append(
            "Package is deprecated; migration requires switching to an alternative library"
        )
    elif cur_tuple and lat_tuple:
        major_behind = max(0, lat_tuple[0] - cur_tuple[0])
        if major_behind >= 2:
            upgrade_type = "major"
            compatibility_score = 75
            compatibility_signals.append(
                f"{major_behind} major versions behind ({clean_cur} -> {latest_version})"
            )
        elif major_behind == 1 or (cur_tuple[0] == 0 and lat_tuple[1] > cur_tuple[1]):
            upgrade_type = "major"
            compatibility_score = 50
            compatibility_signals.append(
                f"Breaking semver jump expected ({clean_cur} -> {latest_version})"
            )
        elif lat_tuple[1] > cur_tuple[1]:
            upgrade_type = "minor"
            compatibility_score = 22
            compatibility_signals.append(
                f"Minor version upgrade ({clean_cur} -> {latest_version})"
            )
        elif lat_tuple[2] > cur_tuple[2]:
            upgrade_type = "patch"
            compatibility_score = 10
            compatibility_signals.append(
                f"Patch update available ({clean_cur} -> {latest_version})"
            )
        else:
            upgrade_type = "none"
            compatibility_score = 0
            compatibility_signals.append("Already on latest release")
    else:
        compatibility_score = 35
        compatibility_signals.append(
            "Non-standard version specifier; semver distance cannot be determined exactly"
        )

    esm_transition = (
        latest_meta.get("type") == "module"
        and cur_meta.get("type") != "module"
        and clean_cur != latest_version
    )
    if esm_transition:
        compatibility_score = min(100, compatibility_score + 15)
        compatibility_signals.append(
            "Latest release is pure ESM (type: module), which may break CommonJS imports"
        )

    cur_engines = cur_meta.get("engines")
    lat_engines = latest_meta.get("engines")
    cur_node_str = (
        str(cur_engines.get("node"))
        if isinstance(cur_engines, dict) and cur_engines.get("node")
        else None
    )
    lat_node_str = (
        str(lat_engines.get("node"))
        if isinstance(lat_engines, dict) and lat_engines.get("node")
        else None
    )
    cur_node_min = _parse_node_min_major(cur_node_str)
    lat_node_min = _parse_node_min_major(lat_node_str)
    proj_node_min = _parse_node_min_major(project_node_engine)

    if lat_node_min is not None and (
        (proj_node_min is not None and lat_node_min > proj_node_min)
        or (
            cur_node_min is not None
            and lat_node_min > cur_node_min
            and lat_node_min >= 18
        )
        or (cur_node_min is None and lat_node_min >= 18 and major_behind >= 1)
    ):
        compatibility_score = min(100, compatibility_score + 12)
        compatibility_signals.append(
            f"Node.js engine requirement raised to '{lat_node_str}'"
        )

    cur_peers = cur_meta.get("peerDependencies")
    lat_peers = latest_meta.get("peerDependencies")
    if (
        isinstance(cur_peers, dict) or isinstance(lat_peers, dict)
    ) and cur_peers != lat_peers:
        compatibility_score = min(100, compatibility_score + 8)
        compatibility_signals.append(
            "peerDependencies changed between current and latest"
        )

    return {
        "last_update_years": years,
        "latest_version": latest_version,
        "deprecated_message": deprecated_message,
        "maintainers_count": maintainers_count,
        "releases_last_12m": releases_12m,
        "releases_last_24m": releases_24m,
        "repository_url": repository_url,
        "maintenance_status": maintenance_status,
        "maintenance_score": maintenance_score,
        "maintenance_signals": maintenance_signals,
        "compatibility_score": compatibility_score,
        "compatibility_signals": compatibility_signals,
        "upgrade_type": upgrade_type,
        "major_versions_behind": major_behind,
        "esm_transition": esm_transition,
    }


def fetch_package_registry_data(
    client: httpx.Client, package: str
) -> dict[str, Any] | None:
    """Fetch full package JSON from the npm registry, degrading cleanly on errors."""
    url = f"{NPM_REGISTRY_URL}/{package}"
    try:
        response = client.get(url)
        response.raise_for_status()
        data = response.json()
        return data if isinstance(data, dict) else None
    except (httpx.HTTPError, ValueError):
        return None


def fetch_years_since_latest_release(
    client: httpx.Client, package: str, now: datetime
) -> float:
    """Fetch npm metadata and compute years since latest version timestamp."""
    data = fetch_package_registry_data(client, package)
    if data is None:
        return 99.0
    return _compute_years_from_registry(data, now)


def scan_npm_dependencies(
    project_path: Path, include_dev: bool = False
) -> list[dict[str, Any]]:
    """Scan package.json dependencies and return structured staleness and signal results."""
    payload = load_package_json(project_path / "package.json")
    dependencies = collect_dependencies(payload, include_dev=include_dev)
    engines = payload.get("engines")
    project_node_engine = (
        str(engines.get("node"))
        if isinstance(engines, dict) and engines.get("node")
        else None
    )

    cache = CacheStore(project_path / ".codefossil_cache.json")
    now = datetime.now(tz=UTC)
    results: list[dict[str, Any]] = []

    with httpx.Client(timeout=10.0, follow_redirects=True) as client:
        for name, version in sorted(dependencies.items()):
            cache_key = f"v2:{name}@{version}"
            cached = cache.get(cache_key)
            if cached is not None and "maintenance_status" in cached:
                results.append(
                    {
                        "name": name,
                        "version": version,
                        **cached,
                    }
                )
                continue

            registry_data = fetch_package_registry_data(client, name)
            signals = analyze_registry_metadata(
                registry_data,
                current_version=version,
                now=now,
                project_node_engine=project_node_engine,
            )
            entry = {
                "name": name,
                "version": version,
                "risk_score": score_risk(float(signals["last_update_years"])),
                **signals,
            }
            results.append(entry)
            cache.set(
                cache_key,
                {k: v for k, v in entry.items() if k not in ("name", "version")},
            )

    cache.save()
    return results


def analyze_dependency_versions(
    dependency_versions: dict[str, str],
    project_node_engine: str | None = None,
) -> list[dict[str, Any]]:
    """Analyze a provided dependency map without reading project files."""
    now = datetime.now(tz=UTC)
    results: list[dict[str, Any]] = []
    with httpx.Client(timeout=10.0, follow_redirects=True) as client:
        for name, version in sorted(dependency_versions.items()):
            registry_data = fetch_package_registry_data(client, name)
            signals = analyze_registry_metadata(
                registry_data,
                current_version=version,
                now=now,
                project_node_engine=project_node_engine,
            )
            results.append(
                {
                    "name": name,
                    "version": version,
                    "risk_score": score_risk(float(signals["last_update_years"])),
                    **signals,
                }
            )
    return results
