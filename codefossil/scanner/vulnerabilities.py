"""Vulnerability analysis using OSV.dev (Open Source Vulnerabilities)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import httpx

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"

COVERAGE_SCOPE = {
    "source": "OSV.dev (Open Source Vulnerabilities — GHSA, NVD/CVE, npm advisories)",
    "endpoint": OSV_QUERYBATCH_URL,
    "ecosystem": "npm",
    "includes": [
        "Direct dependencies from package.json (and devDependencies when --include-dev is set)",
        "Exact installed versions resolved from package-lock.json (lockfileVersion 1/2/3) when available",
        "Pinned or lower-bound semver specs (^x.y.z, ~x.y.z, =x.y.z, x.y.z) from package.json",
    ],
    "limitations": [
        "Transitive dependencies are not audited separately unless scanned as direct dependencies",
        "Dynamic or non-semver specs without a lockfile (e.g. latest, *, git+, file:, complex ranges) are marked unverified_spec",
        "If OSV.dev is unreachable, vulnerability_coverage is marked source_unavailable rather than clean",
    ],
}

_SIMPLE_SEMVER_RE = re.compile(
    r"^\s*(?:v|=|\^|~)?\s*(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)\s*$"
)

_SEVERITY_BASE_SCORE = {
    "CRITICAL": 95,
    "HIGH": 78,
    "MEDIUM": 50,
    "LOW": 25,
    "UNKNOWN": 40,
}

_SEVERITY_ORDER = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "UNKNOWN": 0,
}


def load_lockfile_versions(project_path: Path) -> dict[str, str]:
    """Extract resolved package versions from package-lock.json if present."""
    lockfile = project_path / "package-lock.json"
    if not lockfile.exists():
        return {}

    try:
        payload = json.loads(lockfile.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}

    if not isinstance(payload, dict):
        return {}

    resolved: dict[str, str] = {}

    # lockfileVersion 2 & 3 use "packages" keyed by "node_modules/<pkg>".
    packages = payload.get("packages")
    if isinstance(packages, dict):
        for pkg_path, meta in packages.items():
            if not isinstance(pkg_path, str) or not isinstance(meta, dict):
                continue
            if not pkg_path.startswith("node_modules/"):
                continue
            # Only capture top-level node_modules/<name> (supports @scope/name).
            rel = pkg_path.removeprefix("node_modules/")
            if rel.startswith("@"):
                parts = rel.split("/")
                if len(parts) != 2:
                    continue
            elif "/" in rel:
                continue

            version = meta.get("version")
            if isinstance(version, str) and version.strip():
                resolved[rel] = version.strip()

    # lockfileVersion 1 uses top-level "dependencies".
    dependencies = payload.get("dependencies")
    if isinstance(dependencies, dict):
        for name, meta in dependencies.items():
            if name in resolved or not isinstance(meta, dict):
                continue
            version = meta.get("version")
            if isinstance(version, str) and version.strip():
                resolved[str(name)] = version.strip()

    return resolved


def resolve_auditable_version(
    name: str,
    manifest_spec: str,
    lockfile_versions: dict[str, str] | None = None,
) -> tuple[str | None, str]:
    """Resolve an exact npm version and coverage status for OSV lookup."""
    if lockfile_versions and name in lockfile_versions:
        locked = lockfile_versions[name]
        match = _SIMPLE_SEMVER_RE.match(locked)
        if match:
            return match.group(1), "verified_lockfile"

    match = _SIMPLE_SEMVER_RE.match(manifest_spec)
    if match:
        return match.group(1), "verified_manifest"

    return None, "unverified_spec"


def _normalize_severity(vuln: dict[str, Any]) -> tuple[str, float | None]:
    """Normalize OSV severity metadata into (level, cvss_score)."""
    db_specific = vuln.get("database_specific")
    db_sev = ""
    if isinstance(db_specific, dict):
        raw = str(db_specific.get("severity", "")).upper().strip()
        if raw == "MODERATE":
            raw = "MEDIUM"
        if raw in _SEVERITY_ORDER:
            db_sev = raw

    cvss_score: float | None = None
    severity_entries = vuln.get("severity")
    if isinstance(severity_entries, list):
        for entry in severity_entries:
            if not isinstance(entry, dict):
                continue
            score_val = entry.get("score")
            if isinstance(score_val, (int, float)):
                cvss_score = float(score_val)
                break
            if isinstance(score_val, str):
                # Some OSV records provide numeric string; CVSS vectors require vector parsing or db_specific fallback.
                try:
                    cvss_score = float(score_val)
                    break
                except ValueError:
                    pass

    if db_sev:
        return db_sev, cvss_score

    if cvss_score is not None:
        if cvss_score >= 9.0:
            return "CRITICAL", cvss_score
        if cvss_score >= 7.0:
            return "HIGH", cvss_score
        if cvss_score >= 4.0:
            return "MEDIUM", cvss_score
        return "LOW", cvss_score

    return "UNKNOWN", None


def _extract_fixed_version(vuln: dict[str, Any], package_name: str) -> str | None:
    """Extract the earliest fixed version for package_name from OSV affected ranges."""
    affected = vuln.get("affected")
    if not isinstance(affected, list):
        return None

    for item in affected:
        if not isinstance(item, dict):
            continue
        pkg = item.get("package")
        if isinstance(pkg, dict) and pkg.get("name") not in (None, package_name):
            continue
        ranges = item.get("ranges")
        if not isinstance(ranges, list):
            continue
        for rng in ranges:
            if not isinstance(rng, dict):
                continue
            events = rng.get("events")
            if not isinstance(events, list):
                continue
            for event in events:
                if isinstance(event, dict) and isinstance(event.get("fixed"), str):
                    return str(event["fixed"])
    return None


def _extract_advisory_url(vuln: dict[str, Any], vuln_id: str) -> str:
    """Return the best reference URL for a vulnerability."""
    references = vuln.get("references")
    if isinstance(references, list):
        for ref in references:
            if (
                isinstance(ref, dict)
                and ref.get("type") == "ADVISORY"
                and isinstance(ref.get("url"), str)
            ):
                return str(ref["url"])
        for ref in references:
            if isinstance(ref, dict) and isinstance(ref.get("url"), str):
                return str(ref["url"])
    return f"https://osv.dev/vulnerability/{vuln_id}"


def _format_vulnerability(vuln: dict[str, Any], package_name: str) -> dict[str, Any]:
    """Convert raw OSV vulnerability payload into CodeFossil's compact structure."""
    vuln_id = str(vuln.get("id", "UNKNOWN"))
    aliases = [
        str(alias) for alias in (vuln.get("aliases") or []) if isinstance(alias, str)
    ]
    cve_ids = [alias for alias in aliases if alias.startswith("CVE-")]
    severity, cvss_score = _normalize_severity(vuln)
    summary = str(
        vuln.get("summary") or vuln.get("details") or "Known vulnerability"
    ).strip()
    if len(summary) > 220:
        summary = summary[:217].rstrip() + "..."

    return {
        "id": vuln_id,
        "cve": cve_ids[0] if cve_ids else None,
        "aliases": aliases,
        "severity": severity,
        "cvss_score": cvss_score,
        "summary": summary,
        "fixed_version": _extract_fixed_version(vuln, package_name),
        "url": _extract_advisory_url(vuln, vuln_id),
    }


def compute_security_score(vulnerabilities: list[dict[str, Any]]) -> int:
    """Compute a 0-100 security risk score from structured vulnerabilities."""
    if not vulnerabilities:
        return 0

    highest = max(
        vulnerabilities,
        key=lambda item: _SEVERITY_ORDER.get(str(item.get("severity", "UNKNOWN")), 0),
    )
    highest_level = str(highest.get("severity", "UNKNOWN"))
    base = _SEVERITY_BASE_SCORE.get(highest_level, 40)
    extra_count = max(0, len(vulnerabilities) - 1)

    if highest_level == "CRITICAL":
        return min(100, base + extra_count * 2)
    if highest_level == "HIGH":
        return min(92, base + extra_count * 3)
    if highest_level == "MEDIUM":
        return min(70, base + extra_count * 4)
    if highest_level == "LOW":
        return min(40, base + extra_count * 3)
    return min(65, base + extra_count * 4)


def scan_vulnerabilities(
    dependencies: dict[str, str],
    project_path: Path | None = None,
    client: httpx.Client | None = None,
) -> dict[str, dict[str, Any]]:
    """Query OSV.dev for known vulnerabilities across resolved npm dependencies."""
    if not dependencies:
        return {}

    lockfile_versions = load_lockfile_versions(project_path) if project_path else {}
    resolved_map: dict[str, tuple[str | None, str]] = {}
    batch_targets: list[tuple[str, str]] = []

    for name, spec in sorted(dependencies.items()):
        resolved_ver, coverage = resolve_auditable_version(
            name, spec, lockfile_versions
        )
        resolved_map[name] = (resolved_ver, coverage)
        if resolved_ver is not None:
            batch_targets.append((name, resolved_ver))

    results: dict[str, dict[str, Any]] = {}
    for name, (resolved_ver, coverage) in resolved_map.items():
        results[name] = {
            "resolved_version": resolved_ver,
            "vulnerability_coverage": coverage,
            "vulnerability_source": "OSV.dev",
            "vulnerabilities": [],
            "vulnerability_count": 0,
            "highest_severity": None,
            "security_score": 0,
        }

    if not batch_targets:
        return results

    owns_client = client is None
    http = client or httpx.Client(timeout=12.0, follow_redirects=True)
    try:
        batch_payload = {
            "queries": [
                {
                    "version": ver,
                    "package": {"name": name, "ecosystem": "npm"},
                }
                for name, ver in batch_targets
            ]
        }
        try:
            batch_resp = http.post(OSV_QUERYBATCH_URL, json=batch_payload)
            batch_resp.raise_for_status()
            batch_data = batch_resp.json()
        except (httpx.HTTPError, ValueError):
            for name, _ in batch_targets:
                results[name]["vulnerability_coverage"] = "source_unavailable"
            return results

        batch_results = batch_data.get("results") or []
        affected_targets: list[tuple[str, str]] = []
        for idx, (name, ver) in enumerate(batch_targets):
            entry = batch_results[idx] if idx < len(batch_results) else {}
            if isinstance(entry, dict) and entry.get("vulns"):
                affected_targets.append((name, ver))

        for name, ver in affected_targets:
            try:
                detail_resp = http.post(
                    OSV_QUERY_URL,
                    json={
                        "version": ver,
                        "package": {"name": name, "ecosystem": "npm"},
                    },
                )
                detail_resp.raise_for_status()
                detail_data = detail_resp.json()
            except (httpx.HTTPError, ValueError):
                results[name]["vulnerability_coverage"] = "source_unavailable"
                continue

            raw_vulns = detail_data.get("vulns") or []
            formatted = [
                _format_vulnerability(vuln, name)
                for vuln in raw_vulns
                if isinstance(vuln, dict)
            ]
            formatted.sort(
                key=lambda item: _SEVERITY_ORDER.get(str(item["severity"]), 0),
                reverse=True,
            )
            results[name]["vulnerabilities"] = formatted
            results[name]["vulnerability_count"] = len(formatted)
            results[name]["highest_severity"] = (
                formatted[0]["severity"] if formatted else None
            )
            results[name]["security_score"] = compute_security_score(formatted)

        return results
    finally:
        if owns_client:
            http.close()
