"""Unified dependency prioritization across security, maintenance, compatibility, and effort."""

from __future__ import annotations

from typing import Any

PRIORITIZATION_WEIGHTS = {
    "security": 0.45,
    "maintenance": 0.35,
    "compatibility": 0.20,
    "migration_effort_roi_bonus_max": 10.0,
}


def compute_migration_effort(dependency: dict[str, Any]) -> tuple[int, str, list[str]]:
    """Estimate migration effort (0-100) from upgrade distance and compatibility friction."""
    upgrade_type = str(dependency.get("upgrade_type", "unknown"))
    major_behind = int(dependency.get("major_versions_behind", 0))
    esm_transition = bool(dependency.get("esm_transition", False))
    compatibility_signals = dependency.get("compatibility_signals") or []
    vulns = dependency.get("vulnerabilities") or []

    factors: list[str] = []
    if upgrade_type == "replace":
        score = 90
        factors.append("Replacement required: package is deprecated")
    elif upgrade_type == "major":
        score = 75 if major_behind >= 2 else 55
        factors.append(
            f"Major upgrade ({max(1, major_behind)} major version(s) behind)"
        )
    elif upgrade_type == "minor":
        score = 28
        factors.append("Minor version update within current major")
    elif upgrade_type == "patch":
        score = 15
        factors.append("Patch update (low breaking-change risk)")
    elif upgrade_type == "none":
        score = 5
        factors.append("Already on latest release")
    else:
        score = 45
        factors.append("Unknown semver delta (unpinned or unavailable metadata)")

    if esm_transition:
        score = min(100, score + 12)
        factors.append("Requires adapting imports for pure ESM")

    for signal in compatibility_signals:
        text = str(signal)
        if "Node.js engine" in text or "peerDependencies" in text:
            score = min(100, score + 8)
            factors.append(text)

    # If a security fix exists without replacing a deprecated library, note targeted patching.
    fixed_versions = [
        str(v.get("fixed_version"))
        for v in vulns
        if isinstance(v, dict) and v.get("fixed_version")
    ]
    if fixed_versions and upgrade_type == "major" and major_behind >= 2:
        factors.append(f"Minimum security fix starts at {fixed_versions[0]}")

    if score >= 80:
        label = "VERY_HIGH"
    elif score >= 55:
        label = "HIGH"
    elif score >= 30:
        label = "MEDIUM"
    else:
        label = "LOW"

    return score, label, factors


def priority_level(score: int) -> str:
    """Map unified priority score to a 4-tier priority level."""
    if score >= 85:
        return "CRITICAL"
    if score >= 65:
        return "HIGH"
    if score >= 35:
        return "MEDIUM"
    return "LOW"


def legacy_risk_label(score: int) -> str:
    """Map unified score to legacy 3-tier HIGH/MEDIUM/LOW label."""
    if score >= 70:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


def determine_action_strategy(priority_score: int, effort_score: int) -> str:
    """Classify remediation strategy balancing urgency and migration effort."""
    if priority_score >= 65 and effort_score <= 45:
        return "QUICK_WIN"
    if priority_score >= 65:
        return "STRATEGIC_UPGRADE"
    if priority_score >= 35:
        return "SCHEDULED"
    return "MONITOR"


def prioritize_dependency(dependency: dict[str, Any]) -> dict[str, Any]:
    """Compute unified priority fields for a single enriched dependency dict."""
    security_score = int(dependency.get("security_score", 0))
    maintenance_score = int(
        dependency.get("maintenance_score", dependency.get("risk_score", 0))
    )
    compatibility_score = int(dependency.get("compatibility_score", 0))
    maintenance_status = str(dependency.get("maintenance_status", "UNKNOWN"))

    effort_score, effort_label, effort_factors = compute_migration_effort(dependency)

    base_urgency = (
        PRIORITIZATION_WEIGHTS["security"] * security_score
        + PRIORITIZATION_WEIGHTS["maintenance"] * maintenance_score
        + PRIORITIZATION_WEIGHTS["compatibility"] * compatibility_score
    )

    if security_score >= 90:
        base_urgency = max(base_urgency, 85.0)
    elif security_score >= 75:
        base_urgency = max(base_urgency, 70.0)

    if maintenance_status == "DEPRECATED":
        base_urgency = max(base_urgency, 68.0)
    elif maintenance_status == "ABANDONED":
        base_urgency = max(base_urgency, 60.0)

    ease_factor = (100.0 - effort_score) / 100.0
    roi_bonus = (
        (base_urgency / 100.0)
        * ease_factor
        * PRIORITIZATION_WEIGHTS["migration_effort_roi_bonus_max"]
    )
    unified_score = min(100, max(0, round(base_urgency + roi_bonus)))
    level = priority_level(unified_score)
    strategy = determine_action_strategy(unified_score, effort_score)

    updated = dict(dependency)
    updated.update(
        {
            "security_score": security_score,
            "maintenance_score": maintenance_score,
            "compatibility_score": compatibility_score,
            "migration_effort_score": effort_score,
            "migration_effort_label": effort_label,
            "migration_effort_factors": effort_factors,
            "priority_score": unified_score,
            "priority_level": level,
            "action_strategy": strategy,
            "priority_breakdown": {
                "security": security_score,
                "maintenance": maintenance_score,
                "compatibility": compatibility_score,
                "migration_effort": effort_score,
                "base_urgency": round(base_urgency, 1),
                "effort_roi_bonus": round(roi_bonus, 1),
            },
            # Keep risk_score & risk_label synchronized with unified priority.
            "risk_score": unified_score,
            "risk_label": legacy_risk_label(unified_score),
        }
    )
    return updated


def prioritize_dependencies(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Prioritize and rank all dependencies in descending priority order."""
    prioritized = [prioritize_dependency(item) for item in results]
    prioritized.sort(
        key=lambda row: (
            int(row.get("priority_score", 0)),
            int(row.get("security_score", 0)),
            int(row.get("maintenance_score", 0)),
            -int(row.get("migration_effort_score", 0)),
        ),
        reverse=True,
    )
    for rank, item in enumerate(prioritized, start=1):
        item["priority_rank"] = rank
    return prioritized
