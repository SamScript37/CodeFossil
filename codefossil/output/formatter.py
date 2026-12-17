"""Output formatters for CodeFossil results."""

from __future__ import annotations

import json
from typing import Any


def to_json(results: list[dict[str, Any]]) -> str:
    """Return formatted JSON output."""
    return json.dumps(results, indent=2)


def to_markdown(results: list[dict[str, Any]]) -> str:
    """Return a readable Markdown report."""
    total = len(results)
    high = sum(1 for item in results if int(item.get("risk_score", 0)) >= 70)
    medium = sum(1 for item in results if 40 <= int(item.get("risk_score", 0)) < 70)
    vuln_total = sum(int(item.get("vulnerability_count", 0)) for item in results)
    abandoned_or_deprecated = sum(
        1
        for item in results
        if item.get("maintenance_status") in {"ABANDONED", "DEPRECATED"}
    )

    lines = [
        "# CodeFossil Report",
        "",
        "## Summary",
        f"- Total dependencies: {total}",
        f"- High risk: {high}",
        f"- Medium risk: {medium}",
        f"- Known vulnerabilities found: {vuln_total}",
        f"- Abandoned or deprecated packages: {abandoned_or_deprecated}",
        "",
        "## Dependencies",
        "",
    ]

    for item in results:
        priority_score = item.get("priority_score", item["risk_score"])
        priority_level = item.get(
            "priority_level",
            item.get("risk_label", _risk_label(int(item["risk_score"]))),
        )
        lines.extend(
            [
                f"### {item['name']}",
                f"- Version: {item['version']}",
                f"- Risk score: {item['risk_score']}",
                f"- Status: {item.get('risk_label', _risk_label(int(item['risk_score'])))}",
            ]
        )

        if "priority_rank" in item:
            lines.append(
                f"- Unified priority: #{item['priority_rank']} — {priority_score}/100 ({priority_level}, strategy: {item.get('action_strategy', 'N/A')})"
            )
        if "security_score" in item:
            lines.append(
                f"- Security: {item.get('vulnerability_count', 0)} known vulnerabilities "
                f"(score {item['security_score']}/100, coverage: {item.get('vulnerability_coverage', 'unknown')})"
            )
        if "maintenance_status" in item:
            lines.append(
                f"- Maintenance: {item['maintenance_status']} (score {item.get('maintenance_score', 0)}/100)"
            )
        if "compatibility_score" in item:
            lines.append(f"- Compatibility risk: {item['compatibility_score']}/100")
        if "migration_effort_label" in item:
            lines.append(
                f"- Migration effort: {item['migration_effort_label']} ({item.get('migration_effort_score', 0)}/100)"
            )
        if item.get("ai_advice"):
            lines.append(f"- AI advice: {item['ai_advice']}")
        lines.append("")

    if any("vulnerability_coverage" in item for item in results):
        lines.extend(
            [
                "## Coverage & Scoring Transparency",
                "- Vulnerability source: OSV.dev (GHSA, NVD/CVE, npm advisories) for direct dependencies.",
                "- Maintenance criteria: DEPRECATED (npm notice), ABANDONED (>=4y or >=3y + 0 releases/24m + <=1 maintainer), STALE (>=1.5y or 0 releases/24m), ACTIVE (<1.5y).",
                "- Unified priority weights: Security (45%), Maintenance (35%), Compatibility (20%), adjusted by Migration Effort ROI.",
                "",
            ]
        )

    lines.extend(["---", ""])
    return "\n".join(lines)


def _risk_label(score: int) -> str:
    if score >= 70:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"
