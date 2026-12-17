"""Tests for maintenance, compatibility, and unified prioritization."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from codefossil.core.prioritization import (
    compute_migration_effort,
    prioritize_dependencies,
)
from codefossil.scanner.npm import analyze_registry_metadata


def _iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def test_maintenance_signals_detect_deprecated_and_abandoned() -> None:
    now = datetime(2026, 6, 1, tzinfo=UTC)

    deprecated_payload = {
        "dist-tags": {"latest": "2.88.2"},
        "maintainers": [{"name": "a"}],
        "time": {"2.88.2": _iso(now - timedelta(days=2000))},
        "versions": {
            "2.88.0": {},
            "2.88.2": {"deprecated": "request has been deprecated"},
        },
    }
    dep_meta = analyze_registry_metadata(deprecated_payload, "2.88.0", now)
    assert dep_meta["maintenance_status"] == "DEPRECATED"
    assert dep_meta["maintenance_score"] >= 90
    assert dep_meta["upgrade_type"] == "replace"
    assert any("Deprecated on npm" in s for s in dep_meta["maintenance_signals"])

    abandoned_payload = {
        "dist-tags": {"latest": "1.0.0"},
        "maintainers": [{"name": "solo"}],
        "time": {"1.0.0": _iso(now - timedelta(days=1600))},
        "versions": {"1.0.0": {}},
    }
    abandoned_meta = analyze_registry_metadata(abandoned_payload, "1.0.0", now)
    assert abandoned_meta["maintenance_status"] == "ABANDONED"
    assert abandoned_meta["maintenance_score"] >= 85
    assert any("Single maintainer" in s for s in abandoned_meta["maintenance_signals"])


def test_compatibility_signals_detect_esm_and_node_engine_jump() -> None:
    now = datetime(2026, 6, 1, tzinfo=UTC)
    payload = {
        "dist-tags": {"latest": "6.0.0"},
        "maintainers": [{"name": "a"}, {"name": "b"}],
        "time": {"6.0.0": _iso(now - timedelta(days=30))},
        "versions": {
            "2.4.2": {"engines": {"node": ">=8"}},
            "6.0.0": {"type": "module", "engines": {"node": ">=22"}},
        },
    }

    meta = analyze_registry_metadata(payload, "2.4.2", now, project_node_engine=">=18")
    assert meta["maintenance_status"] == "ACTIVE"
    assert meta["esm_transition"] is True
    assert meta["major_versions_behind"] == 4
    assert meta["compatibility_score"] >= 90
    assert any("pure ESM" in s for s in meta["compatibility_signals"])
    assert any("Node.js engine" in s for s in meta["compatibility_signals"])


def test_prioritize_dependencies_unifies_all_four_pillars_and_quick_wins() -> None:
    quick_win_vuln = {
        "name": "fast-fix-pkg",
        "version": "1.0.0",
        "security_score": 95,
        "maintenance_score": 20,
        "maintenance_status": "ACTIVE",
        "compatibility_score": 10,
        "upgrade_type": "patch",
        "major_versions_behind": 0,
        "esm_transition": False,
        "compatibility_signals": [],
        "vulnerabilities": [{"severity": "CRITICAL", "fixed_version": "1.0.1"}],
    }
    strategic_deprecated = {
        "name": "old-deprecated-pkg",
        "version": "1.0.0",
        "security_score": 0,
        "maintenance_score": 95,
        "maintenance_status": "DEPRECATED",
        "compatibility_score": 90,
        "upgrade_type": "replace",
        "major_versions_behind": 0,
        "esm_transition": False,
        "compatibility_signals": [],
        "vulnerabilities": [],
    }
    healthy_pkg = {
        "name": "fresh-pkg",
        "version": "2.0.0",
        "security_score": 0,
        "maintenance_score": 5,
        "maintenance_status": "ACTIVE",
        "compatibility_score": 0,
        "upgrade_type": "none",
        "major_versions_behind": 0,
        "esm_transition": False,
        "compatibility_signals": [],
        "vulnerabilities": [],
    }

    effort_score, effort_label, _ = compute_migration_effort(quick_win_vuln)
    assert effort_score == 15
    assert effort_label == "LOW"

    ranked = prioritize_dependencies(
        [healthy_pkg, strategic_deprecated, quick_win_vuln]
    )
    assert [item["name"] for item in ranked] == [
        "fast-fix-pkg",
        "old-deprecated-pkg",
        "fresh-pkg",
    ]
    assert ranked[0]["priority_rank"] == 1
    assert ranked[0]["priority_level"] == "CRITICAL"
    assert ranked[0]["action_strategy"] == "QUICK_WIN"
    assert ranked[1]["action_strategy"] == "STRATEGIC_UPGRADE"
    assert ranked[2]["priority_level"] == "LOW"
    assert ranked[2]["action_strategy"] == "MONITOR"
