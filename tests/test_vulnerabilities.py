"""Vulnerability scanner and coverage tests."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx

from codefossil.scanner.vulnerabilities import (
    OSV_QUERY_URL,
    OSV_QUERYBATCH_URL,
    compute_security_score,
    load_lockfile_versions,
    resolve_auditable_version,
    scan_vulnerabilities,
)


class FakeHTTPResponse:
    def __init__(self, payload: dict[str, Any], error: Exception | None = None) -> None:
        self.payload = payload
        self.error = error

    def raise_for_status(self) -> None:
        if self.error is not None:
            raise self.error

    def json(self) -> dict[str, Any]:
        return self.payload


class FakeOSVClient:
    def __init__(self, responses: dict[str, FakeHTTPResponse]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def post(self, url: str, json: dict[str, Any]) -> FakeHTTPResponse:
        self.calls.append((url, json))
        return self.responses[url]


def test_load_lockfile_versions_supports_v2_and_scoped_packages(tmp_path: Path) -> None:
    lockfile = tmp_path / "package-lock.json"
    lockfile.write_text(
        """
        {
          "lockfileVersion": 3,
          "packages": {
            "": {"name": "demo"},
            "node_modules/lodash": {"version": "4.17.11"},
            "node_modules/@scope/pkg": {"version": "2.1.0"},
            "node_modules/lodash/node_modules/nested": {"version": "1.0.0"}
          }
        }
        """,
        encoding="utf-8",
    )

    resolved = load_lockfile_versions(tmp_path)
    assert resolved == {"lodash": "4.17.11", "@scope/pkg": "2.1.0"}


def test_resolve_auditable_version_reports_coverage_accurately() -> None:
    lock = {"lodash": "4.17.11"}
    assert resolve_auditable_version("lodash", "^4.17.0", lock) == (
        "4.17.11",
        "verified_lockfile",
    )
    assert resolve_auditable_version("express", "^4.18.2", lock) == (
        "4.18.2",
        "verified_manifest",
    )
    assert resolve_auditable_version("mystery", "latest", lock) == (
        None,
        "unverified_spec",
    )
    assert resolve_auditable_version(
        "gitpkg", "git+https://example.com/a.git", lock
    ) == (
        None,
        "unverified_spec",
    )


def test_scan_vulnerabilities_queries_osv_and_extracts_severity_and_fix(
    tmp_path: Path,
) -> None:
    (tmp_path / "package-lock.json").write_text(
        '{"lockfileVersion": 3, "packages": {"node_modules/lodash": {"version": "4.17.11"}}}',
        encoding="utf-8",
    )

    client = FakeOSVClient(
        {
            OSV_QUERYBATCH_URL: FakeHTTPResponse(
                {
                    "results": [
                        {},  # fresh
                        {"vulns": [{"id": "GHSA-35jh-r3h4-6jhm"}]},  # lodash
                    ]
                }
            ),
            OSV_QUERY_URL: FakeHTTPResponse(
                {
                    "vulns": [
                        {
                            "id": "GHSA-35jh-r3h4-6jhm",
                            "aliases": ["CVE-2021-23337"],
                            "summary": "Command injection in lodash",
                            "database_specific": {"severity": "HIGH"},
                            "affected": [
                                {
                                    "package": {"name": "lodash"},
                                    "ranges": [
                                        {
                                            "events": [
                                                {"introduced": "0"},
                                                {"fixed": "4.17.21"},
                                            ]
                                        }
                                    ],
                                }
                            ],
                        }
                    ]
                }
            ),
        }
    )

    result = scan_vulnerabilities(
        {"lodash": "^4.17.0", "fresh": "1.0.0", "dynamic": "latest"},
        project_path=tmp_path,
        client=client,  # type: ignore[arg-type]
    )

    assert result["lodash"]["vulnerability_coverage"] == "verified_lockfile"
    assert result["lodash"]["resolved_version"] == "4.17.11"
    assert result["lodash"]["vulnerability_count"] == 1
    assert result["lodash"]["highest_severity"] == "HIGH"
    assert result["lodash"]["security_score"] == 78
    assert result["lodash"]["vulnerabilities"][0]["cve"] == "CVE-2021-23337"
    assert result["lodash"]["vulnerabilities"][0]["fixed_version"] == "4.17.21"

    assert result["fresh"]["vulnerability_coverage"] == "verified_manifest"
    assert result["fresh"]["vulnerability_count"] == 0
    assert result["dynamic"]["vulnerability_coverage"] == "unverified_spec"


def test_scan_vulnerabilities_marks_source_unavailable_on_network_error() -> None:
    client = FakeOSVClient(
        {OSV_QUERYBATCH_URL: FakeHTTPResponse({}, error=httpx.HTTPError("OSV offline"))}
    )

    result = scan_vulnerabilities(
        {"express": "4.16.0"},
        client=client,  # type: ignore[arg-type]
    )
    assert result["express"]["vulnerability_coverage"] == "source_unavailable"
    assert result["express"]["security_score"] == 0


def test_compute_security_score_levels() -> None:
    assert compute_security_score([]) == 0
    assert compute_security_score([{"severity": "CRITICAL"}]) == 95
    assert compute_security_score([{"severity": "HIGH"}, {"severity": "LOW"}]) == 81
    assert compute_security_score([{"severity": "MEDIUM"}]) == 50
    assert compute_security_score([{"severity": "LOW"}]) == 25
