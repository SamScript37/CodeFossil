# Vulnerability Coverage & Scoring Methodology

## 1. Vulnerability Analysis Source & Coverage

### Source
CodeFossil queries the **[OSV.dev](https://osv.dev) API** (`POST https://api.osv.dev/v1/querybatch` and `POST https://api.osv.dev/v1/query`) under the `npm` ecosystem. OSV.dev is actively maintained by Google and OpenSSF and aggregates advisories from:
- GitHub Security Advisories (GHSA)
- National Vulnerability Database (NVD / CVE)
- npm security advisories

### What Is Covered
- **Direct dependencies** declared in `package.json` under `dependencies` (and `devDependencies` when `--include-dev` is enabled).
- **Exact lockfile resolution**: When `package-lock.json` (`lockfileVersion` 1, 2, or 3) exists alongside `package.json`, CodeFossil extracts the resolved installed version for each direct dependency (`vulnerability_coverage: "verified_lockfile"`).
- **Manifest semver fallback**: When no lockfile entry exists, CodeFossil normalizes simple pinned or lower-bound semver specs (`x.y.z`, `^x.y.z`, `~x.y.z`, `=x.y.z`) (`vulnerability_coverage: "verified_manifest"`).

### Explicit Coverage Limitations
1. **Transitive dependencies**: Packages pulled in only transitively inside `node_modules` are not reported as separate line items unless listed in `package.json`.
2. **Dynamic / unresolvable specs**: Specifiers such as `latest`, `*`, `git+...`, `file:...`, `workspace:...`, or compound ranges (`>=1.0.0 <2.0.0`, `1.x || 2.x`) without a `package-lock.json` entry are marked `vulnerability_coverage: "unverified_spec"` and are **never** falsely reported as clean.
3. **Offline / API failure**: If OSV.dev cannot be reached, affected entries are marked `vulnerability_coverage: "source_unavailable"` so audits fail transparently rather than silently reporting zero vulnerabilities.

---

## 2. Maintenance & Abandonment Criteria

All maintenance signals are derived from `https://registry.npmjs.org/<package>` with zero opaque heuristics:

1. **`DEPRECATED`**: `versions[current].deprecated` or `versions[latest].deprecated` is set.
2. **`ABANDONED`**: Not deprecated, and either:
   - Time since latest release `>= 4.0` years, OR
   - Time since latest release `>= 3.0` years AND `0` releases in the last 24 months AND `<= 1` listed maintainer.
3. **`STALE`**: Not deprecated/abandoned, and any of:
   - Time since latest release `>= 1.5` years, OR
   - `0` releases in the last 24 months, OR
   - `<= 1` listed maintainer with `>= 1.0` year since latest release.
4. **`ACTIVE`**: Released within `< 1.5` years, at least 1 release in the last 24 months, and no deprecation notice.
5. **`UNKNOWN`**: Registry metadata could not be retrieved.

---

## 3. Compatibility & Migration Effort

- **Compatibility risk (`compatibility_score`, 0–100)** combines:
  - Semver major-version gap (`0`, `1`, `2+` majors behind) or full replacement (`DEPRECATED`).
  - CommonJS to pure-ESM breaking shift (`type: "module"` added in `latest`).
  - `engines.node` minimum version bumps compared to the current package or project `package.json`.
  - Changes in `peerDependencies`.
- **Migration effort (`migration_effort_score`, 0–100)** estimates remediation work from upgrade type (`none`, `patch`, `minor`, `major`, `replace`) plus ESM, Node engine, and peer dependency modifiers (`LOW < 30`, `MEDIUM 30–54`, `HIGH 55–79`, `VERY_HIGH >= 80`).

---

## 4. Unified Prioritization

- `base_urgency = 0.45 * security_score + 0.35 * maintenance_score + 0.20 * compatibility_score`
- Safety floors ensure critical issues never hide behind low compatibility scores:
  - Critical CVE (`security_score >= 90`): floor `85`
  - High CVE (`security_score >= 75`): floor `70`
  - `DEPRECATED`: floor `68`
  - `ABANDONED`: floor `60`
- Effort ROI tie-breaker prioritizes high-impact quick wins slightly above equally urgent heavy rewrites without inflating low-risk packages:
  - `roi_bonus = (base_urgency / 100) * ((100 - migration_effort_score) / 100) * 10`
  - `priority_score = min(100, round(base_urgency + roi_bonus))`
- **Action strategies**:
  - `QUICK_WIN`: `priority_score >= 65` and `migration_effort_score <= 45`
  - `STRATEGIC_UPGRADE`: `priority_score >= 65` and `migration_effort_score > 45`
  - `SCHEDULED`: `priority_score` in `35..64`
  - `MONITOR`: `priority_score < 35`
