# CodeFossil

[[![PyPI version](https://badge.fury.io/py/codefossil.svg?icon=si%3Apython&icon_color=%2343d7f4)](https://badge.fury.io/py/codefossil)
]

CodeFossil is a Python CLI (and macOS desktop companion) that scans JavaScript projects for stale, abandoned, incompatible, and vulnerable npm dependencies, unifies them into an actionable priority score, and optionally generates AI migration guidance.

## What it does

- **Vulnerability analysis (OSV.dev)**: Queries the maintained [OSV.dev](https://osv.dev) database (GHSA, NVD/CVE, npm advisories) with explicit per-package coverage tracking (`verified_lockfile`, `verified_manifest`, `unverified_spec`, `source_unavailable`).
- **Maintenance & abandonment signals**: Evaluates npm deprecation notices, inactivity duration, 12/24-month release cadence, and maintainer count using transparent deterministic rules.
- **Compatibility & migration effort estimation**: Detects semver major gaps, pure-ESM transitions (`type: module`), `engines.node` jumps, and `peerDependencies` changes.
- **Unified prioritization**: Combines **Security**, **Maintenance**, **Compatibility**, and **Migration Effort** into a ranked `priority_score` (0–100) and `action_strategy` (`QUICK_WIN`, `STRATEGIC_UPGRADE`, `SCHEDULED`, `MONITOR`).
- **Expanded AI migration guidance**: Supports `openai`, `anthropic`, `groq`, `gemini`, `mistral`, `openrouter`, and local **`ollama`** (no API key required).
- **Incremental local cache** (`.codefossil_cache.json`, schema v2) and machine-friendly JSON, Markdown, and Rich table reports.

## Installation

### Standard install

```bash
pip install .
```

### Editable install for development

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e .[dev]
```

## Usage

### Basic scan

```bash
codefossil scan .
```

### Common flags

- `--format table|json|markdown`
- `--output <file>`
- `--min-risk <int>`
- `--include-dev`
- `--incremental`
- `--ai-provider openai|anthropic|groq|gemini|mistral|openrouter|ollama`
- `--api-key <key>` (optional / not required for `ollama`)
- `--ai-model <model>` (optional model override)
- `--ai-base-url <url>` (optional endpoint override, e.g. `http://localhost:11434` for Ollama)
- `--ai-top <int>`

### Examples

```bash
# JSON output with unified prioritization, vulnerabilities, and maintenance signals
codefossil scan . --format json

# Markdown report with filtering
codefossil scan . --format markdown --output report.md --include-dev --min-risk 50

# Local AI migration advice with Ollama (no API key needed)
codefossil scan . --ai-provider ollama --ai-model llama3.2 --ai-top 3

# Cloud AI advice with Gemini or OpenAI
codefossil scan . --ai-provider gemini --api-key "$GEMINI_API_KEY" --ai-top 5
```

## Vulnerability Coverage & Limitations

See [docs/COVERAGE_AND_METHODOLOGY.md](docs/COVERAGE_AND_METHODOLOGY.md) for the full specification.

- **Maintained source**: [OSV.dev API](https://api.osv.dev/v1/querybatch) (`ecosystem: npm`), aggregating GitHub Security Advisories (GHSA), NVD/CVE records, and npm security advisories.
- **Version resolution**:
  1. `verified_lockfile`: Exact installed version extracted from `package-lock.json` (`lockfileVersion` 1, 2, or 3) when present.
  2. `verified_manifest`: Pinned or lower-bound semver from `package.json` (`^x.y.z`, `~x.y.z`, `=x.y.z`, `x.y.z`).
  3. `unverified_spec`: Dynamic or non-semver specs without a lockfile (`latest`, `*`, `git+`, `file:`, complex ranges) — never silently reported as clean.
  4. `source_unavailable`: OSV.dev unreachable or offline — degrades gracefully and marks coverage explicitly.
- **Scope limits**: Audits direct `dependencies` (and `devDependencies` with `--include-dev`). Transitive-only sub-dependencies are not audited independently.

## Transparent Maintenance & Abandonment Criteria

Each package is classified deterministically from npm registry metadata:

| Status | Transparent Rule |
| --- | --- |
| `DEPRECATED` | Installed or `latest` version carries an explicit npm `deprecated` message. |
| `ABANDONED` | Not deprecated, and `>= 4.0` years since last release (or `>= 3.0` years with `0` releases in 24 months and `<= 1` maintainer). |
| `STALE` | `>= 1.5` years since last release, or `0` releases in 24 months, or `<= 1` maintainer with `>= 1.0` year inactivity. |
| `ACTIVE` | Released within `< 1.5` years with no deprecation notice. |
| `UNKNOWN` | npm registry metadata could not be retrieved. |

## Unified Prioritization Model

CodeFossil computes four 0–100 sub-scores and unifies them:

1. **Security (`security_score`)**: Mapped from highest OSV severity (`CRITICAL`: 95+, `HIGH`: 78+, `MEDIUM`: 50+, `LOW`: 25+).
2. **Maintenance (`maintenance_score`)**: Mapped from release age, deprecation, abandonment, and single-maintainer bus-factor (`+10`).
3. **Compatibility (`compatibility_score`)**: Mapped from major-version distance, deprecation replacement, pure-ESM shift (`type: module`), `engines.node` jumps, and `peerDependencies` changes.
4. **Migration Effort (`migration_effort_score`)**: Estimated from upgrade type (`patch`, `minor`, `major`, `replace`) plus ESM/Node/peer friction.

Unified formula:

- `base_urgency = 0.45 * security + 0.35 * maintenance + 0.20 * compatibility`
- Floors: `CRITICAL` CVE `>= 85`, `HIGH` CVE `>= 70`, `DEPRECATED` `>= 68`, `ABANDONED` `>= 60`.
- Effort ROI adjustment: `roi_bonus = (base_urgency / 100) * ((100 - migration_effort) / 100) * 10`
- `priority_score = min(100, round(base_urgency + roi_bonus))` (`CRITICAL >= 85`, `HIGH >= 65`, `MEDIUM >= 35`, `LOW < 35`)

## AI Providers

- `openai` (default `gpt-4o-mini`)
- `anthropic` (default `claude-3-5-haiku-latest`)
- `groq` (default `llama-3.1-8b-instant`)
- `gemini` (default `gemini-2.5-flash`)
- `mistral` (default `mistral-small-latest`)
- `openrouter` (default `openai/gpt-4o-mini`)
- `ollama` (local, default `llama3.2` at `http://localhost:11434` / `OLLAMA_HOST`, no API key required)

No API keys are persisted to disk.

## Development

```bash
pip install -e .[dev]
pytest
ruff check .
black --check .
mypy codefossil
```

A sample manifest is available at `examples/package.sample.json` for manual testing.
