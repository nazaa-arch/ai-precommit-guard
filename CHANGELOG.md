# Changelog

All notable changes to **ai-precommit-guard** are documented in this file.

## [1.0.0] - 2026-12-27 (`update`)

### Stable Release
- Promoted to stable `v1.0.0` release.

## [0.2.0] - 2026-12-24 (`update`)

### Added
- **Sub-Second Git Staged-Diff Scanner (`--staged`)**:
  - Inspects `git diff --cached` added lines with exact `file:line` reporting in milliseconds.
  - Blocks sensitive files before commit: `.env`, `.env.*` (while allowing `.env.example` / `.env.sample` / `.env.template`), `*.pem`, `*.key`, `id_rsa`, `credentials.json`, and service-account JSONs.
  - Large binary / file size guard (`--max-file-kb`, default `512` KB) to prevent repository bloat.
- **Expanded Secret, Entropy & AI-Code Rules**:
  - Added Telegram Bot tokens, WhatsApp/Meta Cloud API Bearer tokens, DB URIs, Shannon entropy scoring (`SECRET_HIGH_ENTROPY`), `pickle.loads`, `rm -rf /`, and hardcoded password literals with automatic secret redaction.
  - Actionable remediation messages pointing to safe `.env.example` and environment variable workflows.
- **Native Hook Installer & Pre-Commit Framework Support**:
  - New `ai-precommit-guard install-hook` subcommand to install `.git/hooks/pre-commit` safely (with `--force`, `--fail-on`, `--max-file-kb`).
  - Updated `.pre-commit-hooks.yaml` with `ai-precommit-guard` and `ai-precommit-guard-staged` hooks.
  - `.ai-precommit-ignore` glob allowlist + inline `# guard:ignore` / `# sentinel-ignore` / `# nosec` directives.
- **Packaging, Pytest & Ruff CI**:
  - Added `pyproject.toml` (`ai-precommit-guard` console script), comprehensive `pytest` suite (`tests/test_staged_and_cli.py`), and `ruff check` in GitHub Actions CI.

## [0.1.1] - 2026-12-19 (`update`)

### Added
- GitHub Actions CI workflow (`.github/workflows/ci.yml`) running `unittest` on Python 3.11 and 3.13.
- CI status, update (`2026-12-19`), and MIT license badges in `README.md`.
- Repository `update` label and topic metadata for automated maintenance tracking.

### Verified
- All unit tests pass cleanly with `python -m unittest discover -s tests -v`.

## [0.1.0] - Senin, 30 November 2026

### Added
- Initial MVP implementation for **Pre-Commit Guard untuk AI-Generated Code**.
