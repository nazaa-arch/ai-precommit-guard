# ai-precommit-guard

[![CI](https://github.com/nazaa-arch/ai-precommit-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/nazaa-arch/ai-precommit-guard/actions/workflows/ci.yml) ![Version](https://img.shields.io/badge/version-0.2.0-blue.svg) ![Update](https://img.shields.io/badge/label-update%20%7C%202026--12--24-2ea44f) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

A zero-dependency, sub-second git staged-diff pre-commit guard that protects developer teams from accidentally committing `.env` / private key files, high-entropy API secrets, oversized binary blobs, and dangerous AI-generated code patterns.

## Key Features

- **Sub-Second Staged-Diff Scanning (`--staged`)**: Inspects `git diff --cached` added lines and staged metadata in milliseconds, reporting exact `file:line` locations and remediation steps.
- **Sensitive File Blocker**: Immediately blocks `.env`, `.env.*` (safely allowing `.env.example`, `.env.sample`, `.env.template`), `*.pem`, `*.key`, `id_rsa`, `credentials.json`, and `service-account*.json`.
- **High-Entropy & Provider Secret Detection**: Catches AWS (`AKIA`/`ASIA`), GitHub (`ghp_`/`github_pat_`), OpenAI/Anthropic (`sk-`), Google/Gemini (`AIza...`), Telegram Bot tokens, WhatsApp/Meta Bearer tokens (`EAA...`), PEM keys, DB URIs, and Shannon-entropy credential assignments — with automatic secret redaction in output.
- **Large Binary / File Size Guard (`--max-file-kb`)**: Blocks oversized files (default `512` KB) before they bloat git history.
- **Dangerous AI-Generated Code Detection**: Catches `eval`/`exec`, `subprocess(..., shell=True)`, `os.system`, `verify=False`, `yaml.load()` without `SafeLoader`, `pickle.loads`, SQL f-strings, `rm -rf /`, and hardcoded passwords.
- **Allowlists & Inline Suppression**: Supports `.ai-precommit-ignore` glob patterns plus inline `# guard:ignore`, `# sentinel-ignore`, and `# nosec` comments (including rule-scoped `# nosec[RULE_ID]`).
- **Ready for Teams**: Works out of the box with the `pre-commit` framework (`.pre-commit-hooks.yaml`) or as a native git hook via `ai-precommit-guard install-hook`.

## Installation & Quick Start

Requires **Python 3.11+** with zero third-party runtime dependencies:

```bash
pip install -e .

# Scan staged git changes (sub-second)
ai-precommit-guard scan --staged

# Install native .git/hooks/pre-commit in the current repo
ai-precommit-guard install-hook --fail-on high --max-file-kb 512

# Scan explicit files or directories with JSON output for CI
ai-precommit-guard scan src/ --fail-on high --json
```

### `.pre-commit-config.yaml` Integration

```yaml
repos:
  - repo: https://github.com/nazaa-arch/ai-precommit-guard
    rev: v0.2.0
    hooks:
      - id: ai-precommit-guard
```

### `.ai-precommit-ignore` Example

```gitignore
# Skip synthetic security test fixtures
tests/fixtures/*
docs/examples/*.md
```

## Development & Testing

```bash
pip install -e ".[dev]"
ruff check guard tests
pytest -v
```

## License

MIT License — see [LICENSE](LICENSE).
