"""Comprehensive pytest suite for ai-precommit-guard (staged diff, .env, secrets, ignore, large files, hooks, CLI)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from guard.cli import HOOK_MARKER, main
from guard.scanner import (
    is_blocked_filename,
    is_path_ignored,
    load_ignore_patterns,
    mask_secret,
    scan_paths,
    scan_staged_diff,
    scan_text,
    shannon_entropy,
)


def _init_git_repo(repo: Path) -> None:
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Dev Team"], cwd=repo, check=True)
    (repo / "README.md").write_text("# demo\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "initial"], cwd=repo, check=True, capture_output=True)


def test_detects_provider_secrets_and_redacts_snippets() -> None:
    aws = "AKIA" + "9X8K7M6N5P4Q3R2S"
    gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1L2m3N4O5P6Q7R8"
    openai = "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz9876"
    gemini = "AIza" + "SyA9x8K7m6N5p4Q3r2S1t0U9v8W7x6Y5z4A"
    tg = "849201736:" + "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw1"
    wa = "EAA" + "BsbCS1iHgBO7ZBkZC9kLmNpQrStUvWxYz9482716350AbCdEf"

    sample = "\n".join([
        f'AWS_KEY = "{aws}"',
        f'GITHUB_TOKEN = "{gh}"',
        f'OPENAI_KEY = "{openai}"',
        f'GEMINI_KEY = "{gemini}"',
        f'TELEGRAM_TOKEN = "{tg}"',
        f'WHATSAPP_TOKEN = "{wa}"',
    ])
    findings = scan_text(sample, "secrets.py")
    ids = {f["rule_id"] for f in findings}
    assert ids == {
        "SECRET_AWS_KEY",
        "SECRET_GITHUB_TOKEN",
        "SECRET_OPENAI_KEY",
        "SECRET_GOOGLE_API_KEY",
        "SECRET_TELEGRAM_TOKEN",
        "SECRET_WHATSAPP_TOKEN",
    }
    for f in findings:
        assert aws not in f["snippet"]
        assert gh not in f["snippet"]
        assert openai not in f["snippet"]
        assert f["remediation"]


def test_shannon_entropy_and_placeholder_filtering() -> None:
    assert shannon_entropy("aaaaaaaaaaaaaaaaaaaa") < 1.0
    assert shannon_entropy("k9X$mP2vQ7rL4nW8tB1yC6jH3dF5") > 4.0
    assert mask_secret("12345678") == "***"
    assert mask_secret("abcdefghijkl") == "abcd...ijkl"

    sample = "\n".join([
        'service_api_key = "zX9qK2mP7vL4nR8wT1yB6cF3jH5dG0"',
        'example_api_key = "your_placeholder_api_key_here"',
        'password = "S3cur3!ProdPass99"',
        'test_password = "changeme_placeholder"',
    ])
    findings = scan_text(sample, "config.py")
    ids = {f["rule_id"] for f in findings}
    assert ids == {"SECRET_HIGH_ENTROPY", "AI_HARDCODED_PASSWORD"}


def test_detects_ai_unsafe_patterns_and_ignores_comments() -> None:
    sample = "\n".join([
        "# eval(commented_out)",
        "# subprocess.run('ls', shell=True)",
        "eval(user_expr)",
        "subprocess.run(cmd, shell=True)",
        "requests.get(url, verify=False)",
        "yaml.load(raw)",
        "yaml.load(raw, Loader=yaml.SafeLoader)",
        "pickle.loads(blob)",
        'cursor.execute(f"SELECT * FROM users WHERE id = {uid}")',
        "rm -rf /",
    ])
    findings = scan_text(sample, "ai_code.py")
    ids = {f["rule_id"] for f in findings}
    assert ids == {
        "AI_DANGEROUS_EVAL",
        "AI_SHELL_TRUE",
        "AI_TLS_VERIFY_FALSE",
        "AI_UNSAFE_YAML_LOAD",
        "AI_UNSAFE_PICKLE",
        "AI_SQL_FSTRING",
        "AI_DESTRUCTIVE_RM",
    }


def test_inline_suppression_directives() -> None:
    sample = "\n".join([
        "eval(a)  # guard:ignore",
        "eval(b)  # sentinel-ignore",
        "subprocess.run('ls', shell=True)  # nosec",
        "eval(c)  # nosec[AI_DANGEROUS_EVAL]",
        "eval(d)  # nosec[AI_SHELL_TRUE]",
    ])
    findings = scan_text(sample, "suppressed.py")
    assert len(findings) == 1
    assert findings[0]["line"] == 5
    assert findings[0]["rule_id"] == "AI_DANGEROUS_EVAL"


def test_blocked_sensitive_filenames_and_safe_env_example() -> None:
    assert is_blocked_filename(".env")[0] == "BLOCKED_ENV_FILE"
    assert is_blocked_filename(".env.production")[0] == "BLOCKED_ENV_FILE"
    assert is_blocked_filename("certs/server.pem")[0] == "BLOCKED_KEY_FILE"
    assert is_blocked_filename("deploy/private.key")[0] == "BLOCKED_KEY_FILE"
    assert is_blocked_filename("config/credentials.json")[0] == "BLOCKED_CREDENTIAL_FILE"
    assert is_blocked_filename("gcp-service-account.json")[0] == "BLOCKED_CREDENTIAL_FILE"

    # Safe templates must be allowed
    assert is_blocked_filename(".env.example") is None
    assert is_blocked_filename(".env.sample") is None
    assert is_blocked_filename(".env.template") is None


def test_staged_diff_blocks_env_secrets_and_reports_exact_line(tmp_path: Path) -> None:
    _init_git_repo(tmp_path)

    # Stage a .env file AND a python file with a secret on line 3
    (tmp_path / ".env").write_text("DATABASE_URL=postgres://user:pass@localhost/db\n", encoding="utf-8")
    (tmp_path / ".env.example").write_text("OPENAI_API_KEY=your_key_here\n", encoding="utf-8")
    gh_tok = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1L2m3N4O5P6Q7R8"
    (tmp_path / "app.py").write_text(
        f"import os\n\nTOKEN = '{gh_tok}'\nprint('ok')\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", ".env", ".env.example", "app.py"], cwd=tmp_path, check=True)

    findings = scan_staged_diff(tmp_path)
    by_rule = {f["rule_id"]: f for f in findings}
    assert "BLOCKED_ENV_FILE" in by_rule
    assert ".env.example" in by_rule["BLOCKED_ENV_FILE"]["remediation"]
    assert "SECRET_GITHUB_TOKEN" in by_rule
    assert by_rule["SECRET_GITHUB_TOKEN"]["file"] == "app.py"
    assert by_rule["SECRET_GITHUB_TOKEN"]["line"] == 3
    assert all(f["file"] != ".env.example" for f in findings)


def test_large_file_guard_and_ignore_allowlist(tmp_path: Path) -> None:
    _init_git_repo(tmp_path)

    big_blob = tmp_path / "model.bin"
    big_blob.write_bytes(b"\x00" * (20 * 1024))  # 20 KB
    ignored_file = tmp_path / "fixtures" / "mock_secret.py"
    ignored_file.parent.mkdir(parents=True, exist_ok=True)
    ignored_file.write_text('eval("1+1")\n', encoding="utf-8")

    (tmp_path / ".ai-precommit-ignore").write_text(
        "# Allow synthetic test fixtures\nfixtures/*\n",
        encoding="utf-8",
    )
    patterns = load_ignore_patterns(tmp_path)
    assert is_path_ignored("fixtures/mock_secret.py", patterns)

    subprocess.run(["git", "add", "model.bin", "fixtures/mock_secret.py"], cwd=tmp_path, check=True)
    findings = scan_staged_diff(tmp_path, max_file_kb=10)
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "LARGE_FILE_BLOCKED"
    assert findings[0]["file"] == "model.bin"

    # Also verify scan_paths respects max_file_kb and ignore_patterns
    path_findings = scan_paths([big_blob, ignored_file], max_file_kb=10, ignore_patterns=patterns, repo_root=tmp_path)
    assert len(path_findings) == 1
    assert path_findings[0]["rule_id"] == "LARGE_FILE_BLOCKED"


def test_install_hook_cli_and_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _init_git_repo(tmp_path)

    # Install pre-commit hook
    rc = main(["install-hook", "--repo", str(tmp_path), "--fail-on", "high", "--max-file-kb", "256"])
    assert rc == 0
    hook_file = tmp_path / ".git" / "hooks" / "pre-commit"
    assert hook_file.is_file()
    hook_content = hook_file.read_text(encoding="utf-8")
    assert HOOK_MARKER in hook_content
    assert "--staged" in hook_content
    assert "--max-file-kb 256" in hook_content

    # Overwriting a custom non-managed hook without --force returns exit code 2
    hook_file.write_text("#!/bin/sh\necho custom\n", encoding="utf-8")
    assert main(["install-hook", "--repo", str(tmp_path)]) == 2
    assert main(["install-hook", "--repo", str(tmp_path), "--force"]) == 0

    # CLI scan --staged --json exit codes
    clean_file = tmp_path / "clean.py"
    clean_file.write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    subprocess.run(["git", "add", "clean.py"], cwd=tmp_path, check=True)
    capsys.readouterr()
    assert main(["scan", "--staged", "--repo", str(tmp_path), "--json"]) == 0
    out_clean = json.loads(capsys.readouterr().out)
    assert out_clean["count"] == 0

    bad_file = tmp_path / "bad.py"
    bad_file.write_text("eval(input())\n", encoding="utf-8")
    subprocess.run(["git", "add", "bad.py"], cwd=tmp_path, check=True)
    assert main(["scan", "--staged", "--repo", str(tmp_path), "--fail-on", "high", "--json"]) == 1
    out_bad = json.loads(capsys.readouterr().out)
    assert out_bad["count"] == 1
    assert out_bad["findings"][0]["rule_id"] == "AI_DANGEROUS_EVAL"


def test_pre_commit_hooks_yaml_is_valid() -> None:
    hooks_file = Path(__file__).resolve().parent.parent / ".pre-commit-hooks.yaml"
    assert hooks_file.is_file()
    content = hooks_file.read_text(encoding="utf-8")
    assert "- id: ai-precommit-guard" in content
    assert "- id: ai-precommit-guard-staged" in content
    assert "entry: ai-precommit-guard scan" in content
    assert "language: python" in content
    assert "stages: [pre-commit]" in content
