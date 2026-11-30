"""Secret and AI-generated code vulnerability scanner."""

from dataclasses import dataclass, asdict
from pathlib import Path
import re
from typing import Dict, Iterable, List, Tuple

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

RULES: List[Tuple[str, str, re.Pattern, str]] = [
    ("SECRET_AWS_KEY", "critical", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "Hardcoded AWS Access Key ID detected"),
    ("SECRET_GITHUB_TOKEN", "critical", re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})\b"), "Hardcoded GitHub token detected"),
    ("SECRET_OPENAI_KEY", "critical", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"), "Hardcoded OpenAI-style API key detected"),
    ("SECRET_GOOGLE_API_KEY", "high", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), "Hardcoded Google API key detected"),
    ("SECRET_PRIVATE_KEY", "critical", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "Private key material committed to source"),
    ("AI_DANGEROUS_EVAL", "high", re.compile(r"\b(?:eval|exec)\s*\("), "Use of eval()/exec() can lead to arbitrary code execution"),
    ("AI_SHELL_TRUE", "high", re.compile(r"subprocess\.\w+\([^\n]*shell\s*=\s*True"), "subprocess called with shell=True (command injection risk)"),
    ("AI_TLS_VERIFY_FALSE", "medium", re.compile(r"verify\s*=\s*False"), "TLS certificate verification disabled"),
    ("AI_UNSAFE_YAML_LOAD", "high", re.compile(r"yaml\.load\s*\([^)]*\)"), "yaml.load() without SafeLoader may allow code execution"),
    ("AI_SQL_FSTRING", "high", re.compile(r"(?:execute|executemany)\s*\(\s*f[\"'](?:SELECT|INSERT|UPDATE|DELETE)", re.IGNORECASE), "SQL query constructed via f-string (SQL injection risk)"),
]

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "dist", "build"}
TEXT_EXTS = {".py", ".js", ".ts", ".tsx", ".jsx", ".json", ".yaml", ".yml", ".env", ".sh", ".ps1", ".go", ".rb", ".java", ".php", ".txt", ".md"}


@dataclass
class Finding:
    rule_id: str
    severity: str
    file: str
    line: int
    message: str
    snippet: str


def scan_text(content: str, filename: str = "<memory>") -> List[Dict]:
    findings: List[Finding] = []
    for idx, line in enumerate(content.splitlines(), start=1):
        if "guard:ignore" in line:
            continue
        for rule_id, severity, pattern, message in RULES:
            if rule_id == "AI_UNSAFE_YAML_LOAD" and "SafeLoader" in line:
                continue
            if pattern.search(line):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        severity=severity,
                        file=filename,
                        line=idx,
                        message=message,
                        snippet=line.strip()[:120],
                    )
                )
    return [asdict(f) for f in findings]


def iter_files(paths: Iterable[Path]) -> Iterable[Path]:
    for p in paths:
        if p.is_file():
            yield p
        elif p.is_dir():
            for child in p.rglob("*"):
                if any(part in SKIP_DIRS for part in child.parts):
                    continue
                if child.is_file() and (child.suffix.lower() in TEXT_EXTS or child.name.startswith(".env")):
                    yield child


def scan_paths(paths: Iterable[Path]) -> List[Dict]:
    all_findings: List[Dict] = []
    for file_path in iter_files(paths):
        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        all_findings.extend(scan_text(text, str(file_path)))
    return all_findings
