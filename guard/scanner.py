"""Sub-second git staged-diff secret, sensitive-file, large-blob, and AI-code guard."""

from __future__ import annotations

import fnmatch
import math
import re
import subprocess
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path

SEVERITY_RANK: dict[str, int] = {"low": 1, "medium": 2, "high": 3, "critical": 4}
DEFAULT_MAX_FILE_KB = 512
DEFAULT_IGNORE_FILE = ".ai-precommit-ignore"


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    pattern: re.Pattern[str]
    message: str
    remediation: str
    is_secret: bool = False


RULES: tuple[Rule, ...] = (
    Rule(
        rule_id="SECRET_AWS_KEY",
        severity="critical",
        pattern=re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        message="Hardcoded AWS Access Key ID detected",
        remediation="Revoke the key in IAM and load AWS_ACCESS_KEY_ID via environment variables (document in .env.example).",
        is_secret=True,
    ),
    Rule(
        rule_id="SECRET_GITHUB_TOKEN",
        severity="critical",
        pattern=re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        message="Hardcoded GitHub token detected",
        remediation="Revoke the token and inject GITHUB_TOKEN via environment variables or GitHub Actions secrets.",
        is_secret=True,
    ),
    Rule(
        rule_id="SECRET_OPENAI_KEY",
        severity="critical",
        pattern=re.compile(r"\b(sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,})\b"),
        message="Hardcoded OpenAI/Anthropic-style API key detected",
        remediation="Rotate the API key and load OPENAI_API_KEY from .env (ignored by git) with a placeholder in .env.example.",
        is_secret=True,
    ),
    Rule(
        rule_id="SECRET_GOOGLE_API_KEY",
        severity="high",
        pattern=re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
        message="Hardcoded Google / Gemini API key detected",
        remediation="Restrict or rotate the key and load GEMINI_API_KEY via environment variables (.env.example placeholder).",
        is_secret=True,
    ),
    Rule(
        rule_id="SECRET_TELEGRAM_TOKEN",
        severity="critical",
        pattern=re.compile(r"\b(\d{8,10}:[A-Za-z0-9_-]{35})\b"),
        message="Hardcoded Telegram Bot API token detected",
        remediation="Revoke via @BotFather and inject TELEGRAM_BOT_TOKEN from environment variables.",
        is_secret=True,
    ),
    Rule(
        rule_id="SECRET_WHATSAPP_TOKEN",
        severity="critical",
        pattern=re.compile(r"\b(EAA[A-Za-z0-9]{40,})\b"),
        message="Hardcoded WhatsApp / Meta Cloud API Bearer token detected",
        remediation="Revoke the Meta access token and load WHATSAPP_ACCESS_TOKEN from environment variables.",
        is_secret=True,
    ),
    Rule(
        rule_id="SECRET_PRIVATE_KEY",
        severity="critical",
        pattern=re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)"),
        message="Private key material committed to source",
        remediation="Remove private key material from source control and store keys outside the repository.",
        is_secret=True,
    ),
    Rule(
        rule_id="SECRET_DB_URI",
        severity="high",
        pattern=re.compile(
            r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s'\"]+:[^@\s'\"]{4,}@[^\s'\"]+)"
        ),
        message="Database connection string with embedded credentials",
        remediation="Move DATABASE_URL to .env (untracked) and provide a sanitized template in .env.example.",
        is_secret=True,
    ),
    Rule(
        rule_id="AI_DANGEROUS_EVAL",
        severity="high",
        pattern=re.compile(r"\b(?:eval|exec)\s*\("),
        message="Use of eval()/exec() can lead to arbitrary code execution",
        remediation="Use ast.literal_eval() for literals, json.loads(), or an explicit dispatch table.",
    ),
    Rule(
        rule_id="AI_SHELL_TRUE",
        severity="high",
        pattern=re.compile(r"(?:subprocess\.\w+\([^\n]*shell\s*=\s*True|\bos\.system\s*\()"),
        message="Shell command execution with shell=True / os.system() (command injection risk)",
        remediation="Use subprocess.run([...], shell=False, check=True) with an argument list.",
    ),
    Rule(
        rule_id="AI_TLS_VERIFY_FALSE",
        severity="high",
        pattern=re.compile(r"(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false)"),
        message="TLS certificate verification disabled",
        remediation="Remove verify=False / rejectUnauthorized: false and configure trusted CA certificates.",
    ),
    Rule(
        rule_id="AI_UNSAFE_YAML_LOAD",
        severity="high",
        pattern=re.compile(r"yaml\.load\s*\([^)]*\)"),
        message="yaml.load() without SafeLoader may allow arbitrary code execution",
        remediation="Use yaml.safe_load() or pass Loader=yaml.SafeLoader.",
    ),
    Rule(
        rule_id="AI_UNSAFE_PICKLE",
        severity="critical",
        pattern=re.compile(r"\bpickle\.loads?\s*\("),
        message="Unsafe deserialization via pickle.load()/pickle.loads()",
        remediation="Use JSON or another safe data-only serialization format.",
    ),
    Rule(
        rule_id="AI_SQL_FSTRING",
        severity="high",
        pattern=re.compile(
            r"(?:execute|executemany)\s*\(\s*f[\"'](?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)",
            re.IGNORECASE,
        ),
        message="SQL query constructed via f-string (SQL injection risk)",
        remediation="Use parameterized queries, e.g. cursor.execute('SELECT ... WHERE id = ?', (uid,)).",
    ),
    Rule(
        rule_id="AI_DESTRUCTIVE_RM",
        severity="critical",
        pattern=re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+/\s*(?:\*|$|\"|')"),
        message="Destructive recursive root deletion command (rm -rf /)",
        remediation="Never target '/' with rm -rf; validate and scope paths explicitly.",
    ),
    Rule(
        rule_id="AI_HARDCODED_PASSWORD",
        severity="high",
        pattern=re.compile(
            r"""(?ix)\b(?:password|passwd|db_pass|db_password|admin_password)\b\s*[:=]\s*['"]([^'"]{6,})['"]"""
        ),
        message="Hardcoded password literal detected",
        remediation="Load passwords from environment variables (e.g. os.environ['DB_PASSWORD']) and document in .env.example.",
        is_secret=True,
    ),
)

_GENERIC_HIGH_ENTROPY_RE = re.compile(
    r"""(?ix)
    \b([A-Za-z_][A-Za-z0-9_]*(?:api_?key|secret|token|private_?key|access_?key|auth_?key|bearer))\b
    \s*[:=]\s*
    ['"]([A-Za-z0-9+/=._-]{16,})['"]
    """
)

_SUPPRESSION_RE = re.compile(
    r"""(?ix)
    (?:\#|//)\s*
    (?:guard:ignore|sentinel-ignore|nosec)
    (?:\s*[\[(]?\s*([A-Za-z0-9_,-]+)\s*[\])]?)?
    """
)

_PLACEHOLDER_MARKERS: tuple[str, ...] = (
    "example",
    "placeholder",
    "changeme",
    "your_",
    "your-",
    "dummy",
    "sample",
    "test_key",
    "fake_",
    "replace_me",
    "xxxxxx",
    "000000",
    "password",
    "secret_here",
)

_ALLOWED_ENV_SUFFIXES: tuple[str, ...] = (
    ".example",
    ".sample",
    ".template",
    ".dist",
    ".defaults",
)

_BLOCKED_KEY_EXTENSIONS: frozenset[str] = frozenset({".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"})
_BLOCKED_EXACT_FILENAMES: frozenset[str] = frozenset({
    "credentials.json",
    "id_rsa",
    "id_ed25519",
    "id_dsa",
    ".npmrc",
    ".pypirc",
    ".netrc",
})

SKIP_DIRS: frozenset[str] = frozenset({
    ".git",
    "__pycache__",
    ".pytest_cache",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
})
TEXT_EXTS: frozenset[str] = frozenset({
    ".py", ".js", ".ts", ".tsx", ".jsx", ".json", ".yaml", ".yml",
    ".env", ".sh", ".bash", ".zsh", ".ps1", ".go", ".rb", ".java",
    ".php", ".txt", ".md", ".toml", ".ini", ".cfg", ".conf",
})

_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


@dataclass
class Finding:
    rule_id: str
    severity: str
    file: str
    line: int
    message: str
    snippet: str
    remediation: str = ""


def shannon_entropy(value: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def mask_secret(value: str) -> str:
    """Redact the middle of a secret so logs never expose raw credentials."""
    if len(value) <= 8:
        return "***"
    return f"{value[:4]}...{value[-4:]}"


def _is_placeholder(value: str) -> bool:
    low = value.lower()
    if any(marker in low for marker in _PLACEHOLDER_MARKERS):
        return True
    if len(set(value)) <= 3:
        return True
    return False


def is_line_suppressed(line: str, rule_id: str | None = None) -> bool:
    """Return True if a line has `# guard:ignore`, `# sentinel-ignore`, or `# nosec`."""
    for match in _SUPPRESSION_RE.finditer(line):
        scoped = match.group(1)
        if not scoped or rule_id is None:
            return True
        tokens = {tok.strip().upper() for tok in scoped.split(",") if tok.strip()}
        if not tokens or rule_id.upper() in tokens:
            return True
    return False


def is_blocked_filename(path: str | Path) -> tuple[str, str, str] | None:
    """Return `(rule_id, message, remediation)` if the filename itself must never be committed."""
    p = Path(path)
    name = p.name.lower()

    if name == ".env" or (
        name.startswith(".env.") and not any(name.endswith(s) for s in _ALLOWED_ENV_SUFFIXES)
    ):
        return (
            "BLOCKED_ENV_FILE",
            f"Sensitive environment file '{p.name}' must not be committed",
            "Unstage with `git reset HEAD "
            f"{p.as_posix()}`, add `{p.name}` to `.gitignore`, and commit a sanitized `.env.example` instead.",
        )

    if p.suffix.lower() in _BLOCKED_KEY_EXTENSIONS or name in {"id_rsa", "id_ed25519", "id_dsa"}:
        return (
            "BLOCKED_KEY_FILE",
            f"Private key/certificate file '{p.name}' must not be committed",
            "Unstage the key file, add `*.pem` / `*.key` to `.gitignore`, and store keys in a secret manager.",
        )

    if name in _BLOCKED_EXACT_FILENAMES or (
        name.endswith(".json") and ("service-account" in name or "service_account" in name)
    ):
        return (
            "BLOCKED_CREDENTIAL_FILE",
            f"Credential file '{p.name}' must not be committed",
            "Remove the file from git staging, add it to `.gitignore`, and inject credentials via environment variables.",
        )

    return None


def load_ignore_patterns(repo_root: Path, ignore_file: Path | None = None) -> tuple[str, ...]:
    """Load glob ignore patterns from `.ai-precommit-ignore`."""
    path = ignore_file if ignore_file is not None else (repo_root / DEFAULT_IGNORE_FILE)
    if not path.is_file():
        return ()
    patterns: list[str] = []
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        patterns.append(stripped)
    return tuple(patterns)


def is_path_ignored(rel_path: str, ignore_patterns: tuple[str, ...]) -> bool:
    """Check if a relative POSIX path matches any `.ai-precommit-ignore` glob pattern."""
    norm = rel_path.replace("\\", "/").lstrip("./")
    for pat in ignore_patterns:
        clean_pat = pat.replace("\\", "/").lstrip("./")
        if clean_pat.endswith("/"):
            if norm.startswith(clean_pat) or f"/{clean_pat}" in f"/{norm}":
                return True
        if fnmatch.fnmatch(norm, clean_pat) or fnmatch.fnmatch(Path(norm).name, clean_pat):
            return True
    return False


def _is_comment_only_line(line: str, filename: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return True
    ext = Path(filename).suffix.lower()
    if ext in {".py", ".sh", ".bash", ".zsh", ".yaml", ".yml", ".toml", ".rb", ".ps1"}:
        return stripped.startswith("#")
    if ext in {".js", ".jsx", ".ts", ".tsx", ".go", ".java", ".php"}:
        return stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")
    return False


def scan_line(
    line: str,
    line_no: int,
    filename: str,
    *,
    entropy_threshold: float = 3.5,
) -> list[Finding]:
    """Scan a single line for secrets, high-entropy credentials, and unsafe AI patterns."""
    findings: list[Finding] = []
    if not line.strip():
        return findings

    comment_only = _is_comment_only_line(line, filename)
    secret_matched = False

    for rule in RULES:
        if is_line_suppressed(line, rule.rule_id):
            continue
        if not rule.is_secret and comment_only:
            continue
        if rule.rule_id == "AI_UNSAFE_YAML_LOAD" and "SafeLoader" in line:
            continue

        match = rule.pattern.search(line)
        if not match:
            continue

        if rule.is_secret:
            raw_val = match.group(1) if match.lastindex else match.group(0)
            if _is_placeholder(raw_val):
                continue
            secret_matched = True
            snippet = mask_secret(raw_val)
        else:
            snippet = line.strip()[:120]

        findings.append(
            Finding(
                rule_id=rule.rule_id,
                severity=rule.severity,
                file=filename,
                line=line_no,
                message=rule.message,
                snippet=snippet,
                remediation=rule.remediation,
            )
        )

    if not secret_matched and not is_line_suppressed(line, "SECRET_HIGH_ENTROPY"):
        generic_match = _GENERIC_HIGH_ENTROPY_RE.search(line)
        if generic_match:
            var_name, candidate = generic_match.group(1), generic_match.group(2)
            entropy = shannon_entropy(candidate)
            if not _is_placeholder(candidate) and entropy >= entropy_threshold:
                findings.append(
                    Finding(
                        rule_id="SECRET_HIGH_ENTROPY",
                        severity="high",
                        file=filename,
                        line=line_no,
                        message=f"High-entropy credential (H={entropy:.2f}) assigned to '{var_name}'",
                        snippet=f"{var_name}={mask_secret(candidate)}",
                        remediation="Move this credential to `.env` (gitignored) and document the variable in `.env.example`.",
                    )
                )

    return findings


def scan_text(content: str, filename: str = "<memory>", *, entropy_threshold: float = 3.5) -> list[dict]:
    """Scan text content line-by-line and return finding dicts."""
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), start=1):
        findings.extend(scan_line(line, idx, filename, entropy_threshold=entropy_threshold))
    return [asdict(f) for f in findings]


def iter_files(paths: Iterable[Path]) -> Iterable[Path]:
    for p in paths:
        if p.is_file():
            yield p
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if any(part in SKIP_DIRS for part in child.parts):
                    continue
                if child.is_file():
                    yield child


def _is_scannable_text_file(path: Path) -> bool:
    if path.suffix.lower() in TEXT_EXTS or path.name.startswith(".env") or path.name.lower() == "dockerfile":
        return True
    try:
        chunk = path.read_bytes()[:2048]
    except OSError:
        return False
    return b"\x00" not in chunk


def scan_paths(
    paths: Iterable[Path],
    *,
    max_file_kb: int = DEFAULT_MAX_FILE_KB,
    ignore_patterns: tuple[str, ...] = (),
    repo_root: Path | None = None,
    entropy_threshold: float = 3.5,
) -> list[dict]:
    """Scan explicit files or directories for blocked files, oversized blobs, secrets, and AI patterns."""
    all_findings: list[dict] = []
    base = repo_root.resolve() if repo_root else Path.cwd().resolve()

    for file_path in iter_files(paths):
        resolved = file_path.resolve()
        try:
            rel_str = resolved.relative_to(base).as_posix()
        except ValueError:
            rel_str = file_path.as_posix()

        if ignore_patterns and is_path_ignored(rel_str, ignore_patterns):
            continue

        blocked = is_blocked_filename(file_path)
        if blocked is not None:
            rule_id, message, remediation = blocked
            all_findings.append(
                asdict(
                    Finding(
                        rule_id=rule_id,
                        severity="critical",
                        file=rel_str,
                        line=1,
                        message=message,
                        snippet=file_path.name,
                        remediation=remediation,
                    )
                )
            )
            continue

        try:
            size_bytes = file_path.stat().st_size
        except OSError:
            continue

        if max_file_kb > 0 and size_bytes > max_file_kb * 1024:
            size_kb = size_bytes / 1024
            all_findings.append(
                asdict(
                    Finding(
                        rule_id="LARGE_FILE_BLOCKED",
                        severity="high",
                        file=rel_str,
                        line=1,
                        message=f"File size ({size_kb:.1f} KB) exceeds limit of {max_file_kb} KB",
                        snippet=f"{file_path.name} ({size_kb:.1f} KB)",
                        remediation="Exclude large binaries via `.gitignore` or store them with Git LFS (`git lfs track`).",
                    )
                )
            )
            continue

        if not _is_scannable_text_file(file_path):
            continue

        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        all_findings.extend(scan_text(text, rel_str, entropy_threshold=entropy_threshold))

    return all_findings


def _run_git(repo_root: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def scan_staged_diff(
    repo_root: Path = Path("."),
    *,
    max_file_kb: int = DEFAULT_MAX_FILE_KB,
    ignore_patterns: tuple[str, ...] | None = None,
    entropy_threshold: float = 3.5,
) -> list[dict]:
    """Inspect staged files and `git diff --cached` added lines in sub-second time."""
    root = repo_root.resolve()
    patterns = ignore_patterns if ignore_patterns is not None else load_ignore_patterns(root)

    staged_proc = _run_git(root, ["diff", "--cached", "--name-only", "--diff-filter=ACMR"])
    if staged_proc.returncode != 0:
        raise RuntimeError(f"git diff --cached failed: {staged_proc.stderr.strip()}")

    staged_files = [line.strip() for line in staged_proc.stdout.splitlines() if line.strip()]
    if not staged_files:
        return []

    findings: list[Finding] = []
    blocked_or_ignored: set[str] = set()

    for rel_path in staged_files:
        norm_rel = rel_path.replace("\\", "/")
        if patterns and is_path_ignored(norm_rel, patterns):
            blocked_or_ignored.add(norm_rel)
            continue

        blocked = is_blocked_filename(norm_rel)
        if blocked is not None:
            rule_id, message, remediation = blocked
            findings.append(
                Finding(
                    rule_id=rule_id,
                    severity="critical",
                    file=norm_rel,
                    line=1,
                    message=message,
                    snippet=Path(norm_rel).name,
                    remediation=remediation,
                )
            )
            blocked_or_ignored.add(norm_rel)
            continue

        if max_file_kb > 0:
            size_proc = _run_git(root, ["cat-file", "-s", f":{norm_rel}"])
            size_bytes: int | None = None
            if size_proc.returncode == 0 and size_proc.stdout.strip().isdigit():
                size_bytes = int(size_proc.stdout.strip())
            else:
                disk_path = root / norm_rel
                if disk_path.is_file():
                    size_bytes = disk_path.stat().st_size

            if size_bytes is not None and size_bytes > max_file_kb * 1024:
                size_kb = size_bytes / 1024
                findings.append(
                    Finding(
                        rule_id="LARGE_FILE_BLOCKED",
                        severity="high",
                        file=norm_rel,
                        line=1,
                        message=f"Staged file ({size_kb:.1f} KB) exceeds limit of {max_file_kb} KB",
                        snippet=f"{Path(norm_rel).name} ({size_kb:.1f} KB)",
                        remediation="Unstage with `git reset HEAD "
                        f"{norm_rel}` and add to `.gitignore` or track with Git LFS.",
                    )
                )
                blocked_or_ignored.add(norm_rel)

    diff_proc = _run_git(root, ["diff", "--cached", "-U0", "--no-color", "--diff-filter=ACMR"])
    if diff_proc.returncode != 0:
        raise RuntimeError(f"git diff --cached -U0 failed: {diff_proc.stderr.strip()}")

    current_file: str | None = None
    current_line = 0

    for raw_line in diff_proc.stdout.splitlines():
        if raw_line.startswith("+++ b/"):
            current_file = raw_line[6:].strip()
            current_line = 0
            continue
        if raw_line.startswith("+++ "):
            current_file = None
            continue
        if current_file is None or current_file in blocked_or_ignored:
            continue

        hunk_match = _HUNK_HEADER_RE.match(raw_line)
        if hunk_match:
            current_line = int(hunk_match.group(1))
            continue

        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            added_text = raw_line[1:]
            findings.extend(
                scan_line(
                    added_text,
                    max(1, current_line),
                    current_file,
                    entropy_threshold=entropy_threshold,
                )
            )
            current_line += 1

    return [asdict(f) for f in findings]
