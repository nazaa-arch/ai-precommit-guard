"""ai-precommit-guard: Sub-second git staged-diff security & secret pre-commit guard."""

from .scanner import (
    DEFAULT_MAX_FILE_KB,
    SEVERITY_RANK,
    Finding,
    is_blocked_filename,
    load_ignore_patterns,
    mask_secret,
    scan_paths,
    scan_staged_diff,
    scan_text,
    shannon_entropy,
)

__all__ = [
    "DEFAULT_MAX_FILE_KB",
    "SEVERITY_RANK",
    "Finding",
    "is_blocked_filename",
    "load_ignore_patterns",
    "mask_secret",
    "scan_paths",
    "scan_staged_diff",
    "scan_text",
    "shannon_entropy",
]

__version__ = "0.2.0"
