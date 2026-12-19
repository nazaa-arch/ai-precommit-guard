# ai-precommit-guard

[![CI](https://github.com/nazaa-arch/ai-precommit-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/nazaa-arch/ai-precommit-guard/actions/workflows/ci.yml) ![Update](https://img.shields.io/badge/label-update%20%7C%202026--12--19-2ea44f) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

CLI ringan tanpa dependensi eksternal untuk **pre-commit** dan **CI/CD** yang mendeteksi kebocoran *secret*, token API, serta pola celah keamanan umum yang sering muncul pada *AI-generated code*.

## Fitur Utama

- **Deteksi Secret & API Key**: AWS Access Key, GitHub PAT (`ghp_`, `github_pat_`), OpenAI/Anthropic/Google API Key, Private Key PEM, dan string kredensial hardcoded.
- **Deteksi Pola Berbahaya Kode AI**: `eval()`, `exec()`, `subprocess(..., shell=True)`, `yaml.load()` tanpa SafeLoader, `verify=False`, dan interpolasi SQL langsung.
- **Siap Pre-Commit & CI/CD**: Mengembalikan *exit code* non-zero saat temuan berisiko tinggi ditemukan, mendukung output JSON untuk integrasi GitHub Actions.
- **Zero External Dependencies**: Python 3.9+ standard library only.

## Penggunaan

```bash
# Scan satu folder proyek
python -m guard.cli scan .

# Output JSON untuk CI/CD
python -m guard.cli scan . --json

# Hanya gagalkan build untuk temuan severity high/critical
python -m guard.cli scan . --fail-on high
```

### Integrasi `.pre-commit-config.yaml`
```yaml
repos:
  - repo: https://github.com/nazaa-arch/ai-precommit-guard
    rev: main
    hooks:
      - id: ai-precommit-guard
```

### Menjalankan Tes
```bash
python -m unittest discover -s tests -v
```

## Lisensi

MIT License — lihat [LICENSE](LICENSE).
