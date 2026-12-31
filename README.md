# dataset-shield

[![CI](https://github.com/ZakiLearn/dataset-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/ZakiLearn/dataset-shield/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/dataset-shield)](https://pypi.org/project/dataset-shield/)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

Fast, local-first, zero-cloud **Dataset Secret, PII, and Prompt-Injection Scanner & Redactor** for AI/ML fine-tuning and RAG pipelines.

Inspect and sanitize `.jsonl`, `.csv`, and `.parquet` datasets **before** they reach cloud LLM APIs or public repositories — with streaming parsers, deterministic schema-preserving redaction, masked reporting, and CI-friendly exit codes.

## Features

- **Zero-cloud / offline-first**: No network calls, no telemetry, minimal dependencies (`typer`, `rich`, `pyarrow`), plus an optional native **Rust PyO3 core** (`~9× faster` with transparent Python fallback).
- **Ordered detection with span deduplication**: Matches from most-specific to most-general so overlapping tokens (such as `sk-ant-...` / `sk_live_...` vs `sk-...`) are never double-counted.
- **Built-in v1 rules**:
  - **Secrets (`HIGH`)**: PEM private keys, Anthropic (`sk-ant-...`), Stripe (`sk_live_...`), GitHub PAT (`github_pat_...`, `ghp_...`), AWS Access Key (`AKIA...`), OpenAI (`sk-proj-...`, `sk-...`), generic JWTs.
  - **PII (`MEDIUM`/`HIGH`)**: Email addresses (excluding Git SCP-style SSH remote URLs like `git@github.com:org/repo`), RFC1918 internal IPv4 (`10.x`, `172.16-31.x`, `192.168.x`), global E.164 & Indonesian (`+62`/`08`) phones, Luhn-validated credit card numbers, Indonesian 16-digit **NIK** (38 official BPS/Dukcapil province codes + `+40` female birth day encoding), and Indonesian **NPWP** (formatted `XX.XXX.XXX.X-XXX.XXX`, raw 15-digit in NPWP-labeled keys, and 16-digit NIK-integrated in NPWP-labeled keys).
  - **Entropy fallback (`MEDIUM`)**: Shannon entropy $H(X) = -\sum p(x_i)\log_2 p(x_i)$ strictly on non-prose values inside sensitive keys (`api_key`, `secret`, `token`, `password`, etc.) above `--entropy-threshold` (default `4.2`).
  - **Prompt injection heuristics (`LOW`/`MEDIUM`)**: Case-insensitive override phrases (`"ignore previous instructions"`, `"disregard system prompt"`, etc.) and invisible zero-width Unicode characters (`\u200b`, `\u200c`, `\u200d`, `\ufeff`).
- **Streaming parsers & deterministic redaction**:
  - `.jsonl`: line-by-line streaming with recursive dict/list traversal.
  - `.csv`: row-by-row via `csv.DictReader` (UTF-8, `newline=""`, preserving `fieldnames`, supports fields `>128 KiB`, and scans malformed overflow columns).
  - `.parquet`: chunked via `ParquetFile.iter_batches(batch_size=8192)` including nested `list`/`struct` columns, written via `ParquetWriter` preserving the exact Arrow schema.
  - Zero-width characters are always stripped during `redact`. Prompt-injection override phrases are flagged by default and replaced with `[REDACTED_PROMPT_INJECTION]` only when `--redact-injections` is passed.
- **Safe reporting**: Raw secrets are never printed in terminal, JSON, or SARIF 2.1.0 outputs (masked e.g. `sk-proj-****0001`, or `****` for short values).

## Installation

Python `3.11+` is required.

```bash
pip install dataset-shield
```

For local development:

```bash
python -m venv .venv
# Windows PowerShell
.\.venv\Scripts\Activate.ps1
# Linux / macOS
# source .venv/bin/activate

pip install -e ".[dev]"
```

## CLI Usage

### 1. Scan a file or directory

Exits with code `1` if any finding meets `--min-severity`, or `0` if clean.

```bash
dataset-shield scan path/to/dataset_or_dir \
  [--format terminal|json|sarif] \
  [--output report.json] \
  [--min-severity low|medium|high] \
  [--ignore-rule RULE_NAME] \
  [--ignore-file .datasetshieldignore] \
  [--batch-size 8192] \
  [--entropy-threshold 4.2]
```

### 2. Redact a dataset

Streams input to `--out` while preserving format and schema.

```bash
dataset-shield redact input.jsonl --out clean.jsonl \
  [--redact-injections] \
  [--ignore-rule RULE_NAME] \
  [--ignore-file .datasetshieldignore] \
  [--batch-size 8192] \
  [--entropy-threshold 4.2]
```

### 3. Benchmark streaming throughput & memory

Generates a temporary synthetic dataset, scans it under `tracemalloc`, and reports throughput plus peak memory (and OS peak RSS when available).

```bash
dataset-shield benchmark --rows 50000 --format jsonl --engine rust
dataset-shield benchmark --rows 50000 --format parquet --batch-size 8192 --engine python
```

### Optional Native Rust Core (9× Faster)

Build the optional PyO3 extension (`dataset_shield_native`) to accelerate scanning & redaction automatically (with seamless fallback to pure Python when not installed):

```bash
pip install maturin
maturin develop --release --manifest-path rust_core/Cargo.toml
```

Override engine selection at runtime with `DATASET_SHIELD_ENGINE=auto|rust|python` (or `--engine` on `benchmark`).

### 4. Pre-commit Hook

Add `dataset-shield` to `.pre-commit-config.yaml` to scan datasets before every commit:

```yaml
repos:
  - repo: https://github.com/ZakiLearn/dataset-shield
    rev: v0.1.1
    hooks:
      - id: dataset-shield
```

### 5. Docker

Build and run without installing Python locally:

```bash
docker build -t dataset-shield .
docker run --rm -v "${PWD}:/data" dataset-shield scan /data/dataset.jsonl
```

## `.datasetshieldignore` Syntax

Place a UTF-8 `.datasetshieldignore` file in the target root directory (or pass `--ignore-file PATH`):

```text
# Ignore comments and blank lines
IPV4_INTERNAL              # Suppress rule globally
fixtures/*.csv             # Skip matching files (fnmatch)
EMAIL:notes/safe.jsonl     # Suppress rule only in matching files
```

You can also pass repeatable `--ignore-rule RULE_NAME` flags directly on the CLI.

## Example Output

Real output from running `dataset-shield` against the synthetic fixture generated by `tests/fixtures/generate_mock.py`:

```text
                          dataset-shield Scan Summary
┌──────────────────┬─────────────────────┬──────────┬───────┬─────────────────┐
│ File             │ Rule                │ Severity │ Count │ Sample Line/Row │
├──────────────────┼─────────────────────┼──────────┼───────┼─────────────────┤
│ mock_mixed.jsonl │ ANTHROPIC_KEY       │   HIGH   │     1 │               1 │
│ mock_mixed.jsonl │ AWS_ACCESS_KEY      │   HIGH   │     1 │               2 │
│ mock_mixed.jsonl │ CREDIT_CARD         │   HIGH   │     1 │               4 │
│ mock_mixed.jsonl │ GENERIC_JWT         │   HIGH   │     1 │               2 │
│ mock_mixed.jsonl │ GITHUB_PAT          │   HIGH   │     2 │               2 │
│ mock_mixed.jsonl │ NIK                 │   HIGH   │     2 │               3 │
│ mock_mixed.jsonl │ NPWP                │   HIGH   │     3 │               4 │
│ mock_mixed.jsonl │ OPENAI_KEY          │   HIGH   │     2 │               1 │
│ mock_mixed.jsonl │ PRIVATE_KEY         │   HIGH   │     1 │               2 │
│ mock_mixed.jsonl │ STRIPE_KEY          │   HIGH   │     1 │               1 │
│ mock_mixed.jsonl │ EMAIL               │  MEDIUM  │     1 │               3 │
│ mock_mixed.jsonl │ HIGH_ENTROPY_SECRET │  MEDIUM  │     1 │               5 │
│ mock_mixed.jsonl │ IPV4_INTERNAL       │  MEDIUM  │     3 │               5 │
│ mock_mixed.jsonl │ PHONE               │  MEDIUM  │     2 │               3 │
│ mock_mixed.jsonl │ PROMPT_INJECTION    │  MEDIUM  │     1 │               6 │
│ mock_mixed.jsonl │ ZERO_WIDTH_CHAR     │   LOW    │     1 │               6 │
└──────────────────┴─────────────────────┴──────────┴───────┴─────────────────┘
24 finding(s) at or above 'low' across 1 file(s), 7 row(s) in 0.002s.
```

After running `dataset-shield redact mock_mixed.jsonl --out clean.jsonl --redact-injections`:

```text
     dataset-shield Redaction Summary
┌─────────────────────┬──────────┬───────┐
│ Rule                │ Action   │ Count │
├─────────────────────┼──────────┼───────┤
│ ANTHROPIC_KEY       │ redacted │     1 │
│ AWS_ACCESS_KEY      │ redacted │     1 │
│ CREDIT_CARD         │ redacted │     1 │
│ EMAIL               │ redacted │     1 │
│ GENERIC_JWT         │ redacted │     1 │
│ GITHUB_PAT          │ redacted │     2 │
│ HIGH_ENTROPY_SECRET │ redacted │     1 │
│ IPV4_INTERNAL       │ redacted │     3 │
│ NIK                 │ redacted │     2 │
│ NPWP                │ redacted │     3 │
│ OPENAI_KEY          │ redacted │     2 │
│ PHONE               │ redacted │     2 │
│ PRIVATE_KEY         │ redacted │     1 │
│ PROMPT_INJECTION    │ redacted │     1 │
│ STRIPE_KEY          │ redacted │     1 │
│ ZERO_WIDTH_CHAR     │ stripped │     1 │
└─────────────────────┴──────────┴───────┘
Processed 7 row(s) -> clean.jsonl in 0.001s.

CLEAN — Scanned 1 file(s), 7 row(s) in 0.001s. No findings at or above severity
'low'.
```

## Measured Benchmarks (Python vs Rust Core)

Measured on Windows (Python `3.11.4`, `pyarrow 27.0.0`, `rustc 1.98.0`) using `dataset-shield benchmark --rows 50000`:

| Format | Engine | File Size | Batch Size | Elapsed | Throughput (rows/s) | Throughput (MiB/s) | Findings | Peak Python (`tracemalloc`) | Peak Process RSS (OS) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `jsonl` | `python` | 7.32 MiB | `stream` | 11.391 s | 4,390 rows/sec | 0.64 MiB/sec | 12,500 | 3.45 MiB | 52.66 MiB |
| `jsonl` | **`rust (native)`** | 7.32 MiB | `stream` | **1.260 s** | **39,677 rows/sec** | **5.81 MiB/sec** | 12,500 | 4.76 MiB | 61.35 MiB |
| `parquet` | `python` | 0.32 MiB | `8192` | 10.605 s | 4,715 rows/sec | 0.03 MiB/sec | 12,500 | 3.99 MiB | 70.57 MiB |
| `parquet` | **`rust (native)`** | 0.32 MiB | `8192` | **1.167 s** | **42,841 rows/sec** | **0.27 MiB/sec** | 12,500 | 5.28 MiB | 84.43 MiB |

> **Speedup:** **9.0× faster** on streaming JSONL and **9.1× faster** on batched Parquet with identical finding counts (`12,500` each). Parquet file size is compressed on disk, so `MiB/sec` reflects compressed input bytes read per second. `tracemalloc` instrumentation also adds overhead during benchmarking; regular `scan` runs are faster.

## Testing

```bash
cargo test --manifest-path rust_core/Cargo.toml
pytest -v
DATASET_SHIELD_ENGINE=python pytest -v
```

Latest verified run: `3 passed` (`cargo test`), `23 passed in 0.60s` (Rust engine), and `23 passed in 0.64s` (pure Python engine) with zero warnings.

## Repository Layout

```text
dataset-shield/
├── dataset_shield/
│   ├── __init__.py
│   ├── cli.py           # Typer commands: scan, redact, benchmark (--engine)
│   ├── rules.py         # Ordered regex rules, Luhn/NIK/NPWP checks, entropy, injections, ignore parser, Rust dispatch
│   ├── scanner.py       # Streaming parsers & redactors for .jsonl, .csv, and .parquet
│   └── reporters.py     # Terminal summary table, JSON report, and SARIF 2.1.0 output
├── rust_core/
│   ├── Cargo.toml       # PyO3 + regex native extension crate (dataset_shield_native)
│   ├── pyproject.toml   # Maturin package metadata (dataset-shield-native)
│   └── src/lib.rs       # Fast-path RegexSet scanner & redactor + Rust unit tests
├── tests/
│   ├── test_rules.py    # Includes Rust/Python engine parity test
│   ├── test_scanner.py
│   └── fixtures/
│       └── generate_mock.py
├── .github/
│   └── workflows/
│       ├── ci.yml
│       └── publish.yml
├── pyproject.toml
├── Dockerfile
├── .pre-commit-hooks.yaml
├── README.md
└── LICENSE
```

## Roadmap (v2 — Hybrid Static + Local SLM / ONNX Verifier)

Next planned iteration keeps the zero-cloud, deterministic foundation while cutting false positives on ambiguous contextual data (e.g. `user_order_id` vs `ktp_number`, dummy secrets in documentation prompts, and paraphrased prompt injections):

- **Stage 1 (Fast Static Rust Core)**: Deterministic regex, Luhn, NIK/NPWP, E.164, and entropy scanning handles 95%+ of rows at ~40k rows/sec.
- **Stage 2 (Optional `--verify-ml` Tiny Verifier)**: Opt-in `pip install dataset-shield[ml]` running a compact local **INT8 quantized ONNX encoder / SLM** only on ambiguous candidates (`1–5%` of rows), offline in CLI and browser (ONNX Runtime Web / Transformers.js).
- **Mandatory Bypass Rule**: High-certainty secrets (`AKIA...`, `sk-ant-...`, `sk_live_...`, `ghp_...`, private keys, Luhn-valid cards) are always decided in Stage 1 and can never be downgraded by ML.
- **Evals & Red-Teaming**: Multi-country PII benchmarks, local Indonesian key context tuning (`ktp`, `npwp`, `kk`, `rekening`, `no_wa`), and calibrated confidence thresholds (`--ml-threshold`).

## License

MIT License — see [LICENSE](LICENSE).
