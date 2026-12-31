"""Streaming dataset scanner and deterministic redactor for JSONL, CSV, and Parquet."""

from __future__ import annotations

import csv
import json
import sys
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence

import pyarrow as pa
import pyarrow.parquet as pq

from .rules import (
    IgnoreConfig,
    Severity,
    ZERO_WIDTH_PATTERN,
    _native,
    active_engine,
    mask_secret,
    scan_text,
)

SUPPORTED_EXTENSIONS = frozenset({".jsonl", ".csv", ".parquet"})
DEFAULT_BATCH_SIZE = 8192


def _raise_csv_field_limit() -> None:
    """Raise Python's CSV field size limit safely across 32-bit and 64-bit platforms."""
    limit = min(sys.maxsize, (1 << 31) - 1)
    while limit > csv.field_size_limit():
        try:
            csv.field_size_limit(limit)
            return
        except OverflowError:
            limit //= 10


_raise_csv_field_limit()

ProgressCallback = Callable[[int], None]


@dataclass(frozen=True)
class Finding:
    """Single masked security, PII, or prompt-injection finding."""

    file: str
    row_index: int
    column_or_key: str
    rule: str
    severity: Severity
    masked_match: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding into the documented JSON report object."""
        return {
            "file": self.file,
            "row_index": self.row_index,
            "column_or_key": self.column_or_key,
            "rule": self.rule,
            "severity": self.severity,
            "masked_match": self.masked_match,
        }


@dataclass
class ScanResult:
    """Aggregated results of scanning one or more dataset files."""

    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    rows_scanned: int = 0
    bytes_scanned: int = 0
    elapsed_seconds: float = 0.0


@dataclass
class RedactResult:
    """Aggregated results of redacting a dataset file."""

    input_path: str
    output_path: str
    rows_processed: int = 0
    redacted_counts: Counter[str] = field(default_factory=Counter)
    flagged_injection_counts: Counter[str] = field(default_factory=Counter)
    elapsed_seconds: float = 0.0


def discover_files(target: Path, ignore_config: IgnoreConfig | None = None) -> list[Path]:
    """Discover supported dataset files under target while honoring ignore globs."""
    root = target if target.is_dir() else target.parent
    if target.is_file():
        if target.suffix.lower() not in SUPPORTED_EXTENSIONS:
            raise ValueError(
                f"Unsupported file format '{target.suffix}'. "
                f"Supported: {', '.join(sorted(SUPPORTED_EXTENSIONS))}"
            )
        if ignore_config and ignore_config.should_skip_file(target, root=root):
            return []
        return [target]

    if not target.is_dir():
        raise FileNotFoundError(f"Path does not exist: {target}")

    files: list[Path] = []
    for candidate in sorted(target.rglob("*")):
        if not candidate.is_file():
            continue
        if candidate.suffix.lower() not in SUPPORTED_EXTENSIONS:
            continue
        if ignore_config and ignore_config.should_skip_file(candidate, root=root):
            continue
        files.append(candidate)
    return files


def redact_text(
    text: str,
    key_name: str | None = None,
    ignored_rules: frozenset[str] | set[str] | None = None,
    entropy_threshold: float = 4.2,
    redact_injections: bool = False,
) -> tuple[str, Counter[str], Counter[str]]:
    """Apply deterministic redaction to a single string value.

    Policy:
    - Secrets, PII, and high-entropy secrets -> typed placeholder.
    - Zero-width Unicode chars -> always stripped.
    - Prompt injection override phrases -> flagged by default; redacted only
      when ``redact_injections=True``.
    """
    redacted_counts: Counter[str] = Counter()
    flagged_injections: Counter[str] = Counter()

    if not text:
        return text, redacted_counts, flagged_injections

    if active_engine() == "rust":
        ignored_list = sorted(ignored_rules) if ignored_rules else None
        out_text, r_dict, f_dict = _native.redact_text(
            text,
            key_name,
            ignored_list,
            entropy_threshold,
            redact_injections,
        )
        return out_text, Counter(r_dict), Counter(f_dict)

    spans = scan_text(
        text,
        key_name=key_name,
        ignored_rules=ignored_rules,
        entropy_threshold=entropy_threshold,
    )
    if not spans:
        return text, redacted_counts, flagged_injections

    parts: list[str] = []
    cursor = 0
    for span in spans:
        if span.start > cursor:
            parts.append(text[cursor : span.start])

        if span.rule == "ZERO_WIDTH_CHAR":
            redacted_counts[span.rule] += 1
        elif span.rule == "PROMPT_INJECTION" and not redact_injections:
            parts.append(span.text)
            flagged_injections[span.rule] += 1
        else:
            parts.append(span.placeholder)
            redacted_counts[span.rule] += 1

        cursor = span.end

    if cursor < len(text):
        parts.append(text[cursor:])

    output = "".join(parts)
    # Guarantee zero-width characters never survive redaction even if ignored or adjacent.
    if ZERO_WIDTH_PATTERN.search(output):
        cleaned, removed = ZERO_WIDTH_PATTERN.subn("", output)
        if removed:
            output = cleaned
            redacted_counts["ZERO_WIDTH_CHAR"] += removed

    return output, redacted_counts, flagged_injections


def _scan_json_value(
    value: Any,
    key_path: str,
    file_label: str,
    row_index: int,
    ignored_rules: frozenset[str],
    entropy_threshold: float,
    findings: list[Finding],
) -> None:
    if isinstance(value, str):
        for span in scan_text(
            value,
            key_name=key_path,
            ignored_rules=ignored_rules,
            entropy_threshold=entropy_threshold,
        ):
            findings.append(
                Finding(
                    file=file_label,
                    row_index=row_index,
                    column_or_key=key_path or "<root>",
                    rule=span.rule,
                    severity=span.severity,
                    masked_match=mask_secret(span.text, span.rule),
                )
            )
    elif isinstance(value, dict):
        for key, item in value.items():
            child_path = f"{key_path}.{key}" if key_path else str(key)
            _scan_json_value(
                item,
                child_path,
                file_label,
                row_index,
                ignored_rules,
                entropy_threshold,
                findings,
            )
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            child_path = f"{key_path}[{idx}]" if key_path else f"[{idx}]"
            _scan_json_value(
                item,
                child_path,
                file_label,
                row_index,
                ignored_rules,
                entropy_threshold,
                findings,
            )


def _redact_json_value(
    value: Any,
    key_path: str,
    ignored_rules: frozenset[str],
    entropy_threshold: float,
    redact_injections: bool,
    redacted_counts: Counter[str],
    flagged_injections: Counter[str],
) -> Any:
    if isinstance(value, str):
        new_text, r_counts, f_counts = redact_text(
            value,
            key_name=key_path,
            ignored_rules=ignored_rules,
            entropy_threshold=entropy_threshold,
            redact_injections=redact_injections,
        )
        redacted_counts.update(r_counts)
        flagged_injections.update(f_counts)
        return new_text
    if isinstance(value, dict):
        return {
            key: _redact_json_value(
                item,
                f"{key_path}.{key}" if key_path else str(key),
                ignored_rules,
                entropy_threshold,
                redact_injections,
                redacted_counts,
                flagged_injections,
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [
            _redact_json_value(
                item,
                f"{key_path}[{idx}]" if key_path else f"[{idx}]",
                ignored_rules,
                entropy_threshold,
                redact_injections,
                redacted_counts,
                flagged_injections,
            )
            for idx, item in enumerate(value)
        ]
    return value


def _scan_jsonl_file(
    file_path: Path,
    file_label: str,
    ignored_rules: frozenset[str],
    entropy_threshold: float,
    progress_callback: ProgressCallback | None,
) -> tuple[list[Finding], int]:
    findings: list[Finding] = []
    rows = 0
    with file_path.open("r", encoding="utf-8") as handle:
        for row_index, raw_line in enumerate(handle, start=1):
            line = raw_line.strip()
            if not line:
                continue
            rows += 1
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                _scan_json_value(
                    raw_line.rstrip("\r\n"),
                    "__raw_line__",
                    file_label,
                    row_index,
                    ignored_rules,
                    entropy_threshold,
                    findings,
                )
            else:
                _scan_json_value(
                    obj,
                    "",
                    file_label,
                    row_index,
                    ignored_rules,
                    entropy_threshold,
                    findings,
                )
            if progress_callback is not None:
                progress_callback(1)
    return findings, rows


def _scan_csv_file(
    file_path: Path,
    file_label: str,
    ignored_rules: frozenset[str],
    entropy_threshold: float,
    progress_callback: ProgressCallback | None,
) -> tuple[list[Finding], int]:
    findings: list[Finding] = []
    rows = 0
    with file_path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        for row_index, row in enumerate(reader, start=1):
            rows += 1
            for col_name, value in row.items():
                if col_name is None and isinstance(value, list):
                    for extra_idx, extra_val in enumerate(value):
                        if not isinstance(extra_val, str) or not extra_val:
                            continue
                        extra_key = f"__extra__[{extra_idx}]"
                        for span in scan_text(
                            extra_val,
                            key_name=extra_key,
                            ignored_rules=ignored_rules,
                            entropy_threshold=entropy_threshold,
                        ):
                            findings.append(
                                Finding(
                                    file=file_label,
                                    row_index=row_index,
                                    column_or_key=extra_key,
                                    rule=span.rule,
                                    severity=span.severity,
                                    masked_match=mask_secret(span.text, span.rule),
                                )
                            )
                    continue
                if not isinstance(value, str) or not value:
                    continue
                for span in scan_text(
                    value,
                    key_name=col_name,
                    ignored_rules=ignored_rules,
                    entropy_threshold=entropy_threshold,
                ):
                    findings.append(
                        Finding(
                            file=file_label,
                            row_index=row_index,
                            column_or_key=col_name or "",
                            rule=span.rule,
                            severity=span.severity,
                            masked_match=mask_secret(span.text, span.rule),
                        )
                    )
            if progress_callback is not None:
                progress_callback(1)
    return findings, rows


def _contains_string_arrow_type(arrow_type: pa.DataType) -> bool:
    if pa.types.is_string(arrow_type) or pa.types.is_large_string(arrow_type):
        return True
    if pa.types.is_list(arrow_type) or pa.types.is_large_list(arrow_type):
        return _contains_string_arrow_type(arrow_type.value_type)
    if pa.types.is_struct(arrow_type):
        return any(_contains_string_arrow_type(child.type) for child in arrow_type)
    return False


def _scan_parquet_file(
    file_path: Path,
    file_label: str,
    ignored_rules: frozenset[str],
    entropy_threshold: float,
    batch_size: int,
    progress_callback: ProgressCallback | None,
) -> tuple[list[Finding], int]:
    findings: list[Finding] = []
    rows = 0
    parquet_file = pq.ParquetFile(file_path)
    schema = parquet_file.schema_arrow
    string_col_indices = [
        (idx, field.name)
        for idx, field in enumerate(schema)
        if _contains_string_arrow_type(field.type)
    ]

    for batch in parquet_file.iter_batches(batch_size=batch_size):
        batch_len = batch.num_rows
        for col_idx, col_name in string_col_indices:
            column = batch.column(col_idx)
            for offset, value in enumerate(column.to_pylist()):
                if value is None or value == "":
                    continue
                row_index = rows + offset + 1
                _scan_json_value(
                    value,
                    col_name,
                    file_label,
                    row_index,
                    ignored_rules,
                    entropy_threshold,
                    findings,
                )
        rows += batch_len
        if progress_callback is not None:
            progress_callback(batch_len)

    return findings, rows


def _format_file_label(file_path: Path, root: Path) -> str:
    if root.is_file():
        return file_path.name
    try:
        return file_path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return file_path.as_posix()


def scan_path(
    target: Path,
    ignore_config: IgnoreConfig | None = None,
    batch_size: int = DEFAULT_BATCH_SIZE,
    entropy_threshold: float = 4.2,
    progress_callback: ProgressCallback | None = None,
) -> ScanResult:
    """Stream-scan a dataset file or directory of supported dataset files."""
    if batch_size <= 0:
        raise ValueError("batch_size must be a positive integer.")

    start = time.perf_counter()
    files = discover_files(target, ignore_config=ignore_config)
    root = target if target.is_dir() else target.parent
    result = ScanResult()

    for file_path in files:
        file_label = _format_file_label(file_path, target)
        ignored_rules = (
            ignore_config.ignored_rules_for_file(file_path, root=root)
            if ignore_config is not None
            else frozenset()
        )
        suffix = file_path.suffix.lower()
        if suffix == ".jsonl":
            file_findings, rows = _scan_jsonl_file(
                file_path,
                file_label,
                ignored_rules,
                entropy_threshold,
                progress_callback,
            )
        elif suffix == ".csv":
            file_findings, rows = _scan_csv_file(
                file_path,
                file_label,
                ignored_rules,
                entropy_threshold,
                progress_callback,
            )
        elif suffix == ".parquet":
            file_findings, rows = _scan_parquet_file(
                file_path,
                file_label,
                ignored_rules,
                entropy_threshold,
                batch_size,
                progress_callback,
            )
        else:
            continue

        result.findings.extend(file_findings)
        result.files_scanned += 1
        result.rows_scanned += rows
        result.bytes_scanned += file_path.stat().st_size

    result.elapsed_seconds = time.perf_counter() - start
    return result


def redact_file(
    input_path: Path,
    output_path: Path,
    ignore_config: IgnoreConfig | None = None,
    batch_size: int = DEFAULT_BATCH_SIZE,
    entropy_threshold: float = 4.2,
    redact_injections: bool = False,
    progress_callback: ProgressCallback | None = None,
) -> RedactResult:
    """Stream-redact a single .jsonl, .csv, or .parquet dataset preserving its schema."""
    if not input_path.is_file():
        raise FileNotFoundError(f"Input file does not exist: {input_path}")
    if batch_size <= 0:
        raise ValueError("batch_size must be a positive integer.")

    suffix = input_path.suffix.lower()
    if suffix not in SUPPORTED_EXTENSIONS:
        raise ValueError(
            f"Unsupported file format '{suffix}'. "
            f"Supported: {', '.join(sorted(SUPPORTED_EXTENSIONS))}"
        )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    ignored_rules = (
        ignore_config.ignored_rules_for_file(input_path, root=input_path.parent)
        if ignore_config is not None
        else frozenset()
    )

    result = RedactResult(input_path=str(input_path), output_path=str(output_path))
    start = time.perf_counter()

    if suffix == ".jsonl":
        _redact_jsonl(
            input_path,
            output_path,
            ignored_rules,
            entropy_threshold,
            redact_injections,
            result,
            progress_callback,
        )
    elif suffix == ".csv":
        _redact_csv(
            input_path,
            output_path,
            ignored_rules,
            entropy_threshold,
            redact_injections,
            result,
            progress_callback,
        )
    elif suffix == ".parquet":
        _redact_parquet(
            input_path,
            output_path,
            ignored_rules,
            entropy_threshold,
            redact_injections,
            batch_size,
            result,
            progress_callback,
        )

    result.elapsed_seconds = time.perf_counter() - start
    return result


def _redact_jsonl(
    input_path: Path,
    output_path: Path,
    ignored_rules: frozenset[str],
    entropy_threshold: float,
    redact_injections: bool,
    result: RedactResult,
    progress_callback: ProgressCallback | None,
) -> None:
    with (
        input_path.open("r", encoding="utf-8") as src,
        output_path.open("w", encoding="utf-8", newline="\n") as dst,
    ):
        for raw_line in src:
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                new_line, r_counts, f_counts = redact_text(
                    raw_line.rstrip("\r\n"),
                    key_name="__raw_line__",
                    ignored_rules=ignored_rules,
                    entropy_threshold=entropy_threshold,
                    redact_injections=redact_injections,
                )
                result.redacted_counts.update(r_counts)
                result.flagged_injection_counts.update(f_counts)
                dst.write(new_line + "\n")
            else:
                redacted_obj = _redact_json_value(
                    obj,
                    "",
                    ignored_rules,
                    entropy_threshold,
                    redact_injections,
                    result.redacted_counts,
                    result.flagged_injection_counts,
                )
                dst.write(json.dumps(redacted_obj, ensure_ascii=False) + "\n")

            result.rows_processed += 1
            if progress_callback is not None:
                progress_callback(1)


def _redact_csv(
    input_path: Path,
    output_path: Path,
    ignored_rules: frozenset[str],
    entropy_threshold: float,
    redact_injections: bool,
    result: RedactResult,
    progress_callback: ProgressCallback | None,
) -> None:
    with (
        input_path.open("r", encoding="utf-8", newline="") as src,
        output_path.open("w", encoding="utf-8", newline="") as dst,
    ):
        reader = csv.DictReader(src)
        fieldnames: Sequence[str] = reader.fieldnames or []
        writer = csv.DictWriter(dst, fieldnames=fieldnames)
        if fieldnames:
            writer.writeheader()
        for row in reader:
            out_row: dict[str, Any] = {}
            for col_name in fieldnames:
                value = row.get(col_name)
                if isinstance(value, str) and value:
                    new_value, r_counts, f_counts = redact_text(
                        value,
                        key_name=col_name,
                        ignored_rules=ignored_rules,
                        entropy_threshold=entropy_threshold,
                        redact_injections=redact_injections,
                    )
                    result.redacted_counts.update(r_counts)
                    result.flagged_injection_counts.update(f_counts)
                    out_row[col_name] = new_value
                else:
                    out_row[col_name] = value
            writer.writerow(out_row)
            result.rows_processed += 1
            if progress_callback is not None:
                progress_callback(1)


def _redact_parquet(
    input_path: Path,
    output_path: Path,
    ignored_rules: frozenset[str],
    entropy_threshold: float,
    redact_injections: bool,
    batch_size: int,
    result: RedactResult,
    progress_callback: ProgressCallback | None,
) -> None:
    parquet_file = pq.ParquetFile(input_path)
    schema = parquet_file.schema_arrow
    string_cols = {
        idx: field for idx, field in enumerate(schema) if _contains_string_arrow_type(field.type)
    }

    with pq.ParquetWriter(output_path, schema=schema) as writer:
        for batch in parquet_file.iter_batches(batch_size=batch_size):
            new_arrays: list[pa.Array] = []
            for col_idx in range(len(schema)):
                column = batch.column(col_idx)
                field = string_cols.get(col_idx)
                if field is None:
                    new_arrays.append(column)
                    continue

                values = column.to_pylist()
                redacted_values = [
                    _redact_json_value(
                        val,
                        field.name,
                        ignored_rules,
                        entropy_threshold,
                        redact_injections,
                        result.redacted_counts,
                        result.flagged_injection_counts,
                    )
                    if val is not None
                    else None
                    for val in values
                ]

                new_arrays.append(pa.array(redacted_values, type=field.type))

            out_batch = pa.RecordBatch.from_arrays(new_arrays, schema=schema)
            writer.write_batch(out_batch)
            result.rows_processed += batch.num_rows
            if progress_callback is not None:
                progress_callback(batch.num_rows)
