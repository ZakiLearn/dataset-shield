"""Integration tests for streaming scanner, deterministic redaction, reporters, and CLI."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq
import pytest
from typer.testing import CliRunner

from dataset_shield.cli import app
from dataset_shield.rules import IgnoreConfig, ZERO_WIDTH_CHARS
from dataset_shield.scanner import redact_file, scan_path
from tests.fixtures.generate_mock import build_synthetic_values, write_fixtures

runner = CliRunner()


@pytest.fixture()
def fixtures_dir(tmp_path: Path) -> dict[str, Path]:
    return write_fixtures(tmp_path / "fixtures")


@pytest.fixture()
def fake() -> dict[str, str]:
    return build_synthetic_values()


def _assert_no_raw_secrets(text: str, fake: dict[str, str]) -> None:
    for key in (
        "anthropic_key",
        "stripe_key",
        "github_pat_fine",
        "github_pat_classic",
        "aws_key",
        "openai_proj_key",
        "openai_legacy_key",
        "jwt",
        "high_entropy_secret",
    ):
        assert fake[key] not in text, f"Raw secret leaked for {key}"


class TestStreamingScanAndRedact:
    def test_jsonl_scan_and_redact_default_vs_flag(
        self, fixtures_dir: dict[str, Path], fake: dict[str, str], tmp_path: Path
    ) -> None:
        src = fixtures_dir["jsonl"]
        scan_res = scan_path(src)
        found_rules = {f.rule for f in scan_res.findings}
        assert {
            "PRIVATE_KEY",
            "ANTHROPIC_KEY",
            "STRIPE_KEY",
            "GITHUB_PAT",
            "AWS_ACCESS_KEY",
            "OPENAI_KEY",
            "GENERIC_JWT",
            "EMAIL",
            "CREDIT_CARD",
            "NPWP",
            "NIK",
            "IPV4_INTERNAL",
            "PHONE",
            "PROMPT_INJECTION",
            "ZERO_WIDTH_CHAR",
            "HIGH_ENTROPY_SECRET",
        }.issubset(found_rules)

        # Default redact: strip zero-width & redact secrets/PII, flag injections without replacing.
        out_default = tmp_path / "redacted_default.jsonl"
        r_default = redact_file(src, out_default, redact_injections=False)
        assert r_default.rows_processed == 7
        assert r_default.flagged_injection_counts["PROMPT_INJECTION"] == 1
        assert r_default.redacted_counts["ZERO_WIDTH_CHAR"] == 1

        content_default = out_default.read_text(encoding="utf-8")
        _assert_no_raw_secrets(content_default, fake)
        for ch in ZERO_WIDTH_CHARS:
            assert ch not in content_default
        assert "[REDACTED_ANTHROPIC_KEY]" in content_default
        assert "[REDACTED_EMAIL]" in content_default
        assert "[REDACTED_NIK]" in content_default
        assert "[REDACTED_NPWP]" in content_default
        assert fake["prompt_injection"] in content_default

        # Every output line must remain valid JSON.
        parsed_rows = [json.loads(line) for line in content_default.splitlines() if line.strip()]
        assert len(parsed_rows) == 7

        # With --redact-injections: override phrases replaced too, re-scan is clean.
        out_full = tmp_path / "redacted_full.jsonl"
        r_full = redact_file(src, out_full, redact_injections=True)
        assert r_full.redacted_counts["PROMPT_INJECTION"] == 1
        assert r_full.flagged_injection_counts["PROMPT_INJECTION"] == 0
        content_full = out_full.read_text(encoding="utf-8")
        assert "[REDACTED_PROMPT_INJECTION]" in content_full
        assert fake["prompt_injection"] not in content_full

        rescan_full = scan_path(out_full)
        assert rescan_full.findings == []

    def test_csv_redact_preserves_headers_and_rows(
        self, fixtures_dir: dict[str, Path], fake: dict[str, str], tmp_path: Path
    ) -> None:
        src = fixtures_dir["csv"]
        out = tmp_path / "redacted.csv"
        with src.open("r", encoding="utf-8", newline="") as f:
            orig_headers = csv.DictReader(f).fieldnames

        res = redact_file(src, out, redact_injections=True)
        assert res.rows_processed == 4

        with out.open("r", encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            assert reader.fieldnames == orig_headers
            rows = list(reader)
        assert len(rows) == 4
        _assert_no_raw_secrets(out.read_text(encoding="utf-8"), fake)
        assert scan_path(out).findings == []

    def test_csv_large_field_over_128kb(self, fake: dict[str, str], tmp_path: Path) -> None:
        src = tmp_path / "large_field.csv"
        out = tmp_path / "large_field_redacted.csv"
        big_text = ("A" * 160_000) + f" contact {fake['email']} " + ("B" * 10_000)
        with src.open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=["id", "text"])
            writer.writeheader()
            writer.writerow({"id": "1", "text": big_text})

        scan_res = scan_path(src)
        assert [finding.rule for finding in scan_res.findings] == ["EMAIL"]

        redact_res = redact_file(src, out)
        assert redact_res.rows_processed == 1
        assert redact_res.redacted_counts["EMAIL"] == 1
        assert fake["email"] not in out.read_text(encoding="utf-8")
        assert scan_path(out).findings == []

    def test_parquet_redact_preserves_exact_schema_and_empty_file(
        self, fixtures_dir: dict[str, Path], fake: dict[str, str], tmp_path: Path
    ) -> None:
        src = fixtures_dir["parquet"]
        out = tmp_path / "redacted.parquet"
        orig_schema = pq.ParquetFile(src).schema_arrow

        res = redact_file(src, out, batch_size=2, redact_injections=True)
        assert res.rows_processed == 4

        out_pf = pq.ParquetFile(out)
        assert out_pf.schema_arrow.equals(orig_schema, check_metadata=True)
        out_table = out_pf.read()
        assert out_table.num_rows == 4
        _assert_no_raw_secrets(json.dumps(out_table.to_pydict()), fake)
        assert scan_path(out, batch_size=2).findings == []

        # Empty Parquet edge case.
        empty_in = tmp_path / "empty.parquet"
        empty_out = tmp_path / "empty_redacted.parquet"
        empty_schema = pa.schema([("id", pa.int64()), ("text", pa.large_string())])
        with pq.ParquetWriter(empty_in, empty_schema):
            pass
        empty_res = redact_file(empty_in, empty_out)
        assert empty_res.rows_processed == 0
        assert pq.ParquetFile(empty_out).schema_arrow.equals(empty_schema)

    def test_parquet_nested_list_and_struct_scan_and_redact(
        self, fake: dict[str, str], tmp_path: Path
    ) -> None:
        src = tmp_path / "nested.parquet"
        out = tmp_path / "nested_redacted.parquet"
        schema = pa.schema(
            [
                ("id", pa.int64()),
                ("tags", pa.list_(pa.string())),
                (
                    "messages",
                    pa.list_(
                        pa.struct(
                            [
                                ("role", pa.string()),
                                ("content", pa.string()),
                            ]
                        )
                    ),
                ),
            ]
        )
        table = pa.table(
            {
                "id": [1, 2],
                "tags": [[f"owner:{fake['email']}", "clean"], None],
                "messages": [
                    [{"role": "user", "content": f"token {fake['openai_proj_key']}"}],
                    [{"role": "assistant", "content": "clean message"}],
                ],
            },
            schema=schema,
        )
        pq.write_table(table, src)
        orig_schema = pq.ParquetFile(src).schema_arrow

        scan_res = scan_path(src)
        assert sorted((f.rule, f.column_or_key) for f in scan_res.findings) == [
            ("EMAIL", "tags[0]"),
            ("OPENAI_KEY", "messages[0].content"),
        ]

        redact_res = redact_file(src, out, redact_injections=True)
        assert redact_res.rows_processed == 2
        out_pf = pq.ParquetFile(out)
        assert out_pf.schema_arrow.equals(orig_schema, check_metadata=True)
        _assert_no_raw_secrets(json.dumps(out_pf.read().to_pydict()), fake)
        assert fake["email"] not in json.dumps(out_pf.read().to_pydict())
        assert scan_path(out).findings == []

    def test_csv_extra_columns_overflow_scanned(
        self, fake: dict[str, str], tmp_path: Path
    ) -> None:
        src = tmp_path / "overflow.csv"
        src.write_text(
            f"id,text\n1,clean row,{fake['aws_key']},{fake['email']}\n",
            encoding="utf-8",
        )
        res = scan_path(src)
        assert [(f.rule, f.column_or_key) for f in res.findings] == [
            ("AWS_ACCESS_KEY", "__extra__[0]"),
            ("EMAIL", "__extra__[1]"),
        ]

    def test_directory_scan_honors_datasetshieldignore(
        self, fixtures_dir: dict[str, Path], tmp_path: Path
    ) -> None:
        root = fixtures_dir["jsonl"].parent
        ignore_file = root / ".datasetshieldignore"
        ignore_file.write_text("*.csv\nEMAIL:mock_mixed.jsonl\n", encoding="utf-8")
        cfg = IgnoreConfig.from_file(ignore_file)
        res = scan_path(root, ignore_config=cfg)
        scanned_files = {f.file for f in res.findings}
        assert "mock_mixed.csv" not in scanned_files
        assert not any(f.file == "mock_mixed.jsonl" and f.rule == "EMAIL" for f in res.findings)
        assert res.files_scanned == 2


class TestCLIAndReporters:
    def test_scan_exit_codes_and_min_severity(
        self, fixtures_dir: dict[str, Path], tmp_path: Path
    ) -> None:
        dirty = fixtures_dir["jsonl"]
        res_dirty = runner.invoke(app, ["scan", str(dirty)])
        assert res_dirty.exit_code == 1
        assert "dataset-shield Scan Summary" in res_dirty.stdout

        # File containing only zero-width char (low severity).
        low_only = tmp_path / "low_only.jsonl"
        low_only.write_text(json.dumps({"text": "hi\u200bthere"}) + "\n", encoding="utf-8")
        res_high = runner.invoke(app, ["scan", str(low_only), "--min-severity", "high"])
        assert res_high.exit_code == 0
        res_low = runner.invoke(app, ["scan", str(low_only), "--min-severity", "low"])
        assert res_low.exit_code == 1

        # Ignored rule produces exit code 0.
        res_ignored = runner.invoke(
            app, ["scan", str(low_only), "--ignore-rule", "ZERO_WIDTH_CHAR"]
        )
        assert res_ignored.exit_code == 0

    def test_json_and_sarif_outputs_are_valid_and_masked(
        self, fixtures_dir: dict[str, Path], fake: dict[str, str], tmp_path: Path
    ) -> None:
        src = fixtures_dir["jsonl"]
        json_out = tmp_path / "report.json"
        sarif_out = tmp_path / "report.sarif"

        res_json = runner.invoke(app, ["scan", str(src), "--format", "json", "--output", str(json_out)])
        assert res_json.exit_code == 1
        json_raw = json_out.read_text(encoding="utf-8")
        _assert_no_raw_secrets(json_raw, fake)
        items = json.loads(json_raw)
        assert isinstance(items, list) and len(items) > 0
        expected_keys = {"file", "row_index", "column_or_key", "rule", "severity", "masked_match"}
        assert set(items[0].keys()) == expected_keys

        # Stdout mode for JSON must be pure JSON.
        res_stdout_json = runner.invoke(app, ["scan", str(src), "--format", "json"])
        assert res_stdout_json.exit_code == 1
        assert isinstance(json.loads(res_stdout_json.stdout), list)

        res_sarif = runner.invoke(app, ["scan", str(src), "--format", "sarif", "--output", str(sarif_out)])
        assert res_sarif.exit_code == 1
        sarif_raw = sarif_out.read_text(encoding="utf-8")
        _assert_no_raw_secrets(sarif_raw, fake)
        sarif = json.loads(sarif_raw)
        assert sarif["version"] == "2.1.0"
        assert "$schema" in sarif
        run = sarif["runs"][0]
        assert run["tool"]["driver"]["name"] == "dataset-shield"
        levels = {r["level"] for r in run["results"]}
        assert levels == {"error", "warning", "note"}
        for r in run["results"]:
            assert r["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1

    def test_cli_redact_and_benchmark(self, fixtures_dir: dict[str, Path], tmp_path: Path) -> None:
        out = tmp_path / "cli_clean.jsonl"
        res_redact = runner.invoke(
            app,
            ["redact", str(fixtures_dir["jsonl"]), "--out", str(out), "--redact-injections"],
        )
        assert res_redact.exit_code == 0
        res_clean_scan = runner.invoke(app, ["scan", str(out)])
        assert res_clean_scan.exit_code == 0

        res_bench = runner.invoke(app, ["benchmark", "--rows", "500", "--format", "csv"])
        assert res_bench.exit_code == 0
        assert "rows/sec" in res_bench.stdout

    def test_cli_scan_multiple_paths(self, fixtures_dir: dict[str, Path]) -> None:
        res = runner.invoke(
            app,
            ["scan", str(fixtures_dir["jsonl"]), str(fixtures_dir["csv"]), "--format", "json"],
        )
        assert res.exit_code == 1
        items = json.loads(res.stdout)
        files = {item["file"] for item in items}
        assert files == {"mock_mixed.jsonl", "mock_mixed.csv"}
