"""Output formatters for terminal (Rich), JSON, and SARIF 2.1.0 reports."""

from __future__ import annotations

import json
from collections import defaultdict
from typing import Any, Sequence

from rich.console import Console
from rich.table import Table

from . import __version__
from .rules import RULE_METADATA, Severity
from .scanner import Finding, ScanResult

SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"

_SARIF_LEVEL_MAP: dict[str, str] = {
    "high": "error",
    "medium": "warning",
    "low": "note",
}

_SEVERITY_STYLE_MAP: dict[str, str] = {
    "high": "bold red",
    "medium": "yellow",
    "low": "cyan",
}


def render_terminal_report(
    result: ScanResult,
    findings: Sequence[Finding],
    min_severity: Severity,
    console: Console,
) -> None:
    """Render a Rich summary table grouped by (file, rule, severity)."""
    grouped: dict[tuple[str, str, str], list[int]] = defaultdict(list)
    for finding in findings:
        grouped[(finding.file, finding.rule, finding.severity)].append(finding.row_index)

    if not grouped:
        console.print(
            f"[bold green]CLEAN[/bold green] — Scanned {result.files_scanned} file(s), "
            f"{result.rows_scanned:,} row(s) in {result.elapsed_seconds:.3f}s. "
            f"No findings at or above severity '{min_severity}'."
        )
        return

    table = Table(title="dataset-shield Scan Summary", show_lines=False)
    table.add_column("File", style="bold", overflow="fold")
    table.add_column("Rule", style="magenta")
    table.add_column("Severity", justify="center")
    table.add_column("Count", justify="right")
    table.add_column("Sample Line/Row", justify="right")

    severity_order = {"high": 0, "medium": 1, "low": 2}
    for (file_label, rule, severity), row_indices in sorted(
        grouped.items(),
        key=lambda item: (severity_order.get(item[0][2], 9), item[0][0], item[0][1]),
    ):
        style = _SEVERITY_STYLE_MAP.get(severity, "")
        table.add_row(
            file_label,
            rule,
            f"[{style}]{severity.upper()}[/{style}]",
            str(len(row_indices)),
            str(row_indices[0]),
        )

    console.print(table)
    console.print(
        f"[bold red]{len(findings)} finding(s)[/bold red] at or above '{min_severity}' "
        f"across {result.files_scanned} file(s), {result.rows_scanned:,} row(s) "
        f"in {result.elapsed_seconds:.3f}s."
    )


def format_json_report(findings: Sequence[Finding]) -> str:
    """Format findings as a pretty-printed JSON array containing masked matches only."""
    payload = [finding.to_dict() for finding in findings]
    return json.dumps(payload, indent=2, ensure_ascii=False)


def format_sarif_report(findings: Sequence[Finding]) -> str:
    """Format findings as a minimal valid SARIF 2.1.0 report for GitHub Code Scanning."""
    rule_ids = sorted({finding.rule for finding in findings})
    rules: list[dict[str, Any]] = []
    for rule_id in rule_ids:
        severity, description, _ = RULE_METADATA.get(
            rule_id, ("medium", f"Detection rule {rule_id}.", "")
        )
        rules.append(
            {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": description},
                "defaultConfiguration": {"level": _SARIF_LEVEL_MAP.get(severity, "warning")},
            }
        )

    results: list[dict[str, Any]] = []
    for finding in findings:
        results.append(
            {
                "ruleId": finding.rule,
                "level": _SARIF_LEVEL_MAP.get(finding.severity, "warning"),
                "message": {
                    "text": (
                        f"Detected {finding.rule} in field '{finding.column_or_key}': "
                        f"{finding.masked_match}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.file},
                            "region": {"startLine": max(1, finding.row_index)},
                        }
                    }
                ],
            }
        )

    sarif: dict[str, Any] = {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "dataset-shield",
                        "version": __version__,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)
