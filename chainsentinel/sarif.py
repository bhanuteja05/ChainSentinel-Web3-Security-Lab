"""SARIF 2.1.0 and Markdown security audit report exporters for ChainSentinel."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from chainsentinel.scanner import SolidityFinding

_SEVERITY_TO_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}


def build_sarif_report(findings: list[SolidityFinding]) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        if f.rule_id not in rules:
            rules[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.remediation},
                "properties": {"swc": f.swc_id, "severity": f.severity},
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _SEVERITY_TO_LEVEL.get(f.severity, "warning"),
                "message": {"text": f"[{f.severity}] ({f.swc_id}) {f.title} — {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": f.line},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ChainSentinel",
                        "informationUri": "https://github.com/bhanuteja05/ChainSentinel-Web3-Security-Lab",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def build_markdown_report(findings: list[SolidityFinding]) -> str:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        if f.severity in counts:
            counts[f.severity] += 1

    lines = [
        "# ChainSentinel Smart Contract Security Audit Report",
        "",
        "## Executive Summary",
        "",
        f"- **Total Findings:** {len(findings)}",
        f"- **Critical:** {counts['CRITICAL']} | **High:** {counts['HIGH']} | **Medium:** {counts['MEDIUM']} | **Low:** {counts['LOW']}",
        "",
        "## Detailed Findings",
        "",
        "| Severity | Rule / SWC | Contract File | Line | Finding | Remediation |",
        "| :--- | :--- | :--- | :---: | :--- | :--- |",
    ]
    for f in findings:
        lines.append(
            f"| **{f.severity}** | `{f.rule_id}` ({f.swc_id}) | `{f.file}` | {f.line} | {f.title} | {f.remediation} |"
        )
    if not findings:
        lines.append("| PASS | — | All audited contracts | — | No findings detected | — |")
    lines.append("")
    return "\n".join(lines)


def write_reports(
    findings: list[SolidityFinding],
    sarif_path: Path | None = None,
    markdown_path: Path | None = None,
) -> None:
    if sarif_path is not None:
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        sarif_path.write_text(json.dumps(build_sarif_report(findings), indent=2), encoding="utf-8")
    if markdown_path is not None:
        markdown_path.parent.mkdir(parents=True, exist_ok=True)
        markdown_path.write_text(build_markdown_report(findings), encoding="utf-8")
