"""Static security analyzer for Solidity smart contracts (SWC Registry rules)."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable


@dataclass(frozen=True)
class SolidityFinding:
    rule_id: str
    swc_id: str
    severity: str
    title: str
    file: str
    line: int
    snippet: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ScanProgress:
    completed_files: int
    total_files: int
    file: str
    file_findings: tuple[SolidityFinding, ...]
    total_findings: int


def _strip_comments(source: str) -> list[str]:
    """Return lines preserving line indices while blanking out block/line comments."""
    without_block = re.sub(
        r"/\*.*?\*/",
        lambda m: "\n" * m.group(0).count("\n"),
        source,
        flags=re.DOTALL,
    )
    cleaned: list[str] = []
    for line in without_block.splitlines():
        code_part = re.sub(r"//.*", "", line)
        cleaned.append(code_part)
    return cleaned


def scan_solidity_source(source: str, file_label: str) -> list[SolidityFinding]:
    """Scan a Solidity file for common high/medium SWC vulnerabilities."""
    raw_lines = source.splitlines()
    code_lines = _strip_comments(source)
    findings: list[SolidityFinding] = []

    # Rule 1: SWC-103 Floating Pragma
    for idx, line in enumerate(code_lines, start=1):
        if re.search(r"pragma\s+solidity\s+\^", line):
            findings.append(
                SolidityFinding(
                    rule_id="CS-SWC-103",
                    swc_id="SWC-103",
                    severity="LOW",
                    title="Floating Solidity compiler pragma",
                    file=file_label,
                    line=idx,
                    snippet=raw_lines[idx - 1].strip(),
                    remediation="Lock compiler pragma to an exact tested version (e.g., pragma solidity 0.8.24;).",
                )
            )

    # Rule 2: SWC-115 tx.origin authentication
    for idx, line in enumerate(code_lines, start=1):
        if "tx.origin" in line:
            findings.append(
                SolidityFinding(
                    rule_id="CS-SWC-115",
                    swc_id="SWC-115",
                    severity="HIGH",
                    title="Authorization relies on tx.origin",
                    file=file_label,
                    line=idx,
                    snippet=raw_lines[idx - 1].strip(),
                    remediation="Use msg.sender with explicit role/owner verification instead of tx.origin.",
                )
            )

    # Rule 3: SWC-112 / SWC-106 Dangerous low-level delegatecall / selfdestruct
    for idx, line in enumerate(code_lines, start=1):
        if ".delegatecall(" in line:
            findings.append(
                SolidityFinding(
                    rule_id="CS-SWC-112",
                    swc_id="SWC-112",
                    severity="HIGH",
                    title="Low-level delegatecall usage detected",
                    file=file_label,
                    line=idx,
                    snippet=raw_lines[idx - 1].strip(),
                    remediation="Restrict delegatecall targets to immutable, verified implementation addresses.",
                )
            )
        if re.search(r"\bselfdestruct\s*\(", line):
            findings.append(
                SolidityFinding(
                    rule_id="CS-SWC-106",
                    swc_id="SWC-106",
                    severity="CRITICAL",
                    title="Unprotected or deprecated selfdestruct primitive",
                    file=file_label,
                    line=idx,
                    snippet=raw_lines[idx - 1].strip(),
                    remediation="Remove selfdestruct and use pausable/upgradeable lifecycle controls.",
                )
            )

    # Rule 4: SWC-107 Reentrancy heuristic (state assignment after external .call{value:...} inside a function)
    joined_code = "\n".join(code_lines)
    func_matches = list(re.finditer(r"\bfunction\s+(\w+)\s*\([^)]*\)[^{]*\{", joined_code))
    for match in func_matches:
        header_line = joined_code[: match.start()].count("\n") + 1
        header_text = match.group(0)
        if "nonReentrant" in header_text:
            continue

        # Extract brace-balanced function body
        depth = 1
        pos = match.end()
        while pos < len(joined_code) and depth > 0:
            if joined_code[pos] == "{":
                depth += 1
            elif joined_code[pos] == "}":
                depth -= 1
            pos += 1
        body = joined_code[match.end() : pos]
        body_lines = body.splitlines()

        call_line_offset = None
        for offset, b_line in enumerate(body_lines):
            if ".call{value:" in b_line or ".call.value(" in b_line:
                call_line_offset = offset
                break

        if call_line_offset is not None:
            for after_offset in range(call_line_offset + 1, len(body_lines)):
                after_line = body_lines[after_offset]
                if re.search(r"\b\w+(?:\[[^\]]+\])?\s*(=|\+=|-=)\s*", after_line):
                    abs_line = header_line + call_line_offset
                    findings.append(
                        SolidityFinding(
                            rule_id="CS-SWC-107",
                            swc_id="SWC-107",
                            severity="CRITICAL",
                            title=f"Potential Reentrancy in function '{match.group(1)}' (state modified after external ETH call)",
                            file=file_label,
                            line=abs_line,
                            snippet=raw_lines[abs_line - 1].strip(),
                            remediation="Apply Checks-Effects-Interactions (update balances before external call) and add nonReentrant guard.",
                        )
                    )
                    break

    # Rule 5: SWC-121 Signature Replay / Zero-address ecrecover
    if "ecrecover(" in joined_code:
        ec_line = next(
            (i for i, l in enumerate(code_lines, start=1) if "ecrecover(" in l),
            1,
        )
        has_chainid = "block.chainid" in joined_code
        has_nonce = "nonce" in joined_code.lower()
        has_zero_check = "address(0)" in joined_code
        if not (has_chainid and has_nonce and has_zero_check):
            missing_parts = [
                p
                for p, ok in (
                    ("block.chainid domain separation", has_chainid),
                    ("per-signer nonce tracking", has_nonce),
                    ("recovered != address(0) validation", has_zero_check),
                )
                if not ok
            ]
            findings.append(
                SolidityFinding(
                    rule_id="CS-SWC-121",
                    swc_id="SWC-121",
                    severity="HIGH",
                    title=f"Signature verification missing replay/zero-signer guards ({', '.join(missing_parts)})",
                    file=file_label,
                    line=ec_line,
                    snippet=raw_lines[ec_line - 1].strip(),
                    remediation="Bind signatures to block.chainid, per-user nonces, deadlines, and verify recovered != address(0).",
                )
            )

    # Rule 6: Direct address(this).balance accounting in share minting (ERC-4626 inflation risk)
    for idx, line in enumerate(code_lines, start=1):
        if "address(this).balance" in line and ("totalShares" in joined_code or "totalSupply" in joined_code):
            findings.append(
                SolidityFinding(
                    rule_id="CS-DEFI-INFLATION",
                    swc_id="SWC-132",
                    severity="HIGH",
                    title="Share pricing depends directly on address(this).balance (donation inflation risk)",
                    file=file_label,
                    line=idx,
                    snippet=raw_lines[idx - 1].strip(),
                    remediation="Track internal managedAssets accounting and apply a virtual share offset.",
                )
            )
            break

    # Rule 7: Mutable AMM spot-reserve pricing without TWAP / deviation bounds
    if re.search(r"ammReserve\w*\s*/\s*ammReserve\w*|reserve\w*\s*/\s*reserve\w*", joined_code) and "twap" not in joined_code.lower():
        spot_line = next(
            (i for i, l in enumerate(code_lines, start=1) if re.search(r"reserve\w*\s*/\s*reserve\w*", l, re.I)),
            1,
        )
        findings.append(
            SolidityFinding(
                rule_id="CS-DEFI-FLASHLOAN",
                swc_id="DEFI-001",
                severity="CRITICAL",
                title="Collateral/lending relies on mutable spot reserve ratio without TWAP deviation bounds",
                file=file_label,
                line=spot_line,
                snippet=raw_lines[spot_line - 1].strip(),
                remediation="Use time-weighted average pricing (TWAP) with strict spot-deviation and staleness checks.",
            )
        )

    return findings


def scan_directory(
    target: Path,
    ignore_attacker: bool = True,
    on_progress: Callable[[ScanProgress], None] | None = None,
) -> list[SolidityFinding]:
    """Scan all .sol files recursively under target path."""
    findings: list[SolidityFinding] = []
    sol_files = [target] if target.is_file() else sorted(target.rglob("*.sol"))
    if ignore_attacker:
        sol_files = [sol_file for sol_file in sol_files if "attacker" not in sol_file.parts]
    total_files = len(sol_files)
    for completed_files, sol_file in enumerate(sol_files, start=1):
        rel = sol_file.name if target.is_file() else str(sol_file.relative_to(target.parent if target.name == "contracts" else target)).replace("\\", "/")
        file_findings = scan_solidity_source(sol_file.read_text(encoding="utf-8"), rel)
        findings.extend(file_findings)
        if on_progress is not None:
            on_progress(
                ScanProgress(
                    completed_files=completed_files,
                    total_files=total_files,
                    file=rel,
                    file_findings=tuple(file_findings),
                    total_findings=len(findings),
                )
            )
    return findings
