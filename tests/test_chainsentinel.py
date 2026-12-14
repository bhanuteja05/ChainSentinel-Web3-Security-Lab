import json
from pathlib import Path

from chainsentinel.cli import main as cli_main
from chainsentinel.sarif import build_sarif_report
from chainsentinel.scanner import scan_directory

ROOT_DIR = Path(__file__).resolve().parent.parent


def test_scanner_detects_all_vulnerable_contracts() -> None:
    vuln_dir = ROOT_DIR / "contracts" / "vulnerable"
    findings = scan_directory(vuln_dir)
    rule_ids = {f.rule_id for f in findings}
    assert "CS-SWC-107" in rule_ids, "Expected Reentrancy (SWC-107) detection in VulnerableVault"
    assert "CS-SWC-115" in rule_ids, "Expected tx.origin (SWC-115) detection in VulnerableVault"
    assert "CS-SWC-121" in rule_ids, "Expected Signature Replay (SWC-121) in SignatureBridge"
    assert "CS-DEFI-INFLATION" in rule_ids, "Expected SpotOraclePool donation inflation finding"
    assert "CS-DEFI-FLASHLOAN" in rule_ids, "Expected FlashLendPool spot-reserve manipulation finding"


def test_secure_contracts_pass_with_zero_findings() -> None:
    secure_dir = ROOT_DIR / "contracts" / "secure"
    findings = scan_directory(secure_dir)
    assert findings == [], f"Secure contracts should have 0 findings, got: {findings}"


def test_sarif_and_cli_fail_on_high_gate(tmp_path) -> None:
    sarif_out = tmp_path / "audit.sarif"
    md_out = tmp_path / "AUDIT.md"

    rc_vuln = cli_main(
        [
            str(ROOT_DIR / "contracts" / "vulnerable"),
            "--sarif",
            str(sarif_out),
            "--markdown",
            str(md_out),
            "--fail-on-high",
        ]
    )
    assert rc_vuln == 1
    sarif_data = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif_data["version"] == "2.1.0"
    assert len(sarif_data["runs"][0]["results"]) >= 4
    assert "ChainSentinel Smart Contract Security Audit Report" in md_out.read_text(encoding="utf-8")

    rc_secure = cli_main([str(ROOT_DIR / "contracts" / "secure"), "--fail-on-high"])
    assert rc_secure == 0
