import json
import threading
from pathlib import Path
from urllib.request import Request, urlopen

from chainsentinel.cli import main as cli_main
from chainsentinel.dashboard import _DashboardServer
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


def test_scanner_reports_file_progress_and_skips_attacker_directory(tmp_path) -> None:
    target = tmp_path / "contracts"
    (target / "attacker").mkdir(parents=True)
    (target / "Vulnerable.sol").write_text("pragma solidity ^0.8.0;\n", encoding="utf-8")
    (target / "attacker" / "PoC.sol").write_text("pragma solidity ^0.8.0;\n", encoding="utf-8")
    progress = []

    findings = scan_directory(target, on_progress=progress.append)

    assert [item.file for item in progress] == ["contracts/Vulnerable.sol"]
    assert progress[0].completed_files == 1
    assert progress[0].total_files == 1
    assert progress[0].total_findings == len(findings) == 1


def test_dashboard_streams_live_progress_and_findings(tmp_path) -> None:
    target = tmp_path / "contracts"
    target.mkdir()
    (target / "Vulnerable.sol").write_text("pragma solidity ^0.8.0;\n", encoding="utf-8")
    server = _DashboardServer(target, None, None, False, 0)
    server.start_scan()
    server_thread = threading.Thread(target=server.serve_forever)
    server_thread.start()
    try:
        with urlopen(f"http://127.0.0.1:{server.server_port}/events", timeout=5) as response:
            events = [
                json.loads(line.removeprefix("data: "))
                for line in response.read().decode("utf-8").splitlines()
                if line.startswith("data: ")
            ]
        request = Request(
            f"http://127.0.0.1:{server.server_port}/events",
            headers={"Last-Event-ID": "1"},
        )
        with urlopen(request, timeout=5) as response:
            resumed_events = [
                json.loads(line.removeprefix("data: "))
                for line in response.read().decode("utf-8").splitlines()
                if line.startswith("data: ")
            ]
    finally:
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=5)
        if server.scan_thread is not None:
            server.scan_thread.join(timeout=5)

    assert [event["type"] for event in events] == ["started", "progress", "complete"]
    assert events[1]["completed_files"] == events[1]["total_files"] == 1
    assert events[1]["findings"][0]["rule_id"] == "CS-SWC-103"
    assert events[2]["total_findings"] == 1
    assert [event["type"] for event in resumed_events] == ["complete"]


def test_watch_dashboard_rescans_changed_solidity_files(tmp_path) -> None:
    target = tmp_path / "contracts"
    target.mkdir()
    (target / "Safe.sol").write_text("pragma solidity 0.8.24;\n", encoding="utf-8")
    server = _DashboardServer(target, None, None, False, 0, watch=True, watch_interval=0.05)
    server.start_scan()
    server_thread = threading.Thread(target=server.serve_forever)
    server_thread.start()
    response = None

    def read_event():
        payload = []
        while True:
            line = response.readline().decode("utf-8").rstrip("\r\n")
            if line.startswith("data: "):
                payload.append(line.removeprefix("data: "))
            elif not line and payload:
                return json.loads("".join(payload))

    try:
        response = urlopen(f"http://127.0.0.1:{server.server_port}/events", timeout=5)
        assert read_event()["type"] == "started"
        assert read_event()["type"] == "progress"
        baseline = read_event()
        assert baseline["type"] == "complete"
        assert baseline["scan_number"] == 1
        assert baseline["added_findings"] == []

        (target / "New.sol").write_text("pragma solidity ^0.8.24;\n", encoding="utf-8")

        assert read_event()["type"] == "files_changed"
        assert read_event()["type"] == "started"
        second_scan_events = []
        while True:
            event = read_event()
            second_scan_events.append(event)
            if event["type"] == "complete":
                break
        completed = second_scan_events[-1]

        (target / "New.sol").unlink()
        assert read_event()["type"] == "files_changed"
        assert read_event()["type"] == "started"
        third_scan_events = []
        while True:
            event = read_event()
            third_scan_events.append(event)
            if event["type"] == "complete":
                break
        resolved = third_scan_events[-1]
    finally:
        server.stop_event.set()
        server.publish({"type": "stopped"}, terminal=True)
        if response is not None:
            response.close()
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=5)
        if server.scan_thread is not None:
            server.scan_thread.join(timeout=5)

    assert completed["type"] == "complete"
    assert completed["scan_number"] == 2
    assert sum(event["type"] == "progress" for event in second_scan_events) == 2
    assert completed["total_findings"] == 1
    assert [finding["rule_id"] for finding in completed["added_findings"]] == ["CS-SWC-103"]
    assert resolved["scan_number"] == 3
    assert resolved["total_findings"] == 0
    assert [finding["rule_id"] for finding in resolved["resolved_findings"]] == ["CS-SWC-103"]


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
