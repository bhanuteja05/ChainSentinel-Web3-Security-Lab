"""CLI entrypoint for ChainSentinel Solidity static security scanner."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from chainsentinel.sarif import write_reports
from chainsentinel.scanner import scan_directory


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m chainsentinel.cli",
        description="ChainSentinel Solidity Smart Contract Security Scanner & SARIF Reporter",
    )
    parser.add_argument("target", help="Solidity file or contracts directory")
    parser.add_argument("--sarif", type=Path, help="Optional SARIF 2.1.0 output path")
    parser.add_argument("--markdown", type=Path, help="Optional Markdown audit report output path")
    parser.add_argument("--json", action="store_true", help="Print findings as JSON")
    parser.add_argument("--fail-on-high", action="store_true", help="Exit 1 if CRITICAL/HIGH findings exist")
    parser.add_argument("--dashboard", action="store_true", help="Show live scan progress in a local browser dashboard")
    parser.add_argument("--dashboard-port", type=int, default=8765, help="Local dashboard port (default: 8765)")
    parser.add_argument("--watch", action="store_true", help="Re-scan Solidity files when they change (requires --dashboard)")
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        print(f"Error: target not found: {target}", file=sys.stderr)
        return 2

    if args.dashboard:
        if args.json:
            parser.error("--dashboard cannot be combined with --json")
        if not 1 <= args.dashboard_port <= 65535:
            parser.error("--dashboard-port must be between 1 and 65535")
        from chainsentinel.dashboard import serve_dashboard

        try:
            return serve_dashboard(
                target,
                sarif_path=args.sarif,
                markdown_path=args.markdown,
                fail_on_high=args.fail_on_high,
                port=args.dashboard_port,
                watch=args.watch,
            )
        except OSError as exc:
            print(f"Error: could not start dashboard: {exc}", file=sys.stderr)
            return 2
    if args.watch:
        parser.error("--watch requires --dashboard")

    findings = scan_directory(target)
    write_reports(findings, sarif_path=args.sarif, markdown_path=args.markdown)

    if args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        print(f"[ChainSentinel] Scanned '{target}' -> {len(findings)} finding(s)")
        for f in findings:
            print(f"  - [{f.severity}] {f.rule_id} ({f.swc_id}) {f.file}:{f.line} — {f.title}")

    if args.fail_on_high and any(f.severity in {"CRITICAL", "HIGH"} for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
