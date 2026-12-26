# ChainSentinel

[![CI](https://github.com/bhanuteja05/ChainSentinel-Web3-Security-Lab/actions/workflows/ci.yml/badge.svg)](https://github.com/bhanuteja05/ChainSentinel-Web3-Security-Lab/actions/workflows/ci.yml)
[![Solidity 0.8.24](https://img.shields.io/badge/Solidity-0.8.24-363636.svg)](foundry.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**A local-first smart-contract security lab** combining a Solidity source scanner, a continuous audit dashboard, a read-only EVM event monitor, and vulnerable-versus-remediated contract demonstrations.

> The source scanner uses pattern-based heuristics for learning and triage. It is not a formal audit and can produce false positives or miss vulnerabilities.

## What it demonstrates

- **Static analysis:** Python rules report selected SWC and DeFi risk patterns, with JSON, SARIF 2.1.0, and Markdown output.
- **Continuous review:** the local dashboard streams scan progress; `--watch` rescans when Solidity files are added, changed, or removed, and compares findings between scans.
- **Read-only chain monitoring:** an optional WebSocket monitor decodes events from a configured contract ABI and address. It never signs or sends transactions.
- **Security testing:** vulnerable and remediated Solidity examples are paired with EVM exploit PoCs, Foundry tests, fuzz tests, and an invariant test.
- **CI:** GitHub Actions compiles the contracts and runs the scanner, monitor, and EVM tests.

## Live Audit Dashboard Preview

![ChainSentinel Live Audit Dashboard](docs/screenshots/dashboard.png)

## Architecture

```mermaid
flowchart LR
    Solidity["Solidity source"] --> Scanner["Python SWC/DeFi scanner"]
    Scanner --> Dashboard["Live local dashboard<br/>optional file watch"]
    Scanner --> Reports["SARIF + Markdown reports"]
    RPC["EVM WebSocket RPC<br/>read-only"] --> Monitor["ABI event monitor"]
    ABI["Contract ABI + address"] --> Monitor
    Vulnerable["Vulnerable contracts"] --> PoC["EVM / Foundry PoCs"]
    Secure["Remediated contracts"] --> PoC
    Solidity --> CI["GitHub Actions"]
```

## Quick start

Requirements: Node.js 22+, Python 3.12+, and npm. Foundry is optional for the additional Solidity test suite.

```bash
npm ci
python -m venv .venv
source .venv/bin/activate
python -m pip install pytest

npm run compile
npm run test:evm
npm run test:monitor
PYTHONPATH=. python -m pytest -v
PYTHONPATH=. python -m chainsentinel.cli contracts/ \
  --sarif reports/chainsentinel.sarif \
  --markdown reports/AUDIT_REPORT.md
```

Run the optional Foundry suite with `forge build && forge test -vvv`.

## Continuous local audit dashboard

```bash
PYTHONPATH=. python -m chainsentinel.cli contracts/ \
  --dashboard --watch --dashboard-port 8765 \
  --sarif reports/chainsentinel.sarif \
  --markdown reports/AUDIT_REPORT.md
```

Open `http://127.0.0.1:8765`. The dashboard binds to loopback only. It rescans Solidity files under the selected target and shows current findings plus finding changes. Press `Ctrl+C` to stop. This watches the local source tree; it does not watch a GitHub repository or monitor on-chain activity.

## Read-only EVM event monitor

Deploy `SecureVault` to a test network such as Sepolia, then configure its address and a WebSocket RPC endpoint. The RPC URL can contain a provider API key, so keep it in `.env` and never commit it.

```bash
cp .env.example .env
# Edit .env: set your WebSocket RPC URL and deployed contract address.
set -a
. ./.env
set +a
node scripts/watch_contract_events.mjs
```

The sample ABI is `examples/abis/SecureVault.json`. Set `CHAINSENTINEL_EVENT_NAMES` to a comma-separated list of event names or signatures, or leave it empty to monitor every event in the ABI. Events are printed as JSON Lines with chain ID, event arguments, block/transaction references, and the reorg `removed` flag. The monitor needs a WebSocket-capable RPC endpoint; it does not inspect pending transactions or submit transactions.

## Vulnerability demonstrations

| Class | Vulnerable example | Remediated example | Demonstrated defense |
| --- | --- | --- | --- |
| Reentrancy / `tx.origin` | `VulnerableVault.sol` | `SecureVault.sol` | Checks-effects-interactions, reentrancy guard, owner check |
| Signature replay | `SignatureBridge.sol` | `SecureSignatureBridge.sol` | Chain-bound signing, nonce, deadline, zero-signer check |
| Share-price inflation | `SpotOraclePool.sol` | `SecureOraclePool.sol` | Managed-asset accounting and virtual share offset |
| Spot-price manipulation | `FlashLendPool.sol` | `SecureTWAPOraclePool.sol` | TWAP validation, deviation and staleness limits |

These contracts are intentionally educational examples, not production-ready financial software.

## Validation and scope

The test suites are deterministic and do not require a live RPC endpoint. The event monitor's unit tests cover configuration validation, ABI event selection, decoding, and subscription cleanup. A real monitoring session additionally requires a deployed contract and a WebSocket RPC provider.

The scanner currently implements heuristics, not compiler-level dataflow analysis. Use its findings as review leads, verify them manually, and do not treat a zero-finding result as proof that a contract is secure. The monitor observes emitted contract logs only; it is not an exploit detector or mempool monitor.

## Responsible use

Use the scanner on code you own or are authorized to review. The event monitor is read-only and requires no wallet private key. Never commit RPC credentials; rotate a provider key if it is exposed.
