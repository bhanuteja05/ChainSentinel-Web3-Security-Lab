<p align="center">
  <img src="docs/assets/architecture.svg" alt="ChainSentinel architecture: Solidity scanner, live dashboard, SARIF reports, and read-only EVM event monitor" width="100%">
</p>

<h1 align="center">ChainSentinel</h1>

<p align="center">
  A local-first smart contract security lab: scan Solidity, watch code changes, inspect EVM events, and compare vulnerable contracts with remediations.
</p>

<p align="center">
  <a href="https://github.com/bhanuteja05/ChainSentinel-Web3-Security-Lab/actions/workflows/ci.yml"><img src="https://github.com/bhanuteja05/ChainSentinel-Web3-Security-Lab/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <img src="https://img.shields.io/badge/Solidity-0.8.24-363636.svg" alt="Solidity 0.8.24">
  <img src="https://img.shields.io/badge/Python-3.12-3776AB.svg" alt="Python 3.12">
  <img src="https://img.shields.io/badge/Node.js-22-339933.svg" alt="Node.js 22">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-green.svg" alt="MIT License"></a>
</p>

> **Scope note:** the Solidity source scanner uses pattern-based heuristics for triage and education. It is not a formal audit and may report false positives or miss vulnerabilities.

## Dashboard preview

Illustrative UI preview using sample scan output; live findings depend on the Solidity files you scan.

<p align="center">
  <img src="docs/assets/dashboard-preview.svg" alt="Illustrative ChainSentinel dashboard with scan progress and sample Solidity findings" width="100%">
</p>

## What it does

| Capability | What you can demonstrate |
| --- | --- |
| Solidity source analysis | Selected SWC and DeFi risk heuristics with JSON, SARIF 2.1.0, and Markdown reports |
| Continuous local review | Live per-file progress, automatic rescans on `.sol` additions/edits/removals, and new/resolved finding diffs |
| Passive EVM monitoring | ABI-decoded contract logs from a WebSocket RPC endpoint; no transaction signing or submission |
| Vulnerability research | Vulnerable and remediated DeFi examples with EVM exploit PoCs, Foundry tests, fuzzing, and an invariant |
| CI checks | GitHub Actions compiles the Solidity sources and runs Python, monitor, EVM, and Foundry checks |

## Quick start

Requirements: Node.js 22+, Python 3.12+, npm. Install Foundry only if you want to run the additional `forge` commands.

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

`npm run compile` uses the pinned Solidity 0.8.24 compiler. The scanner exits with status `1` when `--fail-on-high` is set and high/critical findings exist:

```bash
PYTHONPATH=. python -m chainsentinel.cli contracts/ --fail-on-high
```

## Continuous Solidity dashboard

```bash
PYTHONPATH=. python -m chainsentinel.cli contracts/ \
  --dashboard --watch --dashboard-port 8765 \
  --sarif reports/chainsentinel.sarif \
  --markdown reports/AUDIT_REPORT.md
```

Open [http://127.0.0.1:8765](http://127.0.0.1:8765). The dashboard binds to loopback only. It rescans the selected local source tree when Solidity files change, then updates the current findings and highlights findings added or resolved since the prior scan. Press `Ctrl+C` to stop.

This watches files on the machine running ChainSentinel; it does not watch GitHub automatically or monitor blockchain activity.

## Read-only Sepolia event monitor

The repository includes a Sepolia-only `SecureVault` deployment script and a separate read-only event monitor. Use a burner wallet funded **only with test ETH**.

1. Copy `.env.example` to `.env`.
2. Set `SEPOLIA_RPC_URL`, `SEPOLIA_RPC_WS_URL`, and `DEPLOYER_PRIVATE_KEY` in `.env`. Never commit or share the RPC credentials or wallet key.
3. Load the values and deploy:

```bash
set -a
. ./.env
set +a
forge script script/DeploySecureVault.s.sol:DeploySecureVault \
  --rpc-url "$SEPOLIA_RPC_URL" --broadcast
```

The deployment script checks `block.chainid` and refuses to deploy anywhere except Sepolia. Copy the deployed address from Foundry's output into `CHAINSENTINEL_CONTRACT_ADDRESS` in `.env`, then start the monitor:

```bash
node scripts/watch_contract_events.mjs
```

The sample ABI is `examples/abis/SecureVault.json`. Configure `CHAINSENTINEL_EVENT_NAMES` as a comma-separated list of event names/signatures, or leave it empty to monitor every ABI event. The monitor prints JSON Lines containing chain ID, event arguments, block/transaction references, and a reorg `removed` flag. It observes emitted logs only; it is not a mempool monitor, exploit detector, or transaction sender. A real monitoring session requires your own WebSocket RPC provider and a deployed contract.

## Vulnerability demonstrations

| Risk | Vulnerable example | Remediated example | Defense demonstrated |
| --- | --- | --- | --- |
| Reentrancy and `tx.origin` authorization | `VulnerableVault.sol` | `SecureVault.sol` | Checks-effects-interactions, reentrancy guard, owner check |
| Signature replay | `SignatureBridge.sol` | `SecureSignatureBridge.sol` | Chain-bound signing, nonce, deadline, zero-signer check |
| Share-price inflation | `SpotOraclePool.sol` | `SecureOraclePool.sol` | Managed-asset accounting and virtual share offset |
| Spot-price manipulation | `FlashLendPool.sol` | `SecureTWAPOraclePool.sol` | TWAP validation, deviation and staleness limits |

These are educational examples, not production-ready financial contracts.

## Testing

```bash
npm run compile
npm run test:evm
npm run test:monitor
PYTHONPATH=. python -m pytest -v
forge build
forge test -vvv
npm audit
```

Monitor unit tests are deterministic and do not require RPC credentials. They cover configuration validation, ABI event selection/decoding, asynchronous subscription setup, and cleanup. The Foundry suite covers the Solidity PoCs, fuzzing, and the vault solvency invariant.

## Security and limitations

- Treat scanner results as review leads; a clean scan does not establish that a contract is secure.
- Rules are pattern-based, not compiler-level dataflow analysis.
- The event monitor requires an ABI, contract address, and WebSocket RPC provider; provider credentials belong only in the ignored local `.env`.
- Use the scanner only on code you own or are authorized to review. Never use a production wallet key for test deployments.
