# ChainSentinel — Web3 & Smart Contract Security Audit Suite

[![ChainSentinel CI](https://github.com/bhanuteja05/ChainSentinel-Web3-Security-Lab/actions/workflows/ci.yml/badge.svg)](https://github.com/bhanuteja05/ChainSentinel-Web3-Security-Lab/actions/workflows/ci.yml)
[![Solidity 0.8.24](https://img.shields.io/badge/Solidity-0.8.24-363636.svg)](foundry.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**ChainSentinel** is a smart contract security auditing suite combining **Solidity 0.8.24 vulnerable-vs-remediated DeFi contracts**, **Foundry EVM exploit PoC tests**, and a **Python SWC static security scanner with SARIF 2.1.0 & Markdown audit reporting**.

---

## Architecture

```mermaid
flowchart LR
    Sol["Solidity Contracts<br/>(Vulnerable vs Secure)"] --> Solc["Solc 0.8.24 + Foundry<br/>(Bytecode & Exploit PoCs)"]
    Sol --> Scanner["ChainSentinel Python Scanner<br/>(SWC-107, 115, 121, 132...)"]
    Scanner --> SARIF["SARIF 2.1.0<br/>(GitHub Code Scanning)"]
    Scanner --> Report["Markdown Audit Report<br/>(reports/AUDIT_REPORT.md)"]
```

## Audited Vulnerability Matrix

| Class / SWC | Vulnerable Contract | Exploit Vector | Secure Counterpart | Remediation Pattern |
| :--- | :--- | :--- | :--- | :--- |
| **SWC-107 / SWC-115** | `contracts/vulnerable/VulnerableVault.sol` | Reentrancy on `withdraw()` + `tx.origin` auth bypass | `contracts/secure/SecureVault.sol` | Checks-Effects-Interactions, `nonReentrant` lock, `onlyOwner` |
| **SWC-121** | `contracts/vulnerable/SignatureBridge.sol` | Cross-chain/same-chain signature replay & zero-signer `ecrecover` | `contracts/secure/SecureSignatureBridge.sol` | EIP-712 style `block.chainid`, per-user `nonces`, deadline, `recovered != address(0)` |
| **DeFi Share Inflation** | `contracts/vulnerable/SpotOraclePool.sol` | Forced ETH donation inflates denominator to mint `0` shares | `contracts/secure/SecureOraclePool.sol` | Internal `managedAssets` accounting + `VIRTUAL_OFFSET` (`1e3`) |
| **Flash-Loan Spot Oracle** | `contracts/vulnerable/FlashLendPool.sol` | Single-block AMM reserve manipulation inflates LTV borrow cap 10x | `contracts/secure/SecureTWAPOraclePool.sol` | `MAX_DEVIATION_BPS` (5%) TWAP guard, staleness window & `nonReentrant` |

## Fuzzing & Stateful Invariant Testing

`test/ChainSentinelInvariant.t.sol` runs property-based Foundry fuzzing (`testFuzz_*`) and stateful invariant verification (`invariant_VaultSolvencyAlwaysHolds`) via `VaultHandler`, proving `address(vault).balance >= sum(userBalances)` across randomized deposit/withdraw sequences.

---

## Quickstart

### 1. Compile Solidity 0.8.24 Contracts, Run EVM Exploit PoCs & Python Scanner
```bash
npm install
npm run compile
npm run test:evm
PYTHONPATH=. pytest -v
PYTHONPATH=. python -m chainsentinel.cli contracts/ --sarif reports/chainsentinel.sarif --markdown reports/AUDIT_REPORT.md
```

### 2. Run Foundry Exploit PoCs (Local with `forge`)
```bash
forge build
forge test -vvv
```

### 3. CI Gate Usage (`--fail-on-high`)
```bash
PYTHONPATH=. python -m chainsentinel.cli contracts/secure --fail-on-high
```
