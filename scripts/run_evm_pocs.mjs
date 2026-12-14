import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import solc from "solc";
import { ethers } from "ethers";
import { Common, Hardfork, Mainnet } from "@ethereumjs/common";
import { Account, createAddressFromString, bytesToHex, hexToBytes } from "@ethereumjs/util";
import { createVM } from "@ethereumjs/vm";

function compileAll() {
  const rootDir = process.cwd();
  const sources = {};
  for (const dir of ["contracts"]) {
    const walk = (p) => {
      for (const entry of fs.readdirSync(p, { withFileTypes: true })) {
        const full = path.join(p, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (entry.name.endsWith(".sol")) {
          const rel = path.relative(rootDir, full).replace(/\\/g, "/");
          sources[rel] = { content: fs.readFileSync(full, "utf8") };
        }
      }
    };
    walk(path.join(rootDir, dir));
  }
  const output = JSON.parse(
    solc.compile(
      JSON.stringify({
        language: "Solidity",
        sources,
        settings: {
          evmVersion: "shanghai",
          optimizer: { enabled: true, runs: 200 },
          outputSelection: { "*": { "*": ["abi", "evm.bytecode.object"] } },
        },
      })
    )
  );
  const errors = (output.errors || []).filter((e) => e.severity === "error");
  if (errors.length) {
    throw new Error(errors.map((e) => e.formattedMessage).join("\n"));
  }
  const map = {};
  for (const [, files] of Object.entries(output.contracts)) {
    for (const [name, data] of Object.entries(files)) {
      map[name] = {
        abi: data.abi,
        bytecode: "0x" + data.evm.bytecode.object,
        iface: new ethers.Interface(data.abi),
      };
    }
  }
  return map;
}

async function setupVM() {
  const common = new Common({ chain: Mainnet, hardfork: Hardfork.Shanghai });
  const vm = await createVM({ common });
  return vm;
}

async function fund(vm, hexAddr, ethAmount) {
  const addr = createAddressFromString(hexAddr);
  const wei = ethers.parseEther(ethAmount.toString());
  const acc = (await vm.stateManager.getAccount(addr)) ?? new Account();
  acc.balance = wei;
  await vm.stateManager.putAccount(addr, acc);
}

async function getBalance(vm, hexAddr) {
  const acc = await vm.stateManager.getAccount(createAddressFromString(hexAddr));
  return acc ? acc.balance : 0n;
}

async function deploy(vm, caller, artifact, args = []) {
  const factory = new ethers.ContractFactory(artifact.abi, artifact.bytecode);
  const deployTx = await factory.getDeployTransaction(...args);
  const res = await vm.evm.runCall({
    caller: createAddressFromString(caller),
    data: hexToBytes(deployTx.data),
    gasLimit: 5_000_000n,
  });
  if (res.execResult.exceptionError) {
    throw new Error(`Deploy failed: ${res.execResult.exceptionError.error}`);
  }
  return res.createdAddress.toString();
}

async function callContract(vm, caller, to, iface, fn, args = [], valueWei = 0n) {
  const data = iface.encodeFunctionData(fn, args);
  const res = await vm.evm.runCall({
    caller: createAddressFromString(caller),
    to: createAddressFromString(to),
    data: hexToBytes(data),
    value: valueWei,
    gasLimit: 5_000_000n,
  });
  return {
    ok: !res.execResult.exceptionError,
    error: res.execResult.exceptionError?.error ?? null,
    returnData: res.execResult.returnValue,
    decoded:
      !res.execResult.exceptionError && res.execResult.returnValue.length > 0
        ? iface.decodeFunctionResult(fn, bytesToHex(res.execResult.returnValue))
        : null,
  };
}

async function runTests() {
  const contracts = compileAll();
  const victim = "0x1000000000000000000000000000000000000001";
  const attackerEOA = "0x2000000000000000000000000000000000000002";
  const owner = "0x3000000000000000000000000000000000000003";

  // 1. SWC-107 Reentrancy PoC on VulnerableVault
  {
    const vm = await setupVM();
    await fund(vm, victim, 100);
    await fund(vm, attackerEOA, 10);
    const vault = await deploy(vm, victim, contracts.VulnerableVault);
    const attacker = await deploy(vm, attackerEOA, contracts.VaultExploitAttacker, [vault]);

    const dep = await callContract(vm, victim, vault, contracts.VulnerableVault.iface, "deposit", [], ethers.parseEther("5"));
    assert.equal(dep.ok, true);
    assert.equal(await getBalance(vm, vault), ethers.parseEther("5"));

    const atk = await callContract(vm, attackerEOA, attacker, contracts.VaultExploitAttacker.iface, "attack", [], ethers.parseEther("1"));
    assert.equal(atk.ok, true, "Reentrancy exploit should execute on VulnerableVault");
    assert.equal(await getBalance(vm, vault), 0n, "VulnerableVault should be drained to 0");
    assert.equal(await getBalance(vm, attacker), ethers.parseEther("6"), "Attacker contract should hold 6 ETH");
    console.log("[EVM PASS] Test 1: SWC-107 Reentrancy PoC drained 6 ETH from VulnerableVault");
  }

  // 2. SecureVault blocks Reentrancy & Unauthorized Sweep
  {
    const vm = await setupVM();
    await fund(vm, victim, 100);
    await fund(vm, attackerEOA, 10);
    await fund(vm, owner, 10);
    const vault = await deploy(vm, owner, contracts.SecureVault, [owner]);
    const attacker = await deploy(vm, attackerEOA, contracts.VaultExploitAttacker, [vault]);

    assert.equal((await callContract(vm, victim, vault, contracts.SecureVault.iface, "deposit", [], ethers.parseEther("5"))).ok, true);
    const atk = await callContract(vm, attackerEOA, attacker, contracts.VaultExploitAttacker.iface, "attack", [], ethers.parseEther("1"));
    assert.equal(atk.ok, false, "SecureVault must revert reentrancy attempt");
    assert.equal(await getBalance(vm, vault), ethers.parseEther("5"), "Victim funds remain untouched in SecureVault");

    const badSweep = await callContract(vm, attackerEOA, vault, contracts.SecureVault.iface, "emergencySweep", [attackerEOA]);
    assert.equal(badSweep.ok, false, "Unauthorized emergencySweep must revert");
    console.log("[EVM PASS] Test 2: SecureVault blocked reentrancy and unauthorized sweep");
  }

  // 3. SWC-121 Signature Replay PoC vs SecureSignatureBridge
  {
    const vm = await setupVM();
    await fund(vm, victim, 10);
    const signerWallet = ethers.Wallet.createRandom();

    const vulnBridge = await deploy(vm, victim, contracts.SignatureBridge, [signerWallet.address]);
    const rawMsg = ethers.solidityPackedKeccak256(["address", "uint256"], [victim, 100n]);
    const sig1 = signerWallet.signingKey.sign(rawMsg);
    assert.equal((await callContract(vm, victim, vulnBridge, contracts.SignatureBridge.iface, "claim", [victim, 100n, sig1.v, sig1.r, sig1.s])).ok, true);
    assert.equal((await callContract(vm, victim, vulnBridge, contracts.SignatureBridge.iface, "claim", [victim, 100n, sig1.v, sig1.r, sig1.s])).ok, true);
    const vulnClaimed = (await callContract(vm, victim, vulnBridge, contracts.SignatureBridge.iface, "claimed", [victim])).decoded[0];
    assert.equal(vulnClaimed, 200n, "SignatureBridge allows signature replay double-claim");

    const safeBridge = await deploy(vm, victim, contracts.SecureSignatureBridge, [signerWallet.address]);
    const typehash = (await callContract(vm, victim, safeBridge, contracts.SecureSignatureBridge.iface, "CLAIM_TYPEHASH")).decoded[0];
    const deadline = BigInt(Math.floor(Date.now() / 1000) + 3600);
    const structHash = ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["bytes32", "address", "uint256", "uint256", "uint256", "uint256"],
        [typehash, victim, 100n, 0n, deadline, 1n]
      )
    );
    const fullSig = await signerWallet.signMessage(ethers.getBytes(structHash));
    const parsed = ethers.Signature.from(fullSig);

    const firstSafe = await callContract(vm, victim, safeBridge, contracts.SecureSignatureBridge.iface, "claim", [victim, 100n, deadline, parsed.v, parsed.r, parsed.s]);
    assert.equal(firstSafe.ok, true, "Initial nonce-0 claim must succeed on SecureSignatureBridge");
    const replaySafe = await callContract(vm, victim, safeBridge, contracts.SecureSignatureBridge.iface, "claim", [victim, 100n, deadline, parsed.v, parsed.r, parsed.s]);
    assert.equal(replaySafe.ok, false, "Replayed signature must revert on SecureSignatureBridge");
    console.log("[EVM PASS] Test 3: SignatureBridge replay succeeded (200 claimed), SecureSignatureBridge blocked replay");
  }

  // 4. First-Depositor Share Inflation vs SecureOraclePool
  {
    const vm = await setupVM();
    await fund(vm, victim, 100);
    await fund(vm, attackerEOA, 100);
    const safePool = await deploy(vm, attackerEOA, contracts.SecureOraclePool);

    assert.equal((await callContract(vm, attackerEOA, safePool, contracts.SecureOraclePool.iface, "deposit", [], ethers.parseEther("1"))).ok, true);
    // Simulate direct forced balance increase without deposit()
    await fund(vm, safePool, 10);
    const bobDep = await callContract(vm, victim, safePool, contracts.SecureOraclePool.iface, "deposit", [], ethers.parseEther("2"));
    assert.equal(bobDep.ok, true);
    assert.ok(bobDep.decoded[0] > 0n, "SecureOraclePool mints non-zero shares despite direct ETH donation");
    console.log("[EVM PASS] Test 4: SecureOraclePool defended against forced-balance share inflation");
  }

  // 5. Flash-Loan AMM Spot-Reserve Oracle Manipulation vs SecureTWAPOraclePool
  {
    const vm = await setupVM();
    await fund(vm, attackerEOA, 50);
    await fund(vm, owner, 10);

    const vulnLend = await deploy(vm, owner, contracts.FlashLendPool);
    assert.equal((await callContract(vm, attackerEOA, vulnLend, contracts.FlashLendPool.iface, "depositCollateral", [], ethers.parseEther("1"))).ok, true);
    assert.equal((await callContract(vm, attackerEOA, vulnLend, contracts.FlashLendPool.iface, "manipulateSpotReserves", [ethers.parseEther("10"), ethers.parseEther("200000")])).ok, true);
    assert.equal((await callContract(vm, attackerEOA, vulnLend, contracts.FlashLendPool.iface, "borrow", [ethers.parseEther("15000")])).ok, true);
    const borrowed = (await callContract(vm, attackerEOA, vulnLend, contracts.FlashLendPool.iface, "borrowedB", [attackerEOA])).decoded[0];
    assert.equal(borrowed, ethers.parseEther("15000"), "FlashLendPool allowed 10x over-borrowing from manipulated spot reserves");

    const safeLend = await deploy(vm, owner, contracts.SecureTWAPOraclePool, [owner, 2000n]);
    assert.equal((await callContract(vm, attackerEOA, safeLend, contracts.SecureTWAPOraclePool.iface, "depositCollateral", [], ethers.parseEther("1"))).ok, true);
    const blocked = await callContract(vm, attackerEOA, safeLend, contracts.SecureTWAPOraclePool.iface, "borrow", [ethers.parseEther("15000"), 20000n]);
    assert.equal(blocked.ok, false, "SecureTWAPOraclePool must revert when spot price deviates >5% from TWAP");
    const safeBorrow = await callContract(vm, attackerEOA, safeLend, contracts.SecureTWAPOraclePool.iface, "borrow", [ethers.parseEther("1000"), 2050n]);
    assert.equal(safeBorrow.ok, true, "SecureTWAPOraclePool permits borrow within bounded 5% TWAP tolerance");
    console.log("[EVM PASS] Test 5: FlashLendPool spot manipulation drained 15,000; SecureTWAPOraclePool blocked >5% deviation");
  }
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
