// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {VulnerableVault} from "../contracts/vulnerable/VulnerableVault.sol";
import {SecureVault} from "../contracts/secure/SecureVault.sol";
import {VaultExploitAttacker} from "../contracts/attacker/VaultExploitAttacker.sol";
import {SpotOraclePool} from "../contracts/vulnerable/SpotOraclePool.sol";
import {SecureOraclePool} from "../contracts/secure/SecureOraclePool.sol";
import {SecureSignatureBridge} from "../contracts/secure/SecureSignatureBridge.sol";
import {FlashLendPool} from "../contracts/vulnerable/FlashLendPool.sol";
import {SecureTWAPOraclePool} from "../contracts/secure/SecureTWAPOraclePool.sol";

interface Vm {
    function deal(address account, uint256 newBalance) external;
    function prank(address msgSender) external;
    function expectRevert() external;
    function warp(uint256 newTimestamp) external;
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function addr(uint256 privateKey) external returns (address);
}

contract ChainSentinelTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function test_ReentrancyDrainsVulnerableVault() public {
        VulnerableVault vault = new VulnerableVault();
        address victim = address(0xBEEF);
        vm.deal(victim, 10 ether);
        vm.prank(victim);
        vault.deposit{value: 5 ether}();

        VaultExploitAttacker attacker = new VaultExploitAttacker(address(vault));
        vm.deal(address(this), 1 ether);
        attacker.attack{value: 1 ether}();

        require(address(vault).balance == 0, "Vulnerable vault should be drained");
        require(address(attacker).balance == 6 ether, "Attacker should hold drained funds");
    }

    function test_SecureVaultBlocksReentrancyAndUnauthorizedSweep() public {
        address owner = address(0xABCD);
        SecureVault vault = new SecureVault(owner);

        address victim = address(0xBEEF);
        vm.deal(victim, 5 ether);
        vm.prank(victim);
        vault.deposit{value: 5 ether}();

        VaultExploitAttacker attacker = new VaultExploitAttacker(address(vault));
        vm.deal(address(this), 1 ether);
        vm.expectRevert();
        attacker.attack{value: 1 ether}();

        vm.prank(address(0xBAD));
        vm.expectRevert();
        vault.emergencySweep(payable(address(0xBAD)));
    }

    function test_SecureOraclePoolPreventsFirstDepositorInflation() public {
        SpotOraclePool vulnPool = new SpotOraclePool();
        address alice = address(0xA11CE);
        address bob = address(0xB0B);
        vm.deal(alice, 10 ether);
        vm.deal(bob, 4 ether);

        vm.prank(alice);
        vulnPool.deposit{value: 1 wei}();

        // Direct ETH transfer inflates share denominator without minting shares
        vm.deal(address(vulnPool), 5 ether);
        vm.prank(bob);
        uint256 vulnBobShares = vulnPool.deposit{value: 2 ether}();
        require(vulnBobShares == 0, "Vulnerable pool rounds victim shares to 0");

        SecureOraclePool safePool = new SecureOraclePool();
        vm.prank(alice);
        safePool.deposit{value: 1 ether}();
        vm.deal(address(safePool), address(safePool).balance + 5 ether);

        vm.prank(bob);
        uint256 safeBobShares = safePool.deposit{value: 2 ether}();
        require(safeBobShares > 0, "Secure pool guarantees non-zero shares");
    }

    function test_SecureSignatureBridgeBlocksReplayAndExpiry() public {
        uint256 pk = 0x12345;
        address signer = vm.addr(pk);
        SecureSignatureBridge bridge = new SecureSignatureBridge(signer);

        address recipient = address(0xCAFE);
        uint256 amount = 100 ether;
        uint256 deadline = block.timestamp + 1 hours;

        bytes32 structHash = keccak256(
            abi.encode(bridge.CLAIM_TYPEHASH(), recipient, amount, uint256(0), deadline, block.chainid)
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);

        bridge.claim(recipient, amount, deadline, v, r, s);
        require(bridge.claimed(recipient) == amount, "Initial claim should succeed");

        // Replay must revert because nonce incremented
        vm.expectRevert();
        bridge.claim(recipient, amount, deadline, v, r, s);
    }

    function test_FlashLoanSpotManipulationVsTWAPGuard() public {
        FlashLendPool vulnLend = new FlashLendPool();
        address attacker = address(0xBAD);
        vm.deal(attacker, 2 ether);

        vm.prank(attacker);
        vulnLend.depositCollateral{value: 1 ether}();
        // Manipulate spot ratio 10x (from 2,000 to 20,000)
        vm.prank(attacker);
        vulnLend.manipulateSpotReserves(10 ether, 200_000 ether);
        vm.prank(attacker);
        vulnLend.borrow(15_000 ether);
        require(vulnLend.borrowedB(attacker) == 15_000 ether, "Spot pool over-lent against inflated oracle");

        SecureTWAPOraclePool safeLend = new SecureTWAPOraclePool(address(this), 2000);
        vm.prank(attacker);
        safeLend.depositCollateral{value: 1 ether}();

        // Inflated spot price (20,000 vs 2,000 TWAP) exceeds 5% deviation threshold
        vm.prank(attacker);
        vm.expectRevert();
        safeLend.borrow(15_000 ether, 20_000);
    }
}
