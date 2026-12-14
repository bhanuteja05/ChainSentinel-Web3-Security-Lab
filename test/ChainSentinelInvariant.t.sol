// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {SecureVault} from "../contracts/secure/SecureVault.sol";
import {SecureOraclePool} from "../contracts/secure/SecureOraclePool.sol";

interface VmFuzz {
    function deal(address account, uint256 newBalance) external;
    function prank(address msgSender) external;
    function assume(bool condition) external;
}

contract VaultHandler {
    VmFuzz private constant vm = VmFuzz(address(uint160(uint256(keccak256("hevm cheat code")))));
    SecureVault public immutable vault;
    address public constant USER_A = address(0x1111);
    address public constant USER_B = address(0x2222);

    constructor(SecureVault _vault) {
        vault = _vault;
    }

    function depositA(uint96 rawAmount) external {
        uint256 amount = (uint256(rawAmount) % 10 ether) + 1;
        vm.deal(USER_A, amount);
        vm.prank(USER_A);
        vault.deposit{value: amount}();
    }

    function withdrawA() external {
        if (vault.balances(USER_A) > 0) {
            vm.prank(USER_A);
            vault.withdraw();
        }
    }

    function depositB(uint96 rawAmount) external {
        uint256 amount = (uint256(rawAmount) % 10 ether) + 1;
        vm.deal(USER_B, amount);
        vm.prank(USER_B);
        vault.deposit{value: amount}();
    }

    function withdrawB() external {
        if (vault.balances(USER_B) > 0) {
            vm.prank(USER_B);
            vault.withdraw();
        }
    }
}

contract ChainSentinelInvariantTest {
    VmFuzz private constant vm = VmFuzz(address(uint160(uint256(keccak256("hevm cheat code")))));
    SecureVault private vault;
    VaultHandler private handler;

    function setUp() public {
        vault = new SecureVault(address(0xABCD));
        handler = new VaultHandler(vault);
    }

    /// @notice Focus Foundry's stateful invariant runner exclusively on VaultHandler.
    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    function testFuzz_DepositWithdrawConservesETH(uint96 rawAmount) public {
        uint256 amount = (uint256(rawAmount) % 50 ether) + 1;
        address user = address(0xCAFE);
        vm.deal(user, amount);

        vm.prank(user);
        vault.deposit{value: amount}();
        require(vault.balances(user) == amount, "Balance mismatch after deposit");

        vm.prank(user);
        vault.withdraw();
        require(vault.balances(user) == 0, "Balance should reset to 0");
        require(user.balance == amount, "User should recover exact ETH");
    }

    function testFuzz_SecureOraclePoolResistsDonationInflation(
        uint64 rawInitial,
        uint64 rawDonation,
        uint64 rawSecond
    ) public {
        uint256 initial = (uint256(rawInitial) % 10 ether) + 1 ether;
        uint256 donation = uint256(rawDonation) % 20 ether;
        uint256 second = (uint256(rawSecond) % 10 ether) + 0.1 ether;

        SecureOraclePool pool = new SecureOraclePool();
        address alice = address(0xA11CE);
        address bob = address(0xB0B);
        vm.deal(alice, initial);
        vm.deal(bob, second);

        vm.prank(alice);
        pool.deposit{value: initial}();
        vm.deal(address(pool), address(pool).balance + donation);

        vm.prank(bob);
        uint256 bobShares = pool.deposit{value: second}();
        require(bobShares > 0, "Bob must receive non-zero shares");
    }

    function invariant_VaultSolvencyAlwaysHolds() public view {
        uint256 tracked = vault.balances(handler.USER_A()) + vault.balances(handler.USER_B());
        require(address(vault).balance >= tracked, "Vault ETH must cover all user liabilities");
    }
}
