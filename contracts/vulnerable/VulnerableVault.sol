// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title VulnerableVault - Intentionally vulnerable ETH vault demonstrating SWC-107 Reentrancy
/// @notice For educational smart-contract security auditing & Foundry PoC testing only.
contract VulnerableVault {
    mapping(address => uint256) public balances;

    event Deposited(address indexed user, uint256 amount);
    event Withdrawn(address indexed user, uint256 amount);

    function deposit() external payable {
        require(msg.value > 0, "Zero deposit");
        balances[msg.sender] += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    /// @dev VULNERABLE: External call precedes state update (SWC-107 Reentrancy).
    function withdraw() external {
        uint256 bal = balances[msg.sender];
        require(bal > 0, "Insufficient balance");

        (bool ok, ) = msg.sender.call{value: bal}("");
        require(ok, "ETH transfer failed");

        balances[msg.sender] = 0;
        emit Withdrawn(msg.sender, bal);
    }

    /// @dev VULNERABLE: Uses tx.origin for authorization (SWC-115).
    function emergencySweep(address payable recipient, address trustedAdmin) external {
        require(tx.origin == trustedAdmin, "Not trusted origin");
        (bool ok, ) = recipient.call{value: address(this).balance}("");
        require(ok, "Sweep failed");
    }
}
