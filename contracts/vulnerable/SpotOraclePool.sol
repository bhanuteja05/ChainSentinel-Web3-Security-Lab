// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title SpotOraclePool - Vulnerable share pool susceptible to first-depositor donation inflation
contract SpotOraclePool {
    uint256 public totalShares;
    mapping(address => uint256) public shares;

    /// @dev VULNERABLE: Direct balance accounting allows first-depositor share inflation via forced ETH.
    function deposit() external payable returns (uint256 minted) {
        require(msg.value > 0, "Zero deposit");
        uint256 assetsBefore = address(this).balance - msg.value;
        if (totalShares == 0) {
            minted = msg.value;
        } else {
            minted = (msg.value * totalShares) / assetsBefore;
        }
        totalShares += minted;
        shares[msg.sender] += minted;
    }
}
