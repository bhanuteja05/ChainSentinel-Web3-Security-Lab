// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title SecureOraclePool - Inflation-resistant pool tracking internal reserves with virtual offset
contract SecureOraclePool {
    uint256 private constant VIRTUAL_OFFSET = 1e3;
    uint256 public totalShares;
    uint256 public managedAssets;
    mapping(address => uint256) public shares;

    error ZeroDeposit();
    error ZeroSharesMinted();

    event PoolDeposited(address indexed depositor, uint256 assets, uint256 mintedShares);

    /// @notice Internal managedAssets accounting prevents donation manipulation; virtual offset mitigates rounding exploits.
    function deposit() external payable returns (uint256 minted) {
        if (msg.value == 0) revert ZeroDeposit();

        uint256 supply = totalShares + VIRTUAL_OFFSET;
        uint256 assets = managedAssets + 1;
        minted = (msg.value * supply) / assets;
        if (minted == 0) revert ZeroSharesMinted();

        managedAssets += msg.value;
        totalShares += minted;
        shares[msg.sender] += minted;
        emit PoolDeposited(msg.sender, msg.value, minted);
    }
}
