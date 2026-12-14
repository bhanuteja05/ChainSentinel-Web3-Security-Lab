// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title FlashLendPool - Vulnerable lending pool pricing collateral via mutable AMM spot reserves
contract FlashLendPool {
    uint256 public ammReserveA = 100 ether;
    uint256 public ammReserveB = 200_000 ether; // 1 A = 2000 B initially
    mapping(address => uint256) public collateralA;
    mapping(address => uint256) public borrowedB;

    event CollateralDeposited(address indexed user, uint256 amountA);
    event Borrowed(address indexed user, uint256 amountB, uint256 spotPriceBPerA);

    /// @dev VULNERABLE: Attacker manipulates AMM spot reserve ratio within a single block before borrowing.
    function manipulateSpotReserves(uint256 newReserveA, uint256 newReserveB) external {
        require(newReserveA > 0 && newReserveB > 0, "Invalid reserves");
        ammReserveA = newReserveA;
        ammReserveB = newReserveB;
    }

    function depositCollateral() external payable {
        require(msg.value > 0, "Zero collateral");
        collateralA[msg.sender] += msg.value;
        emit CollateralDeposited(msg.sender, msg.value);
    }

    function spotPrice() public view returns (uint256) {
        return ammReserveB / ammReserveA;
    }

    function borrow(uint256 amountB) external {
        uint256 maxBorrow = (collateralA[msg.sender] * spotPrice() * 75) / 100;
        require(borrowedB[msg.sender] + amountB <= maxBorrow, "Exceeds spot LTV");
        borrowedB[msg.sender] += amountB;
        emit Borrowed(msg.sender, amountB, spotPrice());
    }
}
