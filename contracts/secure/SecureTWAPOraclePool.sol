// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title SecureTWAPOraclePool - Lending pool protected by bounded-deviation TWAP & staleness checks
contract SecureTWAPOraclePool {
    uint256 public constant MAX_DEVIATION_BPS = 500; // 5.00% max deviation vs TWAP
    uint256 public constant LTV_BPS = 7500;          // 75.00% Loan-to-Value
    uint256 public constant MAX_STALE_SECONDS = 3600;

    address public immutable oracleAdmin;
    uint256 public twapPrice;
    uint256 public lastTwapUpdate;
    uint256 private _locked = 1;

    mapping(address => uint256) public collateralA;
    mapping(address => uint256) public borrowedB;

    error Unauthorized();
    error ReentrantCall();
    error ZeroAmount();
    error StaleOraclePrice();
    error PriceDeviationTooHigh(uint256 spotPrice, uint256 twapPrice);
    error ExceedsLTV();

    event TwapUpdated(uint256 newTwapPrice, uint256 timestamp);
    event CollateralDeposited(address indexed user, uint256 amountA);
    event Borrowed(address indexed user, uint256 amountB, uint256 effectivePrice);

    modifier nonReentrant() {
        if (_locked != 1) revert ReentrantCall();
        _locked = 2;
        _;
        _locked = 1;
    }

    constructor(address _oracleAdmin, uint256 _initialTwapPrice) {
        require(_oracleAdmin != address(0) && _initialTwapPrice > 0, "Invalid init");
        oracleAdmin = _oracleAdmin;
        twapPrice = _initialTwapPrice;
        lastTwapUpdate = block.timestamp;
    }

    function updateTwapPrice(uint256 newPrice) external {
        if (msg.sender != oracleAdmin) revert Unauthorized();
        if (newPrice == 0) revert ZeroAmount();
        twapPrice = newPrice;
        lastTwapUpdate = block.timestamp;
        emit TwapUpdated(newPrice, block.timestamp);
    }

    function depositCollateral() external payable nonReentrant {
        if (msg.value == 0) revert ZeroAmount();
        collateralA[msg.sender] += msg.value;
        emit CollateralDeposited(msg.sender, msg.value);
    }

    /// @notice Rejects borrowing when spot price deviates >5% from TWAP or oracle is stale.
    function borrow(uint256 amountB, uint256 reportedSpotPrice) external nonReentrant {
        if (amountB == 0) revert ZeroAmount();
        if (block.timestamp > lastTwapUpdate + MAX_STALE_SECONDS) revert StaleOraclePrice();

        uint256 diff = reportedSpotPrice > twapPrice
            ? reportedSpotPrice - twapPrice
            : twapPrice - reportedSpotPrice;
        if ((diff * 10_000) / twapPrice > MAX_DEVIATION_BPS) {
            revert PriceDeviationTooHigh(reportedSpotPrice, twapPrice);
        }

        uint256 maxBorrow = (collateralA[msg.sender] * twapPrice * LTV_BPS) / 10_000;
        if (borrowedB[msg.sender] + amountB > maxBorrow) revert ExceedsLTV();

        borrowedB[msg.sender] += amountB;
        emit Borrowed(msg.sender, amountB, twapPrice);
    }
}
