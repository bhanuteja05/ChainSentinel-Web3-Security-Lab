// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title SecureVault - Remediated ETH vault enforcing CEI pattern, reentrancy lock, and RBAC
contract SecureVault {
    mapping(address => uint256) public balances;
    uint256 public totalDeposits;
    address public immutable owner;
    uint256 private _locked = 1;

    error Unauthorized();
    error ReentrantCall();
    error ZeroAmount();
    error ZeroAddress();
    error InsufficientBalance();
    error NoSurplusETH();
    error TransferFailed();

    event Deposited(address indexed user, uint256 amount);
    event Withdrawn(address indexed user, uint256 amount);
    event EmergencyPausedSweep(address indexed recipient, uint256 amount);

    modifier nonReentrant() {
        if (_locked != 1) revert ReentrantCall();
        _locked = 2;
        _;
        _locked = 1;
    }

    modifier onlyOwner() {
        if (msg.sender != owner) revert Unauthorized();
        _;
    }

    constructor(address initialOwner) {
        if (initialOwner == address(0)) revert ZeroAddress();
        owner = initialOwner;
    }

    function deposit() external payable {
        if (msg.value == 0) revert ZeroAmount();
        balances[msg.sender] += msg.value;
        totalDeposits += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    /// @notice Effects precede external interaction, protected by nonReentrant mutex.
    function withdraw() external nonReentrant {
        uint256 bal = balances[msg.sender];
        if (bal == 0) revert InsufficientBalance();

        balances[msg.sender] = 0;
        totalDeposits -= bal;
        emit Withdrawn(msg.sender, bal);

        (bool ok, ) = msg.sender.call{value: bal}("");
        if (!ok) revert TransferFailed();
    }

    /// @notice Rescues only untracked surplus ETH above active user liabilities (protects user solvency).
    function emergencySweep(address payable recipient) external onlyOwner nonReentrant {
        if (recipient == address(0)) revert ZeroAddress();
        uint256 currentBalance = address(this).balance;
        if (currentBalance <= totalDeposits) revert NoSurplusETH();
        uint256 surplus = currentBalance - totalDeposits;
        emit EmergencyPausedSweep(recipient, surplus);
        (bool ok, ) = recipient.call{value: surplus}("");
        if (!ok) revert TransferFailed();
    }
}
