// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title SignatureBridge - Vulnerable token release bridge missing nonce, chainId & zero-signer guard
contract SignatureBridge {
    address public signer;
    mapping(address => uint256) public claimed;

    event Claimed(address indexed recipient, uint256 amount);

    constructor(address _signer) {
        signer = _signer;
    }

    /// @dev VULNERABLE: No nonce, no block.chainid domain separation, no deadline, no zero-address ecrecover guard.
    function claim(address recipient, uint256 amount, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 digest = keccak256(abi.encodePacked(recipient, amount));
        address recovered = ecrecover(digest, v, r, s);
        require(recovered == signer, "Invalid signature");

        claimed[recipient] += amount;
        emit Claimed(recipient, amount);
    }
}
