// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title SecureSignatureBridge - Replay-resistant EIP-712 style bridge with nonces, chainId & deadline
contract SecureSignatureBridge {
    bytes32 public constant CLAIM_TYPEHASH = keccak256(
        "Claim(address recipient,uint256 amount,uint256 nonce,uint256 deadline,uint256 chainId)"
    );

    address public immutable signer;
    mapping(address => uint256) public nonces;
    mapping(address => uint256) public claimed;

    error ZeroAddress();
    error SignatureExpired();
    error InvalidSignature();

    event Claimed(address indexed recipient, uint256 amount, uint256 nonce);

    constructor(address _signer) {
        if (_signer == address(0)) revert ZeroAddress();
        signer = _signer;
    }

    function claim(
        address recipient,
        uint256 amount,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        if (recipient == address(0)) revert ZeroAddress();
        if (block.timestamp > deadline) revert SignatureExpired();

        uint256 currentNonce = nonces[recipient];
        bytes32 structHash = keccak256(
            abi.encode(CLAIM_TYPEHASH, recipient, amount, currentNonce, deadline, block.chainid)
        );
        bytes32 ethSignedHash = keccak256(
            abi.encodePacked("\x19Ethereum Signed Message:\n32", structHash)
        );

        address recovered = ecrecover(ethSignedHash, v, r, s);
        if (recovered == address(0) || recovered != signer) revert InvalidSignature();

        nonces[recipient] = currentNonce + 1;
        claimed[recipient] += amount;
        emit Claimed(recipient, amount, currentNonce);
    }
}
