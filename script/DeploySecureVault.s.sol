// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {SecureVault} from "../contracts/secure/SecureVault.sol";

interface Vm {
    function addr(uint256 privateKey) external returns (address);
    function envUint(string calldata name) external returns (uint256);
    function startBroadcast(uint256 privateKey) external;
    function stopBroadcast() external;
}

contract DeploySecureVault {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    error SepoliaOnly();

    function run() external returns (SecureVault vault) {
        if (block.chainid != 11155111) revert SepoliaOnly();

        uint256 privateKey = vm.envUint("DEPLOYER_PRIVATE_KEY");
        address deployer = vm.addr(privateKey);

        vm.startBroadcast(privateKey);
        vault = new SecureVault(deployer);
        vm.stopBroadcast();
    }
}
