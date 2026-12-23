// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Script, console2} from "forge-std/Script.sol";
import {SellerPadiReceipt} from "../src/SellerPadiReceipt.sol";

interface IUUPSUpgradeable {
    function upgradeToAndCall(address newImplementation, bytes memory data) external payable;
    function owner() external view returns (address);
    function backendSigner() external view returns (address);
}

/**
 * @title UpgradeSellerPadiReceiptScript
 * @notice Deploys a new implementation of SellerPadiReceipt and upgrades the UUPS Proxy on Electroneum Smart Chain.
 */
contract UpgradeSellerPadiReceiptScript is Script {
    bytes32 private constant ERC1967_IMPL_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    function run() external {
        require(
            block.chainid == 52014 || block.chainid == 5201420,
            "Unsupported chainId: expected Electroneum 52014 or 5201420"
        );

        address proxyAddress = vm.envAddress("RECEIPT_PROXY_ADDRESS");
        require(proxyAddress != address(0) && proxyAddress.code.length > 0, "Invalid or empty proxy address");

        IUUPSUpgradeable proxy = IUUPSUpgradeable(proxyAddress);
        address preOwner = proxy.owner();
        address preSigner = proxy.backendSigner();
        require(preOwner != address(0), "Pre-upgrade owner is zero");
        require(preSigner != address(0), "Pre-upgrade backendSigner is zero");

        console2.log("Upgrading SellerPadiReceipt UUPS Proxy at:", proxyAddress);
        console2.log("Chain ID:", block.chainid);
        console2.log("Pre-upgrade owner:", preOwner);
        console2.log("Pre-upgrade backendSigner:", preSigner);

        vm.startBroadcast();

        // 1. Deploy new implementation contract
        SellerPadiReceipt newImplementation = new SellerPadiReceipt();
        console2.log("New SellerPadiReceipt Implementation deployed at:", address(newImplementation));

        // 2. Upgrade the Proxy contract to point to the new implementation and initialize V2 mixins
        proxy.upgradeToAndCall(address(newImplementation), abi.encodeCall(SellerPadiReceipt.initializeV2, ()));

        vm.stopBroadcast();

        // 3. Post-upgrade state & implementation slot invariants
        require(proxy.owner() == preOwner, "Post-upgrade owner mismatch");
        require(proxy.backendSigner() == preSigner, "Post-upgrade backendSigner mismatch");
        address currentImpl = address(uint160(uint256(vm.load(proxyAddress, ERC1967_IMPL_SLOT))));
        require(currentImpl == address(newImplementation), "Post-upgrade implementation slot mismatch");

        console2.log("Successfully upgraded UUPS Proxy to new implementation!");
    }
}
