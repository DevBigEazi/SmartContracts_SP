// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {SellerPadiShipment} from "../src/SellerPadiShipment.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

contract SellerPadiShipmentMockV2 is SellerPadiShipment {
    function version() external pure returns (string memory) {
        return "v2";
    }
}

contract SellerPadiShipmentTest is Test {
    SellerPadiShipment public impl;
    SellerPadiShipment public sellerPadiShipment;
    address public proxyOwner;
    address public shipper;
    address public handler;
    address public recipient;
    uint256 public backendPrivateKey;
    address public backendSigner;

    bytes32 public constant TEST_PACKAGE_ID = keccak256("PKG-12345");
    string public constant TEST_SECRET = "SECRET-CODE-999";
    bytes32 public constant TEST_SALT = keccak256("RANDOM-SALT-256");
    bytes32 public TEST_PACKAGE_HASH;

    // OZ v5 Initializable ERC-7201 storage slot
    bytes32 private constant INITIALIZABLE_SLOT = 0xf0c57e16840df040f15088dc2f81fe391c3923bec73e23a9662efc9c229c6a00;

    function setUp() public {
        proxyOwner = address(this);
        shipper = address(0x1);
        handler = address(0x2);
        recipient = address(0x3);
        backendPrivateKey = 0xBEAF;
        backendSigner = vm.addr(backendPrivateKey);

        TEST_PACKAGE_HASH = keccak256(abi.encode(TEST_PACKAGE_ID, TEST_SECRET, TEST_SALT));

        impl = new SellerPadiShipment();
        bytes memory initData = abi.encodeWithSelector(SellerPadiShipment.initialize.selector, backendSigner);
        ERC1967Proxy proxy = new ERC1967Proxy(address(impl), initData);
        sellerPadiShipment = SellerPadiShipment(address(proxy));
    }

    // --- EIP-712 Signature Helpers ---

    function _signDigest(uint256 privKey, bytes32 structHash) internal view returns (bytes memory) {
        bytes32 digest = MessageHashUtils.toTypedDataHash(sellerPadiShipment.domainSeparator(), structHash);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privKey, digest);
        return abi.encodePacked(r, s, v);
    }

    function getRegisterSignature(
        address shipperAddr,
        bytes32 packageId,
        bytes32 packageHash,
        uint256 nonce,
        uint256 deadline
    ) internal view returns (bytes memory) {
        bytes32 structHash = keccak256(
            abi.encode(
                sellerPadiShipment.REGISTER_SHIPMENT_TYPEHASH(), shipperAddr, packageId, packageHash, nonce, deadline
            )
        );
        return _signDigest(backendPrivateKey, structHash);
    }

    function getBatchSignature(
        address relayerAddr,
        bytes32 merkleRoot,
        bytes32[] memory hashes,
        uint256 nonce,
        uint256 deadline
    ) internal view returns (bytes memory) {
        bytes32 hashesHash = keccak256(abi.encodePacked(hashes));
        bytes32 structHash = keccak256(
            abi.encode(
                sellerPadiShipment.ANCHOR_SHIPMENT_BATCH_TYPEHASH(),
                relayerAddr,
                merkleRoot,
                hashesHash,
                hashes.length,
                nonce,
                deadline
            )
        );
        return _signDigest(backendPrivateKey, structHash);
    }

    function getHandoverSignature(
        address operatorAddr,
        bytes32 packageId,
        address nextHandler,
        uint256 nonce,
        uint256 deadline
    ) internal view returns (bytes memory) {
        bytes32 structHash = keccak256(
            abi.encode(
                sellerPadiShipment.LOG_HANDOVER_TYPEHASH(), operatorAddr, packageId, nextHandler, nonce, deadline
            )
        );
        return _signDigest(backendPrivateKey, structHash);
    }

    function getVerifySignature(
        address callerAddr,
        bytes32 packageId,
        string memory innerSecret,
        bytes32 salt,
        uint256 nonce,
        uint256 deadline
    ) internal view returns (bytes memory) {
        bytes32 structHash = keccak256(
            abi.encode(
                sellerPadiShipment.VERIFY_DELIVERY_TYPEHASH(),
                callerAddr,
                packageId,
                keccak256(bytes(innerSecret)),
                salt,
                nonce,
                deadline
            )
        );
        return _signDigest(backendPrivateKey, structHash);
    }

    function getDisputeSignature(
        address callerAddr,
        bytes32 packageId,
        string memory reason,
        uint256 nonce,
        uint256 deadline
    ) internal view returns (bytes memory) {
        bytes32 structHash = keccak256(
            abi.encode(
                sellerPadiShipment.DISPUTE_DELIVERY_TYPEHASH(),
                callerAddr,
                packageId,
                keccak256(bytes(reason)),
                nonce,
                deadline
            )
        );
        return _signDigest(backendPrivateKey, structHash);
    }

    function getReturnHandoverSignature(
        address callerAddr,
        bytes32 packageId,
        address rider,
        uint256 nonce,
        uint256 deadline
    ) internal view returns (bytes memory) {
        bytes32 structHash = keccak256(
            abi.encode(sellerPadiShipment.HANDOVER_RETURN_TYPEHASH(), callerAddr, packageId, rider, nonce, deadline)
        );
        return _signDigest(backendPrivateKey, structHash);
    }

    function getStoreReturnSignature(address callerAddr, bytes32 packageId, uint256 nonce, uint256 deadline)
        internal
        view
        returns (bytes memory)
    {
        bytes32 structHash = keccak256(
            abi.encode(sellerPadiShipment.CONFIRM_STORE_RETURN_TYPEHASH(), callerAddr, packageId, nonce, deadline)
        );
        return _signDigest(backendPrivateKey, structHash);
    }

    function getResolveSignature(
        address callerAddr,
        bytes32 packageId,
        string memory resolutionType,
        uint256 nonce,
        uint256 deadline
    ) internal view returns (bytes memory) {
        bytes32 structHash = keccak256(
            abi.encode(
                sellerPadiShipment.RESOLVE_DISPUTE_TYPEHASH(),
                callerAddr,
                packageId,
                keccak256(bytes(resolutionType)),
                nonce,
                deadline
            )
        );
        return _signDigest(backendPrivateKey, structHash);
    }

    function getRedispatchSignature(
        address callerAddr,
        bytes32 packageId,
        bytes32 newPackageHash,
        address nextHandler,
        uint256 nonce,
        uint256 deadline
    ) internal view returns (bytes memory) {
        bytes32 structHash = keccak256(
            abi.encode(
                sellerPadiShipment.REDISPATCH_SHIPMENT_TYPEHASH(),
                callerAddr,
                packageId,
                newPackageHash,
                nextHandler,
                nonce,
                deadline
            )
        );
        return _signDigest(backendPrivateKey, structHash);
    }

    // --- Initialization & Governance Tests ---

    function test_Initialize() public view {
        assertEq(sellerPadiShipment.backendSigner(), backendSigner);
        assertEq(sellerPadiShipment.owner(), proxyOwner);
    }

    function test_RawImplementationCannotBeInitialized() public {
        vm.expectRevert();
        impl.initialize(backendSigner);
    }

    function test_RenounceOwnershipDisabled() public {
        vm.expectRevert(SellerPadiShipment.OwnershipRenunciationDisabled.selector);
        sellerPadiShipment.renounceOwnership();
    }

    function test_Ownable2StepTransfer() public {
        address newOwner = address(0x555);
        sellerPadiShipment.transferOwnership(newOwner);
        assertEq(sellerPadiShipment.owner(), proxyOwner);
        assertEq(sellerPadiShipment.pendingOwner(), newOwner);

        vm.prank(newOwner);
        sellerPadiShipment.acceptOwnership();
        assertEq(sellerPadiShipment.owner(), newOwner);
    }

    function test_PauseAndUnpause() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = getRegisterSignature(shipper, TEST_PACKAGE_ID, TEST_PACKAGE_HASH, 0, deadline);

        sellerPadiShipment.pause();
        vm.prank(shipper);
        vm.expectRevert();
        sellerPadiShipment.registerShipment(TEST_PACKAGE_ID, TEST_PACKAGE_HASH, deadline, sig);

        sellerPadiShipment.unpause();
        vm.prank(shipper);
        sellerPadiShipment.registerShipment(TEST_PACKAGE_ID, TEST_PACKAGE_HASH, deadline, sig);
        assertEq(sellerPadiShipment.getShipment(TEST_PACKAGE_ID).shipper, shipper);
    }

    function test_SetBackendSigner_OwnerOnly() public {
        address newSigner = address(0x99);
        vm.prank(shipper);
        vm.expectRevert();
        sellerPadiShipment.setBackendSigner(newSigner);

        sellerPadiShipment.setBackendSigner(newSigner);
        assertEq(sellerPadiShipment.backendSigner(), newSigner);

        vm.expectRevert(SellerPadiShipment.InvalidBackendSigner.selector);
        sellerPadiShipment.setBackendSigner(address(0));
    }

    function test_UpgradePreservesStateAndReinitializesV2() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = getRegisterSignature(shipper, TEST_PACKAGE_ID, TEST_PACKAGE_HASH, 0, deadline);
        vm.prank(shipper);
        sellerPadiShipment.registerShipment(TEST_PACKAGE_ID, TEST_PACKAGE_HASH, deadline, sig);

        bytes32 leaf0 = sellerPadiShipment.computeShipmentLeaf(TEST_PACKAGE_HASH);
        bytes32 leaf1 = sellerPadiShipment.computeShipmentLeaf(keccak256("OTHER"));
        bytes32 root = _hashPair(leaf0, leaf1);
        bytes32[] memory hashes = new bytes32[](2);
        hashes[0] = leaf0;
        hashes[1] = leaf1;
        address relayer = address(0xBB);
        bytes memory batchSig = getBatchSignature(relayer, root, hashes, 0, deadline);
        vm.prank(relayer);
        sellerPadiShipment.anchorShipmentBatch(root, hashes, deadline, batchSig);

        // Simulate V1 initialized version = 1
        vm.store(address(sellerPadiShipment), INITIALIZABLE_SLOT, bytes32(uint256(1)));

        SellerPadiShipmentMockV2 v2Impl = new SellerPadiShipmentMockV2();
        vm.prank(proxyOwner);
        sellerPadiShipment.upgradeToAndCall(address(v2Impl), abi.encodeCall(SellerPadiShipment.initializeV2, ()));

        SellerPadiShipment.Shipment memory s = sellerPadiShipment.getShipment(TEST_PACKAGE_ID);
        assertEq(s.packageId, TEST_PACKAGE_ID);
        assertEq(s.packageHash, TEST_PACKAGE_HASH);
        assertEq(s.shipper, shipper);
        assertEq(sellerPadiShipment.userNonces(shipper), 1);
        assertEq(sellerPadiShipment.userNonces(relayer), 1);
        assertEq(sellerPadiShipment.owner(), proxyOwner);
        assertEq(sellerPadiShipment.backendSigner(), backendSigner);
        assertEq(sellerPadiShipment.getBatch(root).recordCount, 2);

        SellerPadiShipmentMockV2 v2 = SellerPadiShipmentMockV2(address(sellerPadiShipment));
        assertEq(v2.version(), "v2");

        vm.expectRevert();
        sellerPadiShipment.initializeV2();
    }

    // --- Core Shipment & Cross-Function Replay Tests ---

    function test_RegisterShipment_Success() public {
        uint256 nonce = sellerPadiShipment.userNonces(shipper);
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory signature = getRegisterSignature(shipper, TEST_PACKAGE_ID, TEST_PACKAGE_HASH, nonce, deadline);

        vm.prank(shipper);
        sellerPadiShipment.registerShipment(TEST_PACKAGE_ID, TEST_PACKAGE_HASH, deadline, signature);

        SellerPadiShipment.Shipment memory s = sellerPadiShipment.getShipment(TEST_PACKAGE_ID);
        assertEq(s.packageId, TEST_PACKAGE_ID);
        assertEq(s.packageHash, TEST_PACKAGE_HASH);
        assertEq(s.shipper, shipper);
        assertEq(uint8(s.status), uint8(SellerPadiShipment.Status.Created));
    }

    function test_RegisterShipment_ZeroPackageIdReverts() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory signature = getRegisterSignature(shipper, bytes32(0), TEST_PACKAGE_HASH, 0, deadline);

        vm.prank(shipper);
        vm.expectRevert(SellerPadiShipment.InvalidPackageId.selector);
        sellerPadiShipment.registerShipment(bytes32(0), TEST_PACKAGE_HASH, deadline, signature);
    }

    function test_RegisterShipment_RevertIfExpired() public {
        uint256 nonce = sellerPadiShipment.userNonces(shipper);
        uint256 deadline = block.timestamp - 1;
        bytes memory signature = getRegisterSignature(shipper, TEST_PACKAGE_ID, TEST_PACKAGE_HASH, nonce, deadline);

        vm.prank(shipper);
        vm.expectRevert(SellerPadiShipment.SignatureExpired.selector);
        sellerPadiShipment.registerShipment(TEST_PACKAGE_ID, TEST_PACKAGE_HASH, deadline, signature);
    }

    function test_LogHandover_Success() public {
        uint256 nonce = sellerPadiShipment.userNonces(shipper);
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory signature = getRegisterSignature(shipper, TEST_PACKAGE_ID, TEST_PACKAGE_HASH, nonce, deadline);

        vm.prank(shipper);
        sellerPadiShipment.registerShipment(TEST_PACKAGE_ID, TEST_PACKAGE_HASH, deadline, signature);

        uint256 handlerNonce = sellerPadiShipment.userNonces(shipper);
        bytes memory handoverSig = getHandoverSignature(shipper, TEST_PACKAGE_ID, handler, handlerNonce, deadline);

        vm.prank(shipper);
        sellerPadiShipment.logHandover(TEST_PACKAGE_ID, handler, deadline, handoverSig);

        SellerPadiShipment.Shipment memory s = sellerPadiShipment.getShipment(TEST_PACKAGE_ID);
        assertEq(s.currentHandler, handler);
        assertEq(uint8(s.status), uint8(SellerPadiShipment.Status.InTransit));
    }

    function test_LogHandover_RevertIfAlreadyInTransit() public {
        uint256 nonce = sellerPadiShipment.userNonces(shipper);
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory signature = getRegisterSignature(shipper, TEST_PACKAGE_ID, TEST_PACKAGE_HASH, nonce, deadline);

        vm.prank(shipper);
        sellerPadiShipment.registerShipment(TEST_PACKAGE_ID, TEST_PACKAGE_HASH, deadline, signature);

        uint256 handoverNonce1 = sellerPadiShipment.userNonces(shipper);
        bytes memory handoverSig1 = getHandoverSignature(shipper, TEST_PACKAGE_ID, handler, handoverNonce1, deadline);
        vm.prank(shipper);
        sellerPadiShipment.logHandover(TEST_PACKAGE_ID, handler, deadline, handoverSig1);

        address secondHandler = makeAddr("secondHandler");
        uint256 handoverNonce2 = sellerPadiShipment.userNonces(shipper);
        bytes memory handoverSig2 =
            getHandoverSignature(shipper, TEST_PACKAGE_ID, secondHandler, handoverNonce2, deadline);

        vm.prank(shipper);
        vm.expectRevert(
            abi.encodeWithSelector(
                SellerPadiShipment.InvalidStatusTransition.selector,
                TEST_PACKAGE_ID,
                SellerPadiShipment.Status.InTransit,
                SellerPadiShipment.Status.InTransit
            )
        );
        sellerPadiShipment.logHandover(TEST_PACKAGE_ID, secondHandler, deadline, handoverSig2);
    }

    function test_VerifyDelivery_Salted_Success() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory signature = getRegisterSignature(shipper, TEST_PACKAGE_ID, TEST_PACKAGE_HASH, 0, deadline);
        vm.prank(shipper);
        sellerPadiShipment.registerShipment(TEST_PACKAGE_ID, TEST_PACKAGE_HASH, deadline, signature);

        bytes memory handoverSig = getHandoverSignature(shipper, TEST_PACKAGE_ID, handler, 1, deadline);
        vm.prank(shipper);
        sellerPadiShipment.logHandover(TEST_PACKAGE_ID, handler, deadline, handoverSig);

        bytes memory verifySig = getVerifySignature(recipient, TEST_PACKAGE_ID, TEST_SECRET, TEST_SALT, 0, deadline);
        vm.prank(recipient);
        sellerPadiShipment.verifyDelivery(TEST_PACKAGE_ID, TEST_SECRET, TEST_SALT, deadline, verifySig);

        assertEq(
            uint8(sellerPadiShipment.getShipment(TEST_PACKAGE_ID).status), uint8(SellerPadiShipment.Status.Verified)
        );
    }

    function test_VerifyDelivery_LegacyUnsalted_Success() public {
        bytes32 legacyPkgId = keccak256("LEGACY-PKG-1");
        string memory legacySecret = "SP-12345678";
        bytes32 legacyHash = keccak256(abi.encodePacked(legacyPkgId, legacySecret));
        uint256 deadline = block.timestamp + 1 hours;

        bytes memory regSig = getRegisterSignature(shipper, legacyPkgId, legacyHash, 0, deadline);
        vm.prank(shipper);
        sellerPadiShipment.registerShipment(legacyPkgId, legacyHash, deadline, regSig);

        bytes memory handoverSig = getHandoverSignature(shipper, legacyPkgId, handler, 1, deadline);
        vm.prank(shipper);
        sellerPadiShipment.logHandover(legacyPkgId, handler, deadline, handoverSig);

        bytes memory verifySig = getVerifySignature(recipient, legacyPkgId, legacySecret, bytes32(0), 0, deadline);
        vm.prank(recipient);
        sellerPadiShipment.verifyDelivery(legacyPkgId, legacySecret, bytes32(0), deadline, verifySig);

        assertEq(uint8(sellerPadiShipment.getShipment(legacyPkgId).status), uint8(SellerPadiShipment.Status.Verified));
    }

    function test_VerifyDelivery_RevertIfInvalidSecret() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory signature = getRegisterSignature(shipper, TEST_PACKAGE_ID, TEST_PACKAGE_HASH, 0, deadline);
        vm.prank(shipper);
        sellerPadiShipment.registerShipment(TEST_PACKAGE_ID, TEST_PACKAGE_HASH, deadline, signature);

        bytes memory handoverSig = getHandoverSignature(shipper, TEST_PACKAGE_ID, handler, 1, deadline);
        vm.prank(shipper);
        sellerPadiShipment.logHandover(TEST_PACKAGE_ID, handler, deadline, handoverSig);

        bytes memory verifySig = getVerifySignature(recipient, TEST_PACKAGE_ID, "WRONG-SECRET", TEST_SALT, 0, deadline);
        vm.prank(recipient);
        vm.expectRevert(SellerPadiShipment.InvalidSecret.selector);
        sellerPadiShipment.verifyDelivery(TEST_PACKAGE_ID, "WRONG-SECRET", TEST_SALT, deadline, verifySig);
    }

    function test_CrossFunctionReplayReverts() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory regSig = getRegisterSignature(shipper, TEST_PACKAGE_ID, TEST_PACKAGE_HASH, 0, deadline);
        vm.prank(shipper);
        sellerPadiShipment.registerShipment(TEST_PACKAGE_ID, TEST_PACKAGE_HASH, deadline, regSig);

        bytes memory handoverSig = getHandoverSignature(shipper, TEST_PACKAGE_ID, handler, 1, deadline);
        vm.prank(shipper);
        sellerPadiShipment.logHandover(TEST_PACKAGE_ID, handler, deadline, handoverSig);

        // Attempt to replay verifyDelivery signature into disputeDelivery
        bytes memory verifySig = getVerifySignature(recipient, TEST_PACKAGE_ID, TEST_SECRET, bytes32(0), 0, deadline);
        vm.prank(recipient);
        vm.expectRevert(SellerPadiShipment.InvalidSignature.selector);
        sellerPadiShipment.disputeDelivery(TEST_PACKAGE_ID, TEST_SECRET, deadline, verifySig);

        // Attempt to replay anchorShipmentBatch signature into registerShipment
        bytes32 batchRoot = keccak256("BATCH_ROOT_REPLAY");
        bytes32[] memory hashes = new bytes32[](1);
        hashes[0] = keccak256("LEAF");
        bytes memory batchSig = getBatchSignature(recipient, batchRoot, hashes, 0, deadline);
        vm.prank(recipient);
        vm.expectRevert(SellerPadiShipment.InvalidSignature.selector);
        sellerPadiShipment.registerShipment(batchRoot, bytes32(uint256(1)), deadline, batchSig);
    }

    function test_DisputeDelivery_Success() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory signature = getRegisterSignature(shipper, TEST_PACKAGE_ID, TEST_PACKAGE_HASH, 0, deadline);
        vm.prank(shipper);
        sellerPadiShipment.registerShipment(TEST_PACKAGE_ID, TEST_PACKAGE_HASH, deadline, signature);

        bytes memory handoverSig = getHandoverSignature(shipper, TEST_PACKAGE_ID, handler, 1, deadline);
        vm.prank(shipper);
        sellerPadiShipment.logHandover(TEST_PACKAGE_ID, handler, deadline, handoverSig);

        string memory reason = "Tamper sticker broken!";
        bytes memory disputeSig = getDisputeSignature(recipient, TEST_PACKAGE_ID, reason, 0, deadline);

        vm.prank(recipient);
        sellerPadiShipment.disputeDelivery(TEST_PACKAGE_ID, reason, deadline, disputeSig);

        assertEq(
            uint8(sellerPadiShipment.getShipment(TEST_PACKAGE_ID).status), uint8(SellerPadiShipment.Status.Disputed)
        );
    }

    function test_DisputeDelivery_RevertIfNotInTransit() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory signature = getRegisterSignature(shipper, TEST_PACKAGE_ID, TEST_PACKAGE_HASH, 0, deadline);
        vm.prank(shipper);
        sellerPadiShipment.registerShipment(TEST_PACKAGE_ID, TEST_PACKAGE_HASH, deadline, signature);

        string memory reason = "Tamper sticker broken!";
        bytes memory disputeSig = getDisputeSignature(recipient, TEST_PACKAGE_ID, reason, 0, deadline);

        vm.prank(recipient);
        vm.expectRevert(
            abi.encodeWithSelector(
                SellerPadiShipment.InvalidStatusTransition.selector,
                TEST_PACKAGE_ID,
                SellerPadiShipment.Status.Created,
                SellerPadiShipment.Status.Disputed
            )
        );
        sellerPadiShipment.disputeDelivery(TEST_PACKAGE_ID, reason, deadline, disputeSig);
    }

    function _setupDisputedShipment(uint256 deadline) internal {
        uint256 nonce = sellerPadiShipment.userNonces(shipper);
        bytes memory sig = getRegisterSignature(shipper, TEST_PACKAGE_ID, TEST_PACKAGE_HASH, nonce, deadline);
        vm.prank(shipper);
        sellerPadiShipment.registerShipment(TEST_PACKAGE_ID, TEST_PACKAGE_HASH, deadline, sig);

        nonce = sellerPadiShipment.userNonces(shipper);
        sig = getHandoverSignature(shipper, TEST_PACKAGE_ID, handler, nonce, deadline);
        vm.prank(shipper);
        sellerPadiShipment.logHandover(TEST_PACKAGE_ID, handler, deadline, sig);

        string memory reason = "Wrong item received";
        nonce = sellerPadiShipment.userNonces(recipient);
        sig = getDisputeSignature(recipient, TEST_PACKAGE_ID, reason, nonce, deadline);
        vm.prank(recipient);
        sellerPadiShipment.disputeDelivery(TEST_PACKAGE_ID, reason, deadline, sig);
    }

    function test_ReverseLogistics_PathA_Resolved() public {
        uint256 deadline = block.timestamp + 1 hours;
        _setupDisputedShipment(deadline);

        address returnRider = address(0x4);
        uint256 nonce = sellerPadiShipment.userNonces(recipient);
        bytes memory sig = getReturnHandoverSignature(recipient, TEST_PACKAGE_ID, returnRider, nonce, deadline);
        vm.prank(recipient);
        sellerPadiShipment.handoverReturn(TEST_PACKAGE_ID, returnRider, deadline, sig);

        SellerPadiShipment.Shipment memory sRet = sellerPadiShipment.getShipment(TEST_PACKAGE_ID);
        assertEq(uint8(sRet.status), uint8(SellerPadiShipment.Status.ReturnTransit));
        assertEq(sRet.currentHandler, returnRider);

        nonce = sellerPadiShipment.userNonces(shipper);
        sig = getStoreReturnSignature(shipper, TEST_PACKAGE_ID, nonce, deadline);
        vm.prank(shipper);
        sellerPadiShipment.confirmStoreReturn(TEST_PACKAGE_ID, deadline, sig);

        SellerPadiShipment.Shipment memory sStore = sellerPadiShipment.getShipment(TEST_PACKAGE_ID);
        assertEq(uint8(sStore.status), uint8(SellerPadiShipment.Status.ReturnedToStore));
        assertEq(sStore.currentHandler, shipper);

        string memory resolution = "Refunded & Stock Restored";
        nonce = sellerPadiShipment.userNonces(shipper);
        sig = getResolveSignature(shipper, TEST_PACKAGE_ID, resolution, nonce, deadline);
        vm.prank(shipper);
        sellerPadiShipment.resolveDispute(TEST_PACKAGE_ID, resolution, deadline, sig);

        assertEq(
            uint8(sellerPadiShipment.getShipment(TEST_PACKAGE_ID).status), uint8(SellerPadiShipment.Status.Resolved)
        );
    }

    function test_ReverseLogistics_PathB_Redispatch_And_Verify() public {
        uint256 deadline = block.timestamp + 1 hours;
        _setupDisputedShipment(deadline);

        address returnRider = address(0x4);
        uint256 nonce = sellerPadiShipment.userNonces(recipient);
        bytes memory sig = getReturnHandoverSignature(recipient, TEST_PACKAGE_ID, returnRider, nonce, deadline);
        vm.prank(recipient);
        sellerPadiShipment.handoverReturn(TEST_PACKAGE_ID, returnRider, deadline, sig);

        nonce = sellerPadiShipment.userNonces(shipper);
        sig = getStoreReturnSignature(shipper, TEST_PACKAGE_ID, nonce, deadline);
        vm.prank(shipper);
        sellerPadiShipment.confirmStoreReturn(TEST_PACKAGE_ID, deadline, sig);

        string memory newSecret = "SP-NEW-SECRET-456";
        bytes32 newSalt = keccak256("NEW-RANDOM-SALT-789");
        bytes32 newPackageHash = keccak256(abi.encode(TEST_PACKAGE_ID, newSecret, newSalt));
        address newRider = address(0x5);

        nonce = sellerPadiShipment.userNonces(shipper);
        sig = getRedispatchSignature(shipper, TEST_PACKAGE_ID, newPackageHash, newRider, nonce, deadline);
        vm.prank(shipper);
        sellerPadiShipment.redispatchShipment(TEST_PACKAGE_ID, newPackageHash, newRider, deadline, sig);

        SellerPadiShipment.Shipment memory sRedispatched = sellerPadiShipment.getShipment(TEST_PACKAGE_ID);
        assertEq(uint8(sRedispatched.status), uint8(SellerPadiShipment.Status.InTransit));
        assertEq(sRedispatched.currentHandler, newRider);
        assertEq(sRedispatched.packageHash, newPackageHash);

        // Old secret must revert
        nonce = sellerPadiShipment.userNonces(recipient);
        sig = getVerifySignature(recipient, TEST_PACKAGE_ID, TEST_SECRET, TEST_SALT, nonce, deadline);
        vm.prank(recipient);
        vm.expectRevert(SellerPadiShipment.InvalidSecret.selector);
        sellerPadiShipment.verifyDelivery(TEST_PACKAGE_ID, TEST_SECRET, TEST_SALT, deadline, sig);

        // New secret + salt verifies redelivery
        nonce = sellerPadiShipment.userNonces(recipient);
        sig = getVerifySignature(recipient, TEST_PACKAGE_ID, newSecret, newSalt, nonce, deadline);
        vm.prank(recipient);
        sellerPadiShipment.verifyDelivery(TEST_PACKAGE_ID, newSecret, newSalt, deadline, sig);

        assertEq(
            uint8(sellerPadiShipment.getShipment(TEST_PACKAGE_ID).status), uint8(SellerPadiShipment.Status.Verified)
        );
    }

    function test_ReverseLogistics_HandoverReturn_RevertIfNotDisputed() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory regSig = getRegisterSignature(shipper, TEST_PACKAGE_ID, TEST_PACKAGE_HASH, 0, deadline);
        vm.prank(shipper);
        sellerPadiShipment.registerShipment(TEST_PACKAGE_ID, TEST_PACKAGE_HASH, deadline, regSig);

        bytes memory retHandSig = getReturnHandoverSignature(recipient, TEST_PACKAGE_ID, handler, 0, deadline);
        vm.prank(recipient);
        vm.expectRevert(
            abi.encodeWithSelector(
                SellerPadiShipment.InvalidStatusTransition.selector,
                TEST_PACKAGE_ID,
                SellerPadiShipment.Status.Created,
                SellerPadiShipment.Status.ReturnTransit
            )
        );
        sellerPadiShipment.handoverReturn(TEST_PACKAGE_ID, handler, deadline, retHandSig);
    }

    function test_ReverseLogistics_ConfirmStoreReturn_RevertIfNotReturnTransit() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory storeSig = getStoreReturnSignature(shipper, TEST_PACKAGE_ID, 0, deadline);
        vm.prank(shipper);
        vm.expectRevert(abi.encodeWithSelector(SellerPadiShipment.ShipmentNotFound.selector, TEST_PACKAGE_ID));
        sellerPadiShipment.confirmStoreReturn(TEST_PACKAGE_ID, deadline, storeSig);
    }

    function test_ReverseLogistics_ExpiredSignature_Reverts() public {
        uint256 deadline = block.timestamp - 1;
        vm.expectRevert(SellerPadiShipment.SignatureExpired.selector);
        sellerPadiShipment.handoverReturn(TEST_PACKAGE_ID, handler, deadline, hex"");
    }

    // --- Merkle Batch Tests ---

    function _hashPair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encodePacked(a, b)) : keccak256(abi.encodePacked(b, a));
    }

    function test_AnchorShipmentBatch_Success() public {
        bytes32 raw0 = keccak256("PACKAGE-001");
        bytes32 raw1 = keccak256("PACKAGE-002");
        bytes32 leaf0 = sellerPadiShipment.computeShipmentLeaf(raw0);
        bytes32 leaf1 = sellerPadiShipment.computeShipmentLeaf(raw1);
        bytes32 merkleRoot = _hashPair(leaf0, leaf1);
        bytes32[] memory hashes = new bytes32[](2);
        hashes[0] = leaf0;
        hashes[1] = leaf1;
        uint256 deadline = block.timestamp + 1 hours;

        address relayer = address(0xBB);
        bytes memory sig = getBatchSignature(relayer, merkleRoot, hashes, 0, deadline);

        vm.prank(relayer);
        vm.expectEmit(true, true, false, true);
        emit SellerPadiShipment.ShipmentBatchAnchored(merkleRoot, relayer, hashes, block.timestamp);
        sellerPadiShipment.anchorShipmentBatch(merkleRoot, hashes, deadline, sig);

        SellerPadiShipment.BatchRecord memory batch = sellerPadiShipment.getBatch(merkleRoot);
        assertEq(batch.merkleRoot, merkleRoot);
        assertEq(batch.relayer, relayer);
        assertEq(batch.recordCount, 2);
        assertEq(batch.anchoredAt, uint40(block.timestamp));

        bytes32[] memory proof0 = new bytes32[](1);
        proof0[0] = leaf1;
        assertTrue(sellerPadiShipment.verifyShipmentProof(raw0, proof0, merkleRoot));
        assertTrue(sellerPadiShipment.verifyProof(leaf0, proof0, merkleRoot));

        // Cross-domain confusion blocked
        assertFalse(sellerPadiShipment.verifyMilestoneProof(raw0, proof0, merkleRoot));

        // Empty-proof root-as-leaf spoofing blocked
        bytes32[] memory emptyProof = new bytes32[](0);
        assertFalse(sellerPadiShipment.verifyProof(merkleRoot, emptyProof, merkleRoot));
        assertFalse(sellerPadiShipment.verifyShipmentProof(merkleRoot, emptyProof, merkleRoot));

        assertFalse(sellerPadiShipment.verifyShipmentProof(keccak256("FAKE"), proof0, merkleRoot));
        assertFalse(sellerPadiShipment.verifyShipmentProof(raw0, proof0, keccak256("UNKNOWN-ROOT")));
    }

    function test_AnchorShipmentBatch_TamperedHashesReverts() public {
        bytes32 leaf0 = sellerPadiShipment.computeShipmentLeaf(keccak256("P1"));
        bytes32 leaf1 = sellerPadiShipment.computeShipmentLeaf(keccak256("P2"));
        bytes32 root = _hashPair(leaf0, leaf1);
        bytes32[] memory signedHashes = new bytes32[](2);
        signedHashes[0] = leaf0;
        signedHashes[1] = leaf1;

        address relayer = address(0xBB);
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = getBatchSignature(relayer, root, signedHashes, 0, deadline);

        bytes32[] memory tamperedHashes = new bytes32[](2);
        tamperedHashes[0] = keccak256("SPOOFED");
        tamperedHashes[1] = leaf1;

        vm.prank(relayer);
        vm.expectRevert(SellerPadiShipment.InvalidSignature.selector);
        sellerPadiShipment.anchorShipmentBatch(root, tamperedHashes, deadline, sig);
    }

    function test_AnchorShipmentBatch_ZeroRootReverts() public {
        address relayer = address(0xBB);
        uint256 deadline = block.timestamp + 1 hours;
        bytes32[] memory hashes = new bytes32[](1);
        hashes[0] = keccak256("PKG");
        bytes memory sig = getBatchSignature(relayer, bytes32(0), hashes, 0, deadline);

        vm.prank(relayer);
        vm.expectRevert(SellerPadiShipment.InvalidMerkleRoot.selector);
        sellerPadiShipment.anchorShipmentBatch(bytes32(0), hashes, deadline, sig);
    }

    function test_AnchorShipmentBatch_ZeroCountReverts() public {
        address relayer = address(0xBB);
        bytes32 root = keccak256("SOME_ROOT");
        uint256 deadline = block.timestamp + 1 hours;
        bytes32[] memory emptyHashes = new bytes32[](0);
        bytes memory sig = getBatchSignature(relayer, root, emptyHashes, 0, deadline);

        vm.prank(relayer);
        vm.expectRevert(SellerPadiShipment.InvalidRecordCount.selector);
        sellerPadiShipment.anchorShipmentBatch(root, emptyHashes, deadline, sig);
    }

    function test_AnchorShipmentBatch_BatchLimitExceeded() public {
        address relayer = address(0xBB);
        bytes32 root = keccak256("OVERSIZED_ROOT");
        uint256 deadline = block.timestamp + 1 hours;
        bytes32[] memory oversizedHashes = new bytes32[](201);
        bytes memory sig = getBatchSignature(relayer, root, oversizedHashes, 0, deadline);

        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(SellerPadiShipment.BatchLimitExceeded.selector, 201, 200));
        sellerPadiShipment.anchorShipmentBatch(root, oversizedHashes, deadline, sig);
    }

    function test_AnchorShipmentBatch_ReplayReverts() public {
        bytes32 root = keccak256("REPLAY_ROOT");
        bytes32 otherRoot = keccak256("REPLAY_ROOT_2");
        uint256 deadline = block.timestamp + 1 hours;
        address relayer = address(0xBB);
        bytes32[] memory hashes = new bytes32[](2);
        hashes[0] = keccak256("P1");
        hashes[1] = keccak256("P2");
        bytes memory sig = getBatchSignature(relayer, root, hashes, 0, deadline);

        vm.prank(relayer);
        sellerPadiShipment.anchorShipmentBatch(root, hashes, deadline, sig);

        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(SellerPadiShipment.BatchAlreadyExists.selector, root));
        sellerPadiShipment.anchorShipmentBatch(root, hashes, deadline, sig);

        vm.prank(relayer);
        vm.expectRevert(SellerPadiShipment.InvalidSignature.selector);
        sellerPadiShipment.anchorShipmentBatch(otherRoot, hashes, deadline, sig);
    }

    function test_AnchorShipmentBatch_RevertIfExpired() public {
        bytes32 root = keccak256("EXPIRED_ROOT");
        uint256 deadline = block.timestamp - 1;
        address relayer = address(0xBB);
        bytes32[] memory hashes = new bytes32[](1);
        hashes[0] = keccak256("P1");
        bytes memory sig = getBatchSignature(relayer, root, hashes, 0, deadline);

        vm.prank(relayer);
        vm.expectRevert(SellerPadiShipment.SignatureExpired.selector);
        sellerPadiShipment.anchorShipmentBatch(root, hashes, deadline, sig);
    }

    function test_AnchorShipmentBatch_InvalidSignature() public {
        bytes32 root = keccak256("INVALID_SIG_ROOT");
        uint256 deadline = block.timestamp + 1 hours;
        address relayer = address(0xBB);
        bytes32[] memory hashes = new bytes32[](1);
        hashes[0] = keccak256("P1");

        bytes32 structHash = keccak256(
            abi.encode(
                sellerPadiShipment.ANCHOR_SHIPMENT_BATCH_TYPEHASH(),
                relayer,
                root,
                keccak256(abi.encodePacked(hashes)),
                hashes.length,
                uint256(0),
                deadline
            )
        );
        bytes memory badSig = _signDigest(0x123456789, structHash);

        vm.prank(relayer);
        vm.expectRevert(SellerPadiShipment.InvalidSignature.selector);
        sellerPadiShipment.anchorShipmentBatch(root, hashes, deadline, badSig);
    }

    function test_AnchorShipmentBatch_MixedLeaves() public {
        bytes32 rawDispatch = keccak256("PACKAGE-HASH-001");
        bytes32 rawMilestone = keccak256(abi.encodePacked(keccak256("SECRET-001"), keccak256("Verified")));
        bytes32 dispatchLeaf = sellerPadiShipment.computeShipmentLeaf(rawDispatch);
        bytes32 milestoneLeaf = sellerPadiShipment.computeMilestoneLeaf(rawMilestone);
        bytes32 merkleRoot = _hashPair(dispatchLeaf, milestoneLeaf);
        bytes32[] memory hashes = new bytes32[](2);
        hashes[0] = dispatchLeaf;
        hashes[1] = milestoneLeaf;
        uint256 deadline = block.timestamp + 1 hours;

        address relayer = address(0xAA);
        bytes memory sig = getBatchSignature(relayer, merkleRoot, hashes, 0, deadline);

        vm.prank(relayer);
        vm.expectEmit(true, true, false, true);
        emit SellerPadiShipment.ShipmentBatchAnchored(merkleRoot, relayer, hashes, block.timestamp);
        sellerPadiShipment.anchorShipmentBatch(merkleRoot, hashes, deadline, sig);

        bytes32[] memory proofForDispatch = new bytes32[](1);
        proofForDispatch[0] = milestoneLeaf;
        assertTrue(sellerPadiShipment.verifyProof(dispatchLeaf, proofForDispatch, merkleRoot));
        assertTrue(sellerPadiShipment.verifyShipmentProof(rawDispatch, proofForDispatch, merkleRoot));
        assertFalse(sellerPadiShipment.verifyMilestoneProof(rawDispatch, proofForDispatch, merkleRoot));

        bytes32[] memory proofForMilestone = new bytes32[](1);
        proofForMilestone[0] = dispatchLeaf;
        assertTrue(sellerPadiShipment.verifyProof(milestoneLeaf, proofForMilestone, merkleRoot));
        assertTrue(sellerPadiShipment.verifyMilestoneProof(rawMilestone, proofForMilestone, merkleRoot));
        assertFalse(sellerPadiShipment.verifyShipmentProof(rawMilestone, proofForMilestone, merkleRoot));
    }
}
