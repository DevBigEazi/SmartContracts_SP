// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {SellerPadiReceipt} from "../src/SellerPadiReceipt.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

contract SellerPadiReceiptMockV2 is SellerPadiReceipt {
    function version() external pure returns (string memory) {
        return "v2";
    }
}

contract SellerPadiReceiptTest is Test {
    SellerPadiReceipt public impl;
    SellerPadiReceipt public sellerPadiReceipt;
    address public proxyOwner;
    address public merchant;
    address public otherUser;
    uint256 public backendPrivateKey;
    address public backendSigner;

    bytes32 public constant TEST_RECEIPT_HASH = keccak256("SP-REC-2026-0001");
    bytes32 public constant TEST_RECEIPT_HASH_2 = keccak256("SP-REC-2026-0002");

    // OZ v5 Initializable ERC-7201 storage slot
    bytes32 private constant INITIALIZABLE_SLOT = 0xf0c57e16840df040f15088dc2f81fe391c3923bec73e23a9662efc9c229c6a00;

    function setUp() public {
        proxyOwner = address(this);
        merchant = address(0x11);
        otherUser = address(0x22);
        backendPrivateKey = 0xBEAF;
        backendSigner = vm.addr(backendPrivateKey);

        impl = new SellerPadiReceipt();
        bytes memory initData = abi.encodeWithSelector(SellerPadiReceipt.initialize.selector, backendSigner);
        ERC1967Proxy proxy = new ERC1967Proxy(address(impl), initData);
        sellerPadiReceipt = SellerPadiReceipt(address(proxy));
    }

    // --- EIP-712 Signature Helpers ---

    function _signDigest(uint256 privKey, bytes32 structHash) internal view returns (bytes memory) {
        bytes32 digest = MessageHashUtils.toTypedDataHash(sellerPadiReceipt.domainSeparator(), structHash);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privKey, digest);
        return abi.encodePacked(r, s, v);
    }

    function getRegisterSignature(
        address merchantAddr,
        bytes32 receiptHash,
        bytes32 parentReceiptHash,
        uint256 nonce,
        uint256 deadline
    ) internal view returns (bytes memory) {
        bytes32 structHash = keccak256(
            abi.encode(
                sellerPadiReceipt.REGISTER_RECEIPT_TYPEHASH(),
                merchantAddr,
                receiptHash,
                parentReceiptHash,
                nonce,
                deadline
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
                sellerPadiReceipt.ANCHOR_RECEIPT_BATCH_TYPEHASH(),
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

    function getVoidSignature(
        address callerAddr,
        bytes32 receiptHash,
        string memory reason,
        uint256 nonce,
        uint256 deadline
    ) internal view returns (bytes memory) {
        bytes32 structHash = keccak256(
            abi.encode(
                sellerPadiReceipt.VOID_RECEIPT_TYPEHASH(),
                callerAddr,
                receiptHash,
                keccak256(bytes(reason)),
                nonce,
                deadline
            )
        );
        return _signDigest(backendPrivateKey, structHash);
    }

    // --- Initialization & Governance Tests ---

    function test_Initialize() public view {
        assertEq(sellerPadiReceipt.owner(), proxyOwner);
        assertEq(sellerPadiReceipt.backendSigner(), backendSigner);
    }

    function test_RawImplementationCannotBeInitialized() public {
        vm.expectRevert();
        impl.initialize(backendSigner);
    }

    function test_CannotInitializeTwice() public {
        vm.expectRevert();
        sellerPadiReceipt.initialize(backendSigner);
    }

    function test_InitializeZeroSignerReverts() public {
        SellerPadiReceipt newImpl = new SellerPadiReceipt();
        bytes memory initData = abi.encodeWithSelector(SellerPadiReceipt.initialize.selector, address(0));
        vm.expectRevert(SellerPadiReceipt.InvalidBackendSigner.selector);
        new ERC1967Proxy(address(newImpl), initData);
    }

    function test_RenounceOwnershipDisabled() public {
        vm.expectRevert(SellerPadiReceipt.OwnershipRenunciationDisabled.selector);
        sellerPadiReceipt.renounceOwnership();
    }

    function test_Ownable2StepTransfer() public {
        address newOwner = address(0x555);
        sellerPadiReceipt.transferOwnership(newOwner);
        assertEq(sellerPadiReceipt.owner(), proxyOwner);
        assertEq(sellerPadiReceipt.pendingOwner(), newOwner);

        vm.prank(otherUser);
        vm.expectRevert();
        sellerPadiReceipt.acceptOwnership();

        vm.prank(newOwner);
        sellerPadiReceipt.acceptOwnership();
        assertEq(sellerPadiReceipt.owner(), newOwner);
    }

    function test_PauseAndUnpause() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = getRegisterSignature(merchant, TEST_RECEIPT_HASH, bytes32(0), 0, deadline);

        vm.prank(otherUser);
        vm.expectRevert();
        sellerPadiReceipt.pause();

        sellerPadiReceipt.pause();
        vm.prank(merchant);
        vm.expectRevert();
        sellerPadiReceipt.registerReceipt(TEST_RECEIPT_HASH, bytes32(0), deadline, sig);

        sellerPadiReceipt.unpause();
        vm.prank(merchant);
        sellerPadiReceipt.registerReceipt(TEST_RECEIPT_HASH, bytes32(0), deadline, sig);
        assertEq(sellerPadiReceipt.getReceipt(TEST_RECEIPT_HASH).merchant, merchant);
    }

    // --- Core Receipt Tests ---

    function test_RegisterReceipt_Success() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = getRegisterSignature(merchant, TEST_RECEIPT_HASH, bytes32(0), 0, deadline);

        vm.prank(merchant);
        sellerPadiReceipt.registerReceipt(TEST_RECEIPT_HASH, bytes32(0), deadline, sig);

        SellerPadiReceipt.ReceiptRecord memory record = sellerPadiReceipt.getReceipt(TEST_RECEIPT_HASH);
        assertEq(record.receiptHash, TEST_RECEIPT_HASH);
        assertEq(record.parentReceiptHash, bytes32(0));
        assertEq(record.merchant, merchant);
        assertEq(uint8(record.status), uint8(SellerPadiReceipt.Status.Issued));
        assertEq(record.issuedAt, uint40(block.timestamp));
        assertEq(record.voidedAt, 0);
        assertEq(sellerPadiReceipt.userNonces(merchant), 1);
    }

    function test_RegisterReceipt_RevertIfExpired() public {
        uint256 deadline = block.timestamp - 1;
        bytes memory sig = getRegisterSignature(merchant, TEST_RECEIPT_HASH, bytes32(0), 0, deadline);

        vm.prank(merchant);
        vm.expectRevert(SellerPadiReceipt.SignatureExpired.selector);
        sellerPadiReceipt.registerReceipt(TEST_RECEIPT_HASH, bytes32(0), deadline, sig);
    }

    function test_RegisterReceipt_ZeroHashReverts() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = getRegisterSignature(merchant, bytes32(0), bytes32(0), 0, deadline);

        vm.prank(merchant);
        vm.expectRevert(SellerPadiReceipt.InvalidReceiptHash.selector);
        sellerPadiReceipt.registerReceipt(bytes32(0), bytes32(0), deadline, sig);
    }

    function test_RegisterReceipt_InvalidSignature() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 structHash = keccak256(
            abi.encode(
                sellerPadiReceipt.REGISTER_RECEIPT_TYPEHASH(),
                merchant,
                TEST_RECEIPT_HASH,
                bytes32(0),
                uint256(0),
                deadline
            )
        );
        bytes memory invalidSig = _signDigest(0x9999, structHash);

        vm.prank(merchant);
        vm.expectRevert(SellerPadiReceipt.InvalidSignature.selector);
        sellerPadiReceipt.registerReceipt(TEST_RECEIPT_HASH, bytes32(0), deadline, invalidSig);
    }

    function test_RegisterReceipt_ReplayReverts() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = getRegisterSignature(merchant, TEST_RECEIPT_HASH, bytes32(0), 0, deadline);

        vm.prank(merchant);
        sellerPadiReceipt.registerReceipt(TEST_RECEIPT_HASH, bytes32(0), deadline, sig);

        vm.prank(merchant);
        vm.expectRevert(SellerPadiReceipt.InvalidSignature.selector);
        sellerPadiReceipt.registerReceipt(TEST_RECEIPT_HASH_2, bytes32(0), deadline, sig);
    }

    function test_RegisterReceipt_AlreadyExists() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = getRegisterSignature(merchant, TEST_RECEIPT_HASH, bytes32(0), 0, deadline);

        vm.prank(merchant);
        sellerPadiReceipt.registerReceipt(TEST_RECEIPT_HASH, bytes32(0), deadline, sig);

        bytes memory sig2 = getRegisterSignature(merchant, TEST_RECEIPT_HASH, bytes32(0), 1, deadline);
        vm.prank(merchant);
        vm.expectRevert(abi.encodeWithSelector(SellerPadiReceipt.ReceiptAlreadyExists.selector, TEST_RECEIPT_HASH));
        sellerPadiReceipt.registerReceipt(TEST_RECEIPT_HASH, bytes32(0), deadline, sig2);
    }

    function test_RegisterReceipt_WithParentVoidedReceipt() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory regSig = getRegisterSignature(merchant, TEST_RECEIPT_HASH, bytes32(0), 0, deadline);

        vm.prank(merchant);
        sellerPadiReceipt.registerReceipt(TEST_RECEIPT_HASH, bytes32(0), deadline, regSig);

        string memory voidReason = "Customer added another item";
        bytes memory voidSig = getVoidSignature(merchant, TEST_RECEIPT_HASH, voidReason, 1, deadline);

        vm.prank(merchant);
        sellerPadiReceipt.voidReceipt(TEST_RECEIPT_HASH, voidReason, deadline, voidSig);

        bytes memory regSig2 = getRegisterSignature(merchant, TEST_RECEIPT_HASH_2, TEST_RECEIPT_HASH, 2, deadline);
        vm.prank(merchant);
        sellerPadiReceipt.registerReceipt(TEST_RECEIPT_HASH_2, TEST_RECEIPT_HASH, deadline, regSig2);

        SellerPadiReceipt.ReceiptRecord memory record2 = sellerPadiReceipt.getReceipt(TEST_RECEIPT_HASH_2);
        assertEq(record2.parentReceiptHash, TEST_RECEIPT_HASH);
        assertEq(uint8(record2.status), uint8(SellerPadiReceipt.Status.Issued));
    }

    function test_RegisterReceipt_CrossMerchantParentReverts() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory regSig = getRegisterSignature(merchant, TEST_RECEIPT_HASH, bytes32(0), 0, deadline);

        vm.prank(merchant);
        sellerPadiReceipt.registerReceipt(TEST_RECEIPT_HASH, bytes32(0), deadline, regSig);

        string memory voidReason = "Wrong item ordered";
        bytes memory voidSig = getVoidSignature(merchant, TEST_RECEIPT_HASH, voidReason, 1, deadline);
        vm.prank(merchant);
        sellerPadiReceipt.voidReceipt(TEST_RECEIPT_HASH, voidReason, deadline, voidSig);

        bytes memory otherSig = getRegisterSignature(otherUser, TEST_RECEIPT_HASH_2, TEST_RECEIPT_HASH, 0, deadline);
        vm.prank(otherUser);
        vm.expectRevert(SellerPadiReceipt.UnauthorizedMerchant.selector);
        sellerPadiReceipt.registerReceipt(TEST_RECEIPT_HASH_2, TEST_RECEIPT_HASH, deadline, otherSig);
    }

    function test_RegisterReceipt_RevertIfParentNotVoided() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory regSig = getRegisterSignature(merchant, TEST_RECEIPT_HASH, bytes32(0), 0, deadline);

        vm.prank(merchant);
        sellerPadiReceipt.registerReceipt(TEST_RECEIPT_HASH, bytes32(0), deadline, regSig);

        bytes memory regSig2 = getRegisterSignature(merchant, TEST_RECEIPT_HASH_2, TEST_RECEIPT_HASH, 1, deadline);
        vm.prank(merchant);
        vm.expectRevert(abi.encodeWithSelector(SellerPadiReceipt.InvalidParentReceipt.selector, TEST_RECEIPT_HASH));
        sellerPadiReceipt.registerReceipt(TEST_RECEIPT_HASH_2, TEST_RECEIPT_HASH, deadline, regSig2);
    }

    function test_VoidReceipt_Success() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory regSig = getRegisterSignature(merchant, TEST_RECEIPT_HASH, bytes32(0), 0, deadline);

        vm.prank(merchant);
        sellerPadiReceipt.registerReceipt(TEST_RECEIPT_HASH, bytes32(0), deadline, regSig);

        string memory reason = "Wrong item entered";
        bytes memory voidSig = getVoidSignature(merchant, TEST_RECEIPT_HASH, reason, 1, deadline);

        vm.warp(block.timestamp + 10 minutes);
        vm.prank(merchant);
        sellerPadiReceipt.voidReceipt(TEST_RECEIPT_HASH, reason, deadline, voidSig);

        SellerPadiReceipt.ReceiptRecord memory record = sellerPadiReceipt.getReceipt(TEST_RECEIPT_HASH);
        assertEq(uint8(record.status), uint8(SellerPadiReceipt.Status.Voided));
        assertEq(record.voidedAt, uint40(block.timestamp));
        assertEq(sellerPadiReceipt.userNonces(merchant), 2);
    }

    function test_VoidReceipt_ShortReasonReverts() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory voidSig = getVoidSignature(merchant, TEST_RECEIPT_HASH, "bad", 0, deadline);

        vm.prank(merchant);
        vm.expectRevert(SellerPadiReceipt.InvalidVoidReason.selector);
        sellerPadiReceipt.voidReceipt(TEST_RECEIPT_HASH, "bad", deadline, voidSig);
    }

    function test_VoidReceipt_RevertIfAlreadyVoided() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory regSig = getRegisterSignature(merchant, TEST_RECEIPT_HASH, bytes32(0), 0, deadline);

        vm.prank(merchant);
        sellerPadiReceipt.registerReceipt(TEST_RECEIPT_HASH, bytes32(0), deadline, regSig);

        string memory reason = "Wrong price";
        bytes memory voidSig = getVoidSignature(merchant, TEST_RECEIPT_HASH, reason, 1, deadline);

        vm.prank(merchant);
        sellerPadiReceipt.voidReceipt(TEST_RECEIPT_HASH, reason, deadline, voidSig);

        bytes memory voidSig2 = getVoidSignature(merchant, TEST_RECEIPT_HASH, reason, 2, deadline);
        vm.prank(merchant);
        vm.expectRevert(abi.encodeWithSelector(SellerPadiReceipt.ReceiptAlreadyVoided.selector, TEST_RECEIPT_HASH));
        sellerPadiReceipt.voidReceipt(TEST_RECEIPT_HASH, reason, deadline, voidSig2);
    }

    function test_VoidReceipt_NonExistentReverts() public {
        uint256 deadline = block.timestamp + 1 hours;
        string memory reason = "Mistake on receipt";
        bytes memory voidSig = getVoidSignature(merchant, TEST_RECEIPT_HASH, reason, 0, deadline);

        vm.prank(merchant);
        vm.expectRevert(abi.encodeWithSelector(SellerPadiReceipt.ReceiptNotFound.selector, TEST_RECEIPT_HASH));
        sellerPadiReceipt.voidReceipt(TEST_RECEIPT_HASH, reason, deadline, voidSig);
    }

    function test_VoidReceipt_UnauthorizedCallerReverts() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory regSig = getRegisterSignature(merchant, TEST_RECEIPT_HASH, bytes32(0), 0, deadline);

        vm.prank(merchant);
        sellerPadiReceipt.registerReceipt(TEST_RECEIPT_HASH, bytes32(0), deadline, regSig);

        string memory reason = "Malicious void attempt";
        bytes memory voidSig = getVoidSignature(otherUser, TEST_RECEIPT_HASH, reason, 0, deadline);

        vm.prank(otherUser);
        vm.expectRevert(SellerPadiReceipt.UnauthorizedMerchant.selector);
        sellerPadiReceipt.voidReceipt(TEST_RECEIPT_HASH, reason, deadline, voidSig);
    }

    function test_SetBackendSigner_OwnerOnly() public {
        address newSigner = address(0x99);

        vm.prank(otherUser);
        vm.expectRevert();
        sellerPadiReceipt.setBackendSigner(newSigner);

        vm.prank(proxyOwner);
        sellerPadiReceipt.setBackendSigner(newSigner);
        assertEq(sellerPadiReceipt.backendSigner(), newSigner);

        vm.prank(proxyOwner);
        vm.expectRevert(SellerPadiReceipt.InvalidBackendSigner.selector);
        sellerPadiReceipt.setBackendSigner(address(0));
    }

    function test_UpgradePreservesStateAndReinitializesV2() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory regSig = getRegisterSignature(merchant, TEST_RECEIPT_HASH, bytes32(0), 0, deadline);

        vm.prank(merchant);
        sellerPadiReceipt.registerReceipt(TEST_RECEIPT_HASH, bytes32(0), deadline, regSig);

        // Anchor a batch before upgrading
        bytes32 leaf0 = sellerPadiReceipt.computeReceiptLeaf(TEST_RECEIPT_HASH);
        bytes32 leaf1 = sellerPadiReceipt.computeReceiptLeaf(TEST_RECEIPT_HASH_2);
        bytes32 root = _hashPair(leaf0, leaf1);
        bytes32[] memory hashes = new bytes32[](2);
        hashes[0] = leaf0;
        hashes[1] = leaf1;
        address relayer = address(0xAA);
        bytes memory batchSig = getBatchSignature(relayer, root, hashes, 0, deadline);
        vm.prank(relayer);
        sellerPadiReceipt.anchorReceiptBatch(root, hashes, deadline, batchSig);

        // Simulate V1 initialized version = 1 before calling upgradeToAndCall + initializeV2()
        vm.store(address(sellerPadiReceipt), INITIALIZABLE_SLOT, bytes32(uint256(1)));

        SellerPadiReceiptMockV2 v2Impl = new SellerPadiReceiptMockV2();
        vm.prank(proxyOwner);
        sellerPadiReceipt.upgradeToAndCall(address(v2Impl), abi.encodeCall(SellerPadiReceipt.initializeV2, ()));

        // All V1 state slots preserved
        SellerPadiReceipt.ReceiptRecord memory record = sellerPadiReceipt.getReceipt(TEST_RECEIPT_HASH);
        assertEq(record.receiptHash, TEST_RECEIPT_HASH);
        assertEq(record.merchant, merchant);
        assertEq(uint8(record.status), uint8(SellerPadiReceipt.Status.Issued));
        assertEq(sellerPadiReceipt.userNonces(merchant), 1);
        assertEq(sellerPadiReceipt.userNonces(relayer), 1);
        assertEq(sellerPadiReceipt.backendSigner(), backendSigner);
        assertEq(sellerPadiReceipt.owner(), proxyOwner);
        assertEq(sellerPadiReceipt.getBatch(root).recordCount, 2);

        SellerPadiReceiptMockV2 v2 = SellerPadiReceiptMockV2(address(sellerPadiReceipt));
        assertEq(v2.version(), "v2");

        // Reinitializer(2) cannot be called a second time
        vm.expectRevert();
        sellerPadiReceipt.initializeV2();
    }

    function test_UpgradeToV2_OwnerOnly() public {
        SellerPadiReceiptMockV2 v2Impl = new SellerPadiReceiptMockV2();

        vm.prank(otherUser);
        vm.expectRevert();
        sellerPadiReceipt.upgradeToAndCall(address(v2Impl), "");
    }

    // --- Merkle Batch Tests ---

    function _hashPair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encodePacked(a, b)) : keccak256(abi.encodePacked(b, a));
    }

    function test_AnchorReceiptBatch_Success() public {
        bytes32 raw0 = keccak256("RECEIPT-001");
        bytes32 raw1 = keccak256("RECEIPT-002");
        bytes32 leaf0 = sellerPadiReceipt.computeReceiptLeaf(raw0);
        bytes32 leaf1 = sellerPadiReceipt.computeReceiptLeaf(raw1);
        bytes32 merkleRoot = _hashPair(leaf0, leaf1);
        bytes32[] memory hashes = new bytes32[](2);
        hashes[0] = leaf0;
        hashes[1] = leaf1;
        uint32 recordCount = 2;
        uint256 deadline = block.timestamp + 1 hours;

        address relayer = address(0xAA);
        bytes memory sig = getBatchSignature(relayer, merkleRoot, hashes, 0, deadline);

        vm.prank(relayer);
        vm.expectEmit(true, true, false, true);
        emit SellerPadiReceipt.ReceiptBatchAnchored(merkleRoot, relayer, hashes, block.timestamp);
        sellerPadiReceipt.anchorReceiptBatch(merkleRoot, hashes, deadline, sig);

        SellerPadiReceipt.BatchRecord memory batch = sellerPadiReceipt.getBatch(merkleRoot);
        assertEq(batch.merkleRoot, merkleRoot);
        assertEq(batch.relayer, relayer);
        assertEq(batch.recordCount, recordCount);
        assertEq(batch.anchoredAt, uint40(block.timestamp));

        bytes32[] memory proof0 = new bytes32[](1);
        proof0[0] = leaf1;
        assertTrue(sellerPadiReceipt.verifyReceiptProof(raw0, proof0, merkleRoot));
        assertTrue(sellerPadiReceipt.verifyProof(leaf0, proof0, merkleRoot));

        // Cross-domain confusion blocked: receipt payload fails verifyVoidProof
        assertFalse(sellerPadiReceipt.verifyVoidProof(raw0, proof0, merkleRoot));

        // Empty-proof root-as-leaf spoofing blocked on multi-leaf batch
        bytes32[] memory emptyProof = new bytes32[](0);
        assertFalse(sellerPadiReceipt.verifyProof(merkleRoot, emptyProof, merkleRoot));
        assertFalse(sellerPadiReceipt.verifyReceiptProof(merkleRoot, emptyProof, merkleRoot));

        // Tampered leaf fails
        assertFalse(sellerPadiReceipt.verifyReceiptProof(keccak256("FAKE"), proof0, merkleRoot));

        // Non-existent batch fails
        assertFalse(sellerPadiReceipt.verifyReceiptProof(raw0, proof0, keccak256("UNKNOWN-ROOT")));
    }

    function test_AnchorReceiptBatch_TamperedHashesReverts() public {
        bytes32 leaf0 = sellerPadiReceipt.computeReceiptLeaf(keccak256("R1"));
        bytes32 leaf1 = sellerPadiReceipt.computeReceiptLeaf(keccak256("R2"));
        bytes32 root = _hashPair(leaf0, leaf1);
        bytes32[] memory signedHashes = new bytes32[](2);
        signedHashes[0] = leaf0;
        signedHashes[1] = leaf1;

        address relayer = address(0xAA);
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = getBatchSignature(relayer, root, signedHashes, 0, deadline);

        bytes32[] memory tamperedHashes = new bytes32[](2);
        tamperedHashes[0] = keccak256("SPOOFED");
        tamperedHashes[1] = leaf1;

        vm.prank(relayer);
        vm.expectRevert(SellerPadiReceipt.InvalidSignature.selector);
        sellerPadiReceipt.anchorReceiptBatch(root, tamperedHashes, deadline, sig);
    }

    function test_AnchorReceiptBatch_ZeroRootReverts() public {
        address relayer = address(0xAA);
        uint256 deadline = block.timestamp + 1 hours;
        bytes32[] memory hashes = new bytes32[](1);
        hashes[0] = keccak256("LEAF");
        bytes memory sig = getBatchSignature(relayer, bytes32(0), hashes, 0, deadline);

        vm.prank(relayer);
        vm.expectRevert(SellerPadiReceipt.InvalidMerkleRoot.selector);
        sellerPadiReceipt.anchorReceiptBatch(bytes32(0), hashes, deadline, sig);
    }

    function test_AnchorReceiptBatch_ZeroCountReverts() public {
        address relayer = address(0xAA);
        bytes32 root = keccak256("SOME_ROOT");
        uint256 deadline = block.timestamp + 1 hours;
        bytes32[] memory emptyHashes = new bytes32[](0);
        bytes memory sig = getBatchSignature(relayer, root, emptyHashes, 0, deadline);

        vm.prank(relayer);
        vm.expectRevert(SellerPadiReceipt.InvalidRecordCount.selector);
        sellerPadiReceipt.anchorReceiptBatch(root, emptyHashes, deadline, sig);
    }

    function test_AnchorReceiptBatch_BatchLimitExceeded() public {
        address relayer = address(0xAA);
        bytes32 root = keccak256("OVERSIZED_ROOT");
        uint256 deadline = block.timestamp + 1 hours;
        bytes32[] memory oversizedHashes = new bytes32[](201);
        bytes memory sig = getBatchSignature(relayer, root, oversizedHashes, 0, deadline);

        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(SellerPadiReceipt.BatchLimitExceeded.selector, 201, 200));
        sellerPadiReceipt.anchorReceiptBatch(root, oversizedHashes, deadline, sig);
    }

    function test_AnchorReceiptBatch_ReplayReverts() public {
        bytes32 root = keccak256("REPLAY_ROOT");
        bytes32 otherRoot = keccak256("REPLAY_ROOT_2");
        uint256 deadline = block.timestamp + 1 hours;
        address relayer = address(0xAA);
        bytes32[] memory hashes = new bytes32[](2);
        hashes[0] = keccak256("R1");
        hashes[1] = keccak256("R2");
        bytes memory sig = getBatchSignature(relayer, root, hashes, 0, deadline);

        vm.prank(relayer);
        sellerPadiReceipt.anchorReceiptBatch(root, hashes, deadline, sig);

        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(SellerPadiReceipt.BatchAlreadyExists.selector, root));
        sellerPadiReceipt.anchorReceiptBatch(root, hashes, deadline, sig);

        vm.prank(relayer);
        vm.expectRevert(SellerPadiReceipt.InvalidSignature.selector);
        sellerPadiReceipt.anchorReceiptBatch(otherRoot, hashes, deadline, sig);
    }

    function test_AnchorReceiptBatch_RevertIfExpired() public {
        bytes32 root = keccak256("EXPIRED_ROOT");
        uint256 deadline = block.timestamp - 1;
        address relayer = address(0xAA);
        bytes32[] memory hashes = new bytes32[](1);
        hashes[0] = keccak256("R1");
        bytes memory sig = getBatchSignature(relayer, root, hashes, 0, deadline);

        vm.prank(relayer);
        vm.expectRevert(SellerPadiReceipt.SignatureExpired.selector);
        sellerPadiReceipt.anchorReceiptBatch(root, hashes, deadline, sig);
    }

    function test_AnchorReceiptBatch_InvalidSignature() public {
        bytes32 root = keccak256("INVALID_SIG_ROOT");
        uint256 deadline = block.timestamp + 1 hours;
        address relayer = address(0xAA);
        bytes32[] memory hashes = new bytes32[](1);
        hashes[0] = keccak256("R1");

        bytes32 structHash = keccak256(
            abi.encode(
                sellerPadiReceipt.ANCHOR_RECEIPT_BATCH_TYPEHASH(),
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
        vm.expectRevert(SellerPadiReceipt.InvalidSignature.selector);
        sellerPadiReceipt.anchorReceiptBatch(root, hashes, deadline, badSig);
    }

    function test_AnchorReceiptBatch_MixedLeaves() public {
        bytes32 rawReceipt = keccak256("CANONICAL-RECEIPT-001");
        bytes32 rawVoidPayload =
            keccak256(abi.encodePacked(keccak256("RECEIPT-002"), keccak256("Customer Returned Item")));
        bytes32 receiptLeaf = sellerPadiReceipt.computeReceiptLeaf(rawReceipt);
        bytes32 voidLeaf = sellerPadiReceipt.computeVoidLeaf(rawVoidPayload);
        bytes32 merkleRoot = _hashPair(receiptLeaf, voidLeaf);
        bytes32[] memory hashes = new bytes32[](2);
        hashes[0] = receiptLeaf;
        hashes[1] = voidLeaf;
        uint256 deadline = block.timestamp + 1 hours;

        address relayer = address(0xAA);
        bytes memory sig = getBatchSignature(relayer, merkleRoot, hashes, 0, deadline);

        vm.prank(relayer);
        vm.expectEmit(true, true, false, true);
        emit SellerPadiReceipt.ReceiptBatchAnchored(merkleRoot, relayer, hashes, block.timestamp);
        sellerPadiReceipt.anchorReceiptBatch(merkleRoot, hashes, deadline, sig);

        bytes32[] memory proofForReceipt = new bytes32[](1);
        proofForReceipt[0] = voidLeaf;
        assertTrue(sellerPadiReceipt.verifyProof(receiptLeaf, proofForReceipt, merkleRoot));
        assertTrue(sellerPadiReceipt.verifyReceiptProof(rawReceipt, proofForReceipt, merkleRoot));
        assertFalse(sellerPadiReceipt.verifyVoidProof(rawReceipt, proofForReceipt, merkleRoot));

        bytes32[] memory proofForVoid = new bytes32[](1);
        proofForVoid[0] = receiptLeaf;
        assertTrue(sellerPadiReceipt.verifyProof(voidLeaf, proofForVoid, merkleRoot));
        assertTrue(sellerPadiReceipt.verifyVoidProof(rawVoidPayload, proofForVoid, merkleRoot));
        assertFalse(sellerPadiReceipt.verifyReceiptProof(rawVoidPayload, proofForVoid, merkleRoot));
    }
}
