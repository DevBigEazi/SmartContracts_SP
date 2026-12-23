// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {Ownable2StepUpgradeable} from "@openzeppelin/contracts-upgradeable/access/Ownable2StepUpgradeable.sol";
import {EIP712Upgradeable} from "@openzeppelin/contracts-upgradeable/utils/cryptography/EIP712Upgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";

/**
 * @title SellerPadiReceipt
 * @notice A decentralized UUPS-upgradeable digital receipt and sales proof registry on Electroneum Smart Chain.
 * @dev V2 adds EIP-712 domain-separated witness signatures, batch hashes commitment, domain-tagged double-hashed
 *      Merkle leaf verification, Ownable2StepUpgradeable (renounceOwnership disabled), and PausableUpgradeable.
 *      All new base contracts use ERC-7201 namespaced storage so linear slots 0..52 remain unchanged from V1.
 */
contract SellerPadiReceipt is
    Initializable,
    UUPSUpgradeable,
    Ownable2StepUpgradeable,
    EIP712Upgradeable,
    PausableUpgradeable
{
    // --- Constants (not stored in contract slots) ---
    bytes32 public constant REGISTER_RECEIPT_TYPEHASH = keccak256(
        "RegisterReceipt(address merchant,bytes32 receiptHash,bytes32 parentReceiptHash,uint256 nonce,uint256 deadline)"
    );
    bytes32 public constant ANCHOR_RECEIPT_BATCH_TYPEHASH = keccak256(
        "AnchorReceiptBatch(address relayer,bytes32 merkleRoot,bytes32 hashesHash,uint256 recordCount,uint256 nonce,uint256 deadline)"
    );
    bytes32 public constant VOID_RECEIPT_TYPEHASH =
        keccak256("VoidReceipt(address caller,bytes32 receiptHash,bytes32 reasonHash,uint256 nonce,uint256 deadline)");
    bytes32 public constant RECEIPT_LEAF_DOMAIN = keccak256("SELLERPADI_RECEIPT_V2");
    bytes32 public constant VOID_LEAF_DOMAIN = keccak256("SELLERPADI_VOID_V2");

    // --- Enums ---
    enum Status {
        Issued,
        Voided
    }

    // --- Structs ---
    // Gas-optimized struct layout (unchanged from V1)
    struct ReceiptRecord {
        bytes32 receiptHash; // keccak256 hash of canonical receipt JSON
        bytes32 parentReceiptHash; // Reference to voided receipt if corrected, else bytes32(0)
        address merchant; // Issuing merchant wallet address
        Status status; // Issued or Voided
        uint40 issuedAt; // Block timestamp of issuance
        uint40 voidedAt; // Block timestamp when voided (0 if active)
    }

    struct BatchRecord {
        bytes32 merkleRoot; // keccak256 root of the Merkle tree of batched receipt hashes
        address relayer; // Address of the relayer submitting the batch
        uint32 recordCount; // Number of receipts anchored in this batch
        uint40 anchoredAt; // Block timestamp when the batch was anchored
    }

    // --- State Variables (linear slots 0..3 identical to V1) ---
    address public backendSigner;
    mapping(bytes32 => ReceiptRecord) private _receipts;
    mapping(address => uint256) public userNonces;
    mapping(bytes32 => BatchRecord) private _batches;

    // --- Events ---
    event ReceiptRegistered(
        bytes32 indexed receiptHash, address indexed merchant, bytes32 indexed parentReceiptHash, uint256 timestamp
    );
    event ReceiptVoided(bytes32 indexed receiptHash, address indexed merchant, string reason, uint256 timestamp);
    event ReceiptBatchAnchored(
        bytes32 indexed merkleRoot, address indexed relayer, bytes32[] hashes, uint256 timestamp
    );
    event BackendSignerChanged(address indexed oldSigner, address indexed newSigner);

    // --- Custom Errors ---
    error ReceiptNotFound(bytes32 receiptHash);
    error ReceiptAlreadyExists(bytes32 receiptHash);
    error ReceiptAlreadyVoided(bytes32 receiptHash);
    error BatchAlreadyExists(bytes32 merkleRoot);
    error BatchNotFound(bytes32 merkleRoot);
    error BatchLimitExceeded(uint256 count, uint256 maxLimit);
    error InvalidReceiptHash();
    error InvalidMerkleRoot();
    error InvalidRecordCount();
    error InvalidParentReceipt(bytes32 parentReceiptHash);
    error InvalidBackendSigner();
    error InvalidVoidReason();
    error SignatureExpired();
    error InvalidSignature();
    error UnauthorizedMerchant();
    error OwnershipRenunciationDisabled();
    error UnexpectedEthValue();

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /**
     * @notice Initializes the UUPS upgradeable contract (fresh V2 deployments).
     * @param _backendSigner The address of the off-chain witness signing key.
     */
    function initialize(address _backendSigner) public initializer {
        __Ownable_init(msg.sender);
        __Ownable2Step_init();
        __UUPSUpgradeable_init();
        __EIP712_init("SellerPadiReceipt", "2");
        __Pausable_init();

        if (_backendSigner == address(0)) {
            revert InvalidBackendSigner();
        }
        backendSigner = _backendSigner;
        emit BackendSignerChanged(address(0), _backendSigner);
    }

    /**
     * @notice Initializes V2 ERC-7201 mixins when upgrading an existing V1 proxy.
     */
    function initializeV2() external reinitializer(2) onlyOwner {
        __Ownable2Step_init();
        __EIP712_init("SellerPadiReceipt", "2");
        __Pausable_init();
    }

    // --- Governance & Emergency Controls ---

    /**
     * @notice Disabled to prevent accidental permanent loss of upgrade and signer governance.
     */
    function renounceOwnership() public pure override {
        revert OwnershipRenunciationDisabled();
    }

    /**
     * @notice Pauses state-changing receipt operations in an emergency.
     */
    function pause() external onlyOwner {
        _pause();
    }

    /**
     * @notice Resumes state-changing receipt operations.
     */
    function unpause() external onlyOwner {
        _unpause();
    }

    /**
     * @notice Returns the active EIP-712 domain separator.
     */
    function domainSeparator() external view returns (bytes32) {
        return _domainSeparatorV4();
    }

    // --- External Functions ---

    /**
     * @notice Registers a new finalized receipt with EIP-712 backend witness signature validation.
     * @param receiptHash The keccak256 hash of the canonical receipt payload.
     * @param parentReceiptHash Optional hash of a previous voided receipt owned by caller (or bytes32(0)).
     * @param deadline The signature expiration timestamp.
     * @param signature The EIP-712 witness signature from the backend signer.
     */
    function registerReceipt(bytes32 receiptHash, bytes32 parentReceiptHash, uint256 deadline, bytes calldata signature)
        external
        whenNotPaused
    {
        if (block.timestamp > deadline) revert SignatureExpired();
        if (receiptHash == bytes32(0)) revert InvalidReceiptHash();
        if (_receipts[receiptHash].receiptHash != bytes32(0)) {
            revert ReceiptAlreadyExists(receiptHash);
        }

        // If referencing a parent receipt, verify it exists, was voided, and belongs to msg.sender
        if (parentReceiptHash != bytes32(0)) {
            ReceiptRecord storage parent = _receipts[parentReceiptHash];
            if (parent.receiptHash == bytes32(0) || parent.status != Status.Voided) {
                revert InvalidParentReceipt(parentReceiptHash);
            }
            if (parent.merchant != msg.sender) {
                revert UnauthorizedMerchant();
            }
        }

        address merchant = msg.sender;
        uint256 nonce = userNonces[merchant];
        bytes32 structHash =
            keccak256(abi.encode(REGISTER_RECEIPT_TYPEHASH, merchant, receiptHash, parentReceiptHash, nonce, deadline));
        bytes32 digest = _hashTypedDataV4(structHash);
        if (ECDSA.recover(digest, signature) != backendSigner) {
            revert InvalidSignature();
        }

        userNonces[merchant] = nonce + 1;
        uint40 timestamp = uint40(block.timestamp);

        _receipts[receiptHash] = ReceiptRecord({
            receiptHash: receiptHash,
            parentReceiptHash: parentReceiptHash,
            merchant: merchant,
            status: Status.Issued,
            issuedAt: timestamp,
            voidedAt: 0
        });

        emit ReceiptRegistered(receiptHash, merchant, parentReceiptHash, timestamp);
    }

    /**
     * @notice Universal point-of-sale Merkle batch anchor with signed calldata hashes commitment.
     * @dev Binds keccak256(abi.encodePacked(hashes)) into the EIP-712 witness digest to prevent log spoofing.
     * @param merkleRoot The keccak256 root of the Merkle tree formed by domain-tagged receipt and void leaves.
     * @param hashes Array of included domain-tagged leaf hashes (visible on block explorers).
     * @param deadline The signature expiration timestamp.
     * @param signature The EIP-712 witness signature from the backend signer.
     */
    function anchorReceiptBatch(
        bytes32 merkleRoot,
        bytes32[] calldata hashes,
        uint256 deadline,
        bytes calldata signature
    ) external whenNotPaused {
        if (block.timestamp > deadline) revert SignatureExpired();
        if (merkleRoot == bytes32(0)) revert InvalidMerkleRoot();
        if (hashes.length == 0) revert InvalidRecordCount();
        if (hashes.length > 200) revert BatchLimitExceeded(hashes.length, 200);
        if (_batches[merkleRoot].merkleRoot != bytes32(0)) {
            revert BatchAlreadyExists(merkleRoot);
        }

        uint256 nonce = userNonces[msg.sender];
        if (
            ECDSA.recover(
                _hashTypedDataV4(
                    keccak256(
                        abi.encode(
                            ANCHOR_RECEIPT_BATCH_TYPEHASH,
                            msg.sender,
                            merkleRoot,
                            keccak256(abi.encodePacked(hashes)),
                            hashes.length,
                            nonce,
                            deadline
                        )
                    )
                ),
                signature
            ) != backendSigner
        ) {
            revert InvalidSignature();
        }

        userNonces[msg.sender] = nonce + 1;
        uint40 timestamp = uint40(block.timestamp);

        _batches[merkleRoot] = BatchRecord({
            merkleRoot: merkleRoot,
            relayer: msg.sender,
            recordCount: uint32(hashes.length),
            anchoredAt: timestamp
        });

        emit ReceiptBatchAnchored(merkleRoot, msg.sender, hashes, timestamp);
    }

    /**
     * @notice Voids an issued receipt with EIP-712 backend witness signature validation.
     * @param receiptHash The keccak256 hash of the receipt to void.
     * @param reason The audit reason for voiding the receipt (min 5 bytes).
     * @param deadline The signature expiration timestamp.
     * @param signature The EIP-712 witness signature from the backend signer.
     */
    function voidReceipt(bytes32 receiptHash, string calldata reason, uint256 deadline, bytes calldata signature)
        external
        whenNotPaused
    {
        if (block.timestamp > deadline) revert SignatureExpired();
        if (bytes(reason).length < 5) revert InvalidVoidReason();

        ReceiptRecord storage receipt = _receipts[receiptHash];
        if (receipt.receiptHash == bytes32(0)) {
            revert ReceiptNotFound(receiptHash);
        }
        if (receipt.status == Status.Voided) {
            revert ReceiptAlreadyVoided(receiptHash);
        }

        address caller = msg.sender;
        if (caller != receipt.merchant && caller != owner()) {
            revert UnauthorizedMerchant();
        }

        uint256 nonce = userNonces[caller];
        bytes32 structHash =
            keccak256(abi.encode(VOID_RECEIPT_TYPEHASH, caller, receiptHash, keccak256(bytes(reason)), nonce, deadline));
        bytes32 digest = _hashTypedDataV4(structHash);
        if (ECDSA.recover(digest, signature) != backendSigner) {
            revert InvalidSignature();
        }

        userNonces[caller] = nonce + 1;
        uint40 timestamp = uint40(block.timestamp);

        receipt.status = Status.Voided;
        receipt.voidedAt = timestamp;

        emit ReceiptVoided(receiptHash, receipt.merchant, reason, timestamp);
    }

    /**
     * @notice Configures a new backend signer key. Can only be called by the contract owner.
     * @param _newBackendSigner The new backend signer address.
     */
    function setBackendSigner(address _newBackendSigner) external onlyOwner {
        if (_newBackendSigner == address(0)) {
            revert InvalidBackendSigner();
        }
        address oldSigner = backendSigner;
        backendSigner = _newBackendSigner;
        emit BackendSignerChanged(oldSigner, _newBackendSigner);
    }

    /**
     * @notice Retrieves receipt record details.
     * @param receiptHash The cryptographic hash of the receipt.
     * @return The ReceiptRecord structure.
     */
    function getReceipt(bytes32 receiptHash) external view returns (ReceiptRecord memory) {
        ReceiptRecord memory receipt = _receipts[receiptHash];
        if (receipt.receiptHash == bytes32(0)) {
            revert ReceiptNotFound(receiptHash);
        }
        return receipt;
    }

    /**
     * @notice Retrieves batch record details.
     * @param merkleRoot The Merkle root hash of the batch.
     * @return The BatchRecord structure.
     */
    function getBatch(bytes32 merkleRoot) external view returns (BatchRecord memory) {
        BatchRecord memory batch = _batches[merkleRoot];
        if (batch.merkleRoot == bytes32(0)) {
            revert BatchNotFound(merkleRoot);
        }
        return batch;
    }

    /**
     * @notice Computes the domain-tagged double-hashed leaf for a receipt issuance record.
     */
    function computeReceiptLeaf(bytes32 receiptHash) public pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(RECEIPT_LEAF_DOMAIN, receiptHash))));
    }

    /**
     * @notice Computes the domain-tagged double-hashed leaf for a receipt void record.
     */
    function computeVoidLeaf(bytes32 voidPayloadHash) public pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(VOID_LEAF_DOMAIN, voidPayloadHash))));
    }

    /**
     * @notice Verifies whether a receipt issuance leaf is cryptographically included in an anchored batch.
     * @dev Double-hashes with RECEIPT_LEAF_DOMAIN and rejects empty proofs on multi-leaf batches.
     */
    function verifyReceiptProof(bytes32 receiptHash, bytes32[] calldata proof, bytes32 merkleRoot)
        external
        view
        returns (bool)
    {
        BatchRecord storage batch = _batches[merkleRoot];
        if (batch.merkleRoot == bytes32(0) || (proof.length == 0 && batch.recordCount > 1)) {
            return false;
        }
        return MerkleProof.verify(proof, merkleRoot, computeReceiptLeaf(receiptHash));
    }

    /**
     * @notice Verifies whether a receipt void payload hash is cryptographically included in an anchored batch.
     * @dev Double-hashes with VOID_LEAF_DOMAIN and rejects empty proofs on multi-leaf batches.
     */
    function verifyVoidProof(bytes32 voidPayloadHash, bytes32[] calldata proof, bytes32 merkleRoot)
        external
        view
        returns (bool)
    {
        BatchRecord storage batch = _batches[merkleRoot];
        if (batch.merkleRoot == bytes32(0) || (proof.length == 0 && batch.recordCount > 1)) {
            return false;
        }
        return MerkleProof.verify(proof, merkleRoot, computeVoidLeaf(voidPayloadHash));
    }

    /**
     * @notice Verifies whether a precomputed domain-tagged leaf hash is included in an anchored batch.
     * @dev Rejects empty proofs on multi-leaf batches to prevent root-as-leaf spoofing.
     */
    function verifyProof(bytes32 leaf, bytes32[] calldata proof, bytes32 merkleRoot) external view returns (bool) {
        BatchRecord storage batch = _batches[merkleRoot];
        if (batch.merkleRoot == bytes32(0) || (proof.length == 0 && batch.recordCount > 1)) {
            return false;
        }
        return MerkleProof.verify(proof, merkleRoot, leaf);
    }

    // --- UUPS Upgrade Authorization ---
    function _authorizeUpgrade(address newImplementation) internal override onlyOwner {
        if (msg.value != 0) revert UnexpectedEthValue();
        newImplementation;
    }

    // --- Storage Gap for Future Upgrades (50 - 1 used by _batches) ---
    uint256[49] private __gap;
}
