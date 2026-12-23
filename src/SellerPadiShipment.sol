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
 * @title SellerPadiShipment
 * @notice A decentralized UUPS-upgradeable shipment verification and chain of custody registry.
 * @dev V2 adds distinct EIP-712 typehashes per action (eliminating cross-function replay), batch hashes commitment,
 *      domain-tagged double-hashed Merkle leaf verification, salted packageHash support (with legacy fallback),
 *      bytes32(0) packageId rejection, Ownable2StepUpgradeable (renounceOwnership disabled), and PausableUpgradeable.
 *      All new base contracts use ERC-7201 namespaced storage so linear slots 0..52 remain unchanged from V1.
 */
contract SellerPadiShipment is
    Initializable,
    UUPSUpgradeable,
    Ownable2StepUpgradeable,
    EIP712Upgradeable,
    PausableUpgradeable
{
    // --- Constants (not stored in contract slots) ---
    bytes32 public constant REGISTER_SHIPMENT_TYPEHASH = keccak256(
        "RegisterShipment(address shipper,bytes32 packageId,bytes32 packageHash,uint256 nonce,uint256 deadline)"
    );
    bytes32 public constant ANCHOR_SHIPMENT_BATCH_TYPEHASH = keccak256(
        "AnchorShipmentBatch(address relayer,bytes32 merkleRoot,bytes32 hashesHash,uint256 recordCount,uint256 nonce,uint256 deadline)"
    );
    bytes32 public constant LOG_HANDOVER_TYPEHASH =
        keccak256("LogHandover(address operator,bytes32 packageId,address nextHandler,uint256 nonce,uint256 deadline)");
    bytes32 public constant VERIFY_DELIVERY_TYPEHASH = keccak256(
        "VerifyDelivery(address caller,bytes32 packageId,bytes32 secretHash,bytes32 salt,uint256 nonce,uint256 deadline)"
    );
    bytes32 public constant DISPUTE_DELIVERY_TYPEHASH =
        keccak256("DisputeDelivery(address caller,bytes32 packageId,bytes32 reasonHash,uint256 nonce,uint256 deadline)");
    bytes32 public constant HANDOVER_RETURN_TYPEHASH =
        keccak256("HandoverReturn(address caller,bytes32 packageId,address rider,uint256 nonce,uint256 deadline)");
    bytes32 public constant CONFIRM_STORE_RETURN_TYPEHASH =
        keccak256("ConfirmStoreReturn(address caller,bytes32 packageId,uint256 nonce,uint256 deadline)");
    bytes32 public constant RESOLVE_DISPUTE_TYPEHASH = keccak256(
        "ResolveDispute(address caller,bytes32 packageId,bytes32 resolutionHash,uint256 nonce,uint256 deadline)"
    );
    bytes32 public constant REDISPATCH_SHIPMENT_TYPEHASH = keccak256(
        "RedispatchShipment(address caller,bytes32 packageId,bytes32 newPackageHash,address nextHandler,uint256 nonce,uint256 deadline)"
    );

    bytes32 public constant SHIPMENT_LEAF_DOMAIN = keccak256("SELLERPADI_SHIPMENT_V2");
    bytes32 public constant MILESTONE_LEAF_DOMAIN = keccak256("SELLERPADI_MILESTONE_V2");

    // --- Enums (keep Delivered at index 2 for V1 storage compatibility) ---
    enum Status {
        Created,
        InTransit,
        Delivered,
        Verified,
        Disputed,
        ReturnTransit,
        ReturnedToStore,
        Resolved
    }

    // --- Structs (unchanged from V1) ---
    struct Shipment {
        bytes32 packageId;
        bytes32 packageHash; // Salted keccak256(abi.encode(packageId, innerSecret, salt)) or legacy packed hash
        address shipper;
        address currentHandler;
        Status status;
        uint40 lastUpdated;
    }

    struct BatchRecord {
        bytes32 merkleRoot; // keccak256 root of the Merkle tree of batched package dispatch hashes
        address relayer; // Address of the relayer submitting the batch
        uint32 recordCount; // Number of shipments anchored in this batch
        uint40 anchoredAt; // Block timestamp when the batch was anchored
    }

    // --- State Variables (linear slots 0..3 identical to V1) ---
    address public backendSigner;
    mapping(bytes32 => Shipment) private _shipments;
    mapping(address => uint256) public userNonces;
    mapping(bytes32 => BatchRecord) private _batches;

    // --- Events ---
    event ShipmentRegistered(
        bytes32 indexed packageId, address indexed shipper, bytes32 packageHash, uint256 timestamp
    );
    event ShipmentHandover(bytes32 indexed packageId, address indexed nextHandler, uint256 timestamp);
    event ShipmentVerified(bytes32 indexed packageId, uint256 timestamp);
    event ShipmentDisputed(bytes32 indexed packageId, string reason, uint256 timestamp);
    event ShipmentReturnHandover(bytes32 indexed packageId, address indexed returnHandler, uint256 timestamp);
    event ShipmentReturnedToStore(bytes32 indexed packageId, address indexed storeBranch, uint256 timestamp);
    event ShipmentResolved(bytes32 indexed packageId, string resolutionType, uint256 timestamp);
    event ShipmentRedispatched(
        bytes32 indexed packageId, bytes32 newPackageHash, address indexed nextHandler, uint256 timestamp
    );
    event ShipmentBatchAnchored(
        bytes32 indexed merkleRoot, address indexed relayer, bytes32[] hashes, uint256 timestamp
    );
    event BackendSignerChanged(address indexed oldSigner, address indexed newSigner);

    // --- Custom Errors ---
    error ShipmentNotFound(bytes32 packageId);
    error ShipmentAlreadyExists(bytes32 packageId);
    error BatchAlreadyExists(bytes32 merkleRoot);
    error BatchNotFound(bytes32 merkleRoot);
    error BatchLimitExceeded(uint256 count, uint256 maxLimit);
    error InvalidStatusTransition(bytes32 packageId, Status currentStatus, Status targetStatus);
    error InvalidPackageId();
    error InvalidPackageHash();
    error InvalidMerkleRoot();
    error InvalidRecordCount();
    error InvalidShipperAddress();
    error InvalidHandlerAddress();
    error InvalidBackendSigner();
    error InvalidReason();
    error InvalidResolutionType();
    error SignatureExpired();
    error InvalidSignature();
    error InvalidSecret();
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
        __EIP712_init("SellerPadiShipment", "2");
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
        __EIP712_init("SellerPadiShipment", "2");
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
     * @notice Pauses state-changing shipment operations in an emergency.
     */
    function pause() external onlyOwner {
        _pause();
    }

    /**
     * @notice Resumes state-changing shipment operations.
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
     * @notice Registers a new shipment with EIP-712 witness signature validation.
     * @param packageId The unique non-zero ID of the package.
     * @param packageHash The salted hash (or legacy packed hash) of the scratch-off secret.
     * @param deadline The signature expiration timestamp.
     * @param signature The EIP-712 signature from the backend signer.
     */
    function registerShipment(bytes32 packageId, bytes32 packageHash, uint256 deadline, bytes calldata signature)
        external
        whenNotPaused
    {
        if (block.timestamp > deadline) revert SignatureExpired();
        if (packageId == bytes32(0)) revert InvalidPackageId();
        if (packageHash == bytes32(0)) revert InvalidPackageHash();
        if (_shipments[packageId].packageId != bytes32(0)) {
            revert ShipmentAlreadyExists(packageId);
        }

        address shipper = msg.sender;
        uint256 nonce = userNonces[shipper];
        bytes32 structHash =
            keccak256(abi.encode(REGISTER_SHIPMENT_TYPEHASH, shipper, packageId, packageHash, nonce, deadline));
        bytes32 digest = _hashTypedDataV4(structHash);
        if (ECDSA.recover(digest, signature) != backendSigner) {
            revert InvalidSignature();
        }

        userNonces[shipper] = nonce + 1;
        uint40 timestamp = uint40(block.timestamp);

        _shipments[packageId] = Shipment({
            packageId: packageId,
            packageHash: packageHash,
            shipper: shipper,
            currentHandler: address(0),
            status: Status.Created,
            lastUpdated: timestamp
        });

        emit ShipmentRegistered(packageId, shipper, packageHash, timestamp);
    }

    /**
     * @notice Universal logistics Merkle batch anchor with signed calldata hashes commitment.
     * @dev Binds keccak256(abi.encodePacked(hashes)) into the EIP-712 witness digest to prevent log spoofing.
     */
    function anchorShipmentBatch(
        bytes32 merkleRoot,
        bytes32[] calldata hashes,
        uint256 deadline,
        bytes calldata signature
    ) external whenNotPaused {
        if (block.timestamp > deadline) revert SignatureExpired();
        if (merkleRoot == bytes32(0)) revert InvalidMerkleRoot();
        uint256 rawLength = hashes.length;
        if (rawLength == 0) revert InvalidRecordCount();
        if (rawLength > 200) revert BatchLimitExceeded(rawLength, 200);
        if (_batches[merkleRoot].merkleRoot != bytes32(0)) {
            revert BatchAlreadyExists(merkleRoot);
        }

        uint256 nonce = userNonces[msg.sender];
        if (
            ECDSA.recover(
                _hashTypedDataV4(
                    keccak256(
                        abi.encode(
                            ANCHOR_SHIPMENT_BATCH_TYPEHASH,
                            msg.sender,
                            merkleRoot,
                            keccak256(abi.encodePacked(hashes)),
                            rawLength,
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
            recordCount: uint32(rawLength),
            anchoredAt: timestamp
        });

        emit ShipmentBatchAnchored(merkleRoot, msg.sender, hashes, timestamp);
    }

    /**
     * @notice Logs a dispatch rider / delivery handover milestone with EIP-712 signature verification.
     */
    function logHandover(bytes32 packageId, address nextHandler, uint256 deadline, bytes calldata signature)
        external
        whenNotPaused
    {
        if (block.timestamp > deadline) revert SignatureExpired();
        if (nextHandler == address(0)) revert InvalidHandlerAddress();

        Shipment storage shipment = _shipments[packageId];
        if (shipment.packageId == bytes32(0)) {
            revert ShipmentNotFound(packageId);
        }
        if (shipment.status != Status.Created) {
            revert InvalidStatusTransition(packageId, shipment.status, Status.InTransit);
        }

        address operator = msg.sender;
        uint256 nonce = userNonces[operator];
        bytes32 structHash =
            keccak256(abi.encode(LOG_HANDOVER_TYPEHASH, operator, packageId, nextHandler, nonce, deadline));
        bytes32 digest = _hashTypedDataV4(structHash);
        if (ECDSA.recover(digest, signature) != backendSigner) {
            revert InvalidSignature();
        }

        userNonces[operator] = nonce + 1;
        uint40 timestamp = uint40(block.timestamp);

        shipment.currentHandler = nextHandler;
        shipment.status = Status.InTransit;
        shipment.lastUpdated = timestamp;

        emit ShipmentHandover(packageId, nextHandler, timestamp);
    }

    /**
     * @notice Verifies delivery by supplying the scratch-off secret and optional 256-bit salt.
     * @dev When salt == bytes32(0), checks legacy keccak256(abi.encodePacked(packageId, innerSecret)).
     *      When salt != bytes32(0), checks salted keccak256(abi.encode(packageId, innerSecret, salt)).
     */
    function verifyDelivery(
        bytes32 packageId,
        string calldata innerSecret,
        bytes32 salt,
        uint256 deadline,
        bytes calldata signature
    ) external whenNotPaused {
        if (block.timestamp > deadline) revert SignatureExpired();

        Shipment storage shipment = _shipments[packageId];
        if (shipment.packageId == bytes32(0)) {
            revert ShipmentNotFound(packageId);
        }
        if (shipment.status != Status.InTransit) {
            revert InvalidStatusTransition(packageId, shipment.status, Status.Verified);
        }

        bytes32 computedHash = salt == bytes32(0)
            ? keccak256(abi.encodePacked(packageId, innerSecret))
            : keccak256(abi.encode(packageId, innerSecret, salt));
        if (computedHash != shipment.packageHash) {
            revert InvalidSecret();
        }

        uint256 nonce = userNonces[msg.sender];
        if (
            ECDSA.recover(
                _hashTypedDataV4(
                    keccak256(
                        abi.encode(
                            VERIFY_DELIVERY_TYPEHASH,
                            msg.sender,
                            packageId,
                            keccak256(bytes(innerSecret)),
                            salt,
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

        shipment.status = Status.Verified;
        shipment.lastUpdated = timestamp;

        emit ShipmentVerified(packageId, timestamp);
    }

    /**
     * @notice Disputes package delivery (e.g. tampered sticker or empty package).
     */
    function disputeDelivery(bytes32 packageId, string calldata reason, uint256 deadline, bytes calldata signature)
        external
        whenNotPaused
    {
        if (block.timestamp > deadline) revert SignatureExpired();
        if (bytes(reason).length < 5) revert InvalidReason();

        Shipment storage shipment = _shipments[packageId];
        if (shipment.packageId == bytes32(0)) {
            revert ShipmentNotFound(packageId);
        }
        if (shipment.status != Status.InTransit) {
            revert InvalidStatusTransition(packageId, shipment.status, Status.Disputed);
        }

        address caller = msg.sender;
        uint256 nonce = userNonces[caller];
        bytes32 structHash = keccak256(
            abi.encode(DISPUTE_DELIVERY_TYPEHASH, caller, packageId, keccak256(bytes(reason)), nonce, deadline)
        );
        bytes32 digest = _hashTypedDataV4(structHash);
        if (ECDSA.recover(digest, signature) != backendSigner) {
            revert InvalidSignature();
        }

        userNonces[caller] = nonce + 1;
        uint40 timestamp = uint40(block.timestamp);

        shipment.status = Status.Disputed;
        shipment.lastUpdated = timestamp;

        emit ShipmentDisputed(packageId, reason, timestamp);
    }

    /**
     * @notice Hands a disputed package back to a dispatch rider for return transit.
     */
    function handoverReturn(bytes32 packageId, address rider, uint256 deadline, bytes calldata signature)
        external
        whenNotPaused
    {
        if (block.timestamp > deadline) revert SignatureExpired();
        if (rider == address(0)) revert InvalidHandlerAddress();

        Shipment storage shipment = _shipments[packageId];
        if (shipment.packageId == bytes32(0)) {
            revert ShipmentNotFound(packageId);
        }
        if (shipment.status != Status.Disputed && shipment.status != Status.ReturnTransit) {
            revert InvalidStatusTransition(packageId, shipment.status, Status.ReturnTransit);
        }
        if (rider == shipment.currentHandler) revert InvalidHandlerAddress();

        address caller = msg.sender;
        uint256 nonce = userNonces[caller];
        bytes32 structHash = keccak256(abi.encode(HANDOVER_RETURN_TYPEHASH, caller, packageId, rider, nonce, deadline));
        bytes32 digest = _hashTypedDataV4(structHash);
        if (ECDSA.recover(digest, signature) != backendSigner) {
            revert InvalidSignature();
        }

        userNonces[caller] = nonce + 1;
        uint40 timestamp = uint40(block.timestamp);

        shipment.currentHandler = rider;
        shipment.status = Status.ReturnTransit;
        shipment.lastUpdated = timestamp;

        emit ShipmentReturnHandover(packageId, rider, timestamp);
    }

    /**
     * @notice Confirms physical receipt of a returned package at the merchant's store branch.
     */
    function confirmStoreReturn(bytes32 packageId, uint256 deadline, bytes calldata signature) external whenNotPaused {
        if (block.timestamp > deadline) revert SignatureExpired();

        Shipment storage shipment = _shipments[packageId];
        if (shipment.packageId == bytes32(0)) {
            revert ShipmentNotFound(packageId);
        }
        if (shipment.status != Status.ReturnTransit) {
            revert InvalidStatusTransition(packageId, shipment.status, Status.ReturnedToStore);
        }

        address caller = msg.sender;
        uint256 nonce = userNonces[caller];
        bytes32 structHash = keccak256(abi.encode(CONFIRM_STORE_RETURN_TYPEHASH, caller, packageId, nonce, deadline));
        bytes32 digest = _hashTypedDataV4(structHash);
        if (ECDSA.recover(digest, signature) != backendSigner) {
            revert InvalidSignature();
        }

        userNonces[caller] = nonce + 1;
        uint40 timestamp = uint40(block.timestamp);

        shipment.currentHandler = shipment.shipper;
        shipment.status = Status.ReturnedToStore;
        shipment.lastUpdated = timestamp;

        emit ShipmentReturnedToStore(packageId, shipment.shipper, timestamp);
    }

    /**
     * @notice Concludes dispute settlement at the store (Path A: refund issued / goods restocked).
     */
    function resolveDispute(
        bytes32 packageId,
        string calldata resolutionType,
        uint256 deadline,
        bytes calldata signature
    ) external whenNotPaused {
        if (block.timestamp > deadline) revert SignatureExpired();
        if (bytes(resolutionType).length == 0) revert InvalidResolutionType();

        Shipment storage shipment = _shipments[packageId];
        if (shipment.packageId == bytes32(0)) {
            revert ShipmentNotFound(packageId);
        }
        if (shipment.status != Status.ReturnedToStore) {
            revert InvalidStatusTransition(packageId, shipment.status, Status.Resolved);
        }

        address caller = msg.sender;
        uint256 nonce = userNonces[caller];
        bytes32 structHash = keccak256(
            abi.encode(RESOLVE_DISPUTE_TYPEHASH, caller, packageId, keccak256(bytes(resolutionType)), nonce, deadline)
        );
        bytes32 digest = _hashTypedDataV4(structHash);
        if (ECDSA.recover(digest, signature) != backendSigner) {
            revert InvalidSignature();
        }

        userNonces[caller] = nonce + 1;
        uint40 timestamp = uint40(block.timestamp);

        shipment.status = Status.Resolved;
        shipment.lastUpdated = timestamp;

        emit ShipmentResolved(packageId, resolutionType, timestamp);
    }

    /**
     * @notice Re-dispatches a replacement package from the store with a fresh scratch-off PIN (Path B).
     */
    function redispatchShipment(
        bytes32 packageId,
        bytes32 newPackageHash,
        address nextHandler,
        uint256 deadline,
        bytes calldata signature
    ) external whenNotPaused {
        if (block.timestamp > deadline) revert SignatureExpired();
        if (newPackageHash == bytes32(0)) revert InvalidPackageHash();
        if (nextHandler == address(0)) revert InvalidHandlerAddress();

        Shipment storage shipment = _shipments[packageId];
        if (shipment.packageId == bytes32(0)) {
            revert ShipmentNotFound(packageId);
        }
        if (shipment.status != Status.ReturnedToStore) {
            revert InvalidStatusTransition(packageId, shipment.status, Status.InTransit);
        }

        address caller = msg.sender;
        uint256 nonce = userNonces[caller];
        bytes32 structHash = keccak256(
            abi.encode(REDISPATCH_SHIPMENT_TYPEHASH, caller, packageId, newPackageHash, nextHandler, nonce, deadline)
        );
        bytes32 digest = _hashTypedDataV4(structHash);
        if (ECDSA.recover(digest, signature) != backendSigner) {
            revert InvalidSignature();
        }

        userNonces[caller] = nonce + 1;
        uint40 timestamp = uint40(block.timestamp);

        shipment.packageHash = newPackageHash;
        shipment.currentHandler = nextHandler;
        shipment.status = Status.InTransit;
        shipment.lastUpdated = timestamp;

        emit ShipmentRedispatched(packageId, newPackageHash, nextHandler, timestamp);
    }

    /**
     * @notice Configures a new backend signer key. Can only be called by the owner.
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
     * @notice Retrieves shipment details.
     */
    function getShipment(bytes32 packageId) external view returns (Shipment memory) {
        Shipment memory shipment = _shipments[packageId];
        if (shipment.packageId == bytes32(0)) {
            revert ShipmentNotFound(packageId);
        }
        return shipment;
    }

    /**
     * @notice Retrieves batch record details.
     */
    function getBatch(bytes32 merkleRoot) external view returns (BatchRecord memory) {
        BatchRecord memory batch = _batches[merkleRoot];
        if (batch.merkleRoot == bytes32(0)) {
            revert BatchNotFound(merkleRoot);
        }
        return batch;
    }

    /**
     * @notice Computes the domain-tagged double-hashed leaf for a shipment dispatch commitment.
     */
    function computeShipmentLeaf(bytes32 packageHash) public pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(SHIPMENT_LEAF_DOMAIN, packageHash))));
    }

    /**
     * @notice Computes the domain-tagged double-hashed leaf for a shipment milestone payload hash.
     */
    function computeMilestoneLeaf(bytes32 milestonePayloadHash) public pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(MILESTONE_LEAF_DOMAIN, milestonePayloadHash))));
    }

    /**
     * @notice Verifies whether a shipment dispatch leaf is cryptographically included in an anchored batch.
     * @dev Double-hashes with SHIPMENT_LEAF_DOMAIN and rejects empty proofs on multi-leaf batches.
     */
    function verifyShipmentProof(bytes32 packageHash, bytes32[] calldata proof, bytes32 merkleRoot)
        external
        view
        returns (bool)
    {
        BatchRecord storage batch = _batches[merkleRoot];
        if (batch.merkleRoot == bytes32(0) || (proof.length == 0 && batch.recordCount > 1)) {
            return false;
        }
        return MerkleProof.verify(proof, merkleRoot, computeShipmentLeaf(packageHash));
    }

    /**
     * @notice Verifies whether a milestone leaf is cryptographically included in an anchored batch.
     * @dev Double-hashes with MILESTONE_LEAF_DOMAIN and rejects empty proofs on multi-leaf batches.
     */
    function verifyMilestoneProof(bytes32 milestonePayloadHash, bytes32[] calldata proof, bytes32 merkleRoot)
        external
        view
        returns (bool)
    {
        BatchRecord storage batch = _batches[merkleRoot];
        if (batch.merkleRoot == bytes32(0) || (proof.length == 0 && batch.recordCount > 1)) {
            return false;
        }
        return MerkleProof.verify(proof, merkleRoot, computeMilestoneLeaf(milestonePayloadHash));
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
