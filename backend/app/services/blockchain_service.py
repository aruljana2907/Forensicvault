from dotenv import load_dotenv
load_dotenv()

import os
import json
from pathlib import Path

from web3 import Web3
from web3.exceptions import Web3Exception


# ---------------------------------------------------------
# CONFIGURATION
# ---------------------------------------------------------

RPC_URL = os.getenv(
    "BLOCKCHAIN_RPC_URL",
    "http://127.0.0.1:8545"
)

CONTRACT_ADDRESS = os.getenv(
    "EVIDENCE_ANCHOR_ADDRESS"
)


# ---------------------------------------------------------
# CONTRACT ABI
# ---------------------------------------------------------

ABI_PATH = (
    Path(__file__).resolve().parents[3]
    / "blockchain"
    / "artifacts"
    / "contracts"
    / "EvidenceAnchor.sol"
    / "EvidenceAnchor.json"
)


# ---------------------------------------------------------
# WEB3 CONNECTION
# ---------------------------------------------------------

def get_web3():
    w3 = Web3(
        Web3.HTTPProvider(RPC_URL)
    )

    if not w3.is_connected():
        raise RuntimeError(
            "Cannot connect to local blockchain"
        )

    return w3


# ---------------------------------------------------------
# SMART CONTRACT
# ---------------------------------------------------------

def get_contract():

    if not CONTRACT_ADDRESS:
        raise RuntimeError(
            "EVIDENCE_ANCHOR_ADDRESS is missing"
        )

    if not ABI_PATH.exists():
        raise RuntimeError(
            f"Contract ABI not found: {ABI_PATH}"
        )

    with open(
        ABI_PATH,
        "r",
        encoding="utf-8"
    ) as f:
        artifact = json.load(f)

    w3 = get_web3()

    return w3.eth.contract(
        address=Web3.to_checksum_address(
            CONTRACT_ADDRESS
        ),
        abi=artifact["abi"]
    )


# ---------------------------------------------------------
# BLOCKCHAIN STATUS
# ---------------------------------------------------------

def blockchain_status():

    w3 = get_web3()

    return {
        "connected": True,
        "chain_id": w3.eth.chain_id,
        "block_number": w3.eth.block_number,
        "contract_address": CONTRACT_ADDRESS
    }


# ---------------------------------------------------------
# NORMALIZE HASH
# ---------------------------------------------------------

def normalize_hash(hash_value: str) -> str:

    if not hash_value:
        raise ValueError(
            "Merkle root / hash is empty"
        )

    hash_value = str(hash_value).strip()

    # Remove 0x prefix if present
    if hash_value.lower().startswith("0x"):
        hash_value = hash_value[2:]

    # SHA-256 / bytes32 = 32 bytes = 64 hex characters
    if len(hash_value) != 64:
        raise ValueError(
            "Merkle root must contain exactly "
            "64 hexadecimal characters"
        )

    # Validate hexadecimal characters
    try:
        bytes.fromhex(hash_value)
    except ValueError:
        raise ValueError(
            "Merkle root contains non-hexadecimal characters"
        )

    return "0x" + hash_value.lower()


# ---------------------------------------------------------
# ANCHOR EVIDENCE
# ---------------------------------------------------------

def anchor_evidence(
    merkle_root: str,
    case_number: str
):

    # Connect to blockchain
    w3 = get_web3()

    # Normalize and validate hash
    merkle_root = normalize_hash(
        merkle_root
    )

    # Get private key
    private_key = os.getenv(
        "BLOCKCHAIN_PRIVATE_KEY"
    )

    if not private_key:
        raise RuntimeError(
            "BLOCKCHAIN_PRIVATE_KEY is missing"
        )

    # Load smart contract
    contract = get_contract()

    # Create account
    account = w3.eth.account.from_key(
        private_key
    )

    # Get transaction nonce
    nonce = w3.eth.get_transaction_count(
        account.address
    )

    # Build, sign, and send transaction
    try:
        transaction = (
            contract.functions.anchorEvidence(
                bytes.fromhex(
                    merkle_root[2:]
                ),
                case_number
            )
            .build_transaction({
                "from": account.address,
                "nonce": nonce,
                "gas": 300000,
                "gasPrice": w3.eth.gas_price,
                "chainId": w3.eth.chain_id
            })
        )

        # Sign transaction
        signed_transaction = (
            w3.eth.account.sign_transaction(
                transaction,
                private_key
            )
        )

        # Send transaction
        transaction_hash = (
            w3.eth.send_raw_transaction(
                signed_transaction.raw_transaction
            )
        )

        # Wait for confirmation
        receipt = (
            w3.eth.wait_for_transaction_receipt(
                transaction_hash
            )
        )
    except Web3Exception as e:
        error_msg = str(e).lower()
        if "already anchored" in error_msg:
            raise RuntimeError(
                "This evidence set has already been anchored to the blockchain."
            ) from e
        raise

    if receipt.status == 0:
        raise RuntimeError(
            f"Transaction failed (status 0). Transaction hash: {transaction_hash.hex()}. "
            "The merkle root may already be anchored."
        )

    if receipt.status == 1:
        return {
            "success": True,
            "transaction_hash": transaction_hash.hex(),
            "block_number": receipt.blockNumber,
            "merkle_root": merkle_root,
            "case_number": case_number,
            "anchored_by": account.address
        }