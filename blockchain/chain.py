import json
import os
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Any
from hash_lib import sha256_hex
from .merkle import compute_merkle_root, get_merkle_proof, verify_merkle_proof

DIFFICULTY_PREFIX = "00"
MINING_REWARD = 50

@dataclass
class Block:
    index: int
    timestamp: str
    previous_hash: str
    merkle_root: str
    miner: str
    nonce: int
    records: list[str]
    block_hash: str = ""

    def compute_hash(self) -> str:
        header_payload = (
            f"{self.index}|{self.timestamp}|{self.previous_hash}|"
            f"{self.merkle_root}|{self.miner}|{self.nonce}"
        )
        return sha256_hex(header_payload)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Block":
        return cls(
            index=int(data["index"]),
            timestamp=str(data["timestamp"]),
            previous_hash=str(data["previous_hash"]),
            merkle_root=str(data["merkle_root"]),
            miner=str(data["miner"]),
            nonce=int(data["nonce"]),
            records=list(data["records"]),
            block_hash=str(data["block_hash"]),
        )
    
class Blockchain:
    def __init__(self, filepath: str = "chain.json") -> None:
        self.filepath = filepath
        self.blocks: list[Block] = []
        self.pending_records: list[str] = []
        self._init_or_load()

    def _init_or_load(self) -> None:
        if not os.path.exists(self.filepath):
            genesis = self._create_genesis_block()
            self.blocks = [genesis]
            self.pending_records = []
            self.save()
        else:
            self.load()

    def _create_genesis_block(self) -> Block:
        genesis_records = ["Genesis block - Blockchain Technologies 1"]
        merkle_root = compute_merkle_root(genesis_records)
        timestamp = datetime.now(timezone.utc).isoformat()
        genesis = Block(
            index=0,
            timestamp=timestamp,
            previous_hash="0" * 64,
            merkle_root=merkle_root,
            miner="Genesis",
            nonce=0,
            records=genesis_records,
        )
        genesis.block_hash = genesis.compute_hash()
        return genesis

    def load(self) -> None:
        if not os.path.exists(self.filepath):
            self._init_or_load()
            return
        with open(self.filepath, "r", encoding="utf-8") as f:
            raw = json.load(f)
        self.blocks = [Block.from_dict(item) for item in raw.get("blocks", [])]
        self.pending_records = list(raw.get("pending_records", []))

    def save(self) -> None:
        payload = {
            "blocks": [block.to_dict() for block in self.blocks],
            "pending_records": self.pending_records,
        }
        tmp_path = f"{self.filepath}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
        os.replace(tmp_path, self.filepath)

    def add_record(self, record: str) -> None:
        self.load()
        cleaned = record.strip()
        if not cleaned:
            raise ValueError("Record cannot be empty.")
        self.pending_records.append(cleaned)
        self.save()
    def get_pending_records(self) -> list[str]:
        self.load()
        return list(self.pending_records)

    def get_blocks(self) -> list[Block]:
        self.load()
        return list(self.blocks)
    def mine_block(self, miner_name: str) -> Block:
        self.load()
        reward_record = f"reward -> {miner_name}: {MINING_REWARD}"
        block_records = [reward_record] + self.pending_records
        merkle_root = compute_merkle_root(block_records)
        previous_block = self.blocks[-1]
        new_index = previous_block.index + 1
        timestamp = datetime.now(timezone.utc).isoformat()
        nonce = 0
        candidate = Block(
            index=new_index,
            timestamp=timestamp,
            previous_hash=previous_block.block_hash,
            merkle_root=merkle_root,
            miner=miner_name,
            nonce=nonce,
            records=block_records,
        )
        while True:
            candidate.nonce = nonce
            digest = candidate.compute_hash()
            if digest.startswith(DIFFICULTY_PREFIX):
                candidate.block_hash = digest
                break
            nonce += 1

        self.blocks.append(candidate)
        self.pending_records = []
        self.save()
        return candidate
    def verify_chain(self) -> tuple[bool, str]:
        self.load()
        if not self.blocks:
            return False, "Blockchain is empty"
        for i, block in enumerate(self.blocks):
            if block.index != i:
                return False, f"Block {i}: wrong block index (found {block.index})"

            if i == 0:
                if block.previous_hash != "0" * 64:
                    return False, "Block 0: invalid genesis previous hash"
            else:
                expected_prev = self.blocks[i - 1].block_hash
                if block.previous_hash != expected_prev:
                    return False, f"Block {i}: previous hash mismatch"
            recomputed_merkle = compute_merkle_root(block.records)
            if block.merkle_root != recomputed_merkle:
                return False, f"Block {i}: wrong Merkle root"
            recomputed_hash = block.compute_hash()

            if block.block_hash != recomputed_hash:
                return False, f"Block {i}: wrong block hash"
            
            if i > 0 and not block.block_hash.startswith(DIFFICULTY_PREFIX):
                return False, f"Block {i}: block hash does not start with {DIFFICULTY_PREFIX}"
        return True, "Blockchain is valid"

    def check_record_with_proof(
        self, block_index: int, record_index: int
    ) -> tuple[bool, str, list[dict[str, str]], str]:
        self.load()
        if block_index < 0 or block_index >= len(self.blocks):
            raise IndexError("Block index out of range.")
        block = self.blocks[block_index]
        if record_index < 0 or record_index >= len(block.records):
            raise IndexError("Record index out of range.")
        record = block.records[record_index]
        proof = get_merkle_proof(block.records, record_index)
        is_valid = verify_merkle_proof(record, proof, block.merkle_root)
        return is_valid, record, proof, block.merkle_root