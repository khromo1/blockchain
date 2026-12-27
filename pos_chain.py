import json
import os
from datetime import datetime, timezone
from typing import Any
from assignment1_adapter import compute_merkle_root, sha256_hex
from crypto_utils import short_address
from signature import sign, verify


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_tx_signing_payload(tx: dict[str, Any]) -> str:
    refs = [
        {"tx_id": inp["tx_id"], "output_index": inp["output_index"]}
        for inp in tx["inputs"]
    ]
    return canonical_json(
        {
            "type": tx["type"],
            "inputs": refs,
            "outputs": tx["outputs"],
            "note": tx["note"],
        }
    )


def compute_tx_id(tx: dict[str, Any]) -> str:
    refs = [
        {"tx_id": inp["tx_id"], "output_index": inp["output_index"]}
        for inp in tx["inputs"]
    ]
    return sha256_hex(
        canonical_json(
            {
                "type": tx["type"],
                "inputs": refs,
                "outputs": tx["outputs"],
                "note": tx["note"],
                "timestamp": tx["timestamp"],
            }
        )
    )


def create_coinbase_tx(
    tx_type: str,
    address: str,
    amount: int,
    locked: bool = False,
    note: str = "",
) -> dict[str, Any]:
    tx: dict[str, Any] = {
        "type": tx_type,
        "inputs": [],
        "outputs": [{"address": address, "amount": amount, "locked": locked}],
        "note": note,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    tx["id"] = compute_tx_id(tx)
    return tx


def create_signed_tx(
    tx_type: str,
    sender_addr: str,
    sender_priv_key: tuple[int, int],
    input_refs: list[tuple[str, int]],
    outputs: list[dict[str, Any]],
    note: str = "",
) -> dict[str, Any]:
    tx: dict[str, Any] = {
        "type": tx_type,
        "inputs": [{"tx_id": r[0], "output_index": r[1]} for r in input_refs],
        "outputs": outputs,
        "note": note,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    sig = sign(compute_tx_signing_payload(tx), sender_priv_key)
    for inp in tx["inputs"]:
        inp["signature"] = sig
        inp["sender"] = sender_addr
    tx["id"] = compute_tx_id(tx)
    return tx


def compute_block_hash(header: dict[str, Any]) -> str:
    header_no_sig = {k: v for k, v in header.items() if k != "signature"}
    return sha256_hex(canonical_json(header_no_sig))


def build_utxo_from_chain(blocks: list[dict[str, Any]]) -> dict[tuple[str, int], dict[str, Any]]:
    utxo: dict[tuple[str, int], dict[str, Any]] = {}
    for block in blocks:
        for tx in block["transactions"]:
            for inp in tx["inputs"]:
                utxo.pop((inp["tx_id"], inp["output_index"]), None)
            for idx, out in enumerate(tx["outputs"]):
                utxo[(tx["id"], idx)] = out
    return utxo


def get_stakes_from_utxo(utxo: dict[tuple[str, int], dict[str, Any]]) -> dict[str, int]:
    stakes: dict[str, int] = {}
    for out in utxo.values():
        if out.get("locked", False):
            addr = out["address"]
            stakes[addr] = stakes.get(addr, 0) + out["amount"]
    return stakes


def select_validator(
    prev_hash: str,
    block_number: int,
    utxo: dict[tuple[str, int], dict[str, Any]],
) -> str | None:
    stakes = get_stakes_from_utxo(utxo)
    total_stake = sum(stakes.values())
    if total_stake <= 0:
        return None
    seed = int(sha256_hex(f"{prev_hash}{block_number}"), 16)
    ticket = seed % total_stake
    running = 0
    for addr in sorted(stakes.keys()):
        running += stakes[addr]
        if running > ticket:
            return addr
    return sorted(stakes.keys())[-1]


def validate_transaction(
    tx: dict[str, Any],
    utxo: dict[tuple[str, int], dict[str, Any]],
    pending_txs: list[dict[str, Any]] | None = None,
) -> tuple[bool, str]:
    tx_type = tx.get("type")
    if tx_type not in ("genesis", "faucet", "reward", "transfer", "stake", "unstake"):
        return False, f"Unknown transaction type: {tx_type}"

    for out in tx.get("outputs", []):
        amt = out.get("amount")
        if not isinstance(amt, int) or isinstance(amt, bool) or amt <= 0:
            return False, "Amount must be a positive whole number"

    if tx_type in ("genesis", "faucet", "reward"):
        return True, "OK"

    if not tx.get("inputs"):
        return False, "Transaction must have at least one input"

    pending_used = {
        (pinp["tx_id"], pinp["output_index"])
        for ptx in (pending_txs or [])
        for pinp in ptx.get("inputs", [])
    }

    seen_in_tx: set[tuple[str, int]] = set()
    in_sum = 0
    sender_addr = None
    locked_spent = 0
    payload = compute_tx_signing_payload(tx)

    for inp in tx["inputs"]:
        ref = (inp["tx_id"], inp["output_index"])
        if ref in seen_in_tx:
            return False, f"Duplicate input {ref} inside the same transaction"
        if ref in pending_used:
            return False, f"Output {ref} is already used in a waiting transaction"
        seen_in_tx.add(ref)

        if ref not in utxo:
            return False, f"Input {ref} does not exist or is already spent"

        prev_out = utxo[ref]
        owner = prev_out["address"]
        if inp.get("sender", owner) != owner:
            return False, "Input does not belong to the sender"
        if sender_addr is None:
            sender_addr = owner
        elif owner != sender_addr:
            return False, "All inputs must belong to the same sender"

        sig = inp.get("signature")
        if not sig or not verify(payload, sig, owner):
            return False, "Invalid signature"

        if prev_out.get("locked", False):
            if tx_type in ("transfer", "stake"):
                return False, f"{tx_type} cannot spend a locked output"
            locked_spent += prev_out["amount"]

        in_sum += prev_out["amount"]

    out_sum = sum(out["amount"] for out in tx["outputs"])
    if in_sum != out_sum:
        return False, f"Sum of inputs ({in_sum}) does not equal sum of outputs ({out_sum})"

    if tx_type == "unstake":
        current_locked = sum(o["amount"] for o in utxo.values() if o.get("locked", False))
        new_locked = sum(o["amount"] for o in tx["outputs"] if o.get("locked", False))
        if current_locked - locked_spent + new_locked <= 0:
            return False, "Unstake would leave no locked coins in the system"

    return True, "OK"


class PosBlockchain:
    def __init__(self, filepath: str = "pos_chain.json") -> None:
        self.filepath = filepath
        self.blocks: list[dict[str, Any]] = []
        self.pending_txs: list[dict[str, Any]] = []
        self.known_names: dict[str, str] = {}
        if os.path.exists(self.filepath):
            self.load()

    def load(self) -> None:
        with open(self.filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
        self.blocks = data.get("blocks", [])
        self.pending_txs = data.get("pending_txs", [])
        self.known_names = data.get("known_names", {})

    def save(self) -> None:
        tmp_path = f"{self.filepath}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "blocks": self.blocks,
                    "pending_txs": self.pending_txs,
                    "known_names": self.known_names,
                },
                f,
                indent=2,
                ensure_ascii=False,
            )
        os.replace(tmp_path, self.filepath)

    def init_genesis(self, validator_name: str, validator_addr: str) -> None:
        if self.blocks:
            return
        self.known_names[validator_addr] = validator_name
        gen_tx = create_coinbase_tx("genesis", validator_addr, 50, locked=True, note="genesis stake")
        header = {
            "index": 0,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "previous_hash": "0" * 64,
            "merkle_root": compute_merkle_root([canonical_json(gen_tx)]),
            "validator": validator_addr,
        }
        block_hash = compute_block_hash(header)
        self.blocks.append({"header": header, "hash": block_hash, "transactions": [gen_tx]})
        self.save()

    def get_utxo(self) -> dict[tuple[str, int], dict[str, Any]]:
        self.load()
        return build_utxo_from_chain(self.blocks)

    def get_name(self, address: str) -> str:
        return self.known_names.get(address, short_address(address))

    def register_faucet(self, name: str, address: str) -> dict[str, Any]:
        self.load()
        self.known_names[address] = name
        tx = create_coinbase_tx("faucet", address, 100, locked=False, note=f"faucet for {name}")
        self.pending_txs.append(tx)
        self.save()
        return tx

    def add_transaction(self, tx: dict[str, Any]) -> tuple[bool, str]:
        self.load()
        utxo = build_utxo_from_chain(self.blocks)
        ok, reason = validate_transaction(tx, utxo, self.pending_txs)
        if not ok:
            return False, reason
        self.pending_txs.append(tx)
        self.save()
        return True, "Transaction added to waiting list"

    def create_block(self, wallet: Any) -> tuple[bool, Any]:
        self.load()
        last = self.blocks[-1]
        next_index = last["header"]["index"] + 1
        utxo = build_utxo_from_chain(self.blocks)
        chosen = select_validator(last["hash"], next_index, utxo)
        if chosen is None:
            return False, "No validators with locked stake"
        if not wallet.has_key(chosen):
            return False, f"Turn of {self.get_name(chosen)} ({short_address(chosen)}); key not in this wallet"

        reward_tx = create_coinbase_tx("reward", chosen, 10, locked=False, note=f"block {next_index} reward")
        txs = list(self.pending_txs) + [reward_tx]
        header = {
            "index": next_index,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "previous_hash": last["hash"],
            "merkle_root": compute_merkle_root([canonical_json(t) for t in txs]),
            "validator": chosen,
        }
        block_hash = compute_block_hash(header)
        priv_key = wallet.get_private_key(chosen)
        header["signature"] = sign(block_hash, priv_key)
        block = {"header": header, "hash": block_hash, "transactions": txs}
        self.blocks.append(block)
        self.pending_txs = []
        self.save()
        return True, block

    def verify_chain(self) -> tuple[bool, str]:
        self.load()
        if not self.blocks:
            return False, "Block 0: empty blockchain"

        utxo: dict[tuple[str, int], dict[str, Any]] = {}
        faucet_accounts: set[str] = set()
        genesis_validator = None

        for i, block in enumerate(self.blocks):
            header = block["header"]
            txs = block["transactions"]

            if header["index"] != i:
                return False, f"Block {i}: wrong block index {header['index']}"
            if i == 0 and header["previous_hash"] != "0" * 64:
                return False, "Block 0: invalid previous hash"
            if i > 0 and header["previous_hash"] != self.blocks[i - 1]["hash"]:
                return False, f"Block {i}: previous hash mismatch"
            if header["merkle_root"] != compute_merkle_root([canonical_json(t) for t in txs]):
                return False, f"Block {i}: invalid Merkle root"
            if block["hash"] != compute_block_hash(header):
                return False, f"Block {i}: invalid block hash"

            if i > 0:
                expected_val = select_validator(self.blocks[i - 1]["hash"], i, utxo)
                if header["validator"] != expected_val:
                    return False, f"Block {i}: wrong validator"
                sig = header.get("signature")
                if not sig or not verify(block["hash"], sig, header["validator"]):
                    return False, f"Block {i}: wrong validator signature"

            reward_count = 0
            for tx in txs:
                if tx.get("id") != compute_tx_id(tx):
                    return False, f"Block {i}: transaction id mismatch"
                tx_type = tx["type"]
                if i == 0:
                    if tx_type != "genesis" or len(txs) != 1:
                        return False, "Block 0: must contain exactly one genesis transaction"
                    genesis_validator = tx["outputs"][0]["address"]
                else:
                    if tx_type == "genesis":
                        return False, f"Block {i}: unexpected genesis transaction"
                    if tx_type == "faucet":
                        if len(tx["outputs"]) != 1 or tx["outputs"][0]["amount"] != 100:
                            return False, f"Block {i}: invalid faucet amount"
                        addr = tx["outputs"][0]["address"]
                        if addr == genesis_validator:
                            return False, f"Block {i}: starting validator cannot receive faucet"
                        if addr in faucet_accounts:
                            return False, f"Block {i}: duplicate faucet"
                        faucet_accounts.add(addr)
                    elif tx_type == "reward":
                        reward_count += 1
                        if len(tx["outputs"]) != 1 or tx["outputs"][0]["amount"] != 10:
                            return False, f"Block {i}: invalid reward amount"
                        if tx["outputs"][0]["address"] != header["validator"]:
                            return False, f"Block {i}: reward sent to wrong validator"
                    else:
                        ok, reason = validate_transaction(tx, utxo, pending_txs=None)
                        if not ok:
                            return False, f"Block {i}: {reason}"

                for inp in tx["inputs"]:
                    utxo.pop((inp["tx_id"], inp["output_index"]), None)
                for idx, out in enumerate(tx["outputs"]):
                    utxo[(tx["id"], idx)] = out

            if i > 0 and reward_count != 1:
                return False, f"Block {i}: expected exactly 1 reward transaction"

            total_coins = sum(o["amount"] for o in utxo.values())
            expected_total = 50 + 100 * len(faucet_accounts) + 10 * i
            if total_coins != expected_total:
                return False, f"Block {i}: total coins {total_coins} != expected {expected_total}"

        return True, "Blockchain is valid"