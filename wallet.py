import json
import os
from crypto_utils import generate_keys, hex_to_key, key_to_hex, short_address


class Wallet:
    def __init__(self, filepath: str = "wallet.json") -> None:
        self.filepath = filepath
        self.accounts: dict[str, dict[str, str]] = {}
        if os.path.exists(self.filepath):
            self.load()

    def load(self) -> None:
        with open(self.filepath, "r", encoding="utf-8") as f:
            self.accounts = json.load(f)

    def save(self) -> None:
        tmp_path = f"{self.filepath}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(self.accounts, f, indent=2, ensure_ascii=False)
        os.replace(tmp_path, self.filepath)

    def create_account(self, name: str, bits: int = 512) -> str:
        pub, priv = generate_keys(bits=bits)
        pub_hex = key_to_hex(pub)
        self.accounts[pub_hex] = {
            "name": name,
            "public_key": pub_hex,
            "private_key": key_to_hex(priv),
        }
        self.save()
        return pub_hex

    def has_key(self, address: str) -> bool:
        return address in self.accounts

    def get_private_key(self, address: str) -> tuple[int, int] | None:
        info = self.accounts.get(address)
        return hex_to_key(info["private_key"]) if info else None

    def find_by_name(self, name: str) -> str | None:
        target = name.strip().lower()
        for addr, info in self.accounts.items():
            if info["name"].lower() == target:
                return addr
        return None

    def get_balance(self, address: str, utxo_set: dict) -> tuple[int, int]:
        available = 0
        locked = 0
        for out in utxo_set.values():
            if out["address"] == address:
                if out.get("locked", False):
                    locked += out["amount"]
                else:
                    available += out["amount"]
        return available, locked