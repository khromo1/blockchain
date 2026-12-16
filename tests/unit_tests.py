import json
import os
import sys
import tempfile
import unittest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)
from hash_lib import sha256_hex, avalanche_effect
from blockchain import compute_merkle_root, get_merkle_proof, verify_merkle_proof, Blockchain

class TestBlockchainAssignment(unittest.TestCase):
    def test_sha256_vectors(self) -> None:
        self.assertEqual(
            sha256_hex(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        self.assertEqual(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )

    def test_avalanche_effect(self) -> None:
        diff_bits = avalanche_effect("hello world", "hello worle")
        self.assertGreater(diff_bits, 80)
    def test_merkle_root_vectors(self) -> None:
        self.assertEqual(
            compute_merkle_root(["a", "b"]),
            "62af5c3cb8da3e4f25061e829ebeea5c7513c54949115b1acc225930a90154da",
        )
        self.assertEqual(
            compute_merkle_root(["a", "b", "c"]),
            "0bdf27bf7ec894ca7cadfe491ec1a3ece840f117989e8c5e9bd7086467bf6c38",
        )

    def test_merkle_proof(self) -> None:
        records = ["Alice -> Bob: 10", "Bob -> Carol: 5", "Carol -> Dave: 2"]
        root = compute_merkle_root(records)
        for idx, rec in enumerate(records):
            proof = get_merkle_proof(records, idx)
            self.assertTrue(verify_merkle_proof(rec, proof, root))
        proof_0 = get_merkle_proof(records, 0)
        self.assertFalse(verify_merkle_proof("Alice -> Bob: 999", proof_0, root))

    def test_mining_verification_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            chain_path = os.path.join(tmpdir, "chain.json")
            client1 = Blockchain(filepath=chain_path)
            client2 = Blockchain(filepath=chain_path)

            client1.add_record("Alice -> Bob: 30")
            client1.add_record("Bob -> Carol: 15")
            client1.add_record("Carol -> Alice: 5")
            b1 = client1.mine_block("Miner1")
            self.assertTrue(b1.block_hash.startswith("00"))

            valid, msg = client2.verify_chain()
            self.assertTrue(valid)
            self.assertEqual(msg, "Blockchain is valid")

            client2.add_record("Dave -> Eve: 12")
            b2 = client2.mine_block("Miner2")
            self.assertTrue(b2.block_hash.startswith("00"))

            valid, _ = client1.verify_chain()
            self.assertTrue(valid)

            with open(chain_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            data["blocks"][1]["records"][1] = "Alice -> Bob: 3000"
            with open(chain_path, "w", encoding="utf-8") as f:
                json.dump(data, f)

            valid, err_msg = client1.verify_chain()
            self.assertFalse(valid)
            self.assertIn("Block 1", err_msg)
if __name__ == "__main__":
    unittest.main()