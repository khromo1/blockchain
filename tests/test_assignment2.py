import copy
import os
import tempfile
import unittest

from crypto_utils import decrypt, encrypt, generate_keys
from pos_chain import PosBlockchain, create_signed_tx
from signature import sign, verify
from wallet import Wallet


class TestAssignment2(unittest.TestCase):
    def test_rsa_example_and_signature_cases(self) -> None:
        self.assertEqual(decrypt(encrypt(65, (17, 3233)), (2753, 3233)), 65)
        pub1, priv1 = generate_keys(512)
        pub2, _ = generate_keys(512)
        sig = sign("Alice -> Bob: 30", priv1)
        self.assertTrue(verify("Alice -> Bob: 30", sig, pub1))
        self.assertFalse(verify("Alice -> Bob: 300", sig, pub1))
        self.assertFalse(verify("Alice -> Bob: 30", sig, pub2))

    def test_scenario_and_four_attacks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bc_path = os.path.join(tmp, "pos_chain.json")
            w_path = os.path.join(tmp, "wallet.json")
            bc = PosBlockchain(bc_path)
            w = Wallet(w_path)

            victor = w.create_account("Victor")
            bc.init_genesis("Victor", victor)
            alice = w.create_account("Alice")
            bob = w.create_account("Bob")
            bc.register_faucet("Alice", alice)
            bc.register_faucet("Bob", bob)
            self.assertTrue(bc.create_block(w)[0])

            utxo = bc.get_utxo()
            a_ref = next(k for k, v in utxo.items() if v["address"] == alice)
            tx = create_signed_tx(
                "transfer",
                alice,
                w.get_private_key(alice),
                [a_ref],
                [
                    {"address": bob, "amount": 30, "locked": False},
                    {"address": alice, "amount": 70, "locked": False},
                ],
                note="lunch",
            )
            ok, msg = bc.add_transaction(tx)
            self.assertTrue(ok, msg)
            self.assertTrue(bc.create_block(w)[0])
            self.assertTrue(bc.verify_chain()[0])

            # 1. Changed amount
            bc1 = PosBlockchain(bc_path)
            bc1.blocks = copy.deepcopy(bc.blocks)
            bc1.blocks[2]["transactions"][0]["outputs"][0]["amount"] = 999
            bc1.save()
            self.assertFalse(PosBlockchain(bc_path).verify_chain()[0])

            # 2. Double spend
            bc2 = PosBlockchain(bc_path)
            bc2.blocks = copy.deepcopy(bc.blocks)
            bc2.blocks[2]["transactions"].append(copy.deepcopy(bc2.blocks[2]["transactions"][0]))
            bc2.save()
            self.assertFalse(PosBlockchain(bc_path).verify_chain()[0])

            # 3. Forged signature
            bc3 = PosBlockchain(bc_path)
            bc3.blocks = copy.deepcopy(bc.blocks)
            bc3.blocks[2]["transactions"][0]["inputs"][0]["signature"] = "deadbeef"
            bc3.save()
            self.assertFalse(PosBlockchain(bc_path).verify_chain()[0])

            # 4. Wrong validator
            bc4 = PosBlockchain(bc_path)
            bc4.blocks = copy.deepcopy(bc.blocks)
            bc4.blocks[2]["header"]["validator"] = alice
            bc4.save()
            self.assertFalse(PosBlockchain(bc_path).verify_chain()[0])


if __name__ == "__main__":
    unittest.main()