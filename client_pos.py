import argparse
import sys
from crypto_utils import short_address
from pos_chain import PosBlockchain, create_signed_tx
from wallet import Wallet


def select_utxos(utxo: dict, address: str, amount: int, locked: bool = False):
    selected = []
    total = 0
    for (tx_id, idx), out in utxo.items():
        if out["address"] == address and out.get("locked", False) == locked:
            selected.append((tx_id, idx, out["amount"]))
            total += out["amount"]
            if total >= amount:
                break
    return selected, total


def show_accounts(bc: PosBlockchain, wallet: Wallet) -> None:
    utxo = bc.get_utxo()
    addrs = set(bc.known_names.keys()) | set(wallet.accounts.keys())
    print("\n--- Accounts ---")
    for addr in sorted(addrs):
        avail, locked = wallet.get_balance(addr, utxo)
        tag = " [wallet]" if wallet.has_key(addr) else ""
        print(f"{bc.get_name(addr)} ({short_address(addr)}){tag} | Available: {avail} | Locked: {locked}")


def show_block(bc: PosBlockchain, index: int) -> None:
    bc.load()
    if index < 0 or index >= len(bc.blocks):
        print("Block not found.")
        return
    b = bc.blocks[index]
    h = b["header"]
    print(f"\nBlock #{h['index']}")
    print(f"Time:          {h['timestamp']}")
    print(f"Hash:          {b['hash']}")
    print(f"Previous hash: {h['previous_hash']}")
    print(f"Merkle root:   {h['merkle_root']}")
    print(f"Validator:     {bc.get_name(h['validator'])} ({short_address(h['validator'])})")
    for tx in b["transactions"]:
        print(f"  - [{tx['type']}] {tx['id'][:12]}... note='{tx['note']}'")


def search_tx(bc: PosBlockchain, prefix: str) -> None:
    bc.load()
    for b in bc.blocks:
        for tx in b["transactions"]:
            if tx["id"].startswith(prefix):
                print(f"Status: CONFIRMED (Block {b['header']['index']})")
                print(f"ID: {tx['id']}\nType: {tx['type']}\nNote: {tx['note']}")
                return
    for tx in bc.pending_txs:
        if tx["id"].startswith(prefix):
            print("Status: WAITING")
            print(f"ID: {tx['id']}\nType: {tx['type']}\nNote: {tx['note']}")
            return
    print("Transaction not found.")


def send_flow(bc: PosBlockchain, wallet: Wallet, tx_type: str, sender_name: str, recv_name: str, amount: int, note: str) -> None:
    utxo = bc.get_utxo()
    sender = wallet.find_by_name(sender_name)
    if not sender:
        print(f"Sender '{sender_name}' not in wallet.")
        return

    if tx_type == "transfer":
        receiver = wallet.find_by_name(recv_name) or next(
            (a for a, n in bc.known_names.items() if n.lower() == recv_name.lower()), None
        )
        if not receiver:
            print(f"Receiver '{recv_name}' not found.")
            return
    else:
        receiver = sender

    use_locked = tx_type == "unstake"
    selected, total = select_utxos(utxo, sender, amount, locked=use_locked)
    if not selected or total < amount:
        print(f"Rejected: insufficient {'locked' if use_locked else 'available'} funds ({total} < {amount})")
        return

    refs = [(tx_id, idx) for tx_id, idx, _ in selected]
    outputs = [{"address": receiver, "amount": amount, "locked": tx_type == "stake"}]
    if total - amount > 0:
        outputs.append({"address": sender, "amount": total - amount, "locked": use_locked})

    tx = create_signed_tx(tx_type, sender, wallet.get_private_key(sender), refs, outputs, note=note)
    ok, msg = bc.add_transaction(tx)
    print(("OK: " if ok else "Rejected: ") + msg)


def run_cli(filepath: str, wallet_path: str, author: str) -> None:
    bc = PosBlockchain(filepath)
    wallet = Wallet(wallet_path)

    if not bc.blocks:
        v_name = input("Starting validator name (e.g. Victor): ").strip() or "Victor"
        v_addr = wallet.create_account(v_name)
        bc.init_genesis(v_name, v_addr)
        print(f"Genesis created for {v_name} (50 locked).")

    while True:
        print(f"\n=== PoS Client ({author}) | file: {filepath} ===")
        print("1. Create account (faucet 100)")
        print("2. Show accounts and balances")
        print("3. Send coins")
        print("4. Stake coins")
        print("5. Unstake coins")
        print("6. Create block")
        print("7. View block")
        print("8. Search transaction by ID")
        print("9. Verify")
        print("0. Exit")
        cmd = input("> ").strip()
        if cmd == "1":
            name = input("Name: ").strip()
            addr = wallet.create_account(name)
            bc.register_faucet(name, addr)
            print(f"Created {name} ({short_address(addr)}).")
        elif cmd == "2":
            show_accounts(bc, wallet)
        elif cmd == "3":
            send_flow(bc, wallet, "transfer", input("From: ").strip(), input("To: ").strip(), int(input("Amount: ").strip()), input("Note: ").strip())
        elif cmd == "4":
            send_flow(bc, wallet, "stake", input("Account: ").strip(), "", int(input("Amount: ").strip()), "stake")
        elif cmd == "5":
            send_flow(bc, wallet, "unstake", input("Account: ").strip(), "", int(input("Amount: ").strip()), "unstake")
        elif cmd == "6":
            ok, res = bc.create_block(wallet)
            print(f"Created block #{res['header']['index']}" if ok else res)
        elif cmd == "7":
            show_block(bc, int(input("Block number: ").strip()))
        elif cmd == "8":
            search_tx(bc, input("TX ID prefix: ").strip())
        elif cmd == "9":
            ok, msg = bc.verify_chain()
            print(("VALID: " if ok else "ERROR: ") + msg)
        elif cmd == "0":
            sys.exit(0)


def main() -> None:
    parser = argparse.ArgumentParser(description="PoS Blockchain Console Client")
    parser.add_argument("--file", default="pos_chain.json")
    parser.add_argument("--wallet", default="wallet.json")
    parser.add_argument("--author", default="Temirlan Tynybekov")
    args = parser.parse_args()
    run_cli(args.file, args.wallet, args.author)


if __name__ == "__main__":
    main()