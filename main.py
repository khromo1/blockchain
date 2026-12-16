import argparse
import sys
from blockchain import Blockchain

def print_menu(miner: str, author: str, filepath: str, block_count: int) -> None:
    print("\n=== My Blockchain ===")
    print(f"Miner: {miner}")
    print(f"author: {author}")
    print(f"file: {filepath}")
    print(f"blocks: {block_count}")
    print("1. Add a record")
    print("2. Show waiting records")
    print("3. Mine")
    print("4. Verify")
    print("5. Show blocks and block details")
    print("6. Check a record with a Merkle proof")
    print("0. Exit")

def run_cli(miner: str, author: str, filepath: str) -> None:
    chain = Blockchain(filepath=filepath)
    while True:
        blocks = chain.get_blocks()
        print_menu(miner=miner, author=author, filepath=filepath, block_count=len(blocks))
        choice = input("Choose an option: ").strip()
        if choice == "1":
            record = input("Enter record (e.g. Alice -> Bob: 30): ").strip()
            try:
                chain.add_record(record)
                print("Record added to waiting list.")
            except ValueError as exc:
                print(f"Error: {exc}")

        elif choice == "2":
            waiting = chain.get_pending_records()
            if not waiting:
                print("No waiting records.")
            else:
                print("Waiting records:")
                for idx, rec in enumerate(waiting):
                    print(f"  [{idx}] {rec}")
        elif choice == "3":
            mined = chain.mine_block(miner_name=miner)
            print("Block mined successfully:")
            print(f"  Block number: {mined.index}")
            print(f"  Records count: {len(mined.records)}")
            print(f"  Merkle root: {mined.merkle_root}")
            print(f"  Nonce: {mined.nonce}")
            print(f"  Block hash: {mined.block_hash}")

        elif choice == "4":
            _, message = chain.verify_chain()
            print(message)
        elif choice == "5":
            all_blocks = chain.get_blocks()
            for b in all_blocks:
                print("-" * 50)
                print(f"Block #{b.index} | Miner: {b.miner} | Nonce: {b.nonce}")
                print(f"Timestamp:     {b.timestamp}")
                print(f"Previous hash: {b.previous_hash}")
                print(f"Merkle root:   {b.merkle_root}")
                print(f"Block hash:    {b.block_hash}")
                print("Records:")
                for r_idx, rec in enumerate(b.records):
                    print(f"  [{r_idx}] {rec}")

        elif choice == "6":
            all_blocks = chain.get_blocks()
            try:
                b_idx = int(input(f"Enter block number (0..{len(all_blocks) - 1}): ").strip())
                if b_idx < 0 or b_idx >= len(all_blocks):
                    print("Invalid block number.")
                    continue
                target_block = all_blocks[b_idx]
                print(f"Records in Block #{b_idx}:")
                for r_idx, rec in enumerate(target_block.records):
                    print(f"  [{r_idx}] {rec}")
                r_idx = int(input("Enter record index: ").strip())
                is_valid, record, proof, root = chain.check_record_with_proof(b_idx, r_idx)
                print(f"Record: {record}")
                print("Merkle proof:")
                for step in proof:
                    print(f"  ({step['position']}) {step['hash']}")
                print(f"Merkle root: {root}")
                print(f"Proof valid: {is_valid}")
            except (ValueError, IndexError) as exc:
                print(f"Error: {exc}")

        elif choice == "0":
            print("Exiting.")
            sys.exit(0)
        else:
            print("Invalid option. Please choose 0-6.")

def main() -> None:
    parser = argparse.ArgumentParser(description="Bitcoin-style Mini Blockchain Console Client")
    parser.add_argument("--miner", default="Miner1", help="Name of the miner (default: Miner1)")
    parser.add_argument("--author", default="Student", help="Author name shown in menu")
    parser.add_argument("--file", default="chain.json", help="Shared blockchain JSON file")
    args = parser.parse_args()
    run_cli(miner=args.miner, author=args.author, filepath=args.file)
    
if __name__ == "__main__":
    main()