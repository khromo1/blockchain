Blockchain Technologies 1 — Assignment 1

A simple console-based blockchain prototype written in Python with a custom SHA-256 implementation, Merkle trees, Proof-of-Work mining, and chain verification.

Note: This is a simplified educational project and has not been audited for security. Do not use it for real data or real money.

Project Structure

hash_lib/sha256.py — custom SHA-256 implementation from scratch (bitwise operations, padding, 64 compression rounds) and avalanche effect calculation.

blockchain/merkle.py — Merkle root computation, Merkle proof generation, and proof verification.

blockchain/chain.py — block model, genesis block creation, shared JSON storage, Proof-of-Work mining (00 prefix), and full chain verification.

main.py — interactive CLI client supporting multiple miner instances working with the same file.

tests/unit_tests.py — unit tests covering SHA-256 vectors, Merkle trees, proofs, mining, and tampering detection.

Hash Algorithm & Limitations

Hash algorithm: SHA-256 (implemented manually without hashlib or other crypto libraries).

Known limitations:

Transactions are plain text strings without digital signatures, keys, or balance checks.

Mining difficulty is fixed to a two-zero hex prefix (00).

Clients share state via a local JSON file (chain.json) rather than a network protocol, so simultaneous writes are not synchronized with file locks.

How to Run

Run tests

python -m unittest tests/unit_tests.py


Start the console client

Run two separate terminal windows in the project directory using the same blockchain file:

python main.py --miner Miner1 --author "Temirlan Tynybekov" --file chain.json


python main.py --miner Miner2 --author "Temirlan Tynybekov" --file chain.json
