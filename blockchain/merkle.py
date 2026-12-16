from hash_lib import sha256_hex

def compute_merkle_root(records: list[str]) -> str:
    if not records:
        return sha256_hex("")
    level = [sha256_hex(record) for record in records]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])

        next_level = []
        for i in range(0, len(level), 2):
            combined = level[i] + level[i + 1]
            next_level.append(sha256_hex(combined))
        level = next_level
    return level[0]

def get_merkle_proof(records: list[str], target_index: int) -> list[dict[str, str]]:
    if target_index < 0 or target_index >= len(records):
        raise IndexError("Record index out of range.")
    level = [sha256_hex(record) for record in records]
    idx = target_index
    proof: list[dict[str, str]] = []
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])

        if idx % 2 == 0:
            sibling_hash = level[idx + 1]
            position = "right"
        else:
            sibling_hash = level[idx - 1]
            position = "left"

        proof.append({"position": position, "hash": sibling_hash})
        next_level = []
        for i in range(0, len(level), 2):
            next_level.append(sha256_hex(level[i] + level[i + 1]))

        level = next_level
        idx //= 2
    return proof

def verify_merkle_proof(record: str, proof: list[dict[str, str]], expected_root: str) -> bool:
    current_hash = sha256_hex(record)
    for step in proof:
        sibling = step["hash"]
        position = step["position"]
        if position == "left":
            current_hash = sha256_hex(sibling + current_hash)
        elif position == "right":
            current_hash = sha256_hex(current_hash + sibling)
        else:
            return False
    return current_hash == expected_root