from assignment1_adapter import sha256_hex
from crypto_utils import hex_to_key, mod_pow


def sign(message: str, private_key: tuple[int, int]) -> str:
    d, n = private_key
    h = int(sha256_hex(message), 16)
    if h >= n:
        h %= n
    return format(mod_pow(h, d, n), "x")


def verify(message: str, signature: str, public_key: tuple[int, int] | str) -> bool:
    try:
        e, n = public_key if isinstance(public_key, tuple) else hex_to_key(public_key)
        sig_int = int(signature, 16)
        h = int(sha256_hex(message), 16)
        if h >= n:
            h %= n
        return mod_pow(sig_int, e, n) == h
    except Exception:
        return False