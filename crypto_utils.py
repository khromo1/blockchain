import random

def mod_pow(base: int, exp: int, mod: int) -> int:
    if mod == 1:
        return 0
    result = 1
    base %= mod
    while exp > 0:
        if exp & 1:
            result = (result * base) % mod
        exp >>= 1
        base = (base * base) % mod
    return result

def gcd(a: int, b: int) -> int:
    while b != 0:
        a, b = b, a % b
    return abs(a)

def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    return old_r, old_s, old_t

def mod_inverse(e: int, phi: int) -> int:
    g, x, _ = extended_gcd(e, phi)
    if g != 1:
        raise ValueError("Modular inverse does not exist")
    return x % phi

def is_probable_prime(n: int, k: int = 20) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n == p:
            return True
        if n % p == 0:
            return False

    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1

    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = mod_pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = mod_pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True

def generate_prime(bits: int) -> int:
    while True:
        candidate = random.getrandbits(bits)
        candidate |= (1 << (bits - 1)) | 1
        if is_probable_prime(candidate):
            return candidate

def generate_keys(bits: int = 512) -> tuple[tuple[int, int], tuple[int, int]]:
    half = bits // 2
    while True:
        p = generate_prime(half)
        q = generate_prime(bits - half)
        if p == q:
            continue
        n = p * q
        if n.bit_length() >= bits:
            phi = (p - 1) * (q - 1)
            e = 65537
            if gcd(e, phi) != 1:
                e = 3
                while gcd(e, phi) != 1:
                    e += 2
            d = mod_inverse(e, phi)
            return (e, n), (d, n)

def encrypt(message: int | str | bytes, public_key: tuple[int, int]) -> int | list[int]:
    e, n = public_key
    if isinstance(message, int):
        if message < 0 or message >= n:
            raise ValueError("Integer message must be in range [0, n)")
        return mod_pow(message, e, n)
    data = message.encode("utf-8") if isinstance(message, str) else bytes(message)
    chunk_size = max(1, (n.bit_length() - 1) // 8)
    return [
        mod_pow(int.from_bytes(data[i : i + chunk_size], "big"), e, n)
        for i in range(0, len(data), chunk_size)
    ]

def decrypt(ciphertext: int | list[int], private_key: tuple[int, int]) -> int | str:
    d, n = private_key
    if isinstance(ciphertext, int):
        return mod_pow(ciphertext, d, n)
    raw = bytearray()
    for c in ciphertext:
        m = mod_pow(c, d, n)
        if m == 0:
            raw.extend(b"\x00")
        else:
            raw.extend(m.to_bytes((m.bit_length() + 7) // 8, "big"))
    return raw.decode("utf-8", errors="replace")

def key_to_hex(key: tuple[int, int]) -> str:
    return f"{key[0]:x}:{key[1]:x}"

def hex_to_key(key_str: str) -> tuple[int, int]:
    exp_s, n_s = key_str.split(":")
    return int(exp_s, 16), int(n_s, 16)

def short_address(pub_key_hex: str) -> str:
    clean = pub_key_hex.replace(":", "")
    if len(clean) <= 10:
        return clean
    return f"{clean[:4]}...{clean[-4:]}"