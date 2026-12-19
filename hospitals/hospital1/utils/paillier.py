"""
utils/paillier.py

A REAL (simplified, teaching-scale) implementation of the Paillier
cryptosystem (Paillier, 1999) - a genuine ADDITIVELY HOMOMORPHIC
public-key encryption scheme.

This is what makes it different from a simple "scramble" like XOR:
you can take two ENCRYPTED numbers and combine them into one new
encrypted number that decrypts to their correct SUM - using ONLY the
public key. Nobody needs to decrypt anything to do this. That's the
actual point of homomorphic encryption: useful computation on data
nobody can read.

HONEST LIMITATION (state this explicitly in your report): real-world
Paillier deployments use very large primes (2048+ bits) for genuine
security against modern attacks. This implementation uses smaller
primes (256 bits by default) purely for speed and clarity in a
teaching/demo context. The MATH and the cryptographic PROPERTY
(homomorphic addition) are fully real and correct - only the key SIZE
is reduced for this academic simulation, the same kind of explicit
trade-off you already made for DP_EPSILON and your CTI thresholds.
"""

import math
import random

# Floats are scaled into integers before encryption (Paillier only
# works on integers), then scaled back down after decryption.
FIXED_POINT_SCALE = 10 ** 6


def _is_probable_prime(n: int, k: int = 20) -> bool:
    """Miller-Rabin primality test."""
    if n < 2:
        return False
    for p in [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]:
        if n % p == 0:
            return n == p
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _generate_prime(bits: int) -> int:
    while True:
        candidate = random.getrandbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(candidate):
            return candidate


def generate_keypair(bits: int = 256):
    """
    Generates a fresh Paillier public/private keypair.

    bits: size of each prime (p, q). 256 is small and fast - fine for
    a demo. Real deployments would use 1024+ bit primes.

    Returns: (public_key, private_key)
      public_key  = (n, g)            - safe to share with ANYONE
      private_key = (lambda_n, mu, n) - kept SECRET on the server only
    """
    p = _generate_prime(bits)
    q = _generate_prime(bits)
    n = p * q
    g = n + 1  # standard simplified choice when g = n + 1

    lambda_n = (p - 1) * (q - 1) // math.gcd(p - 1, q - 1)
    mu = pow(lambda_n, -1, n)  # modular inverse

    return (n, g), (lambda_n, mu, n)


def encrypt_int(public_key, plaintext: int) -> int:
    """Encrypts a single non-negative integer (0 <= plaintext < n)."""
    n, g = public_key
    n_sq = n * n
    while True:
        r = random.randrange(1, n)
        if math.gcd(r, n) == 1:
            break
    return (pow(g, plaintext, n_sq) * pow(r, n, n_sq)) % n_sq


def decrypt_int(private_key, ciphertext: int) -> int:
    """Decrypts back into the original non-negative integer."""
    lambda_n, mu, n = private_key
    n_sq = n * n
    x = pow(ciphertext, lambda_n, n_sq)
    l_x = (x - 1) // n
    return (l_x * mu) % n


def homomorphic_add(public_key, c1: int, c2: int) -> int:
    """
    THE key property: multiplying two ciphertexts (mod n^2) gives a NEW
    ciphertext that decrypts to the SUM of the two original plaintexts.
    Uses ONLY the public key - no decryption happens here at all.
    """
    n, _g = public_key
    n_sq = n * n
    return (c1 * c2) % n_sq


def encrypt_float(public_key, value: float) -> int:
    """
    Encrypts a real number (e.g. a model weight, which can be
    negative). Scales it into a fixed-point integer first, then maps
    negative numbers into Paillier's non-negative integer space using
    modular wraparound (n - x represents -x).
    """
    n, _g = public_key
    scaled = round(value * FIXED_POINT_SCALE) % n
    return encrypt_int(public_key, scaled)


def decrypt_float(private_key, ciphertext: int) -> float:
    """Reverses encrypt_float: decrypts, then un-wraps negative
    numbers and un-scales back to a real float."""
    _lambda_n, _mu, n = private_key
    scaled = decrypt_int(private_key, ciphertext)
    if scaled > n // 2:
        scaled -= n
    return scaled / FIXED_POINT_SCALE
