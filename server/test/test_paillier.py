"""
tests/test_paillier.py

Standalone test for utils/paillier.py - proves the homomorphic
addition property is REAL before we wire it into central_server.py.

Run from the Project root:
    python tests/test_paillier.py
"""

import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import time

from utils.paillier import (
    generate_keypair,
    encrypt_int,
    decrypt_int,
    homomorphic_add,
    encrypt_float,
    decrypt_float,
)

print("Generating a Paillier keypair...")
t0 = time.time()
public_key, private_key = generate_keypair(bits=256)
print(f"  done in {time.time() - t0:.2f}s")
print()

# --- TEST 1: basic integer homomorphic addition -----------------------------
a, b = 42, 17
c_a = encrypt_int(public_key, a)
c_b = encrypt_int(public_key, b)
c_sum = homomorphic_add(public_key, c_a, c_b)  # ONLY the public key used here
result = decrypt_int(private_key, c_sum)

print("TEST 1 - basic integer addition")
print(f"  a={a}, b={b}, real sum={a + b}")
print(f"  Decrypted homomorphic sum: {result} (expect {a + b})")
print()

# --- TEST 2: realistic model weights, including negatives ------------------
weights = [0.2539672, -0.0748808, -0.1212528, 0.2876052, -0.0884400606]

ciphertexts = [encrypt_float(public_key, w) for w in weights]
combined = ciphertexts[0]
for c in ciphertexts[1:]:
    combined = homomorphic_add(public_key, combined, c)

recovered_sum = decrypt_float(private_key, combined)
real_sum = sum(weights)

print("TEST 2 - realistic model weights (with negatives)")
print(f"  Real sum:      {real_sum}")
print(f"  Recovered sum: {recovered_sum}")
print(f"  Match (within rounding)? {abs(real_sum - recovered_sum) < 1e-5}")
