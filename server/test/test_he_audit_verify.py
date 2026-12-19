"""
tests/test_he_audit_verify.py

DEV/DEMO-ONLY script. Calls the central server's /audit-verify-he
endpoint to PROVE, live, that the Paillier HE pipeline is
mathematically correct on real model weights.

This is NOT part of the third-party flow, and NOT something a real
third party could do - it uses a separate AUDIT_API_KEY that only the
project developer (you) has, specifically to demonstrate correctness
for your supervisor/viva.

Make sure central_server.py is running first.

Run from the Project root:
    python tests/test_he_audit_verify.py
"""

import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import requests

from utils.config import CENTRAL_SERVER_IP, CENTRAL_SERVER_PORT, AUDIT_API_KEY

url = f"http://{CENTRAL_SERVER_IP}:{CENTRAL_SERVER_PORT}/audit-verify-he"

response = requests.get(url, headers={"X-API-Key": AUDIT_API_KEY}, timeout=10)

print("Status:", response.status_code, "(expect 200)")
body = response.json()

print()
print("=" * 70)
print("HOMOMORPHIC ENCRYPTION - LIVE CORRECTNESS PROOF")
print("=" * 70)
print(f"Real sum of the 16 model weights:        {body['real_sum']}")
print(f"Sum recovered via encrypt->add->decrypt:  {body['decrypted_homomorphic_sum']}")
print(f"Match?                                    {body['match']}")
print("=" * 70)
print(body["note"])
