"""
tests/test_signup_flow.py

Tests the full third-party access lifecycle:
  1. Sign up (gets a hidden key)
  2. Check status before approval -> still pending, no key revealed
  3. Try to use a made-up key anyway -> rejected
  4. Admin approves the request
  5. Check status again -> now approved, key revealed
  6. Use that real key to actually call /available-diagnoses -> works

Make sure central_server.py is already running on port 9000.

Run from the Project root:
    python tests/test_signup_flow.py
"""

import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import requests

from utils.config import CENTRAL_SERVER_IP, CENTRAL_SERVER_PORT, ADMIN_API_KEY

BASE = f"http://{CENTRAL_SERVER_IP}:{CENTRAL_SERVER_PORT}"
TEST_EMAIL = "test.researcher@example.com"

# --- STEP 1: sign up ---------------------------------------------------------
resp = requests.post(f"{BASE}/signup", json={
    "name": "Test Researcher",
    "organization": "University of Ghana",
    "email": TEST_EMAIL,
    "reason": "Testing the sign-up flow",
})
print("STEP 1 - sign up")
print("Status:", resp.status_code, "(expect 200)")
print(resp.json())
print()

# --- STEP 2: check status before approval ------------------------------------
resp = requests.get(f"{BASE}/check-status", params={"email": TEST_EMAIL})
print("STEP 2 - check status (before approval)")
print(resp.json(), " <- expect status: pending, NO api_key")
print()

# --- STEP 3: try a made-up key anyway -----------------------------------------
resp = requests.get(f"{BASE}/available-diagnoses", headers={"X-API-Key": "made-up-key"})
print("STEP 3 - try using a fake key")
print("Status:", resp.status_code, "(expect 401)")
print()

# --- STEP 4: admin approves the request ---------------------------------------
resp = requests.get(f"{BASE}/admin/requests", headers={"X-API-Key": ADMIN_API_KEY})
requests_list = resp.json()["requests"]
pending = next(r for r in requests_list if r["email"] == TEST_EMAIL)
print("STEP 4 - admin sees the pending request")
print(f"  id={pending['id']}, name={pending['name']}, org={pending['organization']}, status={pending['status']}")

resp = requests.post(f"{BASE}/admin/approve", json={"request_id": pending["id"]}, headers={"X-API-Key": ADMIN_API_KEY})
print("  Approved:", resp.json())
print()

# --- STEP 5: check status again - key should now be revealed ------------------
resp = requests.get(f"{BASE}/check-status", params={"email": TEST_EMAIL})
status_body = resp.json()
print("STEP 5 - check status (after approval)")
print(status_body, " <- expect status: approved, WITH api_key")
print()

# --- STEP 6: actually use the real, approved key -------------------------------
real_key = status_body["api_key"]
resp = requests.get(f"{BASE}/available-diagnoses", headers={"X-API-Key": real_key})
print("STEP 6 - use the real approved key")
print("Status:", resp.status_code, "(expect 200)")
print(resp.json())
