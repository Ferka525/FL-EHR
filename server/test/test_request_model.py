"""
test_request_model.py

NOT one of the official project files - throwaway script to test the
/request-model endpoint (Module H - simulated Homomorphic Encryption).

Make sure central_server.py is already running (in another terminal) on
port 9000 before running this.

You can delete this file once you've confirmed it works.
"""

import requests

URL = "http://127.0.0.1:9000/request-model"

# --- TEST 1: no API key at all -> should be rejected ------------------------
resp = requests.get(URL)
print("TEST 1 - missing API key")
print("Status:", resp.status_code, "(expect 401)")
print("Response:", resp.json())
print()

# --- TEST 2: wrong API key -> should be rejected ----------------------------
resp = requests.get(URL, headers={"X-API-Key": "wrong-key"})
print("TEST 2 - wrong API key")
print("Status:", resp.status_code, "(expect 401)")
print("Response:", resp.json())
print()

# --- TEST 3: correct API key -> should succeed -------------------------------
# There is no shared third-party key any more - keys are individually
# issued through the signup/approval flow. Pass an issued key via the
# FLEHR_TP_KEY environment variable, e.g.:
#   set FLEHR_TP_KEY=tpk_xxxxxxxx && python test\test_request_model.py
import os
TP_KEY = os.environ.get("FLEHR_TP_KEY", "")
if not TP_KEY:
    print("TEST 3 skipped - set FLEHR_TP_KEY to an issued third-party key first.")
    raise SystemExit(0)
resp = requests.get(URL, headers={"X-API-Key": TP_KEY})
print("TEST 3 - correct third-party API key")
print("Status:", resp.status_code, "(expect 200)")
body = resp.json()
print("scheme:", body["scheme"])
print("num_params:", body["num_params"], "(expect 16)")
print("first 3 encrypted values:", body["encrypted_payload"][:3])
print("note:", body["note"])
