import os
"""
test_submit_model.py

NOT one of the official project files - throwaway script to test
/submit-model's Authentication (Module B) and all 4 CTI checks (Module C).

Make sure central_server.py is already running (in another terminal) on
port 9000 before running this.

You can delete this file once you've confirmed it works.
"""

import numpy as np
import requests

BASE = "http://127.0.0.1:9000"

# Fetch the REAL current global model first, so our "clean" and
# "poisoned" test submissions below are realistic.
global_resp = requests.get(f"{BASE}/global-model", headers={"X-API-Key": os.environ.get('FLEHR_ADMIN_KEY', 'change-me-demo-key')}).json()
global_params = global_resp["params"]


def add_noise(params, scale):
    """Returns a copy of params with Gaussian noise of the given scale added."""
    noised = {}
    for name, value in params.items():
        array = np.array(value, dtype=np.float32)
        noise = np.random.normal(0, scale, size=array.shape)
        noised[name] = (array + noise).tolist()
    return noised


# --- TEST 1: wrong API key -> should be rejected (Module B) ----------------
resp = requests.post(f"{BASE}/submit-model", json={
    "hospital_id": "1",
    "api_key": "wrong-key",
    "params": global_params,
    "stats": {},
    "round": 20,
})
print("TEST 1 - wrong API key")
print("Status:", resp.status_code, "(expect 401)")
print("Response:", resp.json())
print()

# --- TEST 2: clean submission -> should be CLEAN ----------------------------
# scale=0.05 mimics what a real hospital would send: the global model,
# slightly nudged by local training + a touch of DP noise.
clean_params = add_noise(global_params, scale=0.05)
resp = requests.post(f"{BASE}/submit-model", json={
    "hospital_id": "1",
    "api_key": "key_h1_umat",
    "params": clean_params,
    "stats": {"count": 1500, "pos_rate": 0.303, "loss": 0.65},
    "round": 20,
})
print("TEST 2 - clean submission")
print("Status:", resp.status_code, "(expect 200)")
print("Response:", resp.json(), " <- expect threat_status: CLEAN")
print()

# --- TEST 3: same hospital submits again, same round -> FLAGGED (frequency)
resp = requests.post(f"{BASE}/submit-model", json={
    "hospital_id": "1",
    "api_key": "key_h1_umat",
    "params": clean_params,
    "stats": {},
    "round": 20,
})
print("TEST 3 - duplicate submission, same hospital, same round")
print("Status:", resp.status_code, "(expect 200)")
print("Response:", resp.json(), " <- expect threat_status: FLAGGED (frequency)")
print()

# --- TEST 4: a DIFFERENT hospital submits the exact same params -> replay --
resp = requests.post(f"{BASE}/submit-model", json={
    "hospital_id": "2",
    "api_key": "key_h2_umat",
    "params": clean_params,  # identical to hospital 1's submission above
    "stats": {},
    "round": 20,
})
print("TEST 4 - different hospital, identical params (replay)")
print("Status:", resp.status_code, "(expect 200)")
print("Response:", resp.json(), " <- expect threat_status: FLAGGED (replay)")
print()

# --- TEST 5: poisoned submission -> FLAGGED (model poisoning) --------------
# scale=50 mimics the actual attack code in hospital_node.py.
# Using a NEW round number (21) so it doesn't get caught by the
# frequency/replay checks instead - we want to isolate Check 1.
poisoned_params = add_noise(global_params, scale=50)
resp = requests.post(f"{BASE}/submit-model", json={
    "hospital_id": "3",
    "api_key": "key_h3_umat",
    "params": poisoned_params,
    "stats": {},
    "round": 21,
})
print("TEST 5 - poisoned submission (Hospital 3)")
print("Status:", resp.status_code, "(expect 200)")
print("Response:", resp.json(), " <- expect threat_status: FLAGGED (model poisoning)")
