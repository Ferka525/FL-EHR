import os
"""
test_aggregate.py

NOT one of the official project files - throwaway script to test Module E
(Weighted FedAvg aggregation).

Make sure central_server.py is already running (in another terminal) on
port 9000 before running this.

You can delete this file once you've confirmed it works.
"""

import numpy as np
import requests

BASE = "http://127.0.0.1:9000"
ROUND = 40  # a fresh round number, not used by any earlier test

# Get the current global model to build realistic "clean" submissions from
global_params = requests.get(f"{BASE}/global-model", headers={"X-API-Key": os.environ.get('FLEHR_ADMIN_KEY', 'change-me-demo-key')}).json()["params"]


def add_noise(params, scale):
    """Returns a copy of params with Gaussian noise of the given scale added."""
    noised = {}
    for name, value in params.items():
        array = np.array(value, dtype=np.float32)
        noise = np.random.normal(0, scale, size=array.shape)
        noised[name] = (array + noise).tolist()
    return noised


# 3 hospitals, with the same record counts/balance as your real data
hospitals = [
    {"hospital_id": "1", "api_key": "key_h1_umat", "count": 1500, "pos_rate": 0.303, "loss": 0.55},
    {"hospital_id": "2", "api_key": "key_h2_umat", "count": 1000, "pos_rate": 0.318, "loss": 0.60},
    {"hospital_id": "3", "api_key": "key_h3_umat", "count": 500,  "pos_rate": 0.322, "loss": 0.63},
]

print(f"Submitting 3 clean hospital models for round {ROUND}...")
for h in hospitals:
    resp = requests.post(f"{BASE}/submit-model", json={
        "hospital_id": h["hospital_id"],
        "api_key": h["api_key"],
        "params": add_noise(global_params, scale=0.05),
        "stats": {"count": h["count"], "pos_rate": h["pos_rate"], "loss": h["loss"]},
        "round": ROUND,
    })
    body = resp.json()
    print(f"  Hospital {h['hospital_id']}: threat_status={body['threat_status']}, "
          f"trust={body['trust_score']['total']}")

print()
print(f"Calling /aggregate-now?round={ROUND} ...")
resp = requests.get(f"{BASE}/aggregate-now", params={"round": ROUND})
print("Status:", resp.status_code, "(expect 200)")
print("Response:", resp.json())

print()
print("Confirming the server's current round actually updated...")
new_global = requests.get(f"{BASE}/global-model", headers={"X-API-Key": os.environ.get('FLEHR_ADMIN_KEY', 'change-me-demo-key')}).json()
print("Server's current_round is now:", new_global["round"], f"(expect {ROUND})")
