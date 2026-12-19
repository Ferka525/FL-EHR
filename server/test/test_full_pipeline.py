import os
"""
test_full_pipeline.py

NOT one of the official project files - throwaway script to test the
REAL end-to-end Module 7 transmission: Hospital 1 trains for real and
actually sends its model to the central server.

Make sure BOTH servers are running first:
  Terminal 1: python -m uvicorn central_server:app --port 9000
  Terminal 2: python -m uvicorn hospital_node:app --port 8001

You can delete this file once you've confirmed it works.
"""

import requests

# Step 1: fetch the central server's CURRENT global model.
global_resp = requests.get("http://127.0.0.1:9000/global-model", headers={"X-API-Key": os.environ.get('FLEHR_ADMIN_KEY', 'change-me-demo-key')}).json()
print("Fetched global model for round:", global_resp["round"])

# Step 2: push it down to the hospital, so it starts training from the
# SAME model the server currently has (in the full system, this happens
# automatically after every aggregation via the Communication Manager -
# we're doing it manually here just for this one test).
sync_resp = requests.post("http://127.0.0.1:8001/receive-global-model", json={
    "round": global_resp["round"],
    "params": global_resp["params"],
    "he_public_key": global_resp.get("he_public_key"),
})
print("Hospital sync response:", sync_resp.json())
print()

# Step 3: NOW trigger real local training + Module 7 transmission.
print("Triggering real training + transmission...")
train_resp = requests.get("http://127.0.0.1:8001/train-and-submit")
print("Status:", train_resp.status_code, "(expect 200)")
print("Response:")
print(train_resp.json())
