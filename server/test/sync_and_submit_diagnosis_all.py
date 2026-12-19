import os
"""
tests/sync_and_submit_diagnosis_all.py

Helper script: syncs ALL 3 hospitals with the server's current global
model (so each one has the HE public key), then has EACH ONE submit
its encrypted diagnosis stats. Needed for a real multi-school
breakdown - if only Hospital 1 has submitted, the breakdown is just
one entry at 100%.

Make sure ALL of these are running first:
  python -m uvicorn central_server:app --port 9000
  python -m uvicorn hospital_node:app --port 8001   (HOSPITAL_ID=1)
  python -m uvicorn hospital_node:app --port 8002   (HOSPITAL_ID=2)
  python -m uvicorn hospital_node:app --port 8003   (HOSPITAL_ID=3)

Run from the Project root:
    python tests/sync_and_submit_diagnosis_all.py
"""

import requests

BASE_SERVER = "http://127.0.0.1:9000"
HOSPITAL_PORTS = {"1": 8001, "2": 8002, "3": 8003}

global_resp = requests.get(f"{BASE_SERVER}/global-model", headers={"X-API-Key": os.environ.get('FLEHR_ADMIN_KEY', 'change-me-demo-key')}).json()
print("Fetched global model for round:", global_resp["round"])
print()

for hospital_id, port in HOSPITAL_PORTS.items():
    sync_resp = requests.post(f"http://127.0.0.1:{port}/receive-global-model", json={
        "round": global_resp["round"],
        "params": global_resp["params"],
        "he_public_key": global_resp.get("he_public_key"),
    })
    print(f"Hospital {hospital_id} sync:", sync_resp.json())

    submit_resp = requests.get(f"http://127.0.0.1:{port}/submit-diagnosis-stats")
    print(f"Hospital {hospital_id} diagnosis stats submitted:", submit_resp.json())
    print()
