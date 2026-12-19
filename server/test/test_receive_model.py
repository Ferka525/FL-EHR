"""
test_receive_model.py

NOT one of the official project files - just a quick throwaway script to
test the /receive-global-model endpoint, including the new Module 8
(Private Models Store).

Make sure hospital_node.py is already running (in another terminal) on
port 8001 before running this.

You can delete this file once you've confirmed it works.
"""

import sqlite3

import requests

from model.ehr_model import EHRModel, get_model_parameters

URL = "http://127.0.0.1:8001/receive-global-model"

# --- Test 1: send a VALID model -> should be accepted -----------------------
model = EHRModel()
valid_params = get_model_parameters(model)

response = requests.post(URL, json={
    "round": 1,
    "params": valid_params,
    "global_loss": 0.55,
    "global_accuracy": 65.0,
})
print("TEST 1 - valid model")
print("Status code:", response.status_code, "(expect 200)")
print("Response:", response.json())
print()

# --- Test 2: corrupt the params -> should be REJECTED -----------------------
bad_params = dict(valid_params)
del bad_params["layer1.bias"]  # remove a required layer entirely

response = requests.post(URL, json={"round": 2, "params": bad_params})
print("TEST 2 - corrupted model (missing a layer)")
print("Status code:", response.status_code, "(expect 400)")
print("Response:", response.json())
print()

# --- Test 3: peek inside the hospital's private SQLite database -----------
print("TEST 3 - checking hospital_1_private.db")
conn = sqlite3.connect("hospital_1_private.db")
rows = conn.execute("SELECT * FROM private_models").fetchall()
conn.close()
print("Rows found:", rows)
