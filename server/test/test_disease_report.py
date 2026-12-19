"""
tests/test_disease_report.py

Tests the /disease-report endpoint - the actual report GHS or a
researcher would request.

Since there is no longer a single shared third-party key, this script
creates and self-approves its OWN throwaway test account first (using
the admin key), then uses that real, valid key for the rest of the
test. This keeps the test fully automatic - no manual sign-up needed.

IMPORTANT: for a REAL multi-school breakdown, all 3 hospitals need to
have already called /submit-diagnosis-stats first (not just Hospital
1). See sync_and_submit_diagnosis_all.py for that.

Run from the Project root:
    python tests/test_disease_report.py
"""

import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import requests

from utils.config import CENTRAL_SERVER_IP, CENTRAL_SERVER_PORT, ADMIN_API_KEY

BASE = f"http://{CENTRAL_SERVER_IP}:{CENTRAL_SERVER_PORT}"
TEST_EMAIL = "test_disease_report@example.com"

# --- Setup: create + self-approve a throwaway test account -----------------
requests.post(f"{BASE}/signup", json={
    "name": "Test Disease Report Script",
    "organization": "Internal Testing",
    "email": TEST_EMAIL,
    "reason": "Automated test of /disease-report",
})
pending = requests.get(f"{BASE}/admin/requests", headers={"X-API-Key": ADMIN_API_KEY}).json()["requests"]
match = next((r for r in pending if r["email"] == TEST_EMAIL), None)
if match and match["status"] == "PENDING":
    requests.post(f"{BASE}/admin/approve", json={"request_id": match["id"]}, headers={"X-API-Key": ADMIN_API_KEY})

status = requests.get(f"{BASE}/check-status", params={"email": TEST_EMAIL}).json()
THIRD_PARTY_API_KEY = status["api_key"]
print(f"(using freshly self-approved test key: {THIRD_PARTY_API_KEY[:12]}...)")
print()

# --- TEST 1: wrong API key -> rejected --------------------------------------
resp = requests.get(f"{BASE}/disease-report", headers={"X-API-Key": "wrong-key"})
print("TEST 1 - wrong API key")
print("Status:", resp.status_code, "(expect 401)")
print()

# --- TEST 2: one specific diagnosis, WITH breakdown -------------------------
resp = requests.get(
    f"{BASE}/disease-report",
    headers={"X-API-Key": THIRD_PARTY_API_KEY},
    params={"diagnosis": "HIV/AIDS", "breakdown": "true"},
)
print("TEST 2 - HIV/AIDS report, with school breakdown")
print("Status:", resp.status_code, "(expect 200)")
body = resp.json()
print("National total:", body.get("national_total"))
for entry in body.get("breakdown", []):
    print(f"  {entry['school']}: {entry['count']} cases ({entry['percentage']}%)")
print()

# --- TEST 3: ALL diagnoses, national totals only ----------------------------
resp = requests.get(f"{BASE}/disease-report", headers={"X-API-Key": THIRD_PARTY_API_KEY})
print("TEST 3 - all diagnoses, national totals")
print("Status:", resp.status_code, "(expect 200)")
totals = resp.json().get("national_totals", {})
print(f"({len(totals)} distinct diagnoses reported)")
for name, total in sorted(totals.items(), key=lambda x: -x[1])[:5]:
    print(f"  {name}: {total}")
