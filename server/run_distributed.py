"""
run_distributed.py

PHASE 3 - the REAL distributed runner.

Run this ONLY on the central server laptop, AFTER:
  1. central_server.py is running on THIS laptop
  2. Each hospital teammate has started their own hospital_node.py
  3. utils/config.py has everyone's real Tailscale IPs filled in
  4. Everyone has allowed their port through their firewall
"""

import sys
import time

import requests

from utils.config import (
    FL_ROUNDS,
    CENTRAL_SERVER_IP,
    CENTRAL_SERVER_PORT,
    HOSPITAL_IPS,
    HOSPITAL_PORTS,
    ADMIN_API_KEY,
)

# The central server runs on THIS laptop, so always reach it via
# localhost - Tailscale doesn't reliably route a device's own traffic
# back to itself via its own Tailscale IP.
LOCAL_SERVER_URL = f"http://127.0.0.1:{CENTRAL_SERVER_PORT}"

# Hospitals are on OTHER laptops, so use their real Tailscale IPs.
REMOTE_SERVER_URL = f"http://{CENTRAL_SERVER_IP}:{CENTRAL_SERVER_PORT}"


def hospital_url(hospital_id: str) -> str:
    return f"http://{HOSPITAL_IPS[hospital_id]}:{HOSPITAL_PORTS[hospital_id]}"


MIN_ACTIVE_HOSPITALS = 2  # quorum: run proceeds if at least this many hospitals are up


def _wait_for_one(name: str, url: str, timeout_seconds: int) -> bool:
    """Polls a single /health endpoint until it responds 200 or the timeout hits."""
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        try:
            response = requests.get(url, timeout=3)
            if response.status_code == 200:
                print(f"  {name} ready ({url})")
                return True
        except requests.exceptions.RequestException:
            pass
        time.sleep(1)
    print(f"  {name} did NOT respond in time! ({url})")
    return False


def wait_for_health(timeout_seconds=30):
    """
    Health checks: central server via localhost, hospitals via Tailscale.

    The central server is REQUIRED - if it's not up there's nothing to run.
    Hospitals are NOT all required - any hospital that fails to respond is
    simply excluded from this run. Returns the list of active hospital IDs
    (e.g. ["1", "3"]) so the rest of the script knows who to talk to.
    Returns None if the central server itself is unreachable, or if fewer
    than MIN_ACTIVE_HOSPITALS hospitals responded.
    """
    central_ok = _wait_for_one("CentralServer", f"{LOCAL_SERVER_URL}/health", timeout_seconds)
    if not central_ok:
        return None

    active_hospitals = []
    for hid in HOSPITAL_PORTS:
        ok = _wait_for_one(f"Hospital-{hid}", f"{hospital_url(hid)}/health", timeout_seconds)
        if ok:
            active_hospitals.append(hid)

    missing = [hid for hid in HOSPITAL_PORTS if hid not in active_hospitals]
    if missing:
        print(f"\n  NOTE: Hospital(s) {', '.join(missing)} did not respond and will be EXCLUDED from this run.")

    if len(active_hospitals) < MIN_ACTIVE_HOSPITALS:
        print(f"\n  Only {len(active_hospitals)} hospital(s) reachable - need at least {MIN_ACTIVE_HOSPITALS} to proceed.")
        return None

    return active_hospitals


def start_new_session():
    """
    Starts a brand new training_sessions row on the central server and
    makes it active - called automatically at the top of EVERY
    run_distributed.py execution, so "one script run = one clean
    session" always holds, without anyone needing to remember to call
    /admin/start-session by hand.

    THIS FIXES A REAL BUG: running this script twice in a row under
    the SAME session reuses the same (session, round) combinations the
    first run already used. The central server's CTI module correctly
    treats a second submission for an already-used round as a
    "frequency anomaly" (possible replay attack) and FLAGS it - trust
    drops to 0, that hospital is excluded from aggregation, and the
    global model stops updating (which looks like training silently
    breaking, when it's actually the CTI module correctly doing its
    job against a session that was reused by mistake).
    """
    try:
        resp = requests.post(
            f"{LOCAL_SERVER_URL}/admin/start-session",
            json={},
            headers={"X-API-Key": ADMIN_API_KEY},
            timeout=10,
        )
        resp.raise_for_status()
        data = resp.json()
        print(f"Started new training session: id={data['session_id']} (model reset: {data['model_reset']})")
        return data["session_id"]
    except requests.exceptions.RequestException as exc:
        print(f"\nCould not start a new session on the central server: {exc}")
        print("Cannot safely proceed - re-running under an old session would falsely")
        print("trigger CTI frequency-anomaly flags on every hospital. Check that")
        print("central_server.py is running and reachable, then try again.")
        sys.exit(1)


def run_fl_round(round_number, active_hospitals, global_loss=None, global_accuracy=None):
    """Runs one complete FL round across only the currently active laptops."""
    print(f"\n--- FL ROUND {round_number} / {FL_ROUNDS} " + "-" * 40)

    global_resp = requests.get(f"{LOCAL_SERVER_URL}/global-model", headers={"X-API-Key": ADMIN_API_KEY}, timeout=10).json()

    pushed_to = []
    for hid in active_hospitals:
        try:
            requests.post(
                f"{hospital_url(hid)}/receive-global-model",
                json={
                    "round": round_number,
                    "params": global_resp["params"],
                    "global_loss": global_loss,
                    "global_accuracy": global_accuracy,
                    "he_public_key": global_resp.get("he_public_key"),
                    "session_id": global_resp.get("session_id"),
                },
                timeout=15,
            )
            pushed_to.append(hid)
        except requests.exceptions.RequestException as exc:
            print(f"  Hospital {hid} unreachable while pushing global model - skipping this round: {exc}")
    print(f"  Global model pushed to hospitals: {pushed_to}")

    hospital_details = {}
    for hid in pushed_to:
        print(f"  Triggering Hospital {hid} ({HOSPITAL_IPS[hid]}) training...")
        try:
            train_resp = requests.get(f"{hospital_url(hid)}/train-and-submit", timeout=120).json()
            server_response = train_resp.get("server_response", {})
            trust = server_response.get("trust_score", {}).get("total", 0.0)
            threat = server_response.get("threat_status", "UNKNOWN")
            print(f"    -> threat_status={threat} | trust={trust}")
            hospital_details[hid] = {"trust": trust, "threat_status": threat}
        except requests.exceptions.RequestException as exc:
            print(f"    -> Hospital {hid} dropped during training/submit - excluded from this round: {exc}")
            hospital_details[hid] = {"trust": 0.0, "threat_status": "UNREACHABLE"}

    agg_raw = requests.get(
        f"{LOCAL_SERVER_URL}/aggregate-now",
        params={"round": round_number},
        timeout=30,
    )
    if agg_raw.status_code != 200:
        # e.g. every hospital dropped mid-round -> server returns 400
        # "No valid submissions". Record the failed round instead of
        # crashing, so the run (and the final table) can still finish.
        detail = agg_raw.json().get("detail", f"HTTP {agg_raw.status_code}")
        print(f"  Round {round_number} FAILED to aggregate: {detail}")
        return {"round": round_number, "loss": None, "accuracy": None,
                "hospital_details": hospital_details, "error": detail}
    agg_resp = agg_raw.json()
    agg_resp["hospital_details"] = hospital_details
    print(f"  Round {round_number} aggregated | Loss={agg_resp.get('loss')} | Accuracy={agg_resp.get('accuracy')}%")

    return agg_resp


def submit_diagnosis_stats_all_hospitals(active_hospitals):
    """
    Triggers each active hospital's GET /submit-diagnosis-stats endpoint.

    This is what actually populates the Disease Surveillance feature -
    each hospital encrypts its local diagnosis counts (using the HE
    public key it received alongside the global model) and sends them
    to the central server's /submit-diagnosis-stats endpoint.

    Diagnosis counts don't change between FL rounds, so this only
    needs to run once - after every hospital has received the global
    model at least once (so HE_PUBLIC_KEY is set on their side).
    Only hospitals that were active this run are asked.
    """
    print("\nSubmitting diagnosis stats from active hospitals...")
    for hid in active_hospitals:
        try:
            resp = requests.get(f"{hospital_url(hid)}/submit-diagnosis-stats", timeout=15)
            if resp.status_code == 200:
                data = resp.json()
                print(f"  Hospital {hid}: diagnosis stats submitted ({data.get('diagnoses_count', '?')} diagnoses)")
            else:
                print(f"  Hospital {hid}: FAILED (status {resp.status_code}) - {resp.text}")
        except requests.exceptions.RequestException as exc:
            print(f"  Hospital {hid}: unreachable - {exc}")


def request_third_party_demo():
    """Self-approves a throwaway demo account then requests the HE-encrypted model."""
    try:
        demo_email = "run_distributed_demo@example.com"
        requests.post(f"{LOCAL_SERVER_URL}/signup", json={
            "name": "run_distributed.py demo",
            "organization": "Internal demo",
            "email": demo_email,
            "reason": "Automated third-party demo at end of run_distributed.py",
        }, timeout=10)

        pending = requests.get(
            f"{LOCAL_SERVER_URL}/admin/requests",
            headers={"X-API-Key": ADMIN_API_KEY}, timeout=10
        ).json()["requests"]
        match = next((r for r in pending if r["email"] == demo_email), None)
        if match:
            # ALWAYS (re-)approve, whatever its current status. On a
            # repeat run the account already exists and may be APPROVED
            # with an EXPIRED 24h key (or even REJECTED from testing) -
            # re-approving resets the expiry so the demo works every run.
            requests.post(
                f"{LOCAL_SERVER_URL}/admin/approve",
                json={"request_id": match["id"]},
                headers={"X-API-Key": ADMIN_API_KEY},
                timeout=10,
            )

        status = requests.get(
            f"{LOCAL_SERVER_URL}/check-status",
            params={"email": demo_email}, timeout=10
        ).json()
        demo_key = status.get("api_key")
        if not demo_key:
            return {"error": f"demo account has no usable key (status={status.get('status')})"}

        response = requests.get(
            f"{LOCAL_SERVER_URL}/request-model",
            headers={"X-API-Key": demo_key}, timeout=10
        )
        return response.json()
    except requests.exceptions.RequestException as exc:
        return {"error": str(exc)}


def print_results_table(results):
    print()
    print("=" * 78)
    print("FL-EHR SECURE FEDERATED LEARNING - DISTRIBUTED RESULTS")
    print("=" * 78)
    print(f"{'Rnd':>3} {'Loss':>8} {'Accuracy':>9} {'H1 Trust':>9} {'H2 Trust':>9} {'H3 Trust':>9} {'Threats':>8}")
    print("-" * 78)

    for r in results:
        details = r.get("hospital_details", {})
        h1 = details.get("1", {}).get("trust", 0.0)
        h2 = details.get("2", {}).get("trust", 0.0)
        h3 = details.get("3", {}).get("trust", 0.0)
        threats = sum(1 for h in details.values() if h.get("threat_status") == "FLAGGED")
        if r.get("loss") is None or r.get("accuracy") is None:
            print(f"{r.get('round', '?'):>3} {'--':>8} {'--':>9} "
                  f"{h1:>9.4f} {h2:>9.4f} {h3:>9.4f} {threats:>8}   (round failed: {r.get('error', 'unknown')})")
            continue
        print(
            f"{r['round']:>3} {r['loss']:>8.4f} {r['accuracy']:>8.1f}% "
            f"{h1:>9.4f} {h2:>9.4f} {h3:>9.4f} {threats:>8}"
        )
    print("=" * 78)


if __name__ == "__main__":
    print("=" * 70)
    print("FL-EHR DISTRIBUTED RUN")
    print(f"Server (local):   {LOCAL_SERVER_URL}")
    for hid in HOSPITAL_PORTS:
        print(f"Hospital {hid} (remote): {hospital_url(hid)}")
    print("=" * 70)

    print("\nChecking central server + hospital health (quorum: "
          f"{MIN_ACTIVE_HOSPITALS}/{len(HOSPITAL_PORTS)} hospitals required)...")
    active_hospitals = wait_for_health()
    if active_hospitals is None:
        print("\nCannot start this run. Make sure:")
        print("  1. Everyone has started their service (central_server.py / hospital_node.py)")
        print("  2. Everyone used --host 0.0.0.0 when starting uvicorn")
        print("  3. Everyone opened their firewall port")
        print("  4. Tailscale shows them as Connected")
        print(f"  5. At least {MIN_ACTIVE_HOSPITALS} hospitals are reachable")
        sys.exit(1)

    print(f"\nProceeding with {len(active_hospitals)}/{len(HOSPITAL_PORTS)} hospitals active: {active_hospitals}")

    start_new_session()

    print(f"Running {FL_ROUNDS} FL rounds across real laptops...")

    results = []
    last_loss, last_accuracy = None, None
    for round_number in range(1, FL_ROUNDS + 1):
        agg_result = run_fl_round(round_number, active_hospitals, last_loss, last_accuracy)
        results.append(agg_result)
        last_loss = agg_result.get("loss")
        last_accuracy = agg_result.get("accuracy")

    submit_diagnosis_stats_all_hospitals(active_hospitals)

    print("\nRequesting third-party HE-encrypted model demo...")
    print(request_third_party_demo())

    print_results_table(results)
