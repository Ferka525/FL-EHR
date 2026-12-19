"""
run_simulation.py

PHASE 1 ONLY - the single-laptop test runner. ALL steps now built:
  Step 1-4: start all 4 services, wait for /health
  Step 5:   run every FL round automatically (push model, train+submit,
            aggregate) for FL_ROUNDS rounds, including the round-5 attack
  Step 6:   third-party HE-encrypted model demo
  Step 7:   print the final results table
  Step 8:   clean shutdown of all 4 background processes
"""

import subprocess
import sys
import time

import requests

from utils.config import FL_ROUNDS, ADMIN_API_KEY

SERVICES = [
    {"name": "CentralServer", "module": "central_server:app", "port": 9000, "env": {}},
    {"name": "Hospital-1", "module": "hospital_node:app", "port": 8001, "env": {"HOSPITAL_ID": "1"}},
    {"name": "Hospital-2", "module": "hospital_node:app", "port": 8002, "env": {"HOSPITAL_ID": "2"}},
    {"name": "Hospital-3", "module": "hospital_node:app", "port": 8003, "env": {"HOSPITAL_ID": "3"}},
]


def start_services():
    """
    Starts each service (the central server + 3 hospitals) as its own
    background process, exactly like you've been doing manually in
    separate terminals - just automated. All their log output (your
    [Hospital-X]/[CentralServer] messages) flows through to THIS same
    terminal window, interleaved together - we only quiet down
    uvicorn's own routine startup/access-log noise so it doesn't
    drown out the messages that actually matter.
    """
    import os

    processes = []
    for service in SERVICES:
        env = os.environ.copy()
        env.update(service["env"])

        command = [
            sys.executable, "-m", "uvicorn", service["module"],
            "--port", str(service["port"]),
            "--log-level", "warning",
        ]
        process = subprocess.Popen(command, env=env)
        processes.append({"name": service["name"], "port": service["port"], "process": process})
        print(f"Starting {service['name']} on port {service['port']} (PID {process.pid})...")

    return processes


def wait_for_health(processes, timeout_seconds=30):
    """
    Polls each service's /health endpoint every second until ALL of them
    respond OK, or we give up after timeout_seconds.
    """
    deadline = time.time() + timeout_seconds

    for service in processes:
        url = f"http://127.0.0.1:{service['port']}/health"
        while time.time() < deadline:
            try:
                response = requests.get(url, timeout=2)
                if response.status_code == 200:
                    print(f"  {service['name']} ready")
                    break
            except requests.exceptions.RequestException:
                pass
            time.sleep(1)
        else:
            print(f"  {service['name']} did NOT become healthy in time!")
            return False

    return True


def run_fl_round(round_number, global_loss=None, global_accuracy=None):
    """
    Runs ONE complete FL round (Step 5 of the Implementation Guide):
      a) Get the current global model from the central server
      b) Push it down to all 3 hospitals
      c) Tell each hospital to train and submit - each hospital
         transmits directly to the central server itself (Module 7),
         so we don't need to relay anything manually here
      d) Trigger aggregation on the server

    global_loss/global_accuracy (from the PREVIOUS round's aggregation)
    get passed along too, just so each hospital's own private model
    store has a meaningful history (see Module 8).
    """
    print(f"\n--- FL ROUND {round_number} / {FL_ROUNDS} " + "-" * 40)

    global_resp = requests.get("http://127.0.0.1:9000/global-model", headers={"X-API-Key": ADMIN_API_KEY}, timeout=10).json()

    for port in (8001, 8002, 8003):
        requests.post(
            f"http://127.0.0.1:{port}/receive-global-model",
            json={
                "round": round_number,
                "params": global_resp["params"],
                "global_loss": global_loss,
                "global_accuracy": global_accuracy,
                "he_public_key": global_resp.get("he_public_key"),
            },
            timeout=10,
        )

    hospital_details = {}
    for hospital_id, port in [("1", 8001), ("2", 8002), ("3", 8003)]:
        train_resp = requests.get(f"http://127.0.0.1:{port}/train-and-submit", timeout=60).json()
        server_response = train_resp.get("server_response", {})
        hospital_details[hospital_id] = {
            "trust": server_response.get("trust_score", {}).get("total", 0.0),
            "threat_status": server_response.get("threat_status", "UNKNOWN"),
        }

    agg_resp = requests.get(
        "http://127.0.0.1:9000/aggregate-now",
        params={"round": round_number},
        timeout=30,
    ).json()
    agg_resp["hospital_details"] = hospital_details

    return agg_resp


def request_third_party_demo():
    """
    Step 6 - third party demo. Asks the central server for the final
    HE-encrypted global model, the same way an external researcher
    would - proving the third party gets something back, but it's
    encrypted, not the real weights.

    There's no longer a single shared third-party key (real third
    parties sign up and get individually approved). So this demo
    creates and self-approves its OWN throwaway demo account first,
    using the admin key - keeping this script fully automatic.
    """
    try:
        demo_email = "run_simulation_demo@example.com"
        requests.post("http://127.0.0.1:9000/signup", json={
            "name": "run_simulation.py demo",
            "organization": "Internal demo",
            "email": demo_email,
            "reason": "Automated third-party demo at the end of run_simulation.py",
        }, timeout=10)

        pending = requests.get(
            "http://127.0.0.1:9000/admin/requests", headers={"X-API-Key": ADMIN_API_KEY}, timeout=10
        ).json()["requests"]
        match = next((r for r in pending if r["email"] == demo_email), None)
        if match and match["status"] == "PENDING":
            requests.post(
                "http://127.0.0.1:9000/admin/approve",
                json={"request_id": match["id"]},
                headers={"X-API-Key": ADMIN_API_KEY},
                timeout=10,
            )

        status = requests.get(
            "http://127.0.0.1:9000/check-status", params={"email": demo_email}, timeout=10
        ).json()
        demo_key = status["api_key"]

        response = requests.get(
            "http://127.0.0.1:9000/request-model",
            headers={"X-API-Key": demo_key},
            timeout=10,
        )
        return response.json()
    except requests.exceptions.RequestException as exc:
        return {"error": str(exc)}


def print_results_table(results):
    """Step 7 - prints the final results table, in the same style as
    the sample output in your Implementation Guide."""
    print()
    print("=" * 78)
    print("FL-EHR SECURE FEDERATED LEARNING - RESULTS")
    print("=" * 78)
    print(f"{'Rnd':>3} {'Loss':>8} {'Accuracy':>9} {'H1 Trust':>9} {'H2 Trust':>9} {'H3 Trust':>9} {'Threats':>8}")
    print("-" * 78)

    for r in results:
        details = r.get("hospital_details", {})
        h1 = details.get("1", {}).get("trust", 0.0)
        h2 = details.get("2", {}).get("trust", 0.0)
        h3 = details.get("3", {}).get("trust", 0.0)
        threats = sum(1 for h in details.values() if h.get("threat_status") == "FLAGGED")

        print(
            f"{r['round']:>3} {r['loss']:>8.4f} {r['accuracy']:>8.1f}% "
            f"{h1:>9.4f} {h2:>9.4f} {h3:>9.4f} {threats:>8}"
        )

    print("=" * 78)


def stop_services(processes):
    """Terminates every service we started, cleanly."""
    for service in processes:
        service["process"].terminate()
    print("All services stopped.")


if __name__ == "__main__":
    print("=" * 70)
    print("FL-EHR SECURE SIMULATION")
    print("=" * 70)

    processes = start_services()

    print()
    print("Waiting for all services to become healthy...")
    all_healthy = wait_for_health(processes)

    if not all_healthy:
        print("Not all services started correctly - stopping.")
        stop_services(processes)
        sys.exit(1)

    print()
    print("All 4 services are up and healthy!")
    print(f"Running {FL_ROUNDS} FL rounds...")

    results = []
    last_loss, last_accuracy = None, None

    try:
        for round_number in range(1, FL_ROUNDS + 1):
            agg_result = run_fl_round(round_number, last_loss, last_accuracy)
            results.append(agg_result)
            last_loss = agg_result.get("loss")
            last_accuracy = agg_result.get("accuracy")

        print()
        print("Requesting third-party HE-encrypted model demo...")
        third_party_result = request_third_party_demo()
        print(third_party_result)
    finally:
        # however the rounds went - including if something crashes -
        # always clean up the 4 background processes afterwards.
        stop_services(processes)

    print_results_table(results)
