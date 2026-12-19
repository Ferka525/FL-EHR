"""
hospital_node.py

This is the FastAPI application that runs on each hospital laptop
(Phase 1, Step 4). Built gradually, module by module, exactly as listed
in the Implementation Guide.

ALL 8 modules now built:
  Module 1 - Data Loading
  Module 2 - Algorithm Verification
  Module 3 - Local Training
  Module 4 - Federated Data Analysis
  Module 5 - Differential Privacy
  Module 6 - Data Confidentiality Check
  Module 7 - Transmission (now wired up for real, since central_server.py exists)
  Module 8 - Private Models Store
"""

import json
import math
import os
import sqlite3
from datetime import datetime
from typing import Optional

import numpy as np
import pandas as pd
import requests
import torch
import torch.nn as nn
import torch.optim as optim
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from model.ehr_model import EHRModel, get_model_parameters, set_model_parameters, verify_architecture, FEATURE_COLUMNS, scale_features
from utils.config import (
    HOSPITAL_DATA_FILE,
    LOCAL_EPOCHS,
    LEARNING_RATE,
    BATCH_SIZE,
    MAX_GRADIENT_STEPS,
    SIMULATE_ATTACK_HOSPITAL,
    SIMULATE_ATTACK_ROUND,
    DP_EPSILON,
    DP_DELTA,
    DP_SENSITIVITY,
    CENTRAL_SERVER_IP,
    CENTRAL_SERVER_PORT,
    API_KEYS,
)
from utils.logger import get_logger
from utils.paillier import encrypt_int

# Which hospital is this process pretending to be? Set via an environment
# variable (HOSPITAL_ID=1/2/3). Defaults to '1' so this still works fine
# when you just run it directly without setting anything, like we did
# in the last step.
HOSPITAL_ID = os.environ.get('HOSPITAL_ID', '1')

logger = get_logger(f'Hospital-{HOSPITAL_ID}')

TARGET_COLUMN = 'outcome'


def resolve_data_file():
    """
    Figures out which CSV this hospital should actually load.

    Phase 1 (this laptop simulating all 3 hospitals at once, via
    run_simulation.py): picks the file matching HOSPITAL_ID, since all 3
    real CSVs sit side by side in the same data/ folder.

    Phase 3 (separate laptops): each laptop only has ITS OWN csv,
    already renamed to hospital_data.csv (per the Implementation
    Guide's Step 11) - so the hospital2/3-specific filename won't exist
    there, and this correctly falls back to config.HOSPITAL_DATA_FILE.
    """
    if HOSPITAL_ID != '1':
        candidate = f"data/hospital{HOSPITAL_ID}_data.csv"
        if os.path.exists(candidate):
            return candidate
    return HOSPITAL_DATA_FILE


def load_hospital_data(csv_path: str = None):
    """
    Module 1 - Data Loading (runs at startup).

    1. Reads this hospital's own CSV file.
    2. Encodes sex as a number: M -> 1, F -> 0.
    3. Pulls out the 10 feature columns + the outcome target.
    4. Normalises the features using scale_features() - a FIXED,
       shared min-max scale (see model/ehr_model.py) using the SAME
       bounds on every hospital AND the central server's validation
       set. This is deliberately NOT a per-hospital fitted scaler:
       fitting locally would give every hospital a different notion
       of "normalised", making their trained weights incompatible
       with each other once averaged together by FedAvg.
    5. Converts everything to PyTorch tensors, ready for training.

    Returns: (X_tensor, y_tensor, diagnosis_counts, diagnosis_sex_counts, diagnosis_age_counts)
    """
    if csv_path is None:
        csv_path = resolve_data_file()

    df = pd.read_csv(csv_path)

    # Counts are taken BEFORE sex is encoded to 1/0, so the labels stay
    # readable ('M'/'F') for surveillance reporting.
    raw_sex = df['sex'].astype(str).str.strip().str.upper()

    df['sex'] = df['sex'].map({'M': 1, 'F': 0})

    X = df[FEATURE_COLUMNS].values.astype('float32')
    y = df[TARGET_COLUMN].values.astype('float32')

    X_scaled = scale_features(X)

    X_tensor = torch.tensor(X_scaled, dtype=torch.float32)
    y_tensor = torch.tensor(y, dtype=torch.float32).reshape(-1, 1)

    record_count = len(df)
    mortality_rate = y.mean() * 100
    feature_count = X.shape[1]

    # Module 4 - Federated Data Analysis (extended).
    # How many patients this hospital has for EACH diagnosis. This is
    # hospital-LEVEL aggregate reporting only (a count, like the record
    # count and mortality rate this hospital already reports) - no
    # individual patient is identifiable from a count.
    diagnosis_counts = df['diagnosis_name'].value_counts().to_dict()

    # Same aggregate reporting, split by patient sex. The label carries the
    # split after a pipe ('Malaria|M') because the submission is a flat
    # name -> ciphertext map; the central server splits it back off and files
    # it under that condition's male/female line. Still a count per group -
    # no individual patient is identifiable, and small groups are suppressed
    # below.
    diagnosis_sex_counts = {}
    for (diagnosis, sex_label), count in df.groupby(['diagnosis_name', raw_sex]).size().items():
        if sex_label not in ('M', 'F'):
            sex_label = 'U'
        diagnosis_sex_counts[f"{diagnosis}|{sex_label}"] = int(count)

    # Age bands, reported the same way ('Malaria#25-34'). Bands rather than
    # ages keeps any single patient un-pinpointable.
    diagnosis_age_counts = {}
    if 'age' in df.columns:
        bands = pd.cut(
            pd.to_numeric(df['age'], errors='coerce'),
            bins=[-1, 4, 14, 24, 34, 44, 54, 64, 200],
            labels=['0-4', '5-14', '15-24', '25-34', '35-44', '45-54', '55-64', '65+'],
        )
        for (diagnosis, band), count in df.groupby(['diagnosis_name', bands], observed=True).size().items():
            diagnosis_age_counts[f"{diagnosis}#{band}"] = int(count)

    logger.info(
        f"Loaded {record_count} records | mortality={mortality_rate:.1f}% | features={feature_count}"
    )
    logger.info(
        f"Diagnosis breakdown computed | {len(diagnosis_counts)} distinct diagnoses | "
        f"{len(diagnosis_sex_counts)} sex groups | {len(diagnosis_age_counts)} age groups"
    )

    return X_tensor, y_tensor, diagnosis_counts, diagnosis_sex_counts, diagnosis_age_counts


# --- Startup: this runs once, the moment the server process starts -------
# Load this hospital's private data and create its own local copy of the
# shared model architecture (still untrained at this point).
X_tensor, y_tensor, DIAGNOSIS_COUNTS, DIAGNOSIS_SEX_COUNTS, DIAGNOSIS_AGE_COUNTS = load_hospital_data()
local_model = EHRModel()
data_loaded = True

logger.info(f"Hospital-{HOSPITAL_ID} node ready")

# Tracks which FL round this hospital is currently on. Updated every time
# we receive a new global model from the central server (see
# /receive-global-model below). Used by Module 3 to know whether THIS
# round is the one configured to simulate an attack.
current_round = 0

# Tracks which training session (dataset run) this hospital is currently
# part of. The central server is the authority on this - we just record
# whatever it tells us via /receive-global-model, so our own private
# model history stays correctly separated by run too.
current_session_id = None

# --- Module 8 - Private Models Store --------------------------------------
# Each hospital keeps its OWN private record of every global model it has
# received. This database is never shared with anyone - not the central
# server, not another hospital. Each hospital gets its own file, named
# using its HOSPITAL_ID, so running several hospitals on one laptop
# (Phase 1) doesn't mix up their records.
PRIVATE_DB_PATH = f"hospital_{HOSPITAL_ID}_private.db"


def init_private_db():
    """Creates the private_models table if it doesn't already exist."""
    conn = sqlite3.connect(PRIVATE_DB_PATH)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS private_models (
            round INTEGER,
            timestamp TEXT,
            global_loss REAL,
            global_accuracy REAL,
            session_id INTEGER
        )
        """
    )
    # migration: adds session_id to an existing private_models table from
    # before this change, so old rows are kept (session_id = NULL for
    # those) instead of needing this .db file deleted.
    try:
        conn.execute("ALTER TABLE private_models ADD COLUMN session_id INTEGER")
    except sqlite3.OperationalError:
        pass  # column already exists
    conn.commit()
    conn.close()


def save_private_model_record(round_number: int, global_loss, global_accuracy, session_id=None):
    """
    Saves one row recording that this hospital received a global model
    for this round. Used only for this hospital's own internal history -
    e.g. its own predictions/audit trail - never shared externally.

    session_id comes from the central server (it's the authority on
    which training session is active) - stamping it here means this
    hospital's own private history stays correctly separated by run
    too, without ever needing hospital_X_private.db deleted between
    datasets.
    """
    conn = sqlite3.connect(PRIVATE_DB_PATH)
    conn.execute(
        "INSERT INTO private_models (round, timestamp, global_loss, global_accuracy, session_id) "
        "VALUES (?, ?, ?, ?, ?)",
        (round_number, datetime.now().isoformat(timespec="seconds"), global_loss, global_accuracy, session_id),
    )
    conn.commit()
    conn.close()


init_private_db()

# --- The actual web application -------------------------------------------
app = FastAPI(title=f"FL-EHR Hospital {HOSPITAL_ID}")


@app.get("/health")
def health():
    """
    Lets the central server (or us, manually, in a browser) check that
    this hospital node is alive and has its data loaded.
    """
    return {
        "status": "ok",
        "hospital_id": HOSPITAL_ID,
        "data_loaded": data_loaded,
        "current_round": current_round,
        "current_session_id": current_session_id,
    }


class GlobalModelPayload(BaseModel):
    """Describes the JSON body the central server will send us."""
    round: int
    params: dict
    global_loss: Optional[float] = None
    global_accuracy: Optional[float] = None
    he_public_key: Optional[dict] = None  # {"n": ..., "g": ...}
    session_id: Optional[int] = None  # which training run this round belongs to


# The central server's Paillier PUBLIC key (safe to hold - this is NOT
# the private key). Set the first time we receive a global model that
# includes one. Used later to encrypt this hospital's diagnosis counts.
HE_PUBLIC_KEY = None


@app.post("/receive-global-model")
def receive_global_model(payload: GlobalModelPayload):
    """
    Module 2 - Algorithm Verification.

    The central server calls this to push the current global model down
    to this hospital. Before trusting it, we check the architecture
    matches exactly what we expect (see verify_architecture in
    model/ehr_model.py). This stops a compromised/malicious server from
    pushing a different or tampered model architecture down to us.
    """
    global current_round, current_session_id, HE_PUBLIC_KEY

    if not verify_architecture(payload.params):
        logger.warning(
            f"Global model verification FAILED - rejecting (Round {payload.round})"
        )
        raise HTTPException(status_code=400, detail="Architecture mismatch")

    set_model_parameters(local_model, payload.params)
    current_round = payload.round
    if payload.session_id is not None:
        current_session_id = payload.session_id
    logger.info(f"Global model received and verified - Round {payload.round} (Session {current_session_id})")

    if payload.he_public_key:
        HE_PUBLIC_KEY = (payload.he_public_key["n"], payload.he_public_key["g"])
        logger.info("HE public key received from central server")

    # Module 8 - Private Models Store.
    save_private_model_record(payload.round, payload.global_loss, payload.global_accuracy, current_session_id)
    logger.info(f"Private model store updated - Round {payload.round}")

    return {"status": "accepted", "round": payload.round, "session_id": current_session_id}


def apply_differential_privacy(params: dict) -> dict:
    """
    Module 5 - Differential Privacy.

    Adds carefully calibrated Gaussian noise to every layer of the model
    parameters before they leave this hospital. Even if the transmission
    were intercepted, this makes it statistically very hard to
    reconstruct any individual patient's record from the numbers.
    """
    noise_scale = math.sqrt(2 * math.log(1.25 / DP_DELTA)) * DP_SENSITIVITY / DP_EPSILON

    noised_params = {}
    for name, value in params.items():
        array = np.array(value, dtype=np.float32)
        noise = np.random.normal(loc=0.0, scale=noise_scale, size=array.shape)
        noised_params[name] = (array + noise).tolist()

    logger.info(f"DP applied | epsilon={DP_EPSILON} | noise_scale={noise_scale:.3f}")
    return noised_params


def confidentiality_check(params: dict) -> bool:
    """
    Module 6 - Data Confidentiality Check.

    Final outgoing safety check, run on the DP-noised parameters right
    before they would be transmitted anywhere. Confirms there are no
    NaN/Infinity values (which would silently corrupt the global model)
    and that every number stays within a sane range.
    """
    for name, value in params.items():
        array = np.array(value, dtype=np.float32)
        if np.isnan(array).any() or np.isinf(array).any():
            return False
        if np.any(np.abs(array) >= 1000):
            return False
    return True


@app.get("/train-and-submit")
def train_and_submit():
    """
    Module 3 - Local Training.

    Trains the local model on this hospital's private data for
    LOCAL_EPOCHS epochs using BCELoss + Adam. If this hospital is
    configured to simulate an attack THIS round (see config.py), large
    random noise is injected into the weights afterwards to simulate a
    poisoned/malicious submission - this is what the central server's
    CTI module will later be built to catch.
    """
    local_model.train()
    optimizer = optim.Adam(local_model.parameters(), lr=LEARNING_RATE)
    criterion = nn.BCELoss()

    # --- Capped mini-batch training -------------------------------------
    #
    # Previously this ran LOCAL_EPOCHS *full-batch* steps: 5 gradient
    # updates per round total, no matter how many records the hospital
    # had. That is not 5 epochs - it's 5 steps - and it's why the model
    # barely moved between rounds.
    #
    # Now it does real epochs over mini-batches, BUT with a hard cap of
    # MAX_GRADIENT_STEPS updates per round. The cap matters for three
    # separate reasons at large (100k - 1M record) scale:
    #
    #   1. CTI false positives. Uncapped, a 1M-record hospital takes
    #      ~78,000 steps/round and its HONEST weight update grows to a
    #      deviation of ~1.70 - far past the poisoning threshold. It
    #      gets FLAGGED for being big, not for being malicious. Capped,
    #      deviation stays ~0.24 whether the hospital has 5k records or
    #      1M (measured across a 200x range).
    #
    #   2. Round time. Uncapped 1M records took ~103s/round, which
    #      overruns the coordinator's HTTP timeout. Capped it's ~2s,
    #      flat, regardless of dataset size.
    #
    #   3. Fair trust scoring. "Model contribution" is compared across
    #      hospitals, so every hospital should get a comparable compute
    #      budget per round rather than the biggest dataset winning by
    #      sheer number of updates.
    #
    # This is standard FedAvg practice (bounded local work per round for
    # straggler control) and is worth stating plainly in the report.
    n_records = len(y_tensor)
    final_loss = None
    steps_taken = 0
    stop = False

    for epoch in range(LOCAL_EPOCHS):
        if stop:
            break
        permutation = torch.randperm(n_records)
        for start in range(0, n_records, BATCH_SIZE):
            if steps_taken >= MAX_GRADIENT_STEPS:
                stop = True
                break
            batch_idx = permutation[start:start + BATCH_SIZE]
            optimizer.zero_grad()
            predictions = local_model(X_tensor[batch_idx])
            loss = criterion(predictions, y_tensor[batch_idx])
            loss.backward()
            optimizer.step()
            steps_taken += 1

    # Report loss over the FULL local dataset, not just the last
    # mini-batch - the central server uses this for trust scoring, so a
    # single unlucky batch shouldn't distort it.
    local_model.eval()
    with torch.no_grad():
        final_loss = criterion(local_model(X_tensor), y_tensor).item()
    local_model.train()

    attack_triggered = False
    if HOSPITAL_ID == SIMULATE_ATTACK_HOSPITAL and current_round == SIMULATE_ATTACK_ROUND:
        attack_triggered = True
        with torch.no_grad():
            for param in local_model.parameters():
                noise = torch.randn_like(param) * 50  # large noise = poisoned weights
                param.add_(noise)
        logger.warning("SIMULATED ATTACK: injecting poisoned weights!")

    capped_note = " (step cap reached)" if steps_taken >= MAX_GRADIENT_STEPS else ""
    logger.info(
        f"Round {current_round} training complete | Loss: {final_loss:.4f} | "
        f"steps={steps_taken}/{MAX_GRADIENT_STEPS}{capped_note} | records={n_records}"
    )

    # Module 4 - Federated Data Analysis.
    # These stats travel alongside the model parameters. They let the
    # central server's Trust Score Engine judge this hospital's data
    # quality WITHOUT ever seeing a single raw patient record.
    stats = {
        "count": len(y_tensor),
        "pos_rate": round(y_tensor.mean().item(), 4),
        "loss": round(final_loss, 4),
    }

    # Module 5 - Differential Privacy.
    # Apply noise to the trained weights BEFORE they're returned/sent
    # anywhere. From this point on, we only ever work with the noised
    # version - the clean, un-noised weights never leave this function.
    dp_params = apply_differential_privacy(get_model_parameters(local_model))

    # Module 6 - Data Confidentiality Check.
    # Last safety net before anything would be transmitted. If this
    # fails, refuse to send and report a server error instead.
    if not confidentiality_check(dp_params):
        logger.error("Confidentiality check FAILED - refusing to submit")
        raise HTTPException(status_code=500, detail="Confidentiality check failed")

    logger.info("Confidentiality check PASSED")

    # Module 7 - Transmission.
    # Package everything up and actually send it to the central server -
    # this is the one and only place the trained (DP-noised) weights
    # leave this hospital.
    submission = {
        "hospital_id": HOSPITAL_ID,
        "api_key": API_KEYS.get(HOSPITAL_ID),
        "params": dp_params,
        "stats": stats,
        "round": current_round,
    }
    payload_size_kb = len(json.dumps(submission).encode("utf-8")) / 1024
    server_url = f"http://{CENTRAL_SERVER_IP}:{CENTRAL_SERVER_PORT}/submit-model"

    try:
        response = requests.post(server_url, json=submission, timeout=10)
        server_result = response.json()
        logger.info(
            f"Transmitted to central server | size={payload_size_kb:.1f}KB | "
            f"status={response.status_code}"
        )
    except requests.exceptions.RequestException as exc:
        logger.error(f"Transmission to central server FAILED: {exc}")
        server_result = {"error": "Could not reach central server"}

    return {
        "hospital_id": HOSPITAL_ID,
        "round": current_round,
        "loss": final_loss,
        "epochs": LOCAL_EPOCHS,
        "attack_triggered": attack_triggered,
        "stats": stats,
        "server_response": server_result,
    }


@app.get("/submit-diagnosis-stats")
def submit_diagnosis_stats():
    """
    Federated Disease Surveillance (extends Module 4 + Module 7).

    Encrypts this hospital's diagnosis counts using the central
    server's Paillier PUBLIC key, then submits them. Unlike
    /train-and-submit, this only needs to run ONCE per hospital - the
    underlying diagnosis counts don't change between FL rounds.

    The raw counts NEVER leave this hospital in plaintext - only the
    encrypted versions are transmitted.
    """
    if HE_PUBLIC_KEY is None:
        logger.error("Cannot submit diagnosis stats - HE public key not yet received")
        raise HTTPException(status_code=400, detail="HE public key not yet received from server")

    encrypted_counts = {
        diagnosis: encrypt_int(HE_PUBLIC_KEY, count)
        for diagnosis, count in DIAGNOSIS_COUNTS.items()
    }

    # Disclosure control: a group of 1-4 patients could single someone out in a
    # small district, so those groups are held back. The condition's overall
    # total above is unaffected, and the report states how much of the caseload
    # has a sex or age recorded.
    MIN_GROUP = 5
    for label, count in DIAGNOSIS_SEX_COUNTS.items():
        if count >= MIN_GROUP:
            encrypted_counts[label] = encrypt_int(HE_PUBLIC_KEY, count)
    for label, count in DIAGNOSIS_AGE_COUNTS.items():
        if count >= MIN_GROUP:
            encrypted_counts[label] = encrypt_int(HE_PUBLIC_KEY, count)

    suppressed = (
        sum(1 for c in DIAGNOSIS_SEX_COUNTS.values() if c < MIN_GROUP)
        + sum(1 for c in DIAGNOSIS_AGE_COUNTS.values() if c < MIN_GROUP)
    )

    submission = {
        "hospital_id": HOSPITAL_ID,
        "api_key": API_KEYS.get(HOSPITAL_ID),
        "encrypted_counts": encrypted_counts,
    }

    url = f"http://{CENTRAL_SERVER_IP}:{CENTRAL_SERVER_PORT}/submit-diagnosis-stats"
    try:
        response = requests.post(url, json=submission, timeout=10)
        logger.info(
            f"Diagnosis stats submitted | {len(DIAGNOSIS_COUNTS)} diagnoses, "
            f"{len(encrypted_counts) - len(DIAGNOSIS_COUNTS)} sex/age groups encrypted "
            f"({suppressed} small groups suppressed) | status={response.status_code}"
        )
        return response.json()
    except requests.exceptions.RequestException as exc:
        logger.error(f"Diagnosis stats submission FAILED: {exc}")
        return {"error": str(exc)}
