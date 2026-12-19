"""
central_server.py

This is the FastAPI application that runs on the central server
(Phase 1, Step 5). Built gradually, module by module, exactly as listed
in the Implementation Guide.

Modules built so far (ALL of them):
  Module A - API Gateway (entry points)
  Module B - Authentication
  Module C - CTI Module
  Module D - Trust Score Engine
  Module E - Aggregation Engine (Weighted FedAvg)
  Module F - Federated Data Analysis (server side)
  Module G - Model Repository (with rollback via ?round=N)
  Module H - Homomorphic Encryption (simulated CKKS)
  Module I - Communication Manager

Next: hospital_node.py's Module 7 (Transmission) can finally be wired up
for real, now that this server actually exists to receive submissions -
and then run_simulation.py (Step 6), which ties everything together.
"""

import hashlib
import json
import math
import os
import secrets
import sqlite3
from datetime import datetime, timedelta
from typing import Optional

import numpy as np
import requests
import torch
import torch.nn as nn
from fastapi import FastAPI, Header, HTTPException, Request, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from model.ehr_model import EHRModel, get_model_parameters, set_model_parameters, scale_features
from utils.config import (
    CENTRAL_SERVER_PORT,
    API_KEYS,
    AUDIT_API_KEY,
    ADMIN_API_KEY,
    HOSPITAL_PORTS,
    HOSPITAL_IPS,
    HOSPITAL_NAMES,
    CTI_POISON_FLOOR,
    CTI_MAX_PAYLOAD_KB,
    TRUST_RECORD_REFERENCE,
    TRUST_BALANCE_IDEAL_LOW,
    TRUST_BALANCE_IDEAL_HIGH,
)
from utils.logger import get_logger
from utils.paillier import generate_keypair, encrypt_float, decrypt_float, homomorphic_add, decrypt_int
from utils.email_utils import send_approval_email, send_rejection_email, send_revocation_email
from collections import deque

logger = get_logger('CentralServer')

DB_PATH = "central_server.db"

# Which FL round the server is currently on / has most recently aggregated.
current_round = 0

# Live activity feed for the dashboard - keeps the most recent 200
# events in memory (newest at the end). This is ADDITIVE - it doesn't
# replace the normal terminal logger, just also remembers events so a
# browser dashboard can poll and display them.
_activity_feed = deque(maxlen=200)

# Which log stream each event type belongs to. Events are recorded into
# three separate streams so round activity, CTI flags and everything else
# can be read back independently instead of all interleaved:
#   rounds  - the federated training cycle
#   cti     - threats the CTI module flagged, plus failed hospital auth
#   system  - portal, admin and email traffic
ACTIVITY_CATEGORIES = {
    "submission": "rounds",
    "cti_clean": "rounds",
    "trust_score": "rounds",
    "aggregation": "rounds",
    "diagnosis_stats": "rounds",
    "session_started": "rounds",
    "cti_alert": "cti",
    "auth_failed": "cti",
}


def log_activity(event_type: str, message: str):
    """Records one event for the dashboard's live activity feed, tagged
    with the stream it belongs to (rounds / cti / system)."""
    _activity_feed.append({
        "timestamp": datetime.now().strftime("%H:%M:%S"),
        "type": event_type,
        "category": ACTIVITY_CATEGORIES.get(event_type, "system"),
        "message": message,
    })


def init_database():
    """
    Creates the core tables this server needs, if they don't already exist:
      - trust_scores    : one row per hospital, per round
      - cti_alerts      : one row per detected threat
      - model_versions  : one row per saved global model snapshot (this is
                           also the source of truth for round history -
                           there is no separate "rounds" table)
    """
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS trust_scores (
            round INTEGER,
            hospital_id TEXT,
            score REAL,
            timestamp TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS cti_alerts (
            round INTEGER,
            hospital_id TEXT,
            reason TEXT,
            timestamp TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS model_versions (
            round INTEGER,
            timestamp TEXT,
            loss REAL,
            accuracy REAL,
            params_json TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS federated_stats (
            round INTEGER,
            timestamp TEXT,
            total_records INTEGER,
            global_mortality_rate REAL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS training_sessions (
            session_id INTEGER PRIMARY KEY AUTOINCREMENT,
            label TEXT,
            started_at TEXT
        )
        """
    )
    # migration: add session_id to every round-scoped table, so multiple
    # dataset runs can live side by side in the SAME central_server.db
    # without their rounds colliding. Existing rows (from before this
    # change) simply keep session_id = NULL - they're treated as
    # belonging to whatever the FIRST session ends up being.
    for ddl in (
        "ALTER TABLE trust_scores ADD COLUMN session_id INTEGER",
        "ALTER TABLE cti_alerts ADD COLUMN session_id INTEGER",
        "ALTER TABLE model_versions ADD COLUMN session_id INTEGER",
        "ALTER TABLE federated_stats ADD COLUMN session_id INTEGER",
    ):
        try:
            conn.execute(ddl)
        except sqlite3.OperationalError:
            pass  # column already exists
    conn.commit()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS diagnosis_stats (
            hospital_id TEXT,
            diagnosis_name TEXT,
            encrypted_count TEXT,
            timestamp TEXT,
            PRIMARY KEY (hospital_id, diagnosis_name)
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS diagnosis_stats_sex (
            hospital_id TEXT,
            diagnosis_name TEXT,
            sex TEXT,
            encrypted_count TEXT,
            timestamp TEXT,
            PRIMARY KEY (hospital_id, diagnosis_name, sex)
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS diagnosis_stats_age (
            hospital_id TEXT,
            diagnosis_name TEXT,
            age_band TEXT,
            encrypted_count TEXT,
            timestamp TEXT,
            PRIMARY KEY (hospital_id, diagnosis_name, age_band)
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS third_parties (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            organization TEXT,
            email TEXT UNIQUE,
            reason TEXT,
            api_key TEXT,
            status TEXT DEFAULT 'PENDING',
            requested_at TEXT,
            decided_at TEXT,
            key_duration_hours INTEGER DEFAULT 24,
            expires_at TEXT,
            letter_filename TEXT,
            letter_b64 TEXT,
            session_token TEXT,
            session_device TEXT,
            session_started_at TEXT,
            revoked_at TEXT,
            revoke_reason TEXT
        )
        """
    )
    # migration for databases created before key expiry / letter upload existed
    for ddl in (
        "ALTER TABLE third_parties ADD COLUMN key_duration_hours INTEGER DEFAULT 24",
        "ALTER TABLE third_parties ADD COLUMN expires_at TEXT",
        "ALTER TABLE third_parties ADD COLUMN letter_filename TEXT",
        "ALTER TABLE third_parties ADD COLUMN letter_b64 TEXT",
        # single-active-session enforcement (one API key = one logged-in machine)
        "ALTER TABLE third_parties ADD COLUMN session_token TEXT",
        "ALTER TABLE third_parties ADD COLUMN session_device TEXT",
        "ALTER TABLE third_parties ADD COLUMN session_started_at TEXT",
        # admin revocation of an already-issued key
        "ALTER TABLE third_parties ADD COLUMN revoked_at TEXT",
        "ALTER TABLE third_parties ADD COLUMN revoke_reason TEXT",
    ):
        try:
            conn.execute(ddl)
        except sqlite3.OperationalError:
            pass  # column already exists
    conn.commit()
    conn.close()
    logger.info("Database initialised")


def create_training_session(label: str = None) -> int:
    """Creates a new row in training_sessions and returns its session_id.
    Called once at server startup (if no session exists yet) and every
    time /admin/start-session is hit for a new dataset run."""
    started_at = datetime.now()
    if label is None:
        label = f"Run - {started_at.strftime('%d %b %Y, %H:%M')}"
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.execute(
        "INSERT INTO training_sessions (label, started_at) VALUES (?, ?)",
        (label, started_at.isoformat(timespec="seconds")),
    )
    conn.commit()
    new_id = cursor.lastrowid
    conn.close()
    return new_id


def load_or_create_active_session() -> int:
    """On server startup: resumes the most recent session if one exists
    (so a normal server restart mid-run does NOT start a new session),
    otherwise creates the very first one."""
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute(
        "SELECT session_id FROM training_sessions ORDER BY session_id DESC LIMIT 1"
    ).fetchone()
    conn.close()
    if row:
        return row[0]
    return create_training_session("Run 1 (initial)")


# --- Startup: runs once, the moment the server process starts -------------
init_database()
active_session_id = load_or_create_active_session()
global_model = EHRModel()  # untrained, random weights for now
logger.info(f"Central server ready on port {CENTRAL_SERVER_PORT}")
logger.info(f"Active training session: {active_session_id}")


def generate_validation_set(n=200, seed=42):
    """
    Creates a synthetic, held-out validation set - NOT derived from any
    hospital's real data. Used purely to measure how good the aggregated
    global model is getting, round by round, in a fair, independent way
    (the same "exam" every round, so progress is comparable over time).
    """
    rng = np.random.default_rng(seed)

    age = rng.integers(18, 91, n)
    sex = rng.integers(0, 2, n)
    diagnosis_code = rng.integers(1, 51, n)
    heart_rate = rng.integers(55, 121, n)
    bp_sys = rng.integers(100, 181, n)
    bp_dia = rng.integers(60, 111, n)
    temperature = rng.uniform(36.0, 39.5, n)
    oxygen_sat = rng.uniform(88.0, 100.0, n)
    num_medications = rng.integers(1, 16, n)
    length_of_stay = rng.integers(1, 31, n)

    X = np.column_stack([
        age, sex, diagnosis_code, heart_rate, bp_sys, bp_dia,
        temperature, oxygen_sat, num_medications, length_of_stay,
    ]).astype(np.float32)

    # Synthetic outcome: older age, lower oxygen, longer stay -> higher risk
    # (mirrors the same general logic used to generate your real hospital data)
    risk = (age / 90) + (1 - oxygen_sat / 100) * 2 + (length_of_stay / 30)
    y = (risk > np.median(risk)).astype(np.float32)

    # IMPORTANT: uses the SAME fixed scale_features() every hospital
    # uses (model/ehr_model.py) - NOT its own independently-fit
    # StandardScaler. A validation set scaled differently from the
    # hospitals' training data would make the aggregated model's
    # accuracy on it meaningless, no matter how well training actually
    # went (this was the root cause of accuracy being stuck at exactly
    # 50% every round).
    X_scaled = scale_features(X)

    X_tensor = torch.tensor(X_scaled, dtype=torch.float32)
    y_tensor = torch.tensor(y, dtype=torch.float32).reshape(-1, 1)
    return X_tensor, y_tensor


VAL_X, VAL_Y = generate_validation_set()
logger.info(f"Validation set generated | n={len(VAL_Y)} records")

# Email readiness check - makes a missing SMTP password visible the
# moment the server starts, instead of failing silently at approval time.
from utils.config import EMAIL_ENABLED as _EMAIL_ENABLED, SMTP_PASSWORD as _SMTP_PW, SMTP_USERNAME as _SMTP_USER
if not _EMAIL_ENABLED:
    logger.warning("Email is DISABLED (EMAIL_ENABLED=False in config.py) - no approval/rejection emails will be sent")
elif not _SMTP_PW:
    logger.warning(
        "EMAIL WILL NOT WORK: FLEHR_SMTP_PASSWORD environment variable is NOT set in this window. "
        "Set it permanently with:  setx FLEHR_SMTP_PASSWORD \"your_app_password\"  then open a NEW window and restart."
    )
else:
    logger.info(f"Email ready | sending as {_SMTP_USER} (app password loaded from environment)")

app = FastAPI(title="FL-EHR Central Server")

# Allows the third-party PORTAL page (an HTML file opened directly in a
# browser) to call this API straight from JavaScript. Browsers block
# this by default unless the server explicitly allows it (CORS).
# allow_origins=["*"] is fine for this localhost/Tailscale demo - a
# real production deployment would restrict this to known domains.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

HE_KEYPAIR_PATH = "he_keypair.json"


def load_or_generate_keypair(bits: int = 256):
    """
    Loads the Paillier keypair from disk if one already exists, instead
    of always generating a brand new one on every server restart.

    Why this matters: diagnosis stats submitted by hospitals are
    encrypted under WHATEVER keypair existed at that moment. If the
    server generated a fresh keypair every restart, every previously
    submitted diagnosis count would silently become undecryptable
    (decrypting with the WRONG private key doesn't error - it just
    produces a meaningless huge number, which is a confusing bug to
    debug). Persisting the keypair avoids this entirely.

    The private key (lambda_n, mu) IS written to this file - that's
    fine for this Phase 1/2 simulation running on localhost, but is
    exactly the kind of thing that would need real key-management
    (e.g. a proper secrets store, not a plain file) in production.
    """
    if os.path.exists(HE_KEYPAIR_PATH):
        with open(HE_KEYPAIR_PATH, "r") as f:
            saved = json.load(f)
        logger.info("Paillier HE keypair loaded from disk (existing key - diagnosis stats remain valid)")
        return (saved["n"], saved["g"]), (saved["lambda_n"], saved["mu"], saved["n"])

    public_key, private_key = generate_keypair(bits=bits)
    n, g = public_key
    lambda_n, mu, _n = private_key
    with open(HE_KEYPAIR_PATH, "w") as f:
        json.dump({"n": n, "g": g, "lambda_n": lambda_n, "mu": mu}, f)
    logger.info("Paillier HE keypair generated (additive homomorphic encryption) and saved to disk")
    return public_key, private_key


# The public key is safe to share with anyone (it's needed to encrypt
# data and to do homomorphic math on ciphertexts). The private key
# stays right here on the server and is NEVER sent to anyone, ever -
# not even to a "verified" third party.
HE_PUBLIC_KEY, HE_PRIVATE_KEY = load_or_generate_keypair(bits=256)


# --- Diagnosis name normalisation ------------------------------------------
#
# Every hospital types its own diagnosis labels, so the same condition arrives
# spelled several ways ("Typhoid Fever" and "Typhoid fever", "Snakebite" and
# "Snake Bite Envenomation"). Left alone each spelling becomes its own entry in
# the third-party dropdown AND splits that condition's national count in two.
# Everything is folded onto one canonical name instead: the ciphertexts are
# added homomorphically (still no decryption), so one condition = one row per
# hospital = one dropdown entry.

import re

# Genuinely different wordings for the same condition. Keys are match keys
# (lower-case, punctuation stripped); values are the name everyone sees.
DIAGNOSIS_ALIASES = {
    "snakebite": "Snake bite envenomation",
    "snake bite": "Snake bite envenomation",
    "snake bite envenomation": "Snake bite envenomation",
    "rta": "Road traffic accident (trauma)",
    "rta trauma": "Road traffic accident (trauma)",
    "road traffic accident": "Road traffic accident (trauma)",
    "road traffic accident trauma": "Road traffic accident (trauma)",
    "road traffic accident injury": "Road traffic accident (trauma)",
    "uti": "Urinary tract infection",
    "urinary tract infection": "Urinary tract infection",
    "tb": "Tuberculosis",
    "pulmonary tb": "Tuberculosis",
    "pulmonary tuberculosis": "Tuberculosis",
    "tuberculosis": "Tuberculosis",
    "covid 19": "COVID-19",
    "covid19": "COVID-19",
    "covid": "COVID-19",
    "hiv": "HIV/AIDS",
    "hiv aids": "HIV/AIDS",
    "hiv/aids": "HIV/AIDS",
    "copd": "COPD",
    "chronic obstructive pulmonary disease": "COPD",
    "type 2 diabetes mellitus": "Type 2 diabetes mellitus",
    "type ii diabetes mellitus": "Type 2 diabetes mellitus",
    "diabetes mellitus type 2": "Type 2 diabetes mellitus",
    "acute kidney injury": "Acute kidney injury",
    "aki": "Acute kidney injury",
    "chronic kidney disease": "Chronic kidney disease",
    "ckd": "Chronic kidney disease",
    "stroke cerebrovascular accident": "Stroke (cerebrovascular accident)",
    "cva": "Stroke (cerebrovascular accident)",
}

# Words that stay upper-case when a name is rebuilt for display.
_DIAGNOSIS_UPPER = {"hiv", "aids", "tb", "copd", "uti", "aki", "ckd", "cva", "sti", "pid", "dm", "covid-19", "h1n1"}


def diagnosis_key(name: Optional[str]) -> str:
    """The matching key two spellings must share to count as one condition.
    Case, punctuation, spacing and British/American vowels are all ignored."""
    s = (name or "").strip().lower()
    s = s.replace("&", " and ")
    s = re.sub(r"[()\[\]{}.,;:'\"`]", " ", s)
    s = s.replace("-", " ").replace("_", " ")
    s = s.replace("ae", "e").replace("oe", "e")   # anaemia/anemia, haemorrhagic/hemorrhagic
    s = re.sub(r"\s+", " ", s).strip()
    return s


SEX_LABELS = {"m": "male", "male": "male", "f": "female", "female": "female",
              "u": "unknown", "unknown": "unknown", "other": "other", "o": "other"}


def split_sex_suffix(raw_name: str):
    """Hospitals may report a condition split by sex by suffixing the label:
    "Typhoid fever|F" or "Typhoid fever|male". Returns (name, sex or None)."""
    if not raw_name or "|" not in raw_name:
        return raw_name, None
    base, _, tail = raw_name.rpartition("|")
    sex = SEX_LABELS.get(tail.strip().lower())
    if sex is None:
        return raw_name, None
    return base.strip(), sex


AGE_BANDS = ["0-4", "5-14", "15-24", "25-34", "35-44", "45-54", "55-64", "65+"]


def split_age_suffix(raw_name: str):
    """Hospitals may split a condition by age band by suffixing the label:
    "Malaria#25-34". Returns (name, band or None)."""
    if not raw_name or "#" not in raw_name:
        return raw_name, None
    base, _, tail = raw_name.rpartition("#")
    band = tail.strip()
    if band not in AGE_BANDS:
        return raw_name, None
    return base.strip(), band


def canonical_diagnosis(name: Optional[str]) -> str:
    """The single spelling of a condition that the whole system shows."""
    raw = (name or "").strip()
    if not raw:
        return "Unspecified"
    key = diagnosis_key(raw)
    if key in DIAGNOSIS_ALIASES:
        return DIAGNOSIS_ALIASES[key]
    # Otherwise keep the hospital's own wording, just in one consistent case:
    # sentence case, with medical acronyms left upper-case.
    words = re.split(r"(\s+)", re.sub(r"\s+", " ", raw).strip())
    out = []
    first = True
    for w in words:
        if not w.strip():
            out.append(w)
            continue
        bare = re.sub(r"[^A-Za-z0-9\-]", "", w).lower()
        if bare in _DIAGNOSIS_UPPER or (len(bare) <= 4 and w.isupper()):
            out.append(w.upper())
        elif first:
            out.append(w[:1].upper() + w[1:].lower())
        else:
            out.append(w.lower())
        first = False
    return "".join(out)


def normalise_existing_diagnosis_rows():
    """One-off tidy-up at startup for data submitted before normalisation
    existed: duplicate spellings of one condition are merged per hospital by
    adding their ciphertexts (never decrypting them)."""
    conn = sqlite3.connect(DB_PATH)
    try:
        rows = conn.execute(
            "SELECT hospital_id, diagnosis_name, encrypted_count, timestamp FROM diagnosis_stats"
        ).fetchall()
    except sqlite3.OperationalError:
        conn.close()
        return

    merged = {}
    for hospital_id, name, ct, ts in rows:
        canon = canonical_diagnosis(name)
        slot = (hospital_id, diagnosis_key(canon))
        if slot in merged:
            prev = merged[slot]
            merged[slot] = (canon, homomorphic_add(HE_PUBLIC_KEY, prev[1], int(ct)), max(prev[2], ts or ""))
        else:
            merged[slot] = (canon, int(ct), ts or "")

    changed = len(rows) - len(merged) > 0 or any(
        canonical_diagnosis(name) != name for _h, name, _c, _t in rows
    )
    if not changed:
        conn.close()
        return

    conn.execute("DELETE FROM diagnosis_stats")
    for (hospital_id, _k), (canon, ct, ts) in merged.items():
        conn.execute(
            "INSERT OR REPLACE INTO diagnosis_stats (hospital_id, diagnosis_name, encrypted_count, timestamp) "
            "VALUES (?, ?, ?, ?)",
            (hospital_id, canon, str(ct), ts or datetime.now().isoformat(timespec="seconds")),
        )
    conn.commit()
    conn.close()
    logger.info(f"Diagnosis names normalised: {len(rows)} stored rows folded into {len(merged)}")


normalise_existing_diagnosis_rows()


ALLOWED_KEY_DURATIONS = (24, 72, 168, 720)  # 24h, 3 days, 7 days, 1 month


class SignupPayload(BaseModel):
    """A third party's sign-up request."""
    name: str
    organization: str
    email: str
    reason: str
    key_duration_hours: int = 24  # how long they want their API key to last
    letter_filename: Optional[str] = None
    letter_b64: Optional[str] = None


@app.post("/signup")
def signup(payload: SignupPayload):
    """
    Third-party sign-up. Generates a real, random 48-character API key
    immediately - but keeps it HIDDEN until the admin (the central
    server's operator) approves this request. Checking /check-status
    later is the only way to ever see it.
    """
    api_key = secrets.token_hex(24)  # 48 random hex characters
    duration = payload.key_duration_hours if payload.key_duration_hours in ALLOWED_KEY_DURATIONS else 24

    conn = sqlite3.connect(DB_PATH)

    # A revoked, rejected or expired account may apply again: the existing row
    # is reset to PENDING with a BRAND NEW key, so the old key stays dead for
    # good and the admin has to approve the person afresh.
    existing = conn.execute(
        "SELECT id, status, expires_at FROM third_parties WHERE email = ?", (payload.email,)
    ).fetchone()
    if existing:
        ex_id, ex_status, ex_expires = existing
        ex_expired = bool(ex_expires) and datetime.fromisoformat(ex_expires) < datetime.now()
        if ex_status == "PENDING":
            conn.close()
            raise HTTPException(status_code=400, detail="A request for this email is already awaiting approval.")
        if ex_status == "APPROVED" and not ex_expired:
            conn.close()
            raise HTTPException(status_code=400, detail="This email already has an active API key.")
        conn.execute(
            "UPDATE third_parties SET name = ?, organization = ?, reason = ?, api_key = ?, status = 'PENDING', "
            "requested_at = ?, decided_at = NULL, key_duration_hours = ?, expires_at = NULL, "
            "letter_filename = ?, letter_b64 = ?, session_token = NULL, session_device = NULL, "
            "session_started_at = NULL, revoked_at = NULL, revoke_reason = NULL WHERE id = ?",
            (
                payload.name, payload.organization, payload.reason, api_key,
                datetime.now().isoformat(timespec="seconds"), duration,
                payload.letter_filename, payload.letter_b64, ex_id,
            ),
        )
        conn.commit()
        conn.close()
        logger.info(f"Repeat sign-up request after {ex_status}: {payload.name} - {payload.email}")
        log_activity("signup_request",
                     f"Repeat sign-up request after {ex_status.lower()}: {payload.name} ({payload.organization})")
        return {
            "status": "pending",
            "message": "Your new request has been submitted and is awaiting admin approval. "
                       "A brand new API key will be emailed to you once it is approved.",
        }

    try:
        conn.execute(
            "INSERT INTO third_parties (name, organization, email, reason, api_key, status, requested_at, "
            "key_duration_hours, letter_filename, letter_b64) "
            "VALUES (?, ?, ?, ?, ?, 'PENDING', ?, ?, ?, ?)",
            (
                payload.name, payload.organization, payload.email, payload.reason, api_key,
                datetime.now().isoformat(timespec="seconds"), duration,
                payload.letter_filename, payload.letter_b64,
            ),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        raise HTTPException(status_code=400, detail="An account with this email already exists.")
    conn.close()

    logger.info(f"New third-party sign-up request: {payload.name} ({payload.organization}) - {payload.email}")
    log_activity("signup_request", f"New sign-up request: {payload.name} ({payload.organization})")

    return {
        "status": "pending",
        "message": "Your request has been submitted and is awaiting admin approval. "
                    "Check back later with your email to see if you've been approved.",
    }


@app.get("/check-status")
def check_status(email: str):
    """
    A pending third party checks back here (by email) to see if
    they've been approved. The API key is revealed ONLY here, and ONLY
    once status is APPROVED - never at sign-up time.
    """
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute(
        "SELECT name, status, api_key, expires_at, revoke_reason FROM third_parties WHERE email = ?", (email,)
    ).fetchone()
    conn.close()

    if row is None:
        raise HTTPException(status_code=404, detail="No request found for this email.")

    name, status, api_key, expires_at, revoke_reason = row
    if status == "REVOKED":
        return {"status": "revoked", "name": name,
                "message": "Your access has been revoked by the administrator"
                           + (f": {revoke_reason}" if revoke_reason else "")
                           + ". Submit a new request to be issued a new key."}
    if status == "APPROVED":
        if expires_at and datetime.fromisoformat(expires_at) < datetime.now():
            return {"status": "expired", "name": name,
                    "message": "Your API key has expired. Please submit a new sign-up request."}
        return {"status": "approved", "name": name, "api_key": api_key, "expires_at": expires_at}
    if status == "REJECTED":
        return {"status": "rejected", "name": name}
    return {"status": "pending", "name": name}


# Accounts the run scripts create for themselves (run_distributed.py /
# run_simulation.py sign up a throwaway third party to prove the HE model
# fetch works). They are flagged so the admin pages can leave them out - they
# are plumbing, not people waiting on a decision.
INTERNAL_EMAIL_MARKERS = ("@example.com", "_demo@", "demo@example")


def is_internal_account(email: Optional[str]) -> bool:
    e = (email or "").lower()
    return any(m in e for m in INTERNAL_EMAIL_MARKERS)


@app.get("/admin/requests")
def admin_list_requests(x_api_key: str = Header(default=None)):
    """Admin-only: lists every sign-up request, of any status."""
    if x_api_key is None or x_api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid admin API key")

    conn = sqlite3.connect(DB_PATH)
    rows = conn.execute(
        "SELECT id, name, organization, email, reason, status, requested_at, key_duration_hours, expires_at, letter_filename, "
        "revoked_at, revoke_reason, session_token, session_device, session_started_at "
        "FROM third_parties ORDER BY id DESC"
    ).fetchall()
    conn.close()

    return {
        "requests": [
            {
                "id": r[0], "name": r[1], "organization": r[2], "email": r[3],
                "reason": r[4], "status": r[5], "requested_at": r[6],
                "key_duration_hours": r[7] or 24, "expires_at": r[8],
                "has_letter": bool(r[9]), "letter_filename": r[9],
                "revoked_at": r[10], "revoke_reason": r[11],
                "session_active": bool(r[12]), "session_device": r[13], "session_started_at": r[14],
                "internal": is_internal_account(r[3]),
            }
            for r in rows
        ]
    }


@app.get("/admin/email-status")
def admin_email_status(x_api_key: str = Header(default=None)):
    """Admin-only: tells you at a glance whether outgoing email can work
    from THIS server process - the most common failure is the
    FLEHR_SMTP_PASSWORD environment variable not being set in the
    window the server was started from."""
    if x_api_key is None or x_api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid admin API key")
    from utils.config import EMAIL_ENABLED, SMTP_PASSWORD, SMTP_USERNAME, SMTP_HOST, SMTP_PORT
    return {
        "email_enabled": EMAIL_ENABLED,
        "smtp_password_loaded": bool(SMTP_PASSWORD),
        "smtp_username": SMTP_USERNAME,
        "smtp_host": f"{SMTP_HOST}:{SMTP_PORT}",
        "hint": (None if (EMAIL_ENABLED and SMTP_PASSWORD) else
                 "Set the app password permanently with: setx FLEHR_SMTP_PASSWORD \"your_app_password\" "
                 "then open a NEW terminal/window and restart the server."),
    }


@app.post("/admin/email-test")
def admin_email_test(x_api_key: str = Header(default=None)):
    """Admin-only: sends a test email to the project's own inbox so you
    can confirm the whole SMTP pipeline works end to end."""
    if x_api_key is None or x_api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid admin API key")
    from utils.config import SMTP_FROM_EMAIL
    from utils.email_utils import _send
    ok = _send(
        SMTP_FROM_EMAIL,
        "FL-EHR email test",
        "This is a test email from the FL-EHR central server.\n\n"
        "If you are reading this in the project inbox, outgoing email is working correctly.",
    )
    return {"email_sent": ok, "sent_to": SMTP_FROM_EMAIL,
            "note": None if ok else "Check the server terminal for the [Email] log line explaining why."}


@app.get("/admin/letter")
def admin_get_letter(request_id: int, x_api_key: str = Header(default=None)):
    """Admin-only: fetches the base64 supporting-letter file for one
    request, so Bright can actually review it before approving - kept
    as a separate endpoint so /admin/requests stays small and fast."""
    if x_api_key is None or x_api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid admin API key")

    conn = sqlite3.connect(DB_PATH)
    row = conn.execute(
        "SELECT letter_filename, letter_b64 FROM third_parties WHERE id = ?", (request_id,)
    ).fetchone()
    conn.close()

    if row is None or row[1] is None:
        raise HTTPException(status_code=404, detail="No letter attached to this request.")

    return {"letter_filename": row[0], "letter_b64": row[1]}


class AdminDecisionPayload(BaseModel):
    request_id: int
    # admin may override the requested key duration; None = accept as requested
    key_duration_hours: Optional[int] = None


@app.post("/admin/approve")
def admin_approve(payload: AdminDecisionPayload, x_api_key: str = Header(default=None)):
    """Admin-only: approves one pending request - their key becomes valid immediately."""
    if x_api_key is None or x_api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid admin API key")

    conn = sqlite3.connect(DB_PATH)
    row = conn.execute(
        "SELECT key_duration_hours, status FROM third_parties WHERE id = ?", (payload.request_id,)
    ).fetchone()
    # A revoked account can never be re-approved back into life - that would
    # bring its old key back. The person must submit a new request, which
    # issues a brand new key.
    if row and row[1] == "REVOKED":
        conn.close()
        raise HTTPException(
            status_code=400,
            detail="This account was revoked. The applicant must submit a new request to be issued a new key.",
        )
    requested = (row[0] if row and row[0] else 24)
    duration = payload.key_duration_hours if payload.key_duration_hours in ALLOWED_KEY_DURATIONS else requested
    now = datetime.now()
    expires_at = (now + timedelta(hours=duration)).isoformat(timespec="seconds")
    conn.execute(
        "UPDATE third_parties SET status = 'APPROVED', decided_at = ?, key_duration_hours = ?, expires_at = ? WHERE id = ?",
        (now.isoformat(timespec="seconds"), duration, expires_at, payload.request_id),
    )
    conn.commit()
    row = conn.execute(
        "SELECT name, organization, email, api_key FROM third_parties WHERE id = ?", (payload.request_id,)
    ).fetchone()
    conn.close()

    email_sent = False
    if row:
        name, organization, email, api_key = row
        logger.info(f"Third party APPROVED: {name} ({organization}) - key valid for {duration}h (until {expires_at})")
        log_activity("third_party_approved", f"Third party approved: {name} ({organization}) - key valid {duration}h")
        email_sent = send_approval_email(email, name, api_key, expires_at, duration)
        if email_sent:
            log_activity("email_sent", f"Approval email sent to {name} ({email})")

    return {
        "status": "approved", "request_id": payload.request_id,
        "key_duration_hours": duration, "expires_at": expires_at, "email_sent": email_sent,
    }


@app.post("/admin/reject")
def admin_reject(payload: AdminDecisionPayload, x_api_key: str = Header(default=None)):
    """Admin-only: rejects one pending request - their key never becomes valid."""
    if x_api_key is None or x_api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid admin API key")

    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "UPDATE third_parties SET status = 'REJECTED', decided_at = ? WHERE id = ?",
        (datetime.now().isoformat(timespec="seconds"), payload.request_id),
    )
    conn.commit()
    row = conn.execute(
        "SELECT name, email FROM third_parties WHERE id = ?", (payload.request_id,)
    ).fetchone()
    conn.close()

    logger.info(f"Third party REJECTED: request id {payload.request_id}")
    log_activity("third_party_rejected", f"Third party request rejected (id {payload.request_id})")

    email_sent = False
    if row:
        name, email = row
        email_sent = send_rejection_email(email, name)

    return {"status": "rejected", "request_id": payload.request_id, "email_sent": email_sent}


class AdminRevokePayload(BaseModel):
    request_id: int
    reason: Optional[str] = None


@app.post("/admin/revoke")
def admin_revoke(payload: AdminRevokePayload, x_api_key: str = Header(default=None)):
    """Admin-only: kills an ALREADY-ISSUED key - the response to a bad act
    found during an audit.

    Three things happen at once:
      1. status becomes REVOKED, so is_valid_third_party_key() refuses the key
         from this second onwards (login and every data endpoint).
      2. the live session token is cleared, so whichever machine is signed in
         right now is thrown out at its next session check (<= 20s).
      3. the person is emailed and told to submit a fresh request; approving
         that request issues a brand new key - the revoked one never works
         again.
    """
    if x_api_key is None or x_api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid admin API key")

    now = datetime.now().isoformat(timespec="seconds")
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute(
        "SELECT name, organization, email, status FROM third_parties WHERE id = ?", (payload.request_id,)
    ).fetchone()
    if row is None:
        conn.close()
        raise HTTPException(status_code=404, detail="No such request id.")
    name, organization, email, status = row
    conn.execute(
        "UPDATE third_parties SET status = 'REVOKED', revoked_at = ?, revoke_reason = ?, "
        "session_token = NULL, session_device = NULL, session_started_at = NULL WHERE id = ?",
        (now, (payload.reason or "").strip() or None, payload.request_id),
    )
    conn.commit()
    conn.close()

    logger.warning(f"Third party key REVOKED: {name} ({organization}) - {email} - reason: {payload.reason or 'not given'}")
    log_activity("third_party_revoked",
                 f"API key revoked: {name} ({organization})" + (f" - {payload.reason}" if payload.reason else ""))
    _portal_events.appendleft({
        "t": int(datetime.now().timestamp() * 1000),
        "type": "SECURITY",
        "detail": "API key revoked by admin" + (f" - {payload.reason}" if payload.reason else ""),
        "email": email,
        "name": name,
    })
    _portal_presence.pop(email, None)

    email_sent = send_revocation_email(email, name, payload.reason)
    if email_sent:
        log_activity("email_sent", f"Revocation notice sent to {name} ({email})")

    return {"status": "revoked", "request_id": payload.request_id,
            "previous_status": status, "email_sent": email_sent}


class StartSessionPayload(BaseModel):
    label: Optional[str] = None          # optional custom name; auto date/time used if omitted
    reset_model: bool = True             # start this run's global model from fresh random weights


@app.post("/admin/start-session")
def admin_start_session(payload: StartSessionPayload, x_api_key: str = Header(default=None)):
    """
    Admin-only: call this ONCE before training a new/different dataset.

    Creates a brand new training_sessions row and makes it the active
    one. From this point on, every trust score, CTI alert, model
    version, and federated stat gets tagged with this session_id - so
    it lives alongside your previous runs in the SAME central_server.db
    instead of overwriting/colliding with them. No more deleting the
    .db file between datasets.

    reset_model=True (default): the global model restarts from fresh
    random weights for this run, so this run's Round 1 starts from the
    same clean baseline as every previous run (matches what the
    Implementation Guide's expected results table assumes). Set to
    False if you deliberately want to keep training the SAME model
    further on new data instead of starting over.
    """
    global active_session_id, current_round, global_model

    if x_api_key is None or x_api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid admin API key")

    new_id = create_training_session(payload.label)
    active_session_id = new_id
    current_round = 0

    # Fresh in-memory round-tracking - old sessions' leftover
    # per-round dicts must not leak into this new session's CTI checks.
    _submissions_this_round.clear()
    _pending_submissions.clear()

    if payload.reset_model:
        global_model = EHRModel()
        logger.info("Global model reset to fresh random weights for new session")

    logger.info(f"New training session started: id={new_id}")
    log_activity("session_started", f"New training session started (id={new_id})")

    return {
        "status": "started",
        "session_id": new_id,
        "active_session_id": active_session_id,
        "model_reset": payload.reset_model,
    }


@app.get("/admin/sessions")
def admin_list_sessions(x_api_key: str = Header(default=None)):
    """Admin-only: lists every training session, most recent first - for
    a session picker in the Dashboard/Logs/Audit pages."""
    if x_api_key is None or x_api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid admin API key")

    conn = sqlite3.connect(DB_PATH)
    rows = conn.execute(
        "SELECT session_id, label, started_at FROM training_sessions ORDER BY session_id DESC"
    ).fetchall()
    conn.close()

    return {
        "active_session_id": active_session_id,
        "sessions": [
            {"session_id": r[0], "label": r[1], "started_at": r[2]}
            for r in rows
        ],
    }


def is_valid_third_party_key(api_key: Optional[str]) -> bool:
    """Checks whether the given API key belongs to an APPROVED third
    party. Replaces the old single shared THIRD_PARTY_API_KEY check -
    every individual third party now has their own issued key."""
    if not api_key:
        return False
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute(
        "SELECT expires_at FROM third_parties WHERE api_key = ? AND status = 'APPROVED'", (api_key,)
    ).fetchone()
    conn.close()
    if row is None:
        return False
    expires_at = row[0]
    if expires_at and datetime.fromisoformat(expires_at) < datetime.now():
        # key has expired - the third party must request a new one
        return False
    return True


def require_admin(api_key: Optional[str]):
    """Admin-only gate. The /dashboard/* feeds expose trust scores, CTI
    history and decrypted national disease totals - operational detail
    about the federation, not something any caller who can reach the port
    should be able to read. CORS is deliberately wide open for the
    third-party portal, so 'only reachable over Tailscale' is not on its
    own a control here."""
    if api_key is None or api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid admin API key")


def require_federation_member(api_key: Optional[str]):
    """Gate for the global model itself. Hospitals legitimately need it at
    the start of every round, and the admin needs it for inspection - but
    an unauthenticated caller must not be able to walk off with the fully
    trained parameters, which is exactly the inference-attack surface the
    DP layer exists to protect (Hitaj et al., 2017)."""
    if api_key is None or (api_key not in API_KEYS.values()
                           and api_key != ADMIN_API_KEY
                           and api_key != AUDIT_API_KEY):
        raise HTTPException(status_code=401, detail="Invalid API key - hospital or admin key required")


def get_third_party_by_key(api_key: Optional[str]):
    """Looks up (name, email) for a valid, approved third-party key.
    Returns None if the key is missing/invalid/expired - identity is
    resolved server-side from the key itself, never trusted from
    whatever the client claims, since a portal-activity report is
    otherwise an easy thing to spoof."""
    if not is_valid_third_party_key(api_key):
        return None
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute(
        "SELECT name, email FROM third_parties WHERE api_key = ?", (api_key,)
    ).fetchone()
    conn.close()
    return {"name": row[0], "email": row[1]} if row else None


# --- One key, one machine ---------------------------------------------------
#
# A shared API key used from three PCs at once is indistinguishable from a
# leaked key, and it makes the audit trail meaningless (whose activity is it?).
# So a key now carries ONE session token at a time: logging in anywhere
# overwrites it, and the machine holding the old token is signed out at its
# next session check.


class PortalLoginPayload(BaseModel):
    device: Optional[str] = None      # human label only, e.g. "Chrome on Windows"


@app.post("/portal-login")
def portal_login(payload: PortalLoginPayload, x_api_key: str = Header(default=None)):
    """Called by the portal right after the key is accepted. Issues a session
    token and invalidates any session already running on another machine."""
    identity = get_third_party_by_key(x_api_key)
    if identity is None:
        raise HTTPException(status_code=401, detail="Invalid, revoked or expired API key")

    device = (payload.device or "Unknown device").strip()[:120]
    token = secrets.token_hex(16)
    now = datetime.now().isoformat(timespec="seconds")

    conn = sqlite3.connect(DB_PATH)
    prev = conn.execute(
        "SELECT session_token, session_device FROM third_parties WHERE api_key = ?", (x_api_key,)
    ).fetchone()
    conn.execute(
        "UPDATE third_parties SET session_token = ?, session_device = ?, session_started_at = ? WHERE api_key = ?",
        (token, device, now, x_api_key),
    )
    conn.commit()
    conn.close()

    displaced = bool(prev and prev[0])
    if displaced:
        detail = f"Signed in from {device} - previous session on {prev[1] or 'another device'} was signed out"
        logger.warning(f"Portal session takeover for {identity['email']}: {detail}")
        log_activity("portal_session_takeover", f"{identity['name']}: {detail}")
        _portal_events.appendleft({
            "t": int(datetime.now().timestamp() * 1000),
            "type": "SECURITY", "detail": detail,
            "email": identity["email"], "name": identity["name"],
        })

    return {"status": "ok", "session_token": token, "device": device,
            "displaced_previous_session": displaced,
            "name": identity["name"], "email": identity["email"]}


@app.get("/portal-session")
def portal_session_check(x_api_key: str = Header(default=None),
                        x_session_token: str = Header(default=None)):
    """The portal's guard polls this. A 200 with valid=false tells the browser
    exactly why it is being signed out, so the login page can say so."""
    if not x_api_key:
        return {"valid": False, "reason": "nokey"}

    conn = sqlite3.connect(DB_PATH)
    row = conn.execute(
        "SELECT status, expires_at, session_token, session_device, email, name FROM third_parties WHERE api_key = ?",
        (x_api_key,),
    ).fetchone()
    conn.close()

    if row is None:
        return {"valid": False, "reason": "unknown"}
    status, expires_at, session_token, session_device, party_email, party_name = row
    if status == "REVOKED":
        return {"valid": False, "reason": "revoked"}
    if status != "APPROVED":
        return {"valid": False, "reason": "notapproved"}
    if expires_at and datetime.fromisoformat(expires_at) < datetime.now():
        return {"valid": False, "reason": "expired"}
    if not session_token:
        return {"valid": False, "reason": "nosession"}
    if not x_session_token or x_session_token != session_token:
        return {"valid": False, "reason": "superseded", "device": session_device}
    # The portal mirrors this identity into its own storage, so a page or a
    # report can never be stamped with an email left behind by a previous
    # account on the same browser - the key, not the browser, says who you are.
    return {"valid": True, "reason": "ok", "expires_at": expires_at,
            "email": party_email, "name": party_name}


@app.post("/portal-logout")
def portal_logout(x_api_key: str = Header(default=None),
                  x_session_token: str = Header(default=None)):
    """Explicit sign-out: only the machine holding the current token can clear
    it, so a stale tab cannot log out whoever is signed in now."""
    if not x_api_key:
        return {"status": "ignored"}
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute("SELECT session_token, email FROM third_parties WHERE api_key = ?", (x_api_key,)).fetchone()
    if row and row[0] and x_session_token == row[0]:
        conn.execute(
            "UPDATE third_parties SET session_token = NULL, session_device = NULL, session_started_at = NULL "
            "WHERE api_key = ?", (x_api_key,),
        )
        conn.commit()
        _portal_presence.pop(row[1], None)
    conn.close()
    return {"status": "ok"}


def session_matches(api_key: Optional[str], session_token: Optional[str]) -> bool:
    """True when the caller holds the key's CURRENT session token. Used by the
    portal-activity endpoints so a displaced machine stops being counted as
    active the moment someone else signs in with the same key."""
    if not api_key:
        return False
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute("SELECT session_token FROM third_parties WHERE api_key = ?", (api_key,)).fetchone()
    conn.close()
    if row is None or not row[0]:
        return False
    return session_token == row[0]


# --- Third-party portal activity tracking (server-side) --------------------
#
# The Third Party Portal and the admin Audit page run in two different
# browsers on two different machines (the whole point of Tailscale).
# Browser localStorage never crosses that boundary, so "who's active"
# and "what are they doing" have to be reported to and read from the
# server instead - that's what these three endpoints are for.

_portal_events = deque(maxlen=500)   # most recent first
_portal_presence = {}                 # email -> {name, page, last (epoch seconds)}

PORTAL_PRESENCE_WINDOW_SECONDS = 60  # matches the portal's own 10s heartbeat + margin


class PortalEventPayload(BaseModel):
    type: str      # e.g. CONNECT, DISCONNECT, LOGOUT, REPORT, ACTIVITY, SECURITY
    detail: str
    page: Optional[str] = None


@app.post("/portal-activity/event")
def portal_activity_event(payload: PortalEventPayload, x_api_key: str = Header(default=None),
                          x_session_token: str = Header(default=None)):
    """The Third Party Portal calls this whenever something audit-worthy
    happens (connect, view a report, log out, etc). Identity is derived
    from the API key, not from anything the client sends."""
    identity = get_third_party_by_key(x_api_key)
    if identity is None:
        raise HTTPException(status_code=401, detail="Invalid or expired API key")
    if x_session_token is not None and not session_matches(x_api_key, x_session_token):
        raise HTTPException(status_code=409, detail="Session superseded - signed in elsewhere")

    _portal_events.appendleft({
        "t": int(datetime.now().timestamp() * 1000),
        "type": payload.type,
        "detail": payload.detail,
        "email": identity["email"],
        "name": identity["name"],
    })
    return {"status": "recorded"}


class PortalHeartbeatPayload(BaseModel):
    page: Optional[str] = None


@app.post("/portal-activity/heartbeat")
def portal_activity_heartbeat(payload: PortalHeartbeatPayload, x_api_key: str = Header(default=None),
                              x_session_token: str = Header(default=None)):
    """The Third Party Portal pings this every ~10s while a tab is open,
    so the admin Audit page can show who's on the portal right now."""
    identity = get_third_party_by_key(x_api_key)
    if identity is None:
        raise HTTPException(status_code=401, detail="Invalid or expired API key")
    if x_session_token is not None and not session_matches(x_api_key, x_session_token):
        raise HTTPException(status_code=409, detail="Session superseded - signed in elsewhere")

    _portal_presence[identity["email"]] = {
        "name": identity["name"],
        "page": payload.page or "",
        "last": datetime.now().timestamp(),
    }
    return {"status": "ok"}


@app.get("/portal-activity")
def portal_activity(x_api_key: str = Header(default=None)):
    """Admin-only: everything the Audit page needs - recent third-party
    events plus who's currently active (heartbeat within the last minute)."""
    if x_api_key is None or x_api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid admin API key")

    now = datetime.now().timestamp()
    active = {
        email: p for email, p in _portal_presence.items()
        if now - p["last"] < PORTAL_PRESENCE_WINDOW_SECONDS
    }
    return {"events": list(_portal_events), "presence": active}


@app.get("/request-model")
def request_model(x_api_key: str = Header(default=None)):
    """
    Module H - Homomorphic Encryption (Paillier - real, additive HE).

    A third party (e.g. a researcher) requests the trained global model.
    Per your spec, HE is used ONLY here - all hospital communication
    uses DP instead (see Section 7.1 of your Technical Specification for
    why these two techniques are applied at different points).

    The third party receives the PUBLIC key plus encrypted values. With
    only the public key, they can perform real homomorphic computation
    (e.g. summing several encrypted weights together) without ever
    decrypting anything - but they cannot reconstruct any individual
    weight, since that requires the private key, which never leaves
    this server.
    """
    if not is_valid_third_party_key(x_api_key):
        logger.warning("Third party request REJECTED - invalid API key")
        raise HTTPException(status_code=401, detail="Invalid third-party API key")

    params = get_model_parameters(global_model)
    # Flatten the whole layer1.weight grid (32 rows x 10 columns) into one
    # long list first - each ROW only has 10 values, so slicing a single
    # row directly would give us fewer than 16 values.
    flat_weights = [v for row in params["layer1.weight"] for v in row]
    demo_values = flat_weights[:16]  # 16 values, as a demo payload

    encrypted_payload = [encrypt_float(HE_PUBLIC_KEY, v) for v in demo_values]

    logger.info(f"Third party received HE-encrypted model - {len(encrypted_payload)} params encrypted")
    log_activity("third_party_model_request", f"Third party requested the model - {len(encrypted_payload)} params encrypted and sent")

    n, g = HE_PUBLIC_KEY

    return {
        "status": "ok",
        "scheme": "Paillier (additive homomorphic encryption)",
        "public_key": {"n": n, "g": g},
        "num_params": len(encrypted_payload),
        "encrypted_payload": encrypted_payload,
        "note": "These values are encrypted - individual weights cannot be reconstructed without the private key. However, the public key above CAN be used to perform real homomorphic addition on these ciphertexts (see homomorphic_add in utils/paillier.py).",
    }


@app.get("/audit-verify-he")
def audit_verify_he(x_api_key: str = Header(default=None)):
    """
    DEV/DEMO-ONLY audit endpoint - proves the HE pipeline is
    mathematically correct, without acting as a general-purpose
    decryption oracle.

    IMPORTANT: this does NOT accept a ciphertext as input from the
    caller, and therefore cannot be used to decrypt anything an
    outsider sends it. It only ever recomputes ONE specific thing the
    server already knows internally: the real sum of the same 16 demo
    weights /request-model encrypts, alongside what that sum looks like
    after going through the FULL encrypt -> homomorphic-add -> decrypt
    pipeline. If those two numbers match, the cryptography is proven
    correct - live, on real model weights.

    Protected by AUDIT_API_KEY - deliberately a DIFFERENT key from
    the third-party key checked via is_valid_third_party_key, since a real third party must never be able to
    decrypt anything, even narrowly.
    """
    if x_api_key is None or x_api_key != AUDIT_API_KEY:
        logger.warning("Audit verification REJECTED - invalid audit key")
        raise HTTPException(status_code=401, detail="Invalid audit API key")

    params = get_model_parameters(global_model)
    flat_weights = [v for row in params["layer1.weight"] for v in row]
    demo_values = flat_weights[:16]

    real_sum = sum(demo_values)

    ciphertexts = [encrypt_float(HE_PUBLIC_KEY, v) for v in demo_values]
    combined = ciphertexts[0]
    for c in ciphertexts[1:]:
        combined = homomorphic_add(HE_PUBLIC_KEY, combined, c)
    decrypted_sum = decrypt_float(HE_PRIVATE_KEY, combined)

    match = abs(real_sum - decrypted_sum) < 1e-4

    logger.info(
        f"AUDIT VERIFICATION | real_sum={real_sum:.6f} | "
        f"decrypted_homomorphic_sum={decrypted_sum:.6f} | match={match}"
    )

    return {
        "real_sum": round(real_sum, 6),
        "decrypted_homomorphic_sum": round(decrypted_sum, 6),
        "match": match,
        "note": "This proves the encrypt -> homomorphic-add -> decrypt pipeline is mathematically correct on real model weights. This endpoint cannot decrypt arbitrary ciphertexts supplied by a caller - only this one specific, already-internal computation.",
    }


@app.get("/dashboard")
def dashboard_page():
    """Serves the live visual dashboard - hospital status, activity
    feed, and charts, all reading from the /dashboard/* JSON endpoints."""
    return FileResponse("Dashboard.dc.html")


# --- New multi-page admin UI (replaces the old single-file admin.html) ---
# These can also just be opened directly by double-clicking the file, same
# as admin.html used to be - these routes are only here for convenience so
# the whole admin app can be reached over Tailscale too (e.g. from your
# phone), not just from Bright's own laptop.
@app.get("/login")
def login_page():
    return FileResponse("Login.dc.html")


@app.get("/logs")
def logs_page():
    return FileResponse("Logs.dc.html")


@app.get("/audit")
def audit_page():
    return FileResponse("Audit.dc.html")


@app.get("/requests")
def requests_page():
    return FileResponse("Request.dc.html")


@app.get("/analytics")
def analytics_page():
    return FileResponse("Analytics.dc.html")


@app.get("/support.js")
def support_js():
    return FileResponse("support.js", media_type="application/javascript")


# The admin pages navigate between each other with plain relative links
# like "Dashboard.dc.html" (so they keep working when double-clicked as
# local files). When the SAME pages are served by this FastAPI app
# instead (e.g. opened over Tailscale from a phone), those relative
# links become requests like GET /Dashboard.dc.html - so each filename
# must ALSO be a valid route, or every menu click and the post-login
# redirect would 404. This whitelist covers exactly the admin pages,
# nothing else.
_ADMIN_PAGES = {
    "Login.dc.html", "Dashboard.dc.html", "Logs.dc.html",
    "Audit.dc.html", "Request.dc.html", "Analytics.dc.html",
}


@app.get("/{page_name}.dc.html")
def admin_page_file(page_name: str):
    filename = f"{page_name}.dc.html"
    if filename not in _ADMIN_PAGES:
        raise HTTPException(status_code=404, detail="Unknown page")
    return FileResponse(filename)


@app.get("/")
def root_redirect():
    """Convenience: opening http://<server>:9000/ lands on the admin login."""
    return FileResponse("Login.dc.html")


app.mount("/assets", StaticFiles(directory="assets"), name="assets")


@app.get("/health")
def health():
    """Reports that the server is alive and which round it's currently on."""
    return {
        "status": "ok",
        "current_round": current_round,
        "active_session_id": active_session_id,
    }


@app.get("/global-model")
def get_global_model(round: Optional[int] = None, session_id: Optional[int] = None,
                     x_api_key: str = Header(default=None)):
    """
    Module A - returns the global model (live, current version).
    Module G - Model Repository rollback (today's addition).

    Called with NO round number: returns the LIVE current global model
    (this is what hospitals use when starting a new training round).

    Called WITH a round number (?round=5): looks up that exact
    historical snapshot instead, if we still have it saved (we keep the
    last 10 versions PER SESSION). Since round numbers restart at each
    new training session, session_id defaults to whichever session is
    currently active - pass it explicitly to roll back a round from an
    OLDER session instead.
    """
    require_federation_member(x_api_key)

    if round is None:
        return {
            "round": current_round,
            "session_id": active_session_id,
            "params": get_model_parameters(global_model),
            "he_public_key": {"n": HE_PUBLIC_KEY[0], "g": HE_PUBLIC_KEY[1]},
        }

    lookup_session = session_id if session_id is not None else active_session_id
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute(
        "SELECT params_json FROM model_versions WHERE round = ? AND session_id = ?",
        (round, lookup_session),
    ).fetchone()
    conn.close()

    if row is None or row[0] is None:
        raise HTTPException(
            status_code=404,
            detail=f"No saved model version found for round {round} in session {lookup_session}",
        )

    return {
        "round": round,
        "session_id": lookup_session,
        "params": json.loads(row[0]),
    }


class SubmissionPayload(BaseModel):
    """Describes the JSON body a hospital sends when submitting its model."""
    hospital_id: str
    api_key: str
    params: dict
    stats: dict
    round: int


# Tracks what's already been submitted THIS round, so Module C can check
# for duplicate submissions (frequency) and identical payloads (replay).
# Reset naturally each round simply by using a new round number as the key.
_submissions_this_round = {}

# Remembers each hospital's FULL submission (params + trust score) for
# this round, so /aggregate-now can later combine them. Separate from
# the dict above, which only stores hashes for the CTI checks.
_pending_submissions = {}


def log_cti_alert(round_number: int, hospital_id: str, reason: str):
    """Writes one row into the cti_alerts table for this flagged event."""
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "INSERT INTO cti_alerts (round, hospital_id, reason, timestamp, session_id) VALUES (?, ?, ?, ?, ?)",
        (round_number, hospital_id, reason, datetime.now().isoformat(timespec="seconds"), active_session_id),
    )
    conn.commit()
    conn.close()


def run_cti_checks(payload: SubmissionPayload, payload_size_bytes: int):
    """
    Module C - CTI (Cyber Threat Intelligence) Module.

    Runs four checks, in order, on an incoming submission. The moment
    ANY check trips, we stop and return FLAGGED immediately - we don't
    need to run the rest. Returns (status, reason).

    Check 4 - Frequency: has this hospital already submitted this round?
    Check 3 - Payload size: is this submission suspiciously large?
    Check 2 - Replay: is this an exact copy of a submission already seen
              this round (possibly from a different hospital)?
    Check 1 - Model poisoning: do these weights deviate wildly from the
              server's current global model? (Real local training only
              nudges weights a little - a poisoned submission usually
              doesn't.)
    """
    round_number = payload.round
    hospital_id = payload.hospital_id
    round_key = (active_session_id, round_number)
    seen_this_round = _submissions_this_round.setdefault(round_key, {})

    if hospital_id in seen_this_round:
        return "FLAGGED", "Frequency anomaly - duplicate submission this round"

    # NOTE for large datasets: this check is SAFE to keep as-is. The model
    # has a fixed number of parameters (897), so a submission is ~19KB
    # whether the hospital holds 5,000 records or 1,000,000 - payload
    # size does not grow with dataset size. Only genuinely anomalous
    # submissions approach this ceiling.
    if payload_size_bytes > CTI_MAX_PAYLOAD_KB * 1024:
        return "FLAGGED", f"Anomalous payload size (> {CTI_MAX_PAYLOAD_KB}KB)"

    incoming_hash = hashlib.sha256(
        json.dumps(payload.params, sort_keys=True).encode()
    ).hexdigest()
    if incoming_hash in seen_this_round.values():
        return "FLAGGED", "Replay attack detected - identical parameters already submitted"

    global_params = get_model_parameters(global_model)

    # IMPORTANT: we judge deviation against the model's OVERALL spread,
    # not each layer's own std. Some layers (like layer3.bias) only have
    # ONE value - and the std of a single number is always exactly 0,
    # which would make that layer falsely trip on completely normal
    # noise. Combining every layer into one big array first avoids that.
    all_global_values = np.concatenate(
        [np.array(v, dtype=np.float32).flatten() for v in global_params.values()]
    )
    overall_std = np.std(all_global_values)

    # CTI_POISON_FLOOR raised from 0.05 to 1.0 for large-dataset support.
    #
    # Hospitals now range from a few thousand to ~1,000,000 records.
    # Measured on real runs (with the hospital-side gradient-step cap in
    # place, see config.MAX_GRADIENT_STEPS):
    #     honest updates, 5k to 1M records : deviation ~0.19 - 0.28
    #     poisoned updates                 : deviation ~40.8
    # A floor of 1.0 sits comfortably above every honest update observed
    # while still catching poisoning by a ~40x margin. The old 0.05
    # floor left barely 1.5x headroom, so a large but perfectly honest
    # hospital could trip it just for training on more data.
    threshold = max(3 * overall_std, CTI_POISON_FLOOR)

    worst_deviation = 0.0
    worst_layer = None
    for name, incoming_value in payload.params.items():
        incoming_array = np.array(incoming_value, dtype=np.float32)
        global_array = np.array(global_params[name], dtype=np.float32)

        deviation = float(np.mean(np.abs(incoming_array - global_array)))
        if deviation > worst_deviation:
            worst_deviation = deviation
            worst_layer = name

    if worst_deviation > threshold:
        logger.warning(
            f"CTI poisoning check: hospital {hospital_id} layer '{worst_layer}' "
            f"deviation={worst_deviation:.4f} exceeded threshold={threshold:.4f}"
        )
        return "FLAGGED", (
            f"Model poisoning detected in layer '{worst_layer}' "
            f"(deviation {worst_deviation:.3f} > threshold {threshold:.3f})"
        )

    logger.info(
        f"CTI scan CLEAN for Hospital {hospital_id} | "
        f"max deviation={worst_deviation:.4f} (threshold {threshold:.4f})"
    )

    # All checks passed - remember this submission for future
    # frequency/replay checks within this same round.
    seen_this_round[hospital_id] = incoming_hash
    return "CLEAN", None


def log_trust_score(round_number: int, hospital_id: str, score: float):
    """Writes one row into the trust_scores table.

    Re-running the same round (e.g. after restarting the server without
    starting a new session) OVERWRITES this hospital's row for that
    exact round instead of adding a duplicate - so old results from an
    earlier attempt can never linger in the dashboard alongside a
    fresh re-run of the same round."""
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "DELETE FROM trust_scores WHERE session_id = ? AND round = ? AND hospital_id = ?",
        (active_session_id, round_number, hospital_id),
    )
    conn.execute(
        "INSERT INTO trust_scores (round, hospital_id, score, timestamp, session_id) VALUES (?, ?, ?, ?, ?)",
        (round_number, hospital_id, score, datetime.now().isoformat(timespec="seconds"), active_session_id),
    )
    conn.commit()
    conn.close()


# The loss a model would get by pure random guessing on a binary task
# (ln 2 ~= 0.693). Used as the "ceiling" to turn a raw loss number into
# a 0-1 contribution score: at this loss or worse, contribution = 0.
RANDOM_GUESS_LOSS = math.log(2)


def compute_trust_score(payload: SubmissionPayload, threat_status: str) -> dict:
    """
    Module D - Trust Score Engine (novel contribution #1).

    Scores this submission 0.0-1.0 by combining:
      - Data Quality       (max 0.40): record count (0.25) + class balance (0.15)
      - Model Contribution  (max 0.40): local training loss, lower = better
                                         (uses training loss as a proxy, per spec)
      - Privacy Compliance  (max 0.20): full marks if CTI-clean, zero if flagged

    A FLAGGED submission scores 0.0 immediately, no matter what its data
    or training loss looked like - a hospital under suspicion gets zero
    influence on the next global model.
    """
    if threat_status == "FLAGGED":
        return {"data_quality": 0.0, "contribution": 0.0, "privacy": 0.0, "total": 0.0}

    stats = payload.stats
    record_count = stats.get("count", 0)
    pos_rate = stats.get("pos_rate", 0.5)
    loss = stats.get("loss", RANDOM_GUESS_LOSS)

    # Data Quality (max 0.40)
    #
    # Record count (max 0.25) - LOG scaled against TRUST_RECORD_REFERENCE.
    # This used to be min(record_count / 1500, 1.0), which saturates the
    # instant a hospital passes 1,500 records. With hospitals now holding
    # 5,000 to ~1,000,000 records, every single one scored an identical
    # 0.25 and this half of the Trust Score Engine stopped distinguishing
    # between them at all. Log scaling keeps it meaningful across the
    # whole range (5k -> 0.61, 100k -> 0.83, 1M -> 1.00) and avoids the
    # 1M-record hospital simply drowning out everyone else, which a
    # linear scale would do.
    if record_count > 0:
        count_ratio = math.log10(record_count) / math.log10(TRUST_RECORD_REFERENCE)
    else:
        count_ratio = 0.0
    count_score = min(max(count_ratio, 0.0), 1.0) * 0.25

    # Class balance (max 0.15) - SMOOTH taper, not a hard cliff.
    # This used to be all-or-nothing: full 0.15 inside 20%-80% mortality,
    # zero outside. A hospital sitting at 18.0% lost the entire 0.15 for
    # being two points under an arbitrary line - which is the real reason
    # Hospital 2 always scored lowest, not any actual data problem. Now a
    # hospital just outside the ideal band loses proportionally little,
    # and only a severely imbalanced one loses the lot.
    if TRUST_BALANCE_IDEAL_LOW <= pos_rate <= TRUST_BALANCE_IDEAL_HIGH:
        balance_score = 0.15
    else:
        distance = (
            TRUST_BALANCE_IDEAL_LOW - pos_rate
            if pos_rate < TRUST_BALANCE_IDEAL_LOW
            else pos_rate - TRUST_BALANCE_IDEAL_HIGH
        )
        # Full marks at the band edge, tapering to zero by 0.20 outside it.
        balance_score = 0.15 * max(0.0, 1.0 - (distance / 0.20))

    data_quality = count_score + balance_score

    # Model Contribution (max 0.40) - lower training loss = higher score
    contribution = max(0.0, (RANDOM_GUESS_LOSS - loss) / RANDOM_GUESS_LOSS) * 0.40

    # Privacy Compliance (max 0.20) - we already know it's CLEAN here
    privacy = 0.20

    total = round(min(max(data_quality + contribution + privacy, 0.0), 1.0), 4)

    return {
        "data_quality": round(data_quality, 4),
        "contribution": round(contribution, 4),
        "privacy": privacy,
        "total": total,
    }


@app.post("/submit-model")
async def submit_model(payload: SubmissionPayload, request: Request):
    """
    Module A - API Gateway entry point for hospital submissions.
    Module B - Authentication.
    Module C - CTI scan.
    Module D - Trust Score Engine (today's addition).
    """
    expected_key = API_KEYS.get(payload.hospital_id)

    if expected_key is None or payload.api_key != expected_key:
        logger.warning(f"AUTH FAILED for Hospital {payload.hospital_id}")
        log_activity("auth_failed", f"AUTH FAILED for Hospital {payload.hospital_id}")
        raise HTTPException(status_code=401, detail="Invalid API key")

    logger.info(f"Hospital {payload.hospital_id} authenticated")
    log_activity("submission", f"Hospital {payload.hospital_id} submitted a model (Round {payload.round})")

    raw_body = await request.body()
    threat_status, reason = run_cti_checks(payload, len(raw_body))

    if threat_status == "FLAGGED":
        logger.warning(f"CTI ALERT - Hospital {payload.hospital_id}: {reason}")
        log_cti_alert(payload.round, payload.hospital_id, reason)
        log_activity("cti_alert", f"CTI ALERT - Hospital {payload.hospital_id}: {reason}")
    else:
        logger.info(f"CTI scan CLEAN for Hospital {payload.hospital_id}")
        log_activity("cti_clean", f"CTI scan CLEAN for Hospital {payload.hospital_id}")

    trust = compute_trust_score(payload, threat_status)
    log_trust_score(payload.round, payload.hospital_id, trust["total"])
    logger.info(
        f"Trust score Hospital {payload.hospital_id}: "
        f"data={trust['data_quality']} contrib={trust['contribution']} "
        f"privacy={trust['privacy']} total={trust['total']}"
    )
    log_activity("trust_score", f"Hospital {payload.hospital_id} trust score: {trust['total']}")

    # Remember this submission so /aggregate-now can use it later.
    _pending_submissions.setdefault((active_session_id, payload.round), {})[payload.hospital_id] = {
        "params": payload.params,
        "trust_score": trust["total"],
        "stats": payload.stats,
    }

    return {
        "status": "received",
        "hospital_id": payload.hospital_id,
        "round": payload.round,
        "threat_status": threat_status,
        "reason": reason,
        "trust_score": trust,
    }


def save_model_version(round_number: int, loss: float, accuracy: float, params: dict):
    """
    Writes one row into model_versions - a full snapshot of the global
    model right after this round's aggregation (used by /global-model's
    rollback feature). Keeps only the most recent 10 versions, per spec.

    Re-running the same round OVERWRITES that round's saved snapshot
    for this session, instead of adding a duplicate - this is exactly
    what caused the Dashboard to show stale 50%-accuracy rounds after
    a re-run: two rows existed for the same (session, round), and the
    OLDER one was what got displayed.
    """
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "DELETE FROM model_versions WHERE session_id = ? AND round = ?",
        (active_session_id, round_number),
    )
    conn.execute(
        "INSERT INTO model_versions (round, timestamp, loss, accuracy, params_json, session_id) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (
            round_number,
            datetime.now().isoformat(timespec="seconds"),
            loss,
            accuracy,
            json.dumps(params),
            active_session_id,
        ),
    )
    # Keep only the last 10 versions PER SESSION - otherwise an older
    # session's saved snapshots would get silently deleted just because
    # a newer session has since produced 10+ rounds of its own.
    conn.execute(
        """
        DELETE FROM model_versions WHERE session_id = ? AND round NOT IN (
            SELECT round FROM model_versions WHERE session_id = ? ORDER BY round DESC LIMIT 10
        )
        """,
        (active_session_id, active_session_id),
    )
    conn.commit()
    conn.close()


def save_federated_stats(round_number: int, total_records: int, global_mortality_rate: float):
    """Writes one row into federated_stats - the server's big-picture
    view of the data, built ONLY from small numbers each hospital
    reported, never from raw patient records. Re-running the same
    round overwrites its row for this session instead of duplicating."""
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "DELETE FROM federated_stats WHERE session_id = ? AND round = ?",
        (active_session_id, round_number),
    )
    conn.execute(
        "INSERT INTO federated_stats (round, timestamp, total_records, global_mortality_rate, session_id) "
        "VALUES (?, ?, ?, ?, ?)",
        (round_number, datetime.now().isoformat(timespec="seconds"), total_records, global_mortality_rate, active_session_id),
    )
    conn.commit()
    conn.close()


def push_global_model_to_hospitals(round_number: int, params: dict, loss: float, accuracy: float):
    """
    Module I - Communication Manager.

    After aggregation, pushes the new global model back down to every
    hospital via their own /receive-global-model endpoint - using each
    hospital's REAL network IP (from HOSPITAL_IPS in config.py), not an
    assumed localhost address. Phase 1/2: every hospital's IP is
    127.0.0.1 (same laptop). Phase 3: each one points to a different
    real laptop on the network.

    If a hospital is unreachable (not running, network issue, etc.) we
    log that and move on - one offline hospital should never crash the
    server or block the others from getting the update.

    Returns the list of hospital_ids that confirmed receipt.
    """
    confirmed = []
    for hospital_id, port in HOSPITAL_PORTS.items():
        ip = HOSPITAL_IPS.get(hospital_id, '127.0.0.1')
        url = f"http://{ip}:{port}/receive-global-model"
        try:
            response = requests.post(
                url,
                json={
                    "round": round_number,
                    "params": params,
                    "global_loss": loss,
                    "global_accuracy": accuracy,
                    "he_public_key": {"n": HE_PUBLIC_KEY[0], "g": HE_PUBLIC_KEY[1]},
                    "session_id": active_session_id,
                },
                timeout=5,
            )
            if response.status_code == 200:
                confirmed.append(hospital_id)
                logger.info(f"Pushed global model to Hospital {hospital_id} - confirmed")
            else:
                logger.warning(
                    f"Hospital {hospital_id} rejected the global model "
                    f"(status {response.status_code})"
                )
        except requests.exceptions.RequestException:
            logger.warning(f"Hospital {hospital_id} unreachable - skipping")

    return confirmed


@app.get("/aggregate-now")
def aggregate_now(round_number: int = Query(..., alias="round")):
    """
    Module E - Aggregation Engine (Weighted FedAvg).

    Combines every hospital's submitted model for this round into ONE
    new global model - weighting each hospital's contribution by its
    trust score. Any hospital with trust_score = 0.0 (i.e. it was
    FLAGGED by CTI) is excluded entirely - it has zero say in the new
    global model, exactly as your spec requires.

    NOTE: the parameter is named round_number, NOT round - "round" is a
    built-in Python function (used a few lines below to round numbers
    to a few decimal places), and naming a variable the same thing
    would silently break that. The web address is still /aggregate-now?round=N
    though, thanks to the alias="round" above.
    """
    global current_round

    submissions = _pending_submissions.get((active_session_id, round_number), {})
    valid = {hid: s for hid, s in submissions.items() if s["trust_score"] > 0.0}

    if not valid:
        raise HTTPException(
            status_code=400,
            detail="No valid (non-zero trust) submissions to aggregate for this round",
        )

    total_trust = sum(s["trust_score"] for s in valid.values())
    layer_names = next(iter(valid.values()))["params"].keys()

    # Weighted FedAvg: each hospital's layer gets multiplied by its share
    # of the total trust, then summed - hospitals with more trust pull
    # the new global model more strongly towards their own weights.
    new_state_dict = {}
    for name in layer_names:
        weighted_sum = None
        for hid, s in valid.items():
            weight = s["trust_score"] / total_trust
            layer_array = np.array(s["params"][name], dtype=np.float32) * weight
            weighted_sum = layer_array if weighted_sum is None else weighted_sum + layer_array
        new_state_dict[name] = weighted_sum.tolist()

    set_model_parameters(global_model, new_state_dict)

    # Evaluate the freshly aggregated global model on the held-out
    # validation set, to see how good this round's result actually is.
    global_model.eval()
    with torch.no_grad():
        predictions = global_model(VAL_X)
        loss = nn.BCELoss()(predictions, VAL_Y).item()
        accuracy = ((predictions > 0.5).float() == VAL_Y).float().mean().item() * 100

    current_round = round_number
    valid_hospitals = sorted(valid.keys())

    logger.info(
        f"Round {round_number} aggregated | Loss={loss:.4f} | Accuracy={accuracy:.1f}% | "
        f"Valid hospitals: {valid_hospitals}"
    )
    log_activity(
        "aggregation",
        f"Round {round_number} aggregated | Loss={loss:.4f} | Accuracy={accuracy:.1f}% | "
        f"Valid hospitals: {valid_hospitals}",
    )

    save_model_version(round_number, loss, accuracy, new_state_dict)

    # Module F - Federated Data Analysis (server side).
    # Built ONLY from the small stats numbers each hospital already
    # reported - the server never sees a single raw patient record.
    total_records = sum(s["stats"].get("count", 0) for s in valid.values())
    if total_records > 0:
        global_mortality_rate = sum(
            s["stats"].get("pos_rate", 0) * s["stats"].get("count", 0) for s in valid.values()
        ) / total_records
    else:
        global_mortality_rate = 0.0
    global_mortality_rate = round(global_mortality_rate, 4)

    save_federated_stats(round_number, total_records, global_mortality_rate)
    logger.info(
        f"Federated data analysis | total_records={total_records} | "
        f"global_mortality_rate={global_mortality_rate}"
    )

    # Module I - Communication Manager.
    # Push the newly aggregated global model back down to every hospital.
    confirmed_hospitals = push_global_model_to_hospitals(round_number, new_state_dict, loss, accuracy)

    return {
        "round": round_number,
        "loss": round(loss, 4),
        "accuracy": round(accuracy, 2),
        "valid_hospitals": valid_hospitals,
        "total_records": total_records,
        "global_mortality_rate": global_mortality_rate,
        "pushed_to_hospitals": confirmed_hospitals,
    }


class DiagnosisStatsPayload(BaseModel):
    """Describes the JSON body a hospital sends when submitting its
    ENCRYPTED diagnosis counts."""
    hospital_id: str
    api_key: str
    encrypted_counts: dict  # {diagnosis_name: ciphertext}


@app.post("/submit-diagnosis-stats")
def submit_diagnosis_stats(payload: DiagnosisStatsPayload):
    """
    Federated Disease Surveillance (extends Module F).

    Each hospital submits its diagnosis counts, ENCRYPTED with this
    server's own Paillier public key. The server stores these
    ciphertexts AS-IS - it does NOT decrypt them here, automatically,
    or as a side effect of anything else. Decryption only ever happens
    deliberately, in the /disease-report endpoint, and only for the
    specific report actually being requested.
    """
    expected_key = API_KEYS.get(payload.hospital_id)
    if expected_key is None or payload.api_key != expected_key:
        logger.warning(f"AUTH FAILED for Hospital {payload.hospital_id} (diagnosis stats)")
        raise HTTPException(status_code=401, detail="Invalid API key")

    conn = sqlite3.connect(DB_PATH)
    # Fold the hospital's spellings onto canonical names first. If one payload
    # carries the same condition twice (e.g. "Typhoid Fever" and "Typhoid
    # fever"), the two ciphertexts are added rather than one overwriting the
    # other - the count stays correct and still nothing is decrypted.
    staged = {}
    staged_sex = {}
    staged_age = {}
    for diagnosis_name, ciphertext in payload.encrypted_counts.items():
        base_name, band = split_age_suffix(diagnosis_name)
        if band:
            canon = canonical_diagnosis(base_name)
            ak = (diagnosis_key(canon), band)
            if ak in staged_age:
                staged_age[ak] = (canon, band, homomorphic_add(HE_PUBLIC_KEY, staged_age[ak][2], int(ciphertext)))
            else:
                staged_age[ak] = (canon, band, int(ciphertext))
            continue
        base_name, sex = split_sex_suffix(diagnosis_name)
        canon = canonical_diagnosis(base_name)
        k = diagnosis_key(canon)
        if sex:
            # Sex-disaggregated line for this condition.
            sk = (k, sex)
            if sk in staged_sex:
                staged_sex[sk] = (canon, sex, homomorphic_add(HE_PUBLIC_KEY, staged_sex[sk][2], int(ciphertext)))
            else:
                staged_sex[sk] = (canon, sex, int(ciphertext))
            continue
        if k in staged:
            staged[k] = (canon, homomorphic_add(HE_PUBLIC_KEY, staged[k][1], int(ciphertext)))
        else:
            staged[k] = (canon, int(ciphertext))

    # When a condition arrives split by sex, its total is the sum of those
    # splits - so a plain total for the same condition in the same payload is
    # ignored rather than double-counted. Age bands never feed the total: a
    # hospital may suppress a small band, which would understate it.
    sex_sums = {}
    for (k, _sex), (canon, _s, ct) in staged_sex.items():
        if k in sex_sums:
            sex_sums[k] = (canon, homomorphic_add(HE_PUBLIC_KEY, sex_sums[k][1], ct))
        else:
            sex_sums[k] = (canon, ct)
    for k, pair in sex_sums.items():
        staged[k] = pair

    for canon, ciphertext in staged.values():
        conn.execute(
            "INSERT OR REPLACE INTO diagnosis_stats "
            "(hospital_id, diagnosis_name, encrypted_count, timestamp) VALUES (?, ?, ?, ?)",
            (
                payload.hospital_id,
                canon,
                str(ciphertext),  # stored as TEXT - these numbers are far too big for SQLite's INTEGER
                datetime.now().isoformat(timespec="seconds"),
            ),
        )
    conn.commit()
    conn.close()

    if staged_sex:
        conn = sqlite3.connect(DB_PATH)
        for canon, sex, ct in staged_sex.values():
            conn.execute(
                "INSERT OR REPLACE INTO diagnosis_stats_sex "
                "(hospital_id, diagnosis_name, sex, encrypted_count, timestamp) VALUES (?, ?, ?, ?, ?)",
                (payload.hospital_id, canon, sex, str(ct), datetime.now().isoformat(timespec="seconds")),
            )
        conn.commit()
        conn.close()

    if staged_age:
        conn = sqlite3.connect(DB_PATH)
        for canon, band, ct in staged_age.values():
            conn.execute(
                "INSERT OR REPLACE INTO diagnosis_stats_age "
                "(hospital_id, diagnosis_name, age_band, encrypted_count, timestamp) VALUES (?, ?, ?, ?, ?)",
                (payload.hospital_id, canon, band, str(ct), datetime.now().isoformat(timespec="seconds")),
            )
        conn.commit()
        conn.close()

    logger.info(
        f"Hospital {payload.hospital_id} submitted ENCRYPTED diagnosis stats | "
        f"{len(payload.encrypted_counts)} diagnoses"
    )
    log_activity(
        "diagnosis_stats",
        f"Hospital {payload.hospital_id} submitted ENCRYPTED diagnosis stats ({len(payload.encrypted_counts)} diagnoses)",
    )

    return {
        "status": "received",
        "hospital_id": payload.hospital_id,
        "diagnoses_count": len(payload.encrypted_counts),
    }


@app.get("/available-diagnoses")
def available_diagnoses(x_api_key: str = Header(default=None)):
    """
    Returns the list of diagnosis names reported so far - for
    populating a selection dropdown in the third-party portal.

    No decryption happens here at all - diagnosis NAMES are never
    encrypted, only their counts are. Listing names doesn't expose
    anything about how many cases of each.
    """
    # The admin's own key is also accepted here, so the server-side
    # Analytics page can show exactly what a third party sees.
    if not (is_valid_third_party_key(x_api_key) or x_api_key == ADMIN_API_KEY):
        raise HTTPException(status_code=401, detail="Invalid third-party API key")

    conn = sqlite3.connect(DB_PATH)
    rows = conn.execute(
        "SELECT DISTINCT diagnosis_name FROM diagnosis_stats"
    ).fetchall()
    conn.close()
    # One entry per condition, whatever spellings arrived.
    seen = {}
    for r in rows:
        canon = canonical_diagnosis(r[0])
        seen.setdefault(diagnosis_key(canon), canon)
    return {"diagnoses": sorted(seen.values(), key=lambda n: n.lower())}


@app.get("/disease-report")
def disease_report(
    x_api_key: str = Header(default=None),
    diagnosis: Optional[str] = None,
    breakdown: bool = False,
):
    """
    Federated Disease Surveillance - the actual report GHS or a
    researcher requests (per your Third Party Requestor role - this
    uses the same is_valid_third_party_key() check as /request-model, since both
    are legitimate external-party requests, just for different data).

    diagnosis: name of one specific diagnosis (e.g. "HIV/AIDS"). If
    omitted, returns national totals for EVERY diagnosis instead.

    breakdown: if True (and a specific diagnosis was given), ALSO
    decrypts each hospital's individual count for that one diagnosis,
    to produce a per-hospital percentage breakdown. This is the one
    deliberate, narrow place individual hospital values get decrypted -
    exactly because this specific report asks for that breakdown. The
    national total alone never requires this.
    """
    # Admin key accepted too - powers the server-side Analytics page.
    if not (is_valid_third_party_key(x_api_key) or x_api_key == ADMIN_API_KEY):
        logger.warning("Disease report request REJECTED - invalid API key")
        raise HTTPException(status_code=401, detail="Invalid third-party API key")

    conn = sqlite3.connect(DB_PATH)

    if diagnosis:
        wanted = diagnosis_key(canonical_diagnosis(diagnosis))
        display_name = canonical_diagnosis(diagnosis)
        # Match on the canonical key so older rows stored under a different
        # spelling still count towards the same condition.
        all_for_diag = conn.execute(
            "SELECT hospital_id, diagnosis_name, encrypted_count, timestamp FROM diagnosis_stats"
        ).fetchall()
        conn.close()

        per_hospital = {}
        latest_ts = ""
        for hospital_id, name, ct, ts in all_for_diag:
            if diagnosis_key(canonical_diagnosis(name)) != wanted:
                continue
            if hospital_id in per_hospital:
                per_hospital[hospital_id] = homomorphic_add(HE_PUBLIC_KEY, per_hospital[hospital_id], int(ct))
            else:
                per_hospital[hospital_id] = int(ct)
            if (ts or "") > latest_ts:
                latest_ts = ts or ""
        rows = list(per_hospital.items())

        if not rows:
            return {"diagnosis": display_name, "national_total": 0, "note": "No data submitted yet for this diagnosis."}

        ciphertexts = [ct for _hid, ct in rows]
        combined = ciphertexts[0]
        for c in ciphertexts[1:]:
            combined = homomorphic_add(HE_PUBLIC_KEY, combined, c)
        national_total = decrypt_int(HE_PRIVATE_KEY, combined)

        result = {"diagnosis": display_name, "national_total": national_total,
                  "reporting_hospitals": len(rows), "as_of": latest_ts}

        # Sex-disaggregated totals, when hospitals reported them. Same
        # homomorphic route: each hospital's male/female ciphertexts are summed
        # first, and only the national figure per sex is decrypted.
        conn2 = sqlite3.connect(DB_PATH)
        try:
            sex_rows = conn2.execute(
                "SELECT diagnosis_name, sex, encrypted_count FROM diagnosis_stats_sex"
            ).fetchall()
        except sqlite3.OperationalError:
            sex_rows = []
        conn2.close()
        by_sex = {}
        for name, sex, ct in sex_rows:
            if diagnosis_key(canonical_diagnosis(name)) != wanted:
                continue
            if sex in by_sex:
                by_sex[sex] = homomorphic_add(HE_PUBLIC_KEY, by_sex[sex], int(ct))
            else:
                by_sex[sex] = int(ct)
        if by_sex:
            sex_totals = {s: decrypt_int(HE_PRIVATE_KEY, c) for s, c in by_sex.items()}
            reported = sum(sex_totals.values())
            result["sex_totals"] = sex_totals
            result["sex_reported_total"] = reported

        # Age bands, same route: sum ciphertexts per band, decrypt only the
        # national figure for each band.
        conn3 = sqlite3.connect(DB_PATH)
        try:
            age_rows = conn3.execute(
                "SELECT diagnosis_name, age_band, encrypted_count FROM diagnosis_stats_age"
            ).fetchall()
        except sqlite3.OperationalError:
            age_rows = []
        conn3.close()
        by_age = {}
        for name, band, ct in age_rows:
            if diagnosis_key(canonical_diagnosis(name)) != wanted:
                continue
            if band in by_age:
                by_age[band] = homomorphic_add(HE_PUBLIC_KEY, by_age[band], int(ct))
            else:
                by_age[band] = int(ct)
        if by_age:
            age_totals = {b: decrypt_int(HE_PRIVATE_KEY, c) for b, c in by_age.items()}
            result["age_totals"] = {b: age_totals[b] for b in AGE_BANDS if b in age_totals}
            result["age_reported_total"] = sum(age_totals.values())

        if breakdown:
            hospital_breakdown = []
            for hospital_id, encrypted_count in rows:
                count = decrypt_int(HE_PRIVATE_KEY, int(encrypted_count))
                pct = round((count / national_total) * 100, 1) if national_total > 0 else 0.0
                hospital_breakdown.append({
                    "hospital_id": hospital_id,
                    "hospital": HOSPITAL_NAMES.get(hospital_id, f"Hospital {hospital_id}"),
                    "count": count,
                    "percentage": pct,
                })
            result["breakdown"] = hospital_breakdown

        logger.info(
            f"Disease report generated | diagnosis={diagnosis} | "
            f"national_total={national_total} | breakdown={breakdown}"
        )
        log_activity(
            "disease_report",
            f"Third party requested disease report: {diagnosis} (total={national_total}, breakdown={breakdown})",
        )
        return result

    # No specific diagnosis given -> national totals for EVERY diagnosis.
    all_rows = conn.execute(
        "SELECT hospital_id, diagnosis_name, encrypted_count FROM diagnosis_stats"
    ).fetchall()
    conn.close()

    grouped = {}
    for _hid, diagnosis_name, encrypted_count in all_rows:
        canon = canonical_diagnosis(diagnosis_name)
        grouped.setdefault(canon, []).append(int(encrypted_count))

    national_totals = {}
    for name, ciphertexts in grouped.items():
        combined = ciphertexts[0]
        for c in ciphertexts[1:]:
            combined = homomorphic_add(HE_PUBLIC_KEY, combined, c)
        national_totals[name] = decrypt_int(HE_PRIVATE_KEY, combined)

    logger.info(f"Disease report generated | ALL diagnoses | {len(national_totals)} diagnoses")
    log_activity("disease_report", f"Third party requested full disease report ({len(national_totals)} diagnoses)")
    return {"national_totals": national_totals}


@app.post("/admin/clear-logs")
def admin_clear_logs(x_api_key: str = Header(default=None)):
    """
    Admin-only: wipes the live activity feed that the Logs page displays.

    The password the operator types into the Logs page is sent as the
    X-API-Key header and must match ADMIN_API_KEY. Anything else gets a
    401, so the logs can never be cleared by a hospital node, by a third
    party, or by someone who simply found the page over Tailscale.

    Note: this only clears the in-memory activity feed. The training
    history in SQLite (trust_scores, cti_alerts, model_versions) is left
    completely untouched - clearing the log view never destroys evidence
    of a past FL round.
    """
    if x_api_key is None or x_api_key != ADMIN_API_KEY:
        logger.warning("Clear-logs REJECTED | invalid admin password supplied")
        raise HTTPException(status_code=401, detail="Invalid admin password")

    cleared = len(_activity_feed)
    _activity_feed.clear()
    logger.info(f"Activity log cleared by admin | {cleared} entries removed")

    # Leave one breadcrumb behind so the clear itself is on the record.
    log_activity("admin", f"Activity log cleared by admin ({cleared} entries removed)")

    return {"status": "cleared", "entries_removed": cleared}


@app.get("/dashboard/activity")
def dashboard_activity(category: Optional[str] = None, x_api_key: str = Header(default=None)):
    """
    Returns the live activity feed (most recent first) - hospital
    submissions, CTI alerts, aggregation events, third-party requests,
    etc. This is what the dashboard page polls to show a live feed.

    Every event carries a category (rounds / cti / system). Pass
    ?category=cti to read just one stream; omit it to get all three.
    """
    require_admin(x_api_key)

    events = list(reversed(_activity_feed))
    if category:
        events = [e for e in events if e.get("category", "system") == category]

    counts = {"rounds": 0, "cti": 0, "system": 0}
    for e in _activity_feed:
        counts[e.get("category", "system")] = counts.get(e.get("category", "system"), 0) + 1

    return {"events": events, "counts": counts}


@app.get("/dashboard/hospitals")
def dashboard_hospitals(session_id: Optional[int] = None, x_api_key: str = Header(default=None)):
    """Each hospital's most recent trust score + CLEAN/FLAGGED status,
    for the dashboard's hospital status table. Defaults to the active
    training session."""
    require_admin(x_api_key)

    lookup_session = session_id if session_id is not None else active_session_id
    conn = sqlite3.connect(DB_PATH)
    result = []
    for hospital_id in HOSPITAL_PORTS.keys():
        row = conn.execute(
            "SELECT round, score, timestamp FROM trust_scores WHERE hospital_id = ? AND session_id = ? ORDER BY round DESC LIMIT 1",
            (hospital_id, lookup_session),
        ).fetchone()
        if row:
            round_n, score, timestamp = row
            # A CLEAN submission always scores >= 0.2 (privacy compliance
            # alone contributes 0.2) - so a score of exactly 0.0 reliably
            # means this hospital was FLAGGED by CTI.
            status = "FLAGGED" if score == 0.0 else "CLEAN"
        else:
            round_n, score, timestamp, status = None, None, None, "No data yet"

        result.append({
            "hospital_id": hospital_id,
            "hospital": HOSPITAL_NAMES.get(hospital_id, f"Hospital {hospital_id}"),
            "last_round": round_n,
            "last_trust_score": score,
            "last_seen": timestamp,
            "status": status,
        })
    conn.close()
    return {"hospitals": result}


@app.get("/dashboard/training-history")
def dashboard_training_history(session_id: Optional[int] = None, x_api_key: str = Header(default=None)):
    """Loss/accuracy per round, for the training-progress chart. Defaults
    to the active training session; pass ?session_id=N to view an
    older run instead."""
    require_admin(x_api_key)

    lookup_session = session_id if session_id is not None else active_session_id
    conn = sqlite3.connect(DB_PATH)
    rows = conn.execute(
        "SELECT round, loss, accuracy FROM model_versions WHERE session_id = ? ORDER BY round ASC",
        (lookup_session,),
    ).fetchall()
    conn.close()
    return {"session_id": lookup_session, "history": [{"round": r, "loss": l, "accuracy": a} for r, l, a in rows]}


@app.get("/dashboard/trust-history")
def dashboard_trust_history(session_id: Optional[int] = None, x_api_key: str = Header(default=None)):
    """Trust score per hospital, per round - for the trust-score chart.
    Defaults to the active training session."""
    require_admin(x_api_key)

    lookup_session = session_id if session_id is not None else active_session_id
    conn = sqlite3.connect(DB_PATH)
    rows = conn.execute(
        "SELECT round, hospital_id, score FROM trust_scores WHERE session_id = ? ORDER BY round ASC",
        (lookup_session,),
    ).fetchall()
    conn.close()

    history = {}
    for round_n, hospital_id, score in rows:
        history.setdefault(hospital_id, []).append({"round": round_n, "score": score})
    return {"session_id": lookup_session, "history": history}


@app.get("/dashboard/disease-totals")
def dashboard_disease_totals(x_api_key: str = Header(default=None)):
    """
    Top 10 diagnoses by NATIONAL total only - no per-hospital breakdown.
    Consistent with the rest of this system: the dashboard can freely
    show the already-safe-to-share aggregate, but individual hospital
    contributions stay decrypted ONLY for deliberate /disease-report
    breakdown requests, never casually here.
    """
    require_admin(x_api_key)

    conn = sqlite3.connect(DB_PATH)
    all_rows = conn.execute(
        "SELECT diagnosis_name, encrypted_count FROM diagnosis_stats"
    ).fetchall()
    conn.close()
    grouped = {}
    for diagnosis_name, encrypted_count in all_rows:
        grouped.setdefault(canonical_diagnosis(diagnosis_name), []).append(int(encrypted_count))

    totals = {}
    for name, ciphertexts in grouped.items():
        combined = ciphertexts[0]
        for c in ciphertexts[1:]:
            combined = homomorphic_add(HE_PUBLIC_KEY, combined, c)
        totals[name] = decrypt_int(HE_PRIVATE_KEY, combined)

    top = sorted(totals.items(), key=lambda x: -x[1])[:10]
    return {"top_diagnoses": [{"name": n, "total": t} for n, t in top]}
