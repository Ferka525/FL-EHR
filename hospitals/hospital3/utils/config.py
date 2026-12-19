"""
utils/config.py

ALL configurable values for the FL-EHR system live here - ports, keys,
training settings, privacy settings, and the attack simulation settings.

PHASE 1/2 (now): everything runs on one laptop via localhost.
PHASE 3 (distributed, e.g. across your 5-person team's laptops): the
lines you change are CENTRAL_SERVER_IP and HOSPITAL_IPS - nothing else
in this file needs to be touched.
"""

# --- Network settings ---------------------------------------------------

# Phase 1/2: localhost (this laptop talks to itself).
# Phase 3 (LIVE): Bright's real Tailscale IP.
CENTRAL_SERVER_IP = '100.124.89.63'

CENTRAL_SERVER_PORT = 9000

# Each hospital runs its own FastAPI app on its own port.
HOSPITAL_PORTS = {
    '1': 8001,
    '2': 8002,
    '3': 8003,
}

# Real network IP of each hospital's laptop. Used by the central
# server's Communication Manager (Module I) to push the new global
# model back down to each hospital after every round.
# Phase 3 (LIVE): real Tailscale IPs.
#   '1' = Kelvin Eshun's laptop
#   '2' = Huda Saaka's laptop
#   '3' = Joel Ekem's laptop
HOSPITAL_IPS = {
    '1': '100.113.93.97',
    '2': '100.71.22.19',
    '3': '100.75.41.18',
}

# Senam Martey (the third party / GHS-researcher role) doesn't need an
# entry above - the central server
# only ever pushes data to hospitals, never to third parties. Third
# parties only ever call OUT, using CENTRAL_SERVER_IP below.

# Display name for each hospital node, used for breakdown reports
# (e.g. "X% of cases came through Komfo Anokye"). These are real
# Ghanaian teaching hospitals used as REPRESENTATIVE node names for
# the demonstration - the data itself is synthetic. State this
# plainly in your report.
HOSPITAL_NAMES = {
    '1': 'Korle Bu Teaching Hospital',
    '2': 'Komfo Anokye Teaching Hospital',
    '3': 'Tamale Teaching Hospital',
}

# --- Authentication -------------------------------------------------------

# Each hospital sends its key with every request so the central server can
# verify it's really that hospital (Module B - Authentication).
API_KEYS = {
    '1': 'key_h1_umat',
    '2': 'key_h2_umat',
    '3': 'key_h3_umat',
}

# DEV/DEMO-ONLY key for verifying the HE pipeline is mathematically
# correct. NOT given to third parties, NOT given to hospitals. In a
# real production system, even a narrow audit-decrypt capability like
# this would need very careful operational controls - here it exists
# purely to PROVE the cryptography works correctly, for academic
# demonstration purposes.
AUDIT_API_KEY = 'key_audit_flehr_DEV_ONLY'

# --- Admin credentials -----------------------------------------------------
#
# THESE ARE TWO DIFFERENT THINGS AND THEY ARE DELIBERATELY NO LONGER THE
# SAME STRING. Previously ADMIN_API_KEY and the Login.dc.html password
# were both the same hardcoded string, which meant the machine-to-machine API
# credential was embedded in browser JavaScript that the server itself
# handed out. Anyone who viewed source obtained the key that approves
# third-party access requests.
#
#   ADMIN_PASSWORD  - authenticates a HUMAN operator at the login page.
#                     Checked server-side by POST /admin/login, which
#                     returns a short-lived session token. The password
#                     itself is never sent to the browser.
#
#   ADMIN_API_KEY   - authenticates MACHINE calls to /admin/* endpoints
#                     (run_simulation.py, run_distributed.py, scripts).
#                     Browser pages use their session token instead, so
#                     this key never appears in any page source.
#
# Real third parties get their OWN individually-issued, expiring key
# after approval - there is no shared third-party key.
import os as _os

ADMIN_USERNAME = 'Ferka525'

# Set FLEHR_ADMIN_PASSWORD in the environment to override. The literal
# below is the demo fallback so the system still runs out of the box.
ADMIN_PASSWORD = _os.environ.get('FLEHR_ADMIN_PASSWORD', 'change-me-demo-password')

# Machine credential. Distinct from the password above by design.
ADMIN_API_KEY = _os.environ.get('FLEHR_ADMIN_API_KEY', 'change-me-demo-key')

# How long a browser admin session stays valid (seconds) before the
# operator has to sign in again.
ADMIN_SESSION_DURATION = 3600

# --- Email settings (Module: sign-up approval notifications) ---------------
#
# Used to email a third party their API key + expiry the moment Bright
# approves their sign-up request, instead of making them come back and
# check portal.html themselves.
#
# SECURITY NOTE: never hardcode SMTP_PASSWORD as plain text in this file
# if this project folder is ever going to be zipped up and shared with
# teammates or uploaded anywhere (GitHub, Google Drive, this chat, etc).
# Set it as an environment variable instead:
#
#   Windows (Command Prompt, this session only):
#       set FLEHR_SMTP_PASSWORD=your_16_char_app_password
#   Windows (permanent):
#       setx FLEHR_SMTP_PASSWORD "your_16_char_app_password"
#   Linux/Mac:
#       export FLEHR_SMTP_PASSWORD=your_16_char_app_password
#
# Then just leave SMTP_PASSWORD below as os.environ.get(...) - it will
# pick the value up automatically. If you ever paste a real app password
# directly into this file by mistake, regenerate it in your Google
# Account -> Security -> App Passwords as soon as you're done, since
# anyone who sees this file (or this chat) would otherwise be able to
# send email as the project's Gmail account.

import os

EMAIL_ENABLED = True  # set to False to disable all outgoing email (signup still works, key is only visible via portal check-status)

SMTP_HOST = 'smtp.gmail.com'
SMTP_PORT = 587  # STARTTLS port
SMTP_USERNAME = 'group14.finalproject.2.0@gmail.com'
SMTP_PASSWORD = os.environ.get('FLEHR_SMTP_PASSWORD', '')  # set via environment variable - see note above
SMTP_FROM_NAME = 'FL-EHR Project'
SMTP_FROM_EMAIL = SMTP_USERNAME

# --- Training settings ----------------------------------------------------

FL_ROUNDS = 10        # how many full federated learning rounds to run
LOCAL_EPOCHS = 5      # how many epochs each hospital trains locally per round
LEARNING_RATE = 0.005 # Adam optimiser learning rate

# --- Scale controls (added for large / heterogeneous datasets) -------------
#
# Hospitals now hold anywhere from a few thousand to ~1,000,000 records,
# and different hospitals hold wildly different amounts. Two settings
# keep that manageable:
#
# BATCH_SIZE - train on mini-batches instead of the whole dataset at
#   once. Standard practice; also the only way large datasets fit in
#   memory comfortably on a student laptop.
#
# MAX_GRADIENT_STEPS - hard cap on gradient updates per hospital per
#   round. Without it, a hospital's honest weight update grows with its
#   dataset size, and a 1M-record hospital gets FLAGGED by the CTI
#   poisoning check purely for being large (measured: deviation 1.70 vs
#   a 0.44 threshold - a false positive). It also caps round time at a
#   flat ~2s instead of ~103s at 1M records.
#
#   Defensible in the report as bounded local computation per round -
#   standard FedAvg practice for straggler control - and it makes the
#   Trust Score Engine's "model contribution" comparable across
#   hospitals of very different sizes.
BATCH_SIZE = 64
MAX_GRADIENT_STEPS = 1500

# --- CTI thresholds (Module C) ---------------------------------------------
#
# CTI_POISON_FLOOR is the minimum deviation that counts as poisoning.
# Measured on real runs across 5,000 - 1,000,000 record hospitals:
#     honest updates (capped)  : ~0.19 - 0.28
#     poisoned updates         : ~40.8
# A floor of 1.0 sits ~3.6x above the honest ceiling and ~40x below the
# attack signal, so it catches poisoning without punishing big hospitals.
# (The previous floor of 0.05 gave only ~1.5x headroom.)
CTI_POISON_FLOOR = 1.0

# Payload size ceiling for the CTI anomalous-payload check. The model
# has a fixed 897 parameters regardless of dataset size, so a normal
# payload is ~19KB whether the hospital has 5,000 or 1,000,000 records.
CTI_MAX_PAYLOAD_KB = 500

# --- Trust Score Engine scaling (Module D) ---------------------------------
#
# Data-quality scoring used to be min(records / 1500, 1.0), which is
# fully saturated once every hospital has more than 1,500 records - all
# hospitals then scored an identical 0.25 and the data-quality half of
# the Trust Score Engine stopped differentiating at all. Log scaling
# against a reference of 1,000,000 keeps it meaningful across the whole
# range: 5k -> 0.61, 100k -> 0.83, 1M -> 1.00.
TRUST_RECORD_REFERENCE = 1_000_000

# Class-balance scoring used to be a hard cliff: full marks inside
# 20%-80% mortality, zero outside. A hospital at 18.0% mortality lost
# the entire 0.15 for being 2 points under an arbitrary line, which is
# why Hospital 2 always scored lowest. This is now a smooth taper - a
# hospital is penalised in proportion to how imbalanced it actually is.
TRUST_BALANCE_IDEAL_LOW = 0.20
TRUST_BALANCE_IDEAL_HIGH = 0.80

# Component weights for the trust-weighted aggregation (Module D).
# These must sum to 1.0.
#
#   DATA QUALITY  - record count (log-scaled) + class balance
#   CONTRIBUTION  - local training loss, lower = better
#   CONSISTENCY   - cosine alignment between this hospital's update and
#                   the mean update across all hospitals this round.
#                   Catches a node that trains "well" but drifts in a
#                   different direction from the rest of the federation
#                   (local overfitting, distribution skew, or a subtle
#                   poisoning attempt that stays under the CTI
#                   threshold). Computed at AGGREGATION time, because it
#                   needs every submission before it can be evaluated.
#   PRIVACY       - full marks if the CTI scan came back clean.
TRUST_W_DATA_QUALITY = 0.30
TRUST_W_CONTRIBUTION = 0.30
TRUST_W_CONSISTENCY = 0.20
TRUST_W_PRIVACY = 0.20

# Historical trust memory. Each round's trust is blended with the
# hospital's own running history:
#
#     H_t = TRUST_DECAY * H_(t-1) + (1 - TRUST_DECAY) * raw_trust_t
#
# Without this, a hospital caught poisoning in round 5 is back to full
# aggregation weight in round 6 as though nothing happened. With
# TRUST_DECAY = 0.7 it recovers gradually over ~4 rounds, so a node has
# to demonstrate sustained good behaviour before regaining influence.
# Set to 0.0 to disable blending entirely (each round scored from scratch).
TRUST_DECAY = 0.7

# --- Differential Privacy settings (Module 5 - DP) -------------------------

# These control how much "noise" is added to a hospital's model before it
# leaves the hospital, to protect patient privacy.
#
# READ THIS BEFORE QUOTING A PRIVACY GUARANTEE IN THE REPORT.
#
# DP_EPSILON is a PER-ROUND budget, not the total. The Gaussian
# mechanism is applied independently once per FL round, so under basic
# sequential composition the cumulative privacy expenditure across a
# full session is:
#
#     epsilon_total  <=  FL_ROUNDS * DP_EPSILON  =  10 * 1.0  =  10.0
#
# Advanced composition, or a Renyi-DP / moments accountant (Mironov,
# 2017), would give a tighter bound than the naive 10x. Implementing one
# is the natural extension and is stated as future work.
#
# DP_SENSITIVITY is an ASSUMED bound, not an enforced one. A formal DP
# guarantee needs three things: bounded sensitivity, calibrated noise,
# and composition accounting. This system has calibrated noise (below)
# and now states composition (above), but sensitivity is asserted rather
# than enforced, because there is no per-example gradient clipping - the
# DP-SGD / Opacus step that would MAKE the bound true. Say this plainly
# rather than claiming a formal epsilon = 1.0 guarantee.
DP_EPSILON = 1.0        # PER-ROUND privacy budget - lower = more private, more noise
DP_DELTA = 1e-5         # standard Gaussian mechanism parameter
DP_SENSITIVITY = 0.01   # ASSUMED max influence of one record (not clipping-enforced)

# Cumulative budget the federation is willing to spend across a session,
# under basic sequential composition. A hospital refuses to keep
# training once it has spent this much, which turns the composition
# argument above into something the code actually enforces rather than
# just documents.
DP_TOTAL_BUDGET = 10.0

# --- Attack simulation (for testing the CTI module) -------------------------

# In one specific round, one hospital will deliberately send a poisoned
# model so we can prove the CTI module catches it.
SIMULATE_ATTACK_HOSPITAL = '3'
SIMULATE_ATTACK_ROUND = 5

# --- Data file --------------------------------------------------------------

# Every hospital node reads from THIS same filename - but each laptop will
# only ever have its OWN data sitting at this path (see Phase 3, Step 11).
HOSPITAL_DATA_FILE = 'data/hospital_data.csv'
