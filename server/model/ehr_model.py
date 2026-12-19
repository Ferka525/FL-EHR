"""
model/ehr_model.py

THE SHARED MODEL - this file must be byte-for-byte IDENTICAL on every device:
the central server, Hospital 1, Hospital 2, and Hospital 3.

Build it once here on Hospital 1's laptop, test it, and do not change it again
once Phase 3 (distribution) begins.

Architecture (per FL-EHR Implementation Guide, Step 1):
    Linear(10 -> 32) -> ReLU -> Linear(32 -> 16) -> ReLU -> Linear(16 -> 1) -> Sigmoid

Input:  10 EHR features (age, gender, diagnosis_code, heart_rate, bp_sys,
        bp_dia, temperature, oxygen_sat, num_medications, length_of_stay)
Output: 1 probability between 0 and 1 (predicted mortality risk)
"""

import numpy as np
import torch
import torch.nn as nn


# --- Shared feature scaling -------------------------------------------------
#
# THE BUG THIS FIXES: previously, each hospital independently fit its own
# sklearn StandardScaler on its own local data (Module 1). Hospital 1
# (20,000 records, 32.2% mortality), Hospital 2 (37,834 records, 18.0%
# mortality), and Hospital 3 (5,093 records, 29.8% mortality) each ended
# up with a DIFFERENT mapping from raw feature values to normalised
# values, because their underlying data distributions differ. The
# central server's own validation set also had its own THIRD scaler.
#
# Model weights only make sense relative to whatever scale they were
# trained under. Averaging Hospital 1's weights (scaled one way) with
# Hospital 2's weights (scaled another way) via Weighted FedAvg produces
# a model that is incoherent under EITHER scale - let alone the server's
# third, unrelated validation scale. That's what was producing exactly
# 50.0% accuracy every round (the model collapses to a near-constant
# prediction, which lands on exactly 50% against a perfectly
# class-balanced validation set).
#
# THE FIX: every node - every hospital AND the central server's
# validation set - normalises using the SAME fixed bounds below,
# instead of fitting a scaler to its own data. These bounds come
# directly from the Technical Specification's documented feature
# ranges (Section 8.1), so no statistics are exchanged between
# hospitals to achieve this - the bounds are public/agreed in advance,
# so the "central server never sees raw data" guarantee is unaffected.
FEATURE_COLUMNS = [
    'age', 'sex', 'diagnosis_code', 'heart_rate', 'bp_sys',
    'bp_dia', 'temperature', 'oxygen_sat', 'num_medications', 'length_of_stay'
]

FEATURE_RANGES = {
    'age':             (18.0, 90.0),
    'sex':             (0.0, 1.0),
    'diagnosis_code':  (1.0, 50.0),
    'heart_rate':      (55.0, 120.0),
    'bp_sys':          (100.0, 180.0),
    'bp_dia':          (60.0, 110.0),
    'temperature':     (36.0, 39.5),
    'oxygen_sat':      (88.0, 100.0),
    'num_medications': (1.0, 15.0),
    'length_of_stay':  (1.0, 30.0),
}


def scale_features(X):
    """
    Min-max scales a (N, 10) array of RAW feature values into [0, 1],
    using the fixed FEATURE_RANGES above - identically on every node.
    Columns must already be in FEATURE_COLUMNS order.

    Values outside the documented range are clipped (rather than left
    to blow past 0/1), so one slightly-out-of-spec record can't distort
    the scale for everyone else.
    """
    X = np.asarray(X, dtype=np.float32)
    scaled = np.zeros_like(X)
    for i, col in enumerate(FEATURE_COLUMNS):
        lo, hi = FEATURE_RANGES[col]
        scaled[:, i] = np.clip((X[:, i] - lo) / (hi - lo), 0.0, 1.0)
    return scaled


class EHRModel(nn.Module):
    """Feedforward neural network for binary mortality prediction."""

    def __init__(self):
        super(EHRModel, self).__init__()
        self.layer1 = nn.Linear(10, 32)
        self.relu1 = nn.ReLU()
        self.layer2 = nn.Linear(32, 16)
        self.relu2 = nn.ReLU()
        self.layer3 = nn.Linear(16, 1)
        self.sigmoid = nn.Sigmoid()

    def forward(self, x):
        x = self.relu1(self.layer1(x))
        x = self.relu2(self.layer2(x))
        x = self.sigmoid(self.layer3(x))
        return x


def get_model_parameters(model: nn.Module) -> dict:
    """
    Converts a model's state_dict (PyTorch tensors) into a plain Python
    dict of nested lists, so it can be safely serialised to JSON and sent
    over HTTP between a hospital and the central server.

    PyTorch tensor -> numpy array -> Python list
    """
    params = {}
    for name, tensor in model.state_dict().items():
        params[name] = tensor.detach().cpu().numpy().tolist()
    return params


def set_model_parameters(model: nn.Module, params: dict) -> nn.Module:
    """
    Loads parameters (in the JSON-friendly list format produced by
    get_model_parameters) back into a real EHRModel instance.

    Python list -> PyTorch tensor -> state_dict -> model
    """
    new_state_dict = {}
    for name, value in params.items():
        new_state_dict[name] = torch.tensor(value, dtype=torch.float32)
    model.load_state_dict(new_state_dict)
    return model


# The exact shape every layer MUST have. Used by verify_architecture()
# to reject anything that doesn't match this specification exactly.
_EXPECTED_SHAPES = {
    "layer1.weight": [32, 10],
    "layer1.bias": [32],
    "layer2.weight": [16, 32],
    "layer2.bias": [16],
    "layer3.weight": [1, 16],
    "layer3.bias": [1],
}


def verify_architecture(params: dict) -> bool:
    """
    Security check (Module 5 / "Learning Algorithm Verification").

    Before a hospital loads any model parameters received from the central
    server, it must confirm those parameters match the agreed architecture
    EXACTLY - same layer names, same shapes, nothing extra, nothing missing.

    This stops a compromised or malicious central server from pushing a
    different/tampered model architecture down to a hospital node.

    Returns True if the parameters match exactly, False otherwise.
    """
    # 1. Must have exactly the same set of layer names - no more, no less.
    if set(params.keys()) != set(_EXPECTED_SHAPES.keys()):
        return False

    # 2. Every layer's shape must match exactly.
    for name, expected_shape in _EXPECTED_SHAPES.items():
        if _infer_shape(params[name]) != expected_shape:
            return False

    return True


def _infer_shape(nested_list) -> list:
    """
    Helper: works out the shape of a (possibly nested) Python list the
    same way numpy/torch would report it, so it can be compared directly
    against _EXPECTED_SHAPES.
    """
    shape = []
    item = nested_list
    while isinstance(item, list):
        shape.append(len(item))
        item = item[0] if len(item) > 0 else None
    return shape
