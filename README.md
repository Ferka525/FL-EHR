<p align="center"><img src="docs/assets/banner.svg" alt="FL-EHR" width="100%"></p>

# Secure Federated Learning Framework for Electronic Health Records

Final Year Project, Cybersecurity, University of Mines and Technology (UMaT), Tarkwa.

## Why this project exists

Hospitals hold the data that could train very good medical models, and they are the very places that must never leak it. Patient records are among the most sensitive data there is, and laws and ethics stop hospitals from simply pooling them in one place. A central database of everyone's records would also be a single, very attractive target.

**Federated learning** changes the question. Instead of moving the data to the model, the model goes to the data. Each hospital trains on its own records and only shares a model update. But that update is not automatically safe. Updates can leak information about patients, and a dishonest participant can send a poisoned update to damage the model for everyone.

This project builds the missing security layers around federated learning:

- **Privacy:** noise is added before anything leaves a hospital.
- **Integrity:** every update is checked for attacks before it is used.
- **Trust:** each hospital earns a score for how much its update is believed.
- **Controlled access:** outside parties can only use the model after approval.

## Architecture

<p align="center"><img src="docs/assets/architecture.svg" alt="Architecture" width="100%"></p>

- `server/` central server, dashboard UI, trust scoring and CTI checks
- `hospitals/hospital1..3/` hospital nodes (local training, differential privacy, Paillier encryption)
- `medigate/` MEDIGATE third-party portal

## How the security works

### 1. Privacy: differential privacy at the hospital

<p align="center"><img src="docs/assets/privacy-noise.svg" alt="Differential privacy" width="100%"></p>

Before an update is sent, each hospital adds Gaussian noise with `epsilon = 1.0`, `delta = 1e-5` and sensitivity `0.01`. A confidentiality check runs before sending. The raw records, and the exact trained weights, never leave the hospital. A cap of 1500 gradient steps per round keeps big hospitals from being flagged just for having more data, and keeps round times flat.

### 2. Integrity: four attack checks (CTI)

<p align="center"><img src="docs/assets/cti-pipeline.svg" alt="CTI pipeline" width="100%"></p>

Each update has to pass four checks in order: **frequency** (one per round), **payload size** (500 KB max), **replay** (a SHA-256 of the weights must not repeat) and **model poisoning** (how far the update sits from the global model). The poisoning check is the one that stops a malicious hospital from steering the model.

### 3. Trust: scoring every hospital

<p align="center"><img src="docs/assets/trust-score.svg" alt="Trust score" width="100%"></p>

The trust engine scores each hospital from 0 to 1 using data quality, model contribution and privacy compliance. A submission flagged by CTI scores 0.

### 4. Identity: who may talk to the server

- Each hospital has its own **API key**, checked on `/submit`. Failures are logged as "AUTH FAILED".
- Admin endpoints require a separate admin key.
- The admin key comes from the environment variable `FLEHR_ADMIN_KEY`, not from the source code.

### 5. Third-party access, controlled

<p align="center"><img src="docs/assets/third-party-flow.svg" alt="Third-party flow" width="100%"></p>

Outside researchers sign up through the MEDIGATE portal. A random 48 character key is generated but stays hidden until an admin approves. Admins can reject, revoke or expire keys. Signing up again gives a brand-new key. Only one live session is allowed per key, and a second login raises a SECURITY event. Paillier additive homomorphic encryption is used for third-party model requests, with the private key kept on the server. Everything is logged.

## Threats and how they are handled

| Threat | What an attacker tries | Control in this project |
|---|---|---|
| Patient data leakage | Reconstruct records from updates | Differential privacy noise, confidentiality check, data never leaves the hospital |
| Model poisoning | Send a malicious update | CTI poisoning check against the global model |
| Replay | Resend an old valid update | SHA-256 replay check |
| Flooding | Send many or huge updates | Frequency and payload size checks |
| Impersonating a hospital | Submit without being one | Per-hospital API key, failures logged |
| Overweighted bad node | One node dominates | Trust score, flagged updates score 0 |
| Unauthorised outsiders | Get the model without approval | Admin approval, key expiry, revocation |
| Key sharing | Two people use one key | Single active session, takeover alert |
| Hard-coded secrets | Find the admin password in the repo | Admin key read from an environment variable |

## Honest limitations

This is a final year research prototype, not a production health system. Known gaps I would fix next:

- API keys are compared with a normal string comparison, not a constant-time one.
- Third-party keys are stored in plain text in the database. They should be hashed.
- The admin login checks the entered password by calling a server endpoint from the page. A server-issued session token would be stronger.
- The audit endpoint uses a development-only demo key (`AUDIT_API_KEY`), and it is not meant for real deployments.
- Without `FLEHR_ADMIN_KEY` set, the server falls back to a public demo value, so always set it.
- Differential privacy parameters were chosen for the demo, not tuned by formal privacy accounting across rounds.

## Tech stack

Python, FastAPI, SQLite, a small neural network (897 parameters), Paillier encryption, HTML dashboards.

## Not included

Generated datasets (`hospitals/*/data/*.csv`), SQLite databases and the HE keypair are not in the repo. Generate or recreate them locally before running.

## Running the server

The admin password is read from an environment variable and is not stored in the code.

```bat
setx FLEHR_ADMIN_KEY "pick-a-strong-password"
```

Open a new terminal, then run `server/start_central_server.bat`. Sign in at `http://localhost:9000/login` with username `Ferka525` and that password. Without the variable, the server falls back to the public demo value `change-me-demo-key`, which is only for trying it out.

Optional: set `FLEHR_SMTP_PASSWORD` (a Gmail app password) to enable approval emails.
