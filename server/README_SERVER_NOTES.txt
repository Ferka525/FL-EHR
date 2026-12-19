FL-EHR -- What Stays On the Central Server (Your PC)
==========================================================

This is a reference copy of everything that runs on YOUR laptop as
the central server. You already have all of this locally - this is
just a clean export for backup/reference.

WHAT'S HERE
-------------
  central_server.py    - the central server application (all 9 modules)
  dashboard.html        - your live command-center view (open via /dashboard)
  admin.html             - your sign-up approval page (open directly as a file)
  run_simulation.py      - Phase 1 single-laptop test runner
  model/                 - the shared EHR model definition
  utils/                 - config, logger, Paillier crypto
  test/                  - all your dev/test scripts

CRITICAL -- FILES THAT MUST NEVER BE SHARED WITH ANYONE
-------------------------------------------------------------
Two files exist only in your REAL working folder (not included in
this export, on purpose):

  he_keypair.json     -- contains your Paillier PRIVATE key. If this
                          ever reaches anyone else (a hospital
                          teammate, your third-party teammate, or
                          uploaded anywhere public), they could
                          decrypt EVERYTHING - every model weight,
                          every hospital's diagnosis counts. This file
                          must stay on this machine, full stop.

  central_server.db   -- your server's working database (trust
                          scores, CTI alerts, encrypted diagnosis
                          stats, sign-up requests). Not as critical as
                          the keypair, but still shouldn't be shared -
                          it's internal server state, not a
                          deliverable.

Before you ever zip your REAL Project folder to send to someone else
on your team, double check these two files are NOT included.

HOW TO RUN (recap)
---------------------
    python -m uvicorn central_server:app --host 0.0.0.0 --port 9000

Then visit:
    http://127.0.0.1:9000/dashboard      (live command center)

And open directly as files (double-click):
    admin.html       (approve/reject sign-up requests)

For Phase 3, update utils/config.py:
    CENTRAL_SERVER_IP -> your own real network/Tailscale IP
    HOSPITAL_IPS      -> each hospital teammate's real IP
