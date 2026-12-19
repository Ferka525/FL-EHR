FL-EHR -- Hospital Node Setup Instructions
============================================

You are one of 3 "hospital" nodes in this Federated Learning project.

STEP 1 -- Install Python
--------------------------
You need Python 3.10 or later.
  Windows: https://python.org  (check "Add to PATH" during install)
  Linux:   usually already installed -- check with: python3 --version

STEP 2 -- Install required packages
--------------------------------------
  Windows:     pip install fastapi uvicorn torch numpy pandas scikit-learn requests
  Linux/Mac:   pip3 install fastapi uvicorn torch numpy pandas scikit-learn requests

STEP 3 -- Unzip this package
-------------------------------
Unzip into a folder named "Project" (same name everyone else uses).
You should end up with:
    Project/
      model/
      utils/
      data/
        hospital_data.csv
        hospital2_data.csv
        hospital3_data.csv
      hospital_node.py

STEP 4 -- IMPORTANT: keep ONLY your assigned hospital's data
----------------------------------------------------------------
Bright will tell you if you are Hospital 1, 2, or 3.
Inside data/, delete the other two CSVs. If you are Hospital 2 or 3,
RENAME your remaining file to "hospital_data.csv" (the code always
looks for that exact name).

  Hospital 1: keep hospital_data.csv as-is. Delete the other two.
  Hospital 2: keep hospital2_data.csv, RENAME it to hospital_data.csv. Delete the other two.
  Hospital 3: keep hospital3_data.csv, RENAME it to hospital_data.csv. Delete the other two.

STEP 5 -- Install Tailscale
------------------------------
Go to https://tailscale.com and sign up. Wait for Bright's invite to
join the TEAM's shared network (don't create your own separate one).
Once installed and signed in, find your Tailscale IP:
    tailscale ip
Send that IP to Bright.

STEP 6 -- Wait for Bright's final config.py
------------------------------------------------
Once everyone has joined Tailscale, Bright will send an updated
config.py with everyone's real addresses filled in. Replace your
utils/config.py with that exact file (don't edit it yourself).

STEP 7 -- Allow Python through your firewall
------------------------------------------------
  Windows: Windows Security > Firewall & network protection > Allow an
           app through firewall > find Python > tick Private + Public.
  Linux (only if ufw is active -- check with "sudo ufw status"):
           sudo ufw allow <your port>   (Bright will tell you: 8001, 8002, or 8003)

STEP 8 -- On the day of the test, run:
-------------------------------------------
  Windows:
      set HOSPITAL_ID=<your number>
      python -m uvicorn hospital_node:app --port <your port>

  Linux/Mac:
      export HOSPITAL_ID=<your number>
      python3 -m uvicorn hospital_node:app --port <your port>

Leave it running, and wait for Bright to start the distributed run.

NOTE ON DIAGNOSIS STATS
---------------------------
At some point during the session, your node will be asked (by Bright,
or automatically once we build the full distributed runner) to encrypt
and submit its diagnosis counts:
    http://127.0.0.1:<your port>/submit-diagnosis-stats
This sends only ENCRYPTED counts - never raw patient data, and not
even readable counts, just locked numbers only the central server's
private key (which never leaves Bright's laptop) can later combine.
