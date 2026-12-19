# Secure Federated Learning Framework for Electronic Health Records

Final Year Project, University of Mines and Technology (UMaT), Tarkwa.

- `server/` central server, dashboard UI, trust scoring and CTI checks
- `hospitals/hospital1..3/` hospital nodes (local training, differential privacy, Paillier HE)
- `medigate/` MEDIGATE third-party portal

Not included: generated datasets (`hospitals/*/data/*.csv`), SQLite databases and the HE keypair. Generate or recreate them locally before running.

## Running the server

The admin password is read from an environment variable and is not stored in the code.

```bat
setx FLEHR_ADMIN_KEY "pick-a-strong-password"
```

Open a new terminal, then run `server/start_central_server.bat`. Sign in at `http://localhost:9000/login` with username `Ferka525` and that password. Without the variable, the server falls back to the public demo value `change-me-demo-key`, which is only for trying it out.

Optional: set `FLEHR_SMTP_PASSWORD` (a Gmail app password) to enable approval emails.
