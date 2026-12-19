FL-EHR -- Server Package: What Changed in This UI Rebuild
================================================================

WHAT'S NEW
------------
The old single-file admin.html and dashboard.html have been replaced
with the new multi-page admin app (Claude Design export):

    Login.dc.html      - admin sign-in (local, browser-only session)
    Dashboard.dc.html  - live command centre (was dashboard.html)
    Logs.dc.html       - activity feed / round logs
    Audit.dc.html      - login sessions + third-party portal activity
                          (reads browser localStorage only - no new
                          backend endpoint needed for this page)
    Request.dc.html    - sign-up approval queue (was admin.html)

    assets/grid-background.html, assets/menu.html,
    assets/server-logo.html   - shared visual components
    support.js                 - runtime these pages need to render

HOW TO OPEN THEM
-------------------
Same as before - just double-click Login.dc.html (or any of the
others) to open directly in your browser. They talk to
http://127.0.0.1:9000 (or your Tailscale IP) automatically.

They're now ALSO served directly by the FastAPI app for convenience,
so you can reach the whole admin app from any device on your
Tailscale network, not just this laptop:
    http://<server-ip>:9000/login
    http://<server-ip>:9000/dashboard
    http://<server-ip>:9000/logs
    http://<server-ip>:9000/audit
    http://<server-ip>:9000/requests

NEW: EMAIL NOTIFICATIONS
----------------------------
When you click Approve on a request in Request.dc.html, the
requester now automatically gets an email with their API key and
exact expiry time (utils/email_utils.py, wired into
POST /admin/approve). Reject also sends a short "not approved" email.

This uses your existing project Gmail account. Before this will
actually send anything, set the app password as an ENVIRONMENT
VARIABLE (do NOT paste it into config.py):

    Windows (Command Prompt, current session):
        set FLEHR_SMTP_PASSWORD=your_16_char_app_password
    Windows (permanent, all future sessions):
        setx FLEHR_SMTP_PASSWORD "your_16_char_app_password"

Then restart central_server.py. If the variable isn't set, email
sending is silently skipped (logged as a warning) and everything
else keeps working exactly as before - requesters can still see
their key by checking their status in the portal.

To turn email off entirely, set EMAIL_ENABLED = False in
utils/config.py.

IMPORTANT: the app password you shared earlier in chat should be
treated as compromised. Regenerate a new one in your Google Account
-> Security -> App Passwords, and use ONLY the new one as
FLEHR_SMTP_PASSWORD.

NEW: SUPPORTING-LETTER UPLOAD IS NOW ACTUALLY SAVED
--------------------------------------------------------
Third Party Signup.dc.html already had an (optional) file upload for
a supporting letter, but the old central_server.py accepted it and
silently threw it away. It's now saved to the database
(letter_filename, letter_b64 columns) and:
  - GET /admin/requests now includes has_letter / letter_filename
    for each request (the big base64 blob itself is left out of the
    list so it stays fast)
  - GET /admin/letter?request_id=N returns the full letter for one
    request if you want to review it (admin key required)
Note: Request.dc.html's UI does not yet show a "view letter" button
- that's a follow-up if you want it, the data is just no longer
lost.

FILES REMOVED FROM THIS PACKAGE (vs your working folder)
--------------------------------------------------------------
central_server.db and he_keypair.json are NOT included here, same as
before - see README_SERVER_NOTES.txt. __pycache__ folders were also
stripped since they're just compiled bytecode caches, not source.
