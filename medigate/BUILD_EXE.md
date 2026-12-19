# Building the MEDIGATE Portal .exe

This turns the whole third-party folder into a single double-clickable
`.exe` — the person only ever sees one icon and then the Signup page,
never a file list.

**Note:** this has to be built ON WINDOWS (PyInstaller can't
cross-build a Windows `.exe` from another OS), so run these steps on
your own laptop.

## One-time setup

Open Command Prompt, navigate into this folder, and install
PyInstaller:

```
pip install pyinstaller
```

## Build it

From inside this same folder, run:

```
pyinstaller --onefile --noconsole --name "MEDIGATE Portal" --add-data "Third Party Signup.dc.html;." --add-data "Third Party Overview.dc.html;." --add-data "Third Party Reports.dc.html;." --add-data "Third Party Team.dc.html;." --add-data "Third Party Policy.dc.html;." --add-data "support.js;." --add-data "auth-guard.js;." --add-data "assets;assets" launcher.py
```

That's one long line — copy it exactly as-is (works in both Command
Prompt and PowerShell).

## What you get

- `dist\MEDIGATE Portal.exe` — this is the file you share. Double
  clicking it opens the Signup page directly in the default browser;
  nothing else is visible.
- `build\` and `MEDIGATE Portal.spec` — PyInstaller's working files,
  safe to ignore/delete, not something you need to share.

## Testing it

Double-click `dist\MEDIGATE Portal.exe`. It should open your default
browser straight to the MEDIGATE signup page - same page, same
styling, same "Sign Up" button, as when you open
`Third Party Signup.dc.html` directly. The only difference is nobody
sees the folder or filenames anymore, just the one app.

## Rebuilding after changes

If the `.dc.html` pages or assets ever get updated, just re-run the
same `pyinstaller` command above - it overwrites `dist\MEDIGATE
Portal.exe` with a fresh build that includes the new files.

## Sharing it

`dist\MEDIGATE Portal.exe` is the only file a researcher needs. Email
it, put it on a shared drive, whatever's convenient - there's no
folder, no `.dc.html` files, nothing else to send alongside it. It's
one self-contained file (typically 20-40MB, since it bundles a small
Python runtime).
