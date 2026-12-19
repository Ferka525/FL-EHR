"""
launcher.py

Tiny launcher for the MEDIGATE third-party portal .exe. PyInstaller
bundles this together with the five "Third Party *.dc.html" pages,
support.js, and the assets/ folder - see BUILD_EXE.md for the exact
one-line build command.

All this script does: find where PyInstaller unpacked the bundled
files (a temporary folder that's created and cleaned up
automatically - the person never sees it or a file list) and open
"Third Party Signup.dc.html" in their default browser. Nothing else.
The page itself still talks to the real central server over the
network exactly like it always has - this script has no knowledge of
that at all, and no network code of its own.
"""

import os
import sys
import pathlib
import webbrowser


def resource_path(relative_path: str) -> pathlib.Path:
    """
    Works both when run as a plain .py script (for testing before
    building the .exe) and when bundled by PyInstaller, which exposes
    its temp unpack folder via sys._MEIPASS at runtime.
    """
    base_path = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return pathlib.Path(base_path) / relative_path


if __name__ == "__main__":
    signup_page = resource_path("Third Party Signup.dc.html")
    # .as_uri() correctly builds a file:// link and URL-encodes the
    # space in the filename - a raw string path can trip up some
    # browsers on Windows when double-clicked from a bundled .exe.
    webbrowser.open(signup_page.as_uri())
