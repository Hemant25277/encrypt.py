"""
enc.py — Entry point (legacy stub, redirects to app.py)
--------------------------------------------------------
The main application is now app.py (Flask web UI).
Run:  python app.py
Then open http://127.0.0.1:5001 in your browser.
"""

import subprocess
import sys
import os

if __name__ == "__main__":
    app_path = os.path.join(os.path.dirname(__file__), "app.py")
    print("Launching SecureTransfer Web UI...")
    print("Open http://127.0.0.1:5001 in your browser.\n")
    subprocess.run([sys.executable, app_path])
