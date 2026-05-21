"""
app.py — Secure File Transfer Web Application
----------------------------------------------
Flask-based web GUI for the Secure File Transfer system.
Runs a local web server at http://127.0.0.1:5001 and provides
a beautiful browser-based interface for encrypting, sending,
and receiving files.
"""

import os
import threading
import time
from werkzeug.utils import secure_filename
from flask import Flask, render_template, request, jsonify, send_from_directory
from crypto_utils import encrypt_file, decrypt_file
from network_utils import send_file, receive_file

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 500 * 1024 * 1024  # 500 MB max upload

UPLOAD_DIR = os.path.join(os.path.dirname(__file__), "uploads")
RECEIVED_DIR = os.path.join(os.path.dirname(__file__), "received_files")
os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(RECEIVED_DIR, exist_ok=True)

# ── Shared State (thread-safe via GIL for simple reads/writes) ──────────────
state = {
    "send": {
        "status": "idle",       # idle | encrypting | sending | done | error
        "progress": 0,
        "speed": 0,
        "message": "",
        "stats": {},
        "hash": "",
    },
    "receive": {
        "status": "idle",       # idle | listening | receiving | done | error
        "progress": 0,
        "speed": 0,
        "message": "",
        "filepath": "",
        "stats": {},
    },
    "log": [],
}

def log_event(msg: str):
    ts = time.strftime("%H:%M:%S")
    state["log"].append(f"[{ts}] {msg}")
    if len(state["log"]) > 100:
        state["log"].pop(0)

# ── Routes ───────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/status")
def api_status():
    return jsonify(state)

@app.route("/api/log")
def api_log():
    return jsonify(state["log"])

@app.route("/api/send", methods=["POST"])
def api_send():
    if state["send"]["status"] in ("encrypting", "sending"):
        return jsonify({"error": "A send operation is already in progress."}), 400

    file = request.files.get("file")
    password = request.form.get("password", "")
    host = request.form.get("host", "127.0.0.1")
    port_str = request.form.get("port", "5000")

    if not file or not password or not host or not port_str:
        return jsonify({"error": "All fields are required."}), 400

    try:
        port = int(port_str)
    except ValueError:
        return jsonify({"error": "Port must be a number."}), 400

    # Save uploaded file
    filename = secure_filename(file.filename)
    if not filename:
        filename = "upload.bin"
    filepath = os.path.join(UPLOAD_DIR, filename)
    file.save(filepath)

    threading.Thread(
        target=_send_worker, args=(filepath, password, host, port), daemon=True
    ).start()

    return jsonify({"ok": True})


def _send_worker(filepath, password, host, port):
    encrypted_path = filepath + ".enc"
    s = state["send"]

    try:
        # Step 1: Encrypt
        s["status"] = "encrypting"
        s["progress"] = 0
        s["message"] = "Encrypting file with AES-256-GCM..."
        log_event(f"Encrypting: {os.path.basename(filepath)}")

        meta = encrypt_file(filepath, encrypted_path, password)
        s["hash"] = meta["sha256_hash"]
        log_event(f"Encrypted. SHA-256: {meta['sha256_hash'][:16]}...")

        # Step 2: Send
        s["status"] = "sending"
        s["message"] = f"Connecting to {host}:{port}..."
        log_event(f"Connecting to {host}:{port}...")

        def on_progress(sent, total, speed):
            s["progress"] = int((sent / total) * 100)
            s["speed"] = speed
            s["message"] = (
                f"Sending... {s['progress']}%  "
                f"({_fmt_speed(speed)})"
            )

        success, msg, stats = send_file(encrypted_path, host, port, on_progress)

        if success:
            s["status"] = "done"
            s["stats"] = stats
            s["progress"] = 100
            s["message"] = (
                f"Transfer complete! {_fmt_size(stats['bytes_sent'])} in "
                f"{stats['total_time_sec']}s at {_fmt_speed(stats['avg_speed_bps'])}"
            )
            log_event(f"Send complete: {_fmt_size(stats['bytes_sent'])} in {stats['total_time_sec']}s")
        else:
            s["status"] = "error"
            s["message"] = f"Transfer failed: {msg}"
            log_event(f"Send error: {msg}")

    except Exception as e:
        s["status"] = "error"
        s["message"] = str(e)
        log_event(f"Error: {e}")
    finally:
        if os.path.exists(encrypted_path):
            os.remove(encrypted_path)


@app.route("/api/receive/start", methods=["POST"])
def api_receive_start():
    if state["receive"]["status"] in ("listening", "receiving"):
        return jsonify({"error": "Already listening."}), 400

    port_str = request.form.get("port", "5000")
    try:
        port = int(port_str)
    except ValueError:
        return jsonify({"error": "Port must be a number."}), 400

    threading.Thread(
        target=_receive_worker, args=(port,), daemon=True
    ).start()

    return jsonify({"ok": True})


def _receive_worker(port):
    r = state["receive"]
    r["status"] = "listening"
    r["progress"] = 0
    r["message"] = f"Listening on port {port}..."
    r["filepath"] = ""
    log_event(f"Started listening on port {port}")

    def on_progress(received, total, speed):
        r["status"] = "receiving"
        r["progress"] = int((received / total) * 100)
        r["speed"] = speed
        r["message"] = (
            f"Receiving... {r['progress']}%  ({_fmt_speed(speed)})"
        )

    def on_complete(filepath, stats):
        r["filepath"] = filepath
        r["stats"] = stats
        r["progress"] = 100

    success, result, stats = receive_file(port, RECEIVED_DIR, on_progress, on_complete)

    if success:
        r["status"] = "done"
        r["message"] = (
            f"File received! {_fmt_size(stats.get('bytes_received',0))} "
            f"from {stats.get('sender_ip','?')} in {stats.get('total_time_sec',0)}s"
        )
        log_event(f"Received: {os.path.basename(result)} from {stats.get('sender_ip','?')}")
    else:
        r["status"] = "error"
        r["message"] = f"Receive failed: {result}"
        log_event(f"Receive error: {result}")


@app.route("/api/decrypt", methods=["POST"])
def api_decrypt():
    password = request.form.get("password", "")
    filepath = state["receive"].get("filepath", "")

    if not filepath or not os.path.exists(filepath):
        return jsonify({"error": "No received file found to decrypt."}), 400
    if not password:
        return jsonify({"error": "Password is required."}), 400

    # Determine output path
    if filepath.endswith(".enc"):
        out_path = filepath[:-4]
    else:
        out_path = filepath + ".dec"

    result = decrypt_file(filepath, out_path, password)

    if result["success"]:
        log_event(
            f"Decrypted: {os.path.basename(out_path)} | "
            f"Integrity {'✓ VERIFIED' if result['sha256_match'] else '✗ MISMATCH'}"
        )
        return jsonify({
            "ok": True,
            "filename": os.path.basename(out_path),
            "sha256_hash": result.get("sha256_hash", ""),
            "sha256_match": result.get("sha256_match", False),
        })
    else:
        log_event(f"Decryption failed: {result['error']}")
        return jsonify({"error": result["error"]}), 400


@app.route("/api/download/<filename>")
def api_download(filename):
    return send_from_directory(RECEIVED_DIR, filename, as_attachment=True)


@app.route("/api/reset/<side>", methods=["POST"])
def api_reset(side):
    if side == "send":
        state["send"] = {"status": "idle", "progress": 0, "speed": 0,
                         "message": "", "stats": {}, "hash": ""}
    elif side == "receive":
        state["receive"] = {"status": "idle", "progress": 0, "speed": 0,
                            "message": "", "filepath": "", "stats": {}}
    return jsonify({"ok": True})

# ── Helpers ──────────────────────────────────────────────────────────────────

def _fmt_size(b):
    if b < 1024:
        return f"{b} B"
    elif b < 1024**2:
        return f"{b/1024:.1f} KB"
    elif b < 1024**3:
        return f"{b/1024**2:.1f} MB"
    return f"{b/1024**3:.2f} GB"

def _fmt_speed(bps):
    if bps < 1024:
        return f"{bps:.0f} B/s"
    elif bps < 1024**2:
        return f"{bps/1024:.1f} KB/s"
    return f"{bps/1024**2:.1f} MB/s"


if __name__ == "__main__":
    print("\n" + "="*55)
    print("  Secure File Transfer — Web UI")
    print("  Open http://<YOUR-LOCAL-IP>:5001 in your browser")
    print("="*55 + "\n")
    app.run(host="0.0.0.0", port=5001, debug=False, threaded=True)
