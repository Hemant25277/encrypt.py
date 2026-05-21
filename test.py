"""
test.py — End-to-End Verification Test
Tests the full encrypt → TCP transfer → decrypt pipeline.
"""
import threading, time, os, shutil
from crypto_utils import encrypt_file, decrypt_file
from network_utils import send_file, receive_file

PORT = 5556
SAVE_DIR = "test_received"
PASSWORD = "T3stP@ssw0rd!AES256"
ORIGINAL = "test_file.txt"
ENCRYPTED = "test_file.txt.enc"

def cleanup():
    for f in [ORIGINAL, ENCRYPTED]:
        if os.path.exists(f): os.remove(f)
    if os.path.exists(SAVE_DIR): shutil.rmtree(SAVE_DIR)
    if os.path.exists("test_received"): shutil.rmtree("test_received")

def main():
    cleanup()
    os.makedirs(SAVE_DIR, exist_ok=True)

    # Create sample file
    with open(ORIGINAL, "w") as f:
        f.write("CONFIDENTIAL: AES-256-GCM Secure File Transfer Test\n" * 10)

    print("[1/4] Encrypting with AES-256-GCM...")
    meta = encrypt_file(ORIGINAL, ENCRYPTED, PASSWORD)
    print(f"      SHA-256: {meta['sha256_hash']}")
    print(f"      Original: {meta['original_size']} bytes -> Encrypted: {meta['encrypted_size']} bytes")

    received_path = [None]

    def receiver():
        print("[2/4] Receiver listening...")
        ok, path, stats = receive_file(PORT, SAVE_DIR)
        if ok:
            received_path[0] = path
            print(f"      Received in {stats['total_time_sec']}s at {stats['avg_speed_bps']/1024:.1f} KB/s")

    t = threading.Thread(target=receiver, daemon=True)
    t.start()
    time.sleep(0.5)

    print("[3/4] Sending over TCP...")
    ok, msg, stats = send_file(ENCRYPTED, "127.0.0.1", PORT)
    t.join(timeout=10)

    if not received_path[0]:
        print("FAILED: File not received.")
        return

    print("[4/4] Decrypting...")
    enc_file = received_path[0]
    dec_file = enc_file.replace(".enc", "")
    result = decrypt_file(enc_file, dec_file, PASSWORD)

    print(f"\n{'='*50}")
    if result["success"] and result["sha256_match"]:
        print("  RESULT: [PASS] ALL TESTS PASSED")
        print(f"  SHA-256 Integrity: VERIFIED")
        print(f"  Hash: {result['sha256_hash']}")
    else:
        print(f"  RESULT: [FAIL] {result.get('error')}")
    print(f"{'='*50}\n")

    cleanup()

if __name__ == "__main__":
    main()
