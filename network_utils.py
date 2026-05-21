"""
network_utils.py — TCP Socket File Transfer Module
----------------------------------------------------
Handles sending and receiving encrypted files over a TCP connection.
Reports real-time transfer speed and total transfer time.

Wire protocol:
  [ 4 bytes  : uint32  : filename length ]
  [ N bytes  : UTF-8   : filename        ]
  [ 8 bytes  : uint64  : payload size    ]
  [ M bytes           : file data        ]
"""

import socket
import struct
import os
import time

CHUNK_SIZE = 65536  # 64 KB chunks for efficient streaming


def send_file(filepath: str, host: str, port: int, progress_callback=None) -> tuple:
    """
    Sends a file over TCP to (host, port).

    progress_callback(bytes_sent, total_bytes, speed_bps) called each chunk.
    Returns (success: bool, message: str, stats: dict)
    """
    try:
        filename = os.path.basename(filepath)
        filename_bytes = filename.encode("utf-8")
        filesize = os.path.getsize(filepath)

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.connect((host, port))

            # Send header
            s.sendall(struct.pack("!I", len(filename_bytes)))
            s.sendall(filename_bytes)
            s.sendall(struct.pack("!Q", filesize))

            # Stream file data
            bytes_sent = 0
            start_time = time.time()
            last_time = start_time

            with open(filepath, "rb") as f:
                while True:
                    chunk = f.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    s.sendall(chunk)
                    bytes_sent += len(chunk)

                    now = time.time()
                    elapsed = now - last_time or 0.001
                    speed = len(chunk) / elapsed  # bytes/sec
                    last_time = now

                    if progress_callback:
                        progress_callback(bytes_sent, filesize, speed)

        total_time = time.time() - start_time
        avg_speed = filesize / total_time if total_time > 0 else 0
        stats = {
            "bytes_sent": bytes_sent,
            "total_time_sec": round(total_time, 2),
            "avg_speed_bps": avg_speed,
        }
        return True, "File sent successfully.", stats

    except Exception as e:
        return False, str(e), {}


def receive_file(
    port: int,
    save_dir: str,
    progress_callback=None,
    completion_callback=None,
) -> tuple:
    """
    Listens for one incoming file on (0.0.0.0, port).
    Blocks until a file is fully received.

    completion_callback(filepath, stats) called when done.
    Returns (success: bool, result: str or filepath, stats: dict)
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("0.0.0.0", port))
            s.listen(1)
            conn, addr = s.accept()

            with conn:
                # Read filename length
                raw = _recvall(conn, 4)
                if not raw:
                    return False, "Connection closed before header.", {}
                filename_len = struct.unpack("!I", raw)[0]

                # Read filename
                raw_filename = _recvall(conn, filename_len).decode("utf-8")
                filename = os.path.basename(raw_filename)
                if not filename:
                    filename = "received_file.bin"

                # Read file size
                filesize = struct.unpack("!Q", _recvall(conn, 8))[0]

                save_path = os.path.join(save_dir, filename)

                # Stream file data
                bytes_received = 0
                start_time = time.time()
                last_time = start_time

                with open(save_path, "wb") as f:
                    while bytes_received < filesize:
                        to_read = min(CHUNK_SIZE, filesize - bytes_received)
                        chunk = conn.recv(to_read)
                        if not chunk:
                            break
                        f.write(chunk)
                        bytes_received += len(chunk)

                        now = time.time()
                        elapsed = now - last_time or 0.001
                        speed = len(chunk) / elapsed
                        last_time = now

                        if progress_callback:
                            progress_callback(bytes_received, filesize, speed)

        total_time = time.time() - start_time
        avg_speed = filesize / total_time if total_time > 0 else 0
        stats = {
            "bytes_received": bytes_received,
            "total_time_sec": round(total_time, 2),
            "avg_speed_bps": avg_speed,
            "sender_ip": addr[0],
        }

        if completion_callback:
            completion_callback(save_path, stats)

        return True, save_path, stats

    except Exception as e:
        return False, str(e), {}


def _recvall(sock: socket.socket, n: int) -> bytes:
    """Helper to reliably receive exactly n bytes from a socket."""
    data = b""
    while len(data) < n:
        packet = sock.recv(n - len(data))
        if not packet:
            raise ConnectionError("Socket connection closed unexpectedly.")
        data += packet
    return data
