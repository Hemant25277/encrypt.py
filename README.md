app link :-  https://encryptsec.netlify.app/


# Secure File Transfer Challenge

This repository contains a complete solution for the Secure File Transfer Challenge. The project allows users to encrypt a file, securely transfer it between two devices using an IP-based communication method (TCP sockets), and decrypt it on the receiving device. 

As a **Bonus**, this implementation features a Graphical User Interface (GUI) built with Python's `tkinter`.

## Architecture

The system consists of three main components:

1.  **Cryptography (`crypto_utils.py`)**: 
    - Uses symmetric encryption via `cryptography.fernet` (AES-128 in CBC mode with HMAC authentication).
    - To safely handle keys without requiring a complex key exchange infrastructure, a secure Key Derivation Function (`PBKDF2HMAC` with SHA256) derives a robust key from a user-provided password.
    - A unique, randomly generated 16-byte salt is created for each file and prepended to the final payload.

2.  **Network Transfer (`network_utils.py`)**: 
    - Built on raw TCP sockets, allowing it to send data over any IP network.
    - The protocol sends a 4-byte filename length, the filename itself, an 8-byte payload size, and finally streams the encrypted data.
    - Chunked streaming ensures the application uses minimal memory, even for large files (e.g., gigabyte-sized videos).

3.  **User Interface (`app.py`)**:
    - A cross-platform GUI that functions as both a sender and a receiver.
    - Provides real-time feedback and easy file selection dialogs.

## Setup & Execution Steps

### Prerequisites
- Python 3.7+ installed on your system.

### 1. Install Dependencies
Open your terminal/command prompt and navigate to the project directory, then run:

```bash
pip install -r requirements.txt
```

### 2. Run the Application
Launch the GUI application by running:

```bash
python app.py
```

### 3. Usage Guide

**To act as the Receiver:**
1. Open the app and go to the **Receive File** tab.
2. Ensure the Port is set (default is `5000`) and click **Start Listening**.
3. Wait for a file to be sent to you.
4. Once received, enter the agreed-upon password and click **Decrypt File**. The decrypted file will be saved in the `received_files` folder within the project directory.

**To act as the Sender:**
1. Open a second instance of the app (or run it on another computer) and stay on the **Send File** tab.
2. Click **Browse** and select any file.
3. Enter a strong password (this must be shared with the receiver).
4. Enter the Receiver's IP Address (use `127.0.0.1` if testing on the same machine) and Port.
5. Click **Encrypt & Send**.

## Demo Video Instructions

To record your mandatory demo video for submission, follow these steps:
1.  **Preparation**: Open two instances of `app.py` side-by-side on your screen. Left instance will be "Sender", right will be "Receiver".
2.  **Start Recording**: Begin your screen recording and explain the architecture briefly (AES encryption, TCP socket transfer, PBKDF2HMAC key derivation).
3.  **Setup Receiver**: On the right window, go to the "Receive File" tab and click "Start Listening". Explain it's now waiting for a TCP connection.
4.  **Encryption & Transfer**: On the left window, select a dummy file (e.g., an image or PDF), enter a password (e.g., "secret123"), ensure IP is `127.0.0.1`, and click "Encrypt & Send". State that the file is being encrypted locally and then streamed over the socket.
5.  **Decryption**: Show the popup on the right window confirming receipt. Enter the password "secret123" and click "Decrypt File".
6.  **Verification**: Open the `received_files` folder on screen to show the decrypted file matches the original, proving the end-to-end flow works flawlessly.
