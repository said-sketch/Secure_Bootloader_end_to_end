import serial
import time
import hashlib
import os
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives import hashes, serialization

# ================= CONFIG =================

PORT          = "COM4"
BAUD          = 115200
CHUNK_SIZE    = 128
APP_BIN       = r"C:\Users\HP\Documents\work_space\secure_flash_end_to_end\SIGMA_app\Debug\SIGMA_app.bin"
OUTPUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output")
SIGNED_BIN = os.path.join(OUTPUT_DIR, "SIGMA_app.bin")
ACK           = b'\x79'
ERR           = b'\x1F'
END           = 0xFFFF

PRIV_KEY_FILE = "private_key.pem" # Privacy Enhanced Mail 'hadi wahed format dyal encodage'
PUB_KEY_FILE  = "public_key.pem"

# Signed bundle layout:
# [ .bin (N bytes) ] + [ SHA-256 (32 bytes) ] + [ ECDSA sig (64 bytes) ]
# Total = N + 96 bytes
# Only the .bin part is flashed — sha256 + sig are metadata
SHA256_SIZE  = 32
SIG_SIZE     = 64
BUNDLE_TAIL  = SHA256_SIZE + SIG_SIZE  # 96 bytes

ser = serial.Serial(PORT, BAUD, timeout=5)

# ================= dispaly private Key =================
def print_private_key_raw():
    with open(PRIV_KEY_FILE, "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)
    
    priv_numbers = private_key.private_numbers()
    raw_priv = priv_numbers.private_value.to_bytes(32, 'big')
    
    print("\n[KEYGEN] Private key raw (32 bytes):")
    hex_vals = [f"0x{b:02X}" for b in raw_priv]
    for i in range(0, 32, 8):
        print("    " + ", ".join(hex_vals[i:i+8]) + ",")
    print()
# ================= dispaly public Key =================
def print_public_key_c_array():
    with open(PUB_KEY_FILE, "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())
    pub_numbers = public_key.public_numbers()
    raw_pub     = pub_numbers.x.to_bytes(32, 'big') + pub_numbers.y.to_bytes(32, 'big')
    print("\n[KEYGEN] Current public key C array for SIGMA_ECC_ECDSA.h:")
    print("static const uint8_t PUBLIC_KEY[64] = {")
    hex_vals = [f"0x{b:02X}" for b in raw_pub]
    for i in range(0, 64, 8):
        print("    " + ", ".join(hex_vals[i:i+8]) + ",")
    print("};\n")
# ================= KEY MANAGEMENT =================
def generate_keys():
    print("[KEYGEN] Generating new ECDSA P-256 keypair...")
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key  = private_key.public_key()

    with open(PRIV_KEY_FILE, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))
    with open(PUB_KEY_FILE, "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))

    pub_numbers = public_key.public_numbers()
    raw_pub     = pub_numbers.x.to_bytes(32, 'big') + pub_numbers.y.to_bytes(32, 'big')

    print("[KEYGEN] Keys saved: private_key.pem, public_key.pem")
    print("static const uint8_t PUBLIC_KEY[64] = {")
    hex_vals = [f"0x{b:02X}" for b in raw_pub]
    for i in range(0, 64, 8):
        print("    " + ", ".join(hex_vals[i:i+8]) + ",")
    print("};\n")
    print("[KEYGEN] !! REFLASH BOOTLOADER WITH NEW PUBLIC KEY BEFORE FLASHING APP !!\n")
    return private_key

def load_or_generate_keys():
    if not os.path.exists(PRIV_KEY_FILE) or not os.path.exists(PUB_KEY_FILE):
        print("[KEYGEN] No keys found — generating new keypair...")
        return generate_keys()
    with open(PRIV_KEY_FILE, "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)
    print("[KEYGEN] Loaded existing private key.")
    return private_key

# ================= BUILD SIGNED BUNDLE =================
def build_signed_bundle(private_key):
    """
    Reads APP_BIN and produces SIGNED_BIN:
        SIGNED_BIN = [.bin bytes] + [SHA-256 32B] + [ECDSA sig 64B]

    Reuses existing SIGNED_BIN if .bin has not changed since last bundle.

    Returns: (firmware_bytes, sha256_hex, raw_sig_64B)
      - firmware_bytes : raw .bin only (what gets flashed)
      - sha256_hex     : hex string for display
      - raw_sig_64B    : 64-byte R||S sent to STM32 after END marker
    """
    os.makedirs(OUTPUT_DIR, exist_ok=True) 
    with open(APP_BIN, "rb") as f:
        firmware = f.read()
    sha256_digest = hashlib.sha256(firmware).digest()
    sha256_hex    = sha256_digest.hex()
    print(f"[SIGN] SHA-256: {sha256_hex}")
    # ===== TEST 2: corrupt AFTER signing =====
    #firmware = bytearray(firmware)
    #firmware[100] ^= 0xFF
    #firmware = bytes(firmware)
    # =========================================
    # Reuse bundle if .bin unchanged since last signing
    if os.path.exists(SIGNED_BIN):
        if os.path.getmtime(SIGNED_BIN) >= os.path.getmtime(APP_BIN):
            with open(SIGNED_BIN, "rb") as f:
                bundle = f.read()
            expected_len = len(firmware) + BUNDLE_TAIL
            if len(bundle) == expected_len:
                stored_sha256 = bundle[len(firmware): len(firmware) + SHA256_SIZE]
                raw_sig       = bundle[len(firmware) + SHA256_SIZE:]
                if stored_sha256 == sha256_digest and len(raw_sig) == SIG_SIZE:
                    print(f"[SIGN] Reusing existing signed bundle: {SIGNED_BIN}")
                    return firmware, sha256_hex, raw_sig

    # Sign fresh — ECDSA P-256 over full firmware
    der_sig = private_key.sign(firmware, ec.ECDSA(hashes.SHA256()))
    r, s    = decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(32, 'big') + s.to_bytes(32, 'big')

    # Save bundle: .bin + sha256 + sig
    with open(SIGNED_BIN, "wb") as f:
        f.write(firmware)
        f.write(sha256_digest)
        f.write(raw_sig)

    bin_size    = len(firmware)
    bundle_size = bin_size + BUNDLE_TAIL
    print(f"[SIGN] Signed bundle saved : {SIGNED_BIN}")
    print(f"[SIGN] Layout              : {bin_size}B (.bin) + {SHA256_SIZE}B (sha256) + {SIG_SIZE}B (sig) = {bundle_size}B")
    print(f"[SIGN] R: {r:064X}")
    print(f"[SIGN] S: {s:064X}")

    return firmware, sha256_hex, raw_sig

# ================= UTILS =================
def wait_byte(expected, timeout=5):
    start = time.time()
    while True:
        if ser.in_waiting:
            b = ser.read(1)
            print(f"[RX RAW]: {b}")
            if b == expected:
                return True
            if b == ERR:
                print("[ERR] STM32 returned ERROR")
                return False
        if time.time() - start > timeout:
            print("[ERR] TIMEOUT")
            return False

def send_command(cmd):
    ser.write(cmd)
    ser.flush()
    print(f"[TX]: {cmd}")

def listen_for_app(timeout=5):
    print("[INFO] Listening for APP message...")
    time.sleep(0.2)
    start  = time.time()
    buffer = b""
    while time.time() - start < timeout:
        if ser.in_waiting:
            data    = ser.read(ser.in_waiting)
            buffer += data
            print(f"[APP MSG]: {data.decode('utf-8', errors='ignore')}")
        time.sleep(0.05)
    if not buffer:
        print("[INFO] No message from APP")

# ================= FLASH =================
def flash_firmware(firmware, raw_sig):
    """
    Flashes only the raw .bin bytes (NOT the sha256/sig tail).
    After END marker, sends the 64-byte signature for STM32 to verify.

    STM32 flow:
      chunks received → written to flash → END ACK
      → receive 64B sig → SHA-256(flash) → ECDSA verify
      → ACK (jump) or ERR (re-erase)
    """
    # Step 1: Wait erase ACK
    print("[FLASH] Waiting erase ACK...")
    if not wait_byte(ACK, timeout=10):
        print("[FLASH] Erase failed")
        return False
    print("[FLASH] Erase OK")

    # Step 2: Send .bin data as chunks
    chunk_id = 0
    offset   = 0
    total    = len(firmware)
    while offset < total:
        chunk      = firmware[offset: offset + CHUNK_SIZE]
        chunk_size = len(chunk)
        send_command(chunk_size.to_bytes(2, 'little'))
        if not wait_byte(ACK):
            return False
        send_command(chunk)
        if not wait_byte(ACK):
            return False
        print(f"[FLASH] Chunk {chunk_id:03d} OK  ({offset + chunk_size}/{total} bytes)")
        chunk_id += 1
        offset   += chunk_size

    # Step 3: Send END marker
    print("[FLASH] Sending END marker...")
    send_command(END.to_bytes(2, 'little'))
    if not wait_byte(ACK):
        return False

    # Step 4: Send 64-byte ECDSA signature (R || S, big-endian)
    print(f"[FLASH] Sending signature (64 bytes)...")
    # ===== TEST 3: corrupt signature =====
    #raw_sig = bytearray(raw_sig)
    #raw_sig[0] ^= 0xFF
    #raw_sig = bytes(raw_sig)
    send_command(raw_sig)

    # Step 5: Wait STM32 verify result
    print("[FLASH] Waiting signature verification result...")
    if not wait_byte(ACK, timeout=10):
        print("[FLASH] Signature INVALID — STM32 erased app flash!")
        return False

    print("[FLASH] Signature VALID — STM32 jumping to app!")
    return True

# ================= BOOTLOADER MODE =================
def bootloader_mode():
    print("\n--- BOOTLOADER MODE ---")
    print("Commands: F = flash, J = jump to app\n")

    while True:
        cmd = input(">> ").lower()

        if cmd == 'f':
            private_key                    = load_or_generate_keys()
            firmware, sha256_hex, raw_sig  = build_signed_bundle(private_key)
            send_command(b'F')
            if wait_byte(ACK, timeout=3):
                if flash_firmware(firmware, raw_sig):
                    print("[DONE] Flash complete!")
                    listen_for_app(timeout=8)
                    application_mode()
                    return
            else:
                print("[ERR] No response from bootloader!")

        elif cmd == 'j':
            send_command(b'J')
            if wait_byte(ACK, timeout=3):
                print("[INFO] Jumping to APP...")
                listen_for_app(timeout=3)
                application_mode()
                return
            else:
                print("[ERR] No response!")

        else:
            print("[INFO] Unknown command. Use F or J.")

# ================= APPLICATION MODE =================
def application_mode():
    print("\n--- APPLICATION MODE ---")
    print("Commands: T = toggle LED, R = reset to bootloader\n")

    try:
        while True:
            try:
                if ser.in_waiting:
                    data = ser.read(ser.in_waiting)
                    print(f"[APP RX]: {data.decode('utf-8', errors='ignore')}")
            except Exception:
                pass

            user = input("> ").upper()

            if user == 'T':
                send_command(b'T')
            elif user == 'R':
                send_command(b'R')
                print("[INFO] Resetting to bootloader...")
                ser.reset_input_buffer()
                print("[INFO] Bootloader ready!")
                bootloader_mode()
    except KeyboardInterrupt:
        print("\n[EXIT]")

# ================= MAIN =================
def main():
    print(f"[INFO] Connected to {PORT} @ {BAUD}")
    print("[INFO] Press RESET on board, then choose command")
    print("Commands: F = flash, J = jump\n")

    load_or_generate_keys()
    #print_public_key_c_array()
    print_private_key_raw()
    time.sleep(0.5)

    while True:
        cmd = input(">> ").lower()

        if cmd == 'f':
            print("[INFO] Syncing with bootloader...")
            start  = time.time()
            synced = False
            while time.time() - start < 10:
                ser.reset_input_buffer()
                ser.write(b'F')
                ser.flush()
                time.sleep(0.2)
                if ser.in_waiting:
                    b = ser.read(1)
                    if b == ACK:
                        print("[INFO] Bootloader ready!")
                        synced = True
                        break
            if synced:
                private_key                   = load_or_generate_keys()
                firmware, sha256_hex, raw_sig = build_signed_bundle(private_key)
                if flash_firmware(firmware, raw_sig):
                    print("[DONE] Flash complete!")
                    listen_for_app(timeout=8)
                    application_mode()
                    return
            else:
                print("[ERR] No response — press RESET and try again")

        elif cmd == 'j':
            print("[INFO] Syncing with bootloader...")
            start  = time.time()
            synced = False
            while time.time() - start < 10:
                ser.reset_input_buffer()
                ser.write(b'J')
                ser.flush()
                time.sleep(0.2)
                if ser.in_waiting:
                    b = ser.read(1)
                    if b == ACK:
                        print("[INFO] Bootloader ready!")
                        synced = True
                        break
            if synced:
                print("[INFO] Jumping to APP...")
                listen_for_app(timeout=3)
                application_mode()
                return
            else:
                print("[ERR] No response — press RESET and try again")

        else:
            print("[INFO] Unknown command. Use F or J.")

if __name__ == "__main__":
    try:
        main()
    finally:
        ser.close()
