# SIGMA Secure Bootloader

A secure bootloader for STM32F411 that verifies firmware authenticity and integrity using ECDSA P-256 and SHA-256 before allowing execution. Comes with a Python host tool and a PyQt5 desktop interface for signing and flashing firmware over UART.

---

![SIGMA UI](images/1.PNG)
![SIGMA UI](images/2.PNG)
![SIGMA UI](images/3.PNG)

---

## What it does

When you flash new firmware to the STM32F411, the bootloader does not just write it and jump. It first verifies that the firmware was signed by someone who holds the private key, and that nothing was changed during transfer. Only if both checks pass does it allow the application to run. If anything looks wrong, it erases the flash and refuses to execute.

This protects against two things:

- **Integrity** — someone or something corrupted the firmware in transit or on disk
- **Authenticity** — the firmware was not signed by the legitimate developer

---

## How it works

On the Python side, you load your compiled `.bin` file, sign it with your private key using ECDSA P-256, and flash it to the board over UART. The firmware is sent in 128-byte chunks. After all chunks are sent, the 64-byte signature (R and S values) is sent separately.

On the STM32 side, the bootloader receives the chunks and writes them to flash starting at address `0x08020000`. After receiving the end marker, it reads the 64-byte signature from UART, computes SHA-256 over what it just wrote to flash, and calls the CMOX verify function with the signature and the hardcoded public key. If verification passes, it jumps to the application. If it fails, it erases the flash sector.

```
Python host                         STM32F411
-----------                         ---------

Read firmware.bin
Compute SHA-256(firmware)
Sign with private key → R||S

Send 'F' command        --------->  Wait for sync
                        <---------  ACK

Send firmware chunks    --------->  Write to flash at 0x08020000
                        <---------  ACK per chunk

Send END marker         --------->  Receive end
                        <---------  ACK

Send signature (64B)    --------->  Receive into RAM
                                    SHA-256(flash content)
                                    CMOX_ECC_Verify(sig, hash, pubkey)
                        <---------  ACK  → jump to app
                                    ERR  → erase flash
```

The private key never leaves your machine. The public key is hardcoded into the bootloader at compile time.

---

## Signed bundle format

When you click Sign, the tool produces `SIGMA_app_sign.bin` in the output folder. The layout is:

```
[ firmware bytes (N) ] [ SHA-256 (32 bytes) ] [ ECDSA signature (64 bytes) ]
```

Total size = N + 96 bytes. Only the firmware part is sent to the STM32. The SHA-256 is kept locally for cache validation. The signature is sent after the end marker.

---

## Project structure

```
SIGMA-Secure-Bootloader/
    SIGMA_UI.py                 Python host tool with PyQt5 interface
    private_key.pem             Your private key (never commit this)
    public_key.pem              Your public key
    output/
        SIGMA_app_sign.bin      Signed bundle (generated after signing)
    bootloader/
        Core/Inc/
            SIGMA_ECC_ECDSA.h   Public key C array for STM32
```

---

## Requirements

Python dependencies:

```bash
pip install pyserial cryptography PyQt5
```

The STM32 side uses STM32CubeIDE with the STM32 Cryptographic Library (CMOX) enabled.

Middleware crypto library for STM32: [X-CUBE-CRYPTOLIB](https://www.st.com/en/embedded-software/x-cube-cryptolib.html)

---

## Getting started

**1. Generate keys**

Open the app and go to the Keys tab. Click Generate New Keys. This creates `private_key.pem` and `public_key.pem` in the same folder as the script. Copy the public key C array into `SIGMA_ECC_ECDSA.h` and reflash the bootloader.

You only need to do this once unless you want to rotate your keys.

**2. Sign your firmware**

Go to the Flash tab. Browse to your compiled `SIGMA_app.bin`. Click Sign. The tool computes the SHA-256, signs it with your private key, and saves the signed bundle to the output folder.

**3. Flash**

Connect your board over UART (default COM4, 115200 baud). Press Reset on the board. Click Flash Firmware. The tool syncs with the bootloader, sends the firmware in chunks, sends the signature, and waits for the verification result.

If everything is correct you will see `Signature VALID` and the board jumps to your application.

---

## Security tests

The tool includes two commented-out tests you can enable to verify the system is working correctly.

**Test 1 — Integrity** (in `_sign_firmware`):

Corrupts one byte of the firmware after signing but before writing the bundle. When flashed, the STM32 computes a different SHA-256 than what the signature covers, so verification fails and the flash is erased.

```python
# self.firmware = bytearray(self.firmware)
# self.firmware[100] ^= 0xFF
# self.firmware = bytes(self.firmware)
```

**Test 2 — Authenticity** (in `FlashWorker.run`):

Corrupts one byte of the signature before sending it to the STM32. The firmware is correct but the signature does not match, so verification fails.

```python
# self.raw_sig = bytearray(self.raw_sig)
# self.raw_sig[0] ^= 0xFF
# self.raw_sig = bytes(self.raw_sig)
```

Both tests should result in the bootloader returning an error and erasing the application flash sector.

---

## Important notes

- Never commit `private_key.pem` to a public repository
- If you generate new keys, you must reflash the bootloader with the updated public key before flashing any application
- The signature is held in RAM only during verification and is never written to flash
- The bootloader lives at `0x08000000`, the application starts at `0x08020000`

---

## Built with

- STM32F411 running a custom bootloader written in C
- STM32 CMOX cryptographic middleware for ECDSA verification
- Python with the `cryptography` library for signing
- PyQt5 for the desktop interface
- UART for host-to-device communication