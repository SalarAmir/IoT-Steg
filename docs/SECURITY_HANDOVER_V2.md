# SNG 491 — Security protocol handover (STG2)

**Scope:** security protocol changes only. Camera replacement, Raspberry Pi deployment, dashboard, LEDs, telemetry, performance/energy profiling and report remain for other teammates.

## What is in this handover

- NIST SP 800-232 **Ascon-AEAD128** in Python and portable C (not legacy Ascon-128a).
- 128-bit key, 128-bit nonce, 128-bit authentication tag.
- 90-byte frame: `STG2` synchronization magic (4), 16-bit frame length (2), sender ID (2), receiver ID (2), monotonic sequence (8), authenticated UNIX timestamp (8), receiver challenge (16), Ascon nonce (16), encrypted 128-bit session key (16), authentication tag (16). All metadata is AEAD associated data.
- 20-byte `CHL2` challenge reply from receiver; receiver **rejects images not embedding the challenge from this connection**. Receiver challenge expires 10 seconds after issue.
- Replay sequence high-water mark persists in ESP32 **NVS** (including after normal device restart). Gateway counter persists in `data/protocol_v2_counter.txt` (do **not** commit it to Git or delete it in normal operation).
- A successful response is `ACK` + fresh 16-byte nonce + Ascon ciphertext of `ACK` (3 bytes) + 16-byte tag, encrypted under the newly installed session key. ACK associated data binds the request header. Negative replies are unauthenticated `NAK` for diagnostics.
- New session key generated on every exchange; `--interval 600 --count 0` schedules a new exchange every 10 minutes until stopped.
- 24-bit uncompressed BMP carrier only; avoids BMP metadata and padding bytes. PSNR and SSIM thresholds checked at gateway.

## Preserve working legacy prototype FIRST

From the `IoT-Steg` project root in PowerShell:

```powershell
Copy-Item esp32\main\main.c esp32\main\main_aes_fallback.c.bak
Copy-Item esp32\main\CMakeLists.txt esp32\main\CMakeLists_aes_fallback.txt.bak
```

**Preferred:** extract the ZIP outside your project, then from the extracted STG2 handover directory run:

```powershell
.\install_security_v2.ps1 -ProjectRoot "C:\Users\aisha\Documents\IoT-Steg"
```

The installer also backs up the old ESP32 files if you did not already do so. Alternatively, manually copy the specific new/updated files while preserving paths. Do **not** overwrite the existing Python camera/config/metrics files (not included).

Keep the original `main` branch or a backup in case the new firmware does not compile on your local ESP-IDF environment.

## Step A: Software-only tests (run from project root)

```powershell
.\.venv\Scripts\Activate.ps1       # or your .venv-1 environment
python -m pip install -r requirements.txt
python -m pytest -q tests/test_security_v2.py
```

Expect 17 unit tests to pass. Optional `tests/test_ascon_crosslang.py` checks C/Python interop if GCC is on PATH; otherwise it skips. Verify your working Python environment has `Pillow`, `numpy`, and `scikit-image` from the existing requirements file.

## Step B: Mock-only end-to-end demo

**Terminal A** from project root:

```powershell
python -m simulation.mock_esp32_v2
```

**Terminal B** from project root:

```powershell
$env:IOT_STEG_HOST = "127.0.0.1"
python -m gateway.demo_ascon --count 3 --interval 1
python -m tests.hardware_attack_v2
```

Expect three authenticated ACKs, followed by PASS for exact replay rejection, tampered ciphertext rejection and old sequence rejection.

## Step C: ESP32-WROOM-32D hardware test

Start the ESP-IDF v6.1.1 PowerShell environment (the one that has already worked). From `IoT-Steg\esp32`:

```powershell
idf.py set-target esp32
idf.py build
idf.py -p COM9 flash monitor
```

Use the actual COM port if different. Connect laptop Wi-Fi to **IoT-Steg-Test** using its demo Wi-Fi password (unchanged from your previous prototype). This local access point intentionally has no Internet access.

In a **separate project-root Python terminal**:

```powershell
$env:IOT_STEG_HOST = "192.168.4.1"
python -m gateway.demo_ascon --count 5 --interval 1
python -m tests.hardware_attack_v2
```

Expected receiver logs:

```
[WIFI] SSID: IoT-Steg-Test; AP 192.168.4.1
[TCP] Listening on port 9000 (STG2)
[ASCON] Authenticated. Session key installed; seq=...
[TCP] Authenticated ACK sent
[SECURITY] NAK: challenge mismatch/replay
[SECURITY] NAK: Ascon authentication failed
[SECURITY] NAK: replayed/nonmonotonic sequence
```

## What's verified vs what is not

**Verified in local software:** Python/C Ascon agreement across 108 different plaintext/AD lengths; official Ascon KATs; 17 security unit tests; mock-to-gateway network integration with authenticated ACKs and correct PSNR/SSIM values. These do **not** imply the ESP32 v2 firmware has been successfully built/flashed, or that hardware performance latency goals have been measured.

**Required on hardware:** build, flash, actual ESP32 tests above, repeated ACKs, negative test behavior and restarts. A hardware test cannot be certified by the Python mock.

## IMPORTANT limitations / next teammate work

1. **This is a research/demo protocol, not a production security product.** `DEMO_KEK` is public in source; replace with unique, secret, securely provisioned per-device KEKs, never commit them. Wi-Fi password is also only for lab use.
2. **Wall-clock freshness limitation:** a stand-alone ESP32 access point has no trusted UTC time. STG2 binds an authenticated UNIX timestamp into the frame, but does **not** independently validate it against trusted wall time. Instead it validates a fresh, connection-specific challenge with a receiver-measured **10-second deadline**. To meet literal SRS timestamp ±10s, add authenticated time sync/RTC and independent timestamp validation. Do not claim that part complete.
3. NVS replay counter survives normal restarts but **erasing NVS** removes the counter. The challenge still rejects exact replay on a fresh TCP connection, but resetting counters/deleting the gateway state can cause new requests to be rejected or potentially affect replay expectations. Device-specific secure state needs production-grade provisioning.
4. ACK success is authenticated; `NAK` is not. A network attacker can spoof/drop a failure (availability issue), but cannot forge successful ACK without the new session key.
5. The 32-bit checksum specified by the SRS has not been added because AEAD authenticates all data already; explain or reconcile with supervisor.
6. No real encrypted sensor telemetry yet, no dashboard, no physical camera, no LED driver, no current sensor, no power measurements, no true 100 ms / 3 s performance qualification, and no experimental steganalysis. Assign those to teammates.
7. Reference implementation (Python and portable C) is **not hardened against power or timing side-channels**. Use vetted Ascon library code for anything beyond controlled demonstration.
8. The `tests/hardware_tamper_test.py` and `tests/hardware_replay_test.py` used for legacy AES protocol are incompatible with this STG2 receiver; use `tests/hardware_attack_v2.py` instead.
9. LSB steganography is a concealment technique, not a confidentiality substitute; AES/Ascon cryptographic protection remains mandatory.

**Sources:** NIST SP 800-232 (final, Aug 2025): https://csrc.nist.gov/pubs/sp/800/232/final ; Ascon reference C https://github.com/ascon/ascon-c/tree/main/crypto_aead/asconaead128/ref ; Ascon reference Python https://github.com/meichlseder/pyascon .

## Git hygiene before handing off

Add to your existing `.gitignore`:

```gitignore
data/protocol_v2_counter.txt
data/protocol_v2_counter.tmp
esp32/main/main_aes_fallback.c.bak
esp32/main/CMakeLists_aes_fallback.txt.bak
```

The gateway counter file is state; keep your **local working copy** across runs, but do not publish it. Do not commit generated cover/stego images or any real KEK. Also exclude the downloaded ZIP and backup C files from a source commit. If several gateway computers share one ESP32 receiver, the persistent counter must be coordinated; this demo only supports one issuing gateway at a time.
