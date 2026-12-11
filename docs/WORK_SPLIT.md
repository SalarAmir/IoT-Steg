# SNG 491 — Team work split and completion checklist

**Updated:** 11 December 2026  
**Project:** Steganographic Key Management System for IoT Networks  
**Branch:** `feature/ascon-stg2-hardware-tested`  
**Legend:** `[x]` completed/observed; `[ ]` pending or not yet verified.

> **Scope:** The completed work below is a laptop-to-physical-ESP32 security proof of concept. It is not evidence that the full Raspberry Pi, physical camera, sensor telemetry, dashboard, power, or experimental evaluation system is finished.

## A. Completed — security implementation

- [x] Built and tested the original laptop-gateway-to-ESP32 Wi-Fi/TCP proof of concept using AES-GCM, LSB image steganography, and ACK.
- [x] Tested legacy ciphertext tampering and reproduced a replay vulnerability in the old receiver (an exact old valid message was accepted).
- [x] Implemented **NIST SP 800-232 Ascon-AEAD128** in Python (`gateway/ascon_aead128.py`) and portable ESP32 C (`esp32/main/ascon_aead128.c`, `.h`).
- [x] Implemented the **STG2 key exchange format** (`gateway/protocol_v2.py`): device IDs, sequence number, authenticated timestamp field, receiver challenge, Ascon nonce, encrypted session key and authentication tag.
- [x] Added a receiver-issued challenge with **10-second challenge expiry**.
- [x] Added replay rejection using sequence counters, with a receiver NVS high-water mark and persistent gateway counter.
- [x] Implemented **authenticated successful ACK**, bound to the session exchange and protected with the new session key.
- [x] Implemented encrypted-key hiding/extraction in lossless **24-bit BMP images** (`gateway/stego_v2.py`).
- [x] Implemented the Ascon demo gateway (`gateway/demo_ascon.py`) with new session-key generation, image-quality checks, and ACK verification.
- [x] Added configurable periodic key exchange, including `--interval 600 --count 0` for intended 10-minute rotation. **Full-length rotation behavior is not yet verified.**
- [x] Added mock ESP32 support and security test scripts for the STG2 protocol.
- [x] Kept the original `gateway/main.py` as the legacy Python entry point; STG2 and legacy AES receivers do not speak the same protocol.

## B. Completed — development, physical ESP32 testing and GitHub

- [x] Set up the Python virtual environment and installed required demonstration dependencies (Pillow, NumPy, scikit-image).
- [x] Configured ESP-IDF **v6.1.1** for ESP32-WROOM-32D and resolved missing CMake/Ninja/compiler PATH, optional CCache, and parallel-build problems.
- [x] Built and linked the updated ESP32 firmware successfully (`build/iot_steg.bin`, with ~25% application-partition space remaining).
- [x] Verified the ESP32 connection on **COM9** and saved a **4 MB original-flash backup** locally as `esp32_legacy_backup.bin` (not committed).
- [x] Flashed Ascon STG2 firmware onto the physical **ESP32-WROOM-32D** and observed the TCP server listening on **port 9000**.
- [x] Connected the laptop gateway to the ESP32 access point `IoT-Steg-Test` at `192.168.4.1`.
- [x] Executed **18/18 passing Python security tests**: `python -m pytest -q tests/test_security_v2.py`.
- [x] Completed **5/5 successful physical Ascon session-key exchanges**, each returning authenticated ACK: `python -m gateway.demo_ascon --count 5 --interval 1`.
- [x] Measured **PSNR 63.84–64.04 dB** across five demo exchanges (SRS threshold: ≥40 dB).
- [x] Measured **SSIM 0.999917–0.999922** across five demo exchanges (SRS threshold: ≥0.95).
- [x] Executed **4/4 passing physical hardware attack checks** (`python -m tests.hardware_attack_v2`):
  - [x] Legitimate key exchange accepted with authenticated ACK.
  - [x] Exact replay of captured stego image rejected.
  - [x] Modified Ascon ciphertext rejected.
  - [x] Nonmonotonic/old sequence number rejected.
- [x] Wrote security handover and demo documentation (`docs/SECURITY_HANDOVER_V2.md`, `docs/DEMO_COMMANDS.txt`).
- [x] Committed and pushed 20 source/test/documentation files to `SalarAmir/IoT-Steg`, branch **`feature/ascon-stg2-hardware-tested`**, initial commit `bb5e42f`.
- [x] Excluded `esp32_legacy_backup.bin`, `.bak` files, and `data/protocol_v2_counter.txt` from the Git commit.

## C. Remaining — security and SRS compliance (security owner + team review)

- [ ] Replace the hard-coded **public demo KEK** with unique, securely provisioned per-device secret KEKs; address safe key storage, rotation, and revocation.
- [ ] Add independent **trusted timestamp / RTC validation** against the SRS's ±10-second freshness requirement. Current STG2 authenticates the timestamp, but only enforces a 10-second receiver-challenge deadline.
- [ ] Verify replay state across **physical reboot, power loss, gateway restart, counter reset, and NVS recovery**; document reliable recovery behavior.
- [ ] Run and record **real 10-minute key rotations** over multiple intervals, including failure/retry cases.
- [ ] Extend secure key exchange and counter management for **multiple gateway/ESP32 pairs and simultaneous devices**.
- [ ] Resolve the SRS's specified **32-bit checksum** with the supervisor; STG2 currently relies on AEAD integrity instead.
- [ ] Test malformed/truncated images, connection drops, missing ACKs, reset during exchange, and nonce/counter exhaustion or recovery.
- [ ] Document limits of **unauthenticated NAK**, demo Wi-Fi credentials, availability attacks, device compromise, steganalysis, and side channels; review cryptographic implementation before any production use.
- [ ] Add reproducible CI/build checks and ensure `requirements.txt` includes all actual gateway dependencies.

## D. Remaining — camera and Raspberry Pi gateway (assign to camera/gateway teammates)

- [ ] Connect/configure the actual **Raspberry Pi camera** and replace the generated BMP test image with real capture.
- [ ] Preprocess camera images into supported lossless carriers; validate payload capacity and decoding across real scene conditions.
- [ ] Deploy the Python STG2 gateway onto a physical **Raspberry Pi 4/5**, with dependencies, startup/service configuration, persistent counter and protected KEK provisioning.
- [ ] Confirm **Raspberry Pi-to-ESP32** exchanges on the final network topology (not only laptop-to-ESP32).
- [ ] Test real gateway reboot, network interruption, camera error, and recovery.

## E. Remaining — sensor telemetry and dashboard (assign to telemetry/dashboard teammates)

- [ ] Connect and validate physical sensor devices and data acquisition.
- [ ] Encrypt/decrypt **real sensor telemetry** using the session key installed by the STG2 protocol; authenticate telemetry and protect against replay.
- [ ] Demonstrate telemetry continuation after automatic session-key rotation.
- [ ] Implement/integrate the monitoring dashboard, including device connectivity, key-exchange status, error events, and measurements.
- [ ] Implement safe audit/logging of events **without logging live session keys or KEKs**.
- [ ] Verify full ESP32 → gateway → dashboard data delivery.

## F. Remaining — power, instrumentation, experimental analysis (assign to hardware/evaluation teammates)

- [ ] Integrate status LEDs, board wiring, voltage regulators, battery/power-bank supply and safe charging/protection circuits as applicable.
- [ ] Connect power/current monitoring to Raspberry Pi and ESP32 and collect reproducible energy measurements.
- [ ] Finish board mounting, PCB/breadboard layout and packaging as needed.
- [ ] Measure **end-to-end latency** (capture to authenticated ACK), key extraction/decryption time, throughput, memory use, flash use and energy use on real hardware.
- [ ] Validate the SRS's time constraints (including 100 ms / 3 s where relevant) against measured results.
- [ ] Repeat **PSNR, SSIM, BER/payload-capacity** evaluation with a larger set of real camera images.
- [ ] Conduct steganalysis/detectability and resilience tests; compare STG2 with the legacy baseline where appropriate.
- [ ] Save experiment conditions, raw logs, tables, plots and reproducible test methodology.

## G. Remaining — shared GitHub, documents and demonstration deliverables

- [ ] Open a pull request from `feature/ascon-stg2-hardware-tested` to `main` and obtain teammate code review; no PR creation has been confirmed yet.
- [ ] Review receiver changes to `esp32/main/main.c` and `esp32/main/CMakeLists.txt`, resolve integration conflicts, and merge when approved.
- [ ] Inspect the still-untracked local `patches/` directory before deciding whether any files belong in Git.
- [ ] Update **SRS and SDD** with current architecture, protocol format, testing evidence, and explicit deviations/limitations.
- [ ] Draw/update process view diagrams (activity/sequence/DFD) **manually** in accordance with course restrictions.
- [ ] Prepare joint integration test plan, evidence screenshots, runbook, responsibilities, final presentation/report, and a complete live-system demo.

## Reproduction — current verified laptop-to-ESP32 demo

Run in the project-root Python virtual environment:

```powershell
python -m pip install -r requirements.txt
python -m pip install Pillow numpy scikit-image
python -m pytest -q tests/test_security_v2.py
```

Connect laptop Wi-Fi to **IoT-Steg-Test**; with the flashed ESP32 running and the serial monitor open:

```powershell
$env:IOT_STEG_HOST = "192.168.4.1"
python -m gateway.demo_ascon --count 5 --interval 1
python -m tests.hardware_attack_v2
```

For firmware build/flash instructions see `docs/SECURITY_HANDOVER_V2.md` and `docs/DEMO_COMMANDS.txt`.

**Important:** The above completed items describe a **research demonstration**, not a production-hardened secure system. Do not mark the remaining SRS, Pi integration, dashboard, telemetry, power or latency requirements complete without evidence.
