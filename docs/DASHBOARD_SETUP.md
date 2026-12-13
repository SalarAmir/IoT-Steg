# IoT-Steg monitoring workstation

## Windows and mock receiver

Run these commands from the repository root using Python 3.11 or newer.

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m dashboard.app
```

Open **http://127.0.0.1:5000**. In a second PowerShell terminal at the same
repository root, start the STG2 mock.

```powershell
.\.venv\Scripts\python.exe -m simulation.mock_esp32_v2
```

Choose **Mock receiver** in Settings if another mode is selected. Choose
**Run 3 exchanges** on Overview. A successful exchange adds one gateway
ACK verification, one confirmed rotation, a measured gateway round trip,
and measured PSNR and SSIM. Mock receiver events appear with their own
observer label. Selecting **Run security tests** runs the repository's offline
STG2 regression suite with test fixtures. Its replay, tamper, and freshness
results appear under mock events with the **Controlled test** observer.
It works without a running receiver and does not send test cases to the
selected ESP32.

## Physical ESP32-WROOM-32D

1. Use a USB data cable and check the port in Windows Device Manager. If the
   board appears as an unknown USB device, install the driver appropriate
   to its USB-to-serial bridge.
2. Flash the compatible STG2 receiver. The supplied ESP-IDF project lives
   under `esp32/`. With the ESP-IDF environment active, run the following
   commands. Replace `COM9` with the board's port.

   ```powershell
   Set-Location esp32
   idf.py set-target esp32
   idf.py build
   idf.py -p COM9 flash
   Set-Location ..
   ```

3. Join the board's `IoT-Steg-Test` Wi-Fi network using the demo Wi-Fi password
   defined by `WIFI_PASS` in [the receiver source](../esp32/main/main.c).
   Internet access is unnecessary after installation.
4. Open **Settings**, choose **Physical receiver**, and save. Its default
   TCP endpoint is `192.168.4.1:9000`.
5. Close any ESP-IDF or Arduino serial monitor using the same port. Select
   the COM port from the list or enter it manually. Keep **115200** baud
   for the supplied firmware and choose **Connect**. The serial reader retries
   the selected port if the board is unplugged. If Windows assigns a new port,
   disconnect and choose the new one. If the board already booted before
   connection, the boot-time messages will appear only after a reboot.
6. On **Overview**, choose **Run exchange**. On **Devices**, check TCP
   reachability and USB status independently. On **Key Management**, check
   the receiver's reported installation and the gateway's verified ACK.
   **Settings** shows recognized firmware log messages, and **Performance**
   displays receiver decryption timings from firmware that emits them.

The basic Arduino TCP test sketch is a communication-only prototype. Arduino
IDE and ESP-IDF are both usable when the flashed firmware implements STG2,
including the challenge greeting, Ascon verification and authenticated ACK.
The installed firmware must also emit supported serial messages for receiver
events to appear. The parser accepts the exact STG2 startup, install, ACK and
rejection messages in `esp32/main/main.c`. Updated firmware also emits
`[MONITOR] Decrypt seq=<sequence> us=<microseconds>` and
`[MONITOR] LSB extracted`. The console discards unknown lines and retains the
150 latest recognized entries in memory.

To authorize a different private IPv4 lab endpoint, set the exact endpoint
before launching the dashboard, then enter it in Settings. Comma-separated
entries are supported.

```powershell
$env:IOT_STEG_LAB_RECEIVERS = "192.168.10.22:9001"
.\.venv\Scripts\python.exe -m dashboard.app
```

## Raspberry Pi OS

Use 64-bit Raspberry Pi OS and Python 3.11 or newer. Run these commands from the repository root.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m dashboard.app
```

Install the distribution's `python3-venv` package if venv is unavailable.
USB serial typically appears as `/dev/ttyUSB0` or `/dev/ttyACM0`. Use a
local account with permission for that device, commonly through the
`dialout` group. Open the dashboard in a browser on the machine running it.
If the ESP32 is connected to the workstation over USB, run the dashboard
on the workstation to collect those logs.

## Data, safety, and scope

- The dashboard, gateway CLI, and standalone mock share
  `data/monitoring.db`, created on first use. To use another local file,
  set `IOT_STEG_MONITOR_DB` to the same absolute path in each process.
  Keep the database on local storage for SQLite WAL. CSV export includes
  sanitized event metadata and respects the selected event filters.
- EDGE-01 is the only supported protocol receiver. EDGE-02 and EDGE-03
  are planned slots. Recent activity means STG2 evidence in the last
  120 seconds. TCP availability is based on the last attempted connection.
- Select a topology node to inspect its observed state. The map highlights
  newly recorded network events. The STG2 handshake writes observations in
  batches, so packet animations and **Event replay** show recorded ordering
  at a fixed pace. They are separate from the measured exchange latency.
  Stages without matching receiver evidence appear as unobserved.
- Gateway timings run from TCP connect through authenticated ACK
  verification. Receiver decrypt time is measured independently.
  A gateway NAK gives no authenticated reason. Receiver-side observations
  come from the mock or recognized serial messages. Serial observation
  timestamps are assigned by the workstation in UTC.
- The steganography preview embeds public sample text. Live PSNR and SSIM
  use the actual exchange images. Only the illustrative BMP pair is
  served by Flask. The pixel inspector and scaled RGB differences use that
  pair. CPU, RAM, energy, and BER remain unmeasured.
- In Mock mode, **Collect telemetry** runs a new STG2 exchange and requests
  authenticated simulated readings on the same connection. Readings are saved
  only after gateway validation. Physical telemetry support is pending.
  See the [TEL2 protocol notes](TELEMETRY_PROTOCOL.md).
- STG2 uses a public demonstration KEK. The server binds to loopback.
  The dashboard does not schedule key rotations. The existing gateway
  CLI has a 600-second default rotation interval when explicitly started
  with `--count 0`.

## Verification commands

The regression tests use isolated loopback ports and can run alongside the
standalone STG2 mock.

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

The dashboard tests perform three real loopback STG2 exchanges, verify
database persistence and CSV export, exercise empty and unavailable
receiver states, and use a fake serial transport to check allowlisting and
reconnection. A physical verification requires a flashed board, its USB
serial port, and its Wi-Fi access point.
