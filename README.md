# IoT-Steg

Steganographic Key Management System for IoT Networks is a graduation project
at METU Northern Cyprus Campus. The STG2 demo uses Ascon-AEAD128 and 24-bit BMP
LSB embedding to establish a session with one mock or physical receiver.

## Start the monitoring dashboard on Windows

With Python 3.11 or newer installed, run these commands from the repository root in PowerShell.

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m dashboard.app
```

With the intended Python environment active, the launch command is
`py -m dashboard.app`. Open **http://127.0.0.1:5000**. Start the mock receiver
in a second terminal and select **Run 3 exchanges** on the Overview page.

```powershell
.\.venv\Scripts\python.exe -m simulation.mock_esp32_v2
```

For an ESP32-WROOM-32D with STG2 firmware, connect the workstation to the
`IoT-Steg-Test` Wi-Fi network. In **Settings**, choose **Physical receiver**,
save the settings, and connect the board's COM port at **115200 baud**.
Return to **Overview** to initiate the exchange.

## Collect authenticated simulated telemetry

Install the requirements as above, then open three PowerShell terminals in the
repository root. With the virtual environment active, the same commands can be
run using `py` in place of its Python executable.

```powershell
# Terminal 1
.\.venv\Scripts\python.exe -m simulation.mock_esp32_v2

# Terminal 2
.\.venv\Scripts\python.exe -m gateway.demo_ascon --count 1 --telemetry --samples 10 --telemetry-interval 2

# Terminal 3
.\.venv\Scripts\python.exe -m dashboard.app
```

In the dashboard, select **Mock receiver** and open **Telemetry**. The charts
and counters update as the gateway validates readings. You can also choose
**Collect telemetry** in the dashboard to run the exchange and collect ten
readings at two-second intervals using its existing gateway controls.

`--samples` supports 1–60 readings per exchange. `--telemetry-interval`
supports 0–10 seconds between readings. For two sequential sessions, use
`--count 2 --interval 0 --telemetry` with the desired sample count and interval.
The CLI reports the authenticated ACK and the number of validated telemetry
samples separately.

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_telemetry.py tests/test_security_v2.py
```

Physical ESP32 telemetry is pending. The [TEL2 protocol and ESP-IDF migration
guide](docs/TELEMETRY_PROTOCOL.md) gives the binary format, key derivation,
and firmware changes.

See the [dashboard setup guide](docs/DASHBOARD_SETUP.md) for flashing,
receiver configuration, Raspberry Pi setup, and limits. The
[STG2 security handover](docs/SECURITY_HANDOVER_V2.md) describes the wire
protocol and its current academic demo scope.
