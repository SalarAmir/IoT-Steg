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

See the [dashboard setup guide](docs/DASHBOARD_SETUP.md) for flashing,
receiver configuration, Raspberry Pi setup, and limits. The
[STG2 security handover](docs/SECURITY_HANDOVER_V2.md) describes the wire
protocol and its current academic demo scope.
