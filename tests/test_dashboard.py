"""Exercise the API, real loopback STG2, and the USB log boundary."""

import csv
import io
import socket
import threading
import time
from types import SimpleNamespace

import pytest

from dashboard.app import create_app
from dashboard.database import connect
from dashboard.event_logger import EventBatch
from dashboard.serial_monitor import SerialMonitor, parse_line
from gateway.protocol_v2 import DEMO_KEK, FRAME_SIZE
from simulation.mock_esp32_v2 import MockReceiver


def wait_for(predicate, timeout=12):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if result := predicate():
            return result
        time.sleep(0.02)
    pytest.fail("Timed out waiting for the dashboard operation.")


def test_three_real_exchanges_persist(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "monitor.db"
    client = create_app(path).test_client()
    receiver = MockReceiver(monitor=True, monitor_db=path)
    test_key = b"TEST-SESSION-KEY"
    monkeypatch.setattr("gateway.demo_ascon.secrets",
                        SimpleNamespace(token_bytes=lambda _length: test_key))
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(10)
        endpoint = listener.getsockname()
        monkeypatch.setattr("dashboard.queries.target", lambda _settings: endpoint)

        def serve():
            for _ in range(3):
                conn, _ = listener.accept()
                with conn:
                    receiver.serve_connection(conn)

        worker = threading.Thread(target=serve, daemon=True)
        worker.start()
        assert client.get("/").status_code == 200
        assert client.post("/api/demo/exchange", json={"count": 3}).status_code == 202

        def completed():
            data = client.get("/api/overview").json
            return data if not data["job"]["running"] else None

        overview = wait_for(completed)
        worker.join(timeout=3)

    assert receiver.received == overview["successful"] == 3
    assert overview["failed"] == 0
    assert overview["success_rate"] == 100
    assert overview["active_nodes"] == 1
    assert overview["quality"]["frame_bytes"] == FRAME_SIZE
    assert overview["quality"]["psnr"] >= 40
    assert overview["quality"]["ssim"] >= 0.95
    assert overview["average_exchange_ms"] > 0
    assert overview["last_success"]["sequence"] == str(receiver.last_counter)
    assert len(client.get("/api/metrics").json["decryption"]) == 3
    sessions = client.get("/api/sessions").json
    assert sessions["confirmed"]["sequence"] == str(receiver.last_counter)
    assert sessions["ack_sent"]["observer"] == "mock_receiver"
    devices = client.get("/api/devices").json["devices"]
    assert [row["status"] for row in devices[3:]] == ["Unconfigured", "Unconfigured"]
    restarted = create_app(path).test_client()
    assert restarted.get("/api/overview").json["successful"] == 3
    filtered = restarted.get("/api/events?event_type=ack_verified").json["events"]
    assert len(filtered) == 3
    export = restarted.get("/api/export?source=all").data
    assert any(row["event_type"] == "ack_verified" for row in csv.DictReader(io.StringIO(export.decode())))
    logs = capsys.readouterr().out.encode()
    with connect(path) as db:
        database_dump = "\n".join(db.iterdump()).encode()
    for data in (database_dump, export, logs, restarted.get("/api/events").data):
        assert test_key not in data
        assert test_key.hex().encode() not in data
        assert DEMO_KEK.hex().encode() not in data


def test_modes_inputs_and_local_controls(tmp_path, monkeypatch):
    monkeypatch.setenv("IOT_STEG_LAB_RECEIVERS", "192.168.10.22:9001")
    client = create_app(tmp_path / "monitor.db").test_client()
    assert client.get("/api/overview").json["successful"] == 0
    assert client.get("/api/telemetry").json["temperature"] is None
    assert client.get("/samples/stego.bmp").data.startswith(b"BM")
    assert client.get("/samples/private.bmp").status_code == 404
    assert client.get("/api/events?limit=99999").status_code == 400
    assert client.post("/api/demo/exchange", json={"count": True}).status_code == 400
    assert client.post("/api/demo/exchange", json={"count": 1},
                       headers={"Origin": "http://other.example"}).status_code == 403
    assert client.get("/api/overview", headers={"Host": "other.example"}).status_code == 400
    assert client.get("/api/overview", environ_overrides={"REMOTE_ADDR": "192.168.4.2"}).status_code == 403
    settings = dict(mode="hardware", physical_host="192.168.10.23", physical_port=9001)
    assert client.post("/api/settings", json=settings).status_code == 400
    settings.update(physical_host="192.168.10.22", simulated_telemetry=True)
    assert client.post("/api/settings", json=settings).status_code == 200
    assert client.get("/api/overview").json["mode"] == "hardware"
    assert client.get("/api/telemetry").json["source"] == "unavailable"
    assert client.post("/api/demo/exchange", json={"telemetry": True}).status_code == 400
    settings["mode"] = "illustrative"
    assert client.post("/api/settings", json=settings).status_code == 200
    assert client.post("/api/demo/exchange", json={"count": 1}).status_code == 400


def test_unavailable_receiver_and_busy_control(tmp_path, monkeypatch):
    from gateway.demo_ascon import exchange

    monkeypatch.chdir(tmp_path)
    proceed = threading.Event()

    def gated_exchange(*args, **kwargs):
        assert proceed.wait(5)
        return exchange(*args, **kwargs)

    monkeypatch.setattr("dashboard.demo.exchange", gated_exchange)
    with socket.socket() as unavailable:
        unavailable.bind(("127.0.0.1", 0))
        address = unavailable.getsockname()
        monkeypatch.setattr("dashboard.queries.target", lambda _settings: address)
        client = create_app(tmp_path / "monitor.db").test_client()
        assert client.post("/api/demo/exchange", json={}).status_code == 202
        assert client.post("/api/demo/exchange", json={}).status_code == 409
        proceed.set()

        def failed():
            data = client.get("/api/overview").json
            return data if data["failed"] else None

        overview = wait_for(failed)
        assert overview["tcp"]["event_type"] == "tcp_unavailable"
        assert overview["successful"] == 0


def test_serial_parser_rejects_unrecognized_content():
    seq = 2**64 - 1
    assert parse_line(f"[ASCON] Authenticated. Session key installed; seq={seq}, gateway UTC=0") == (
        ("auth_success", "key_installed"), seq, {},
    )
    assert parse_line("[MONITOR] Decrypt seq=231 us=123")[2] == {"decryption_ms": 0.123}
    assert parse_line("[SECURITY] NAK: challenge mismatch/replay")[0] == ("replay_rejected",)
    assert parse_line("[SECURITY] NAK: Ascon authentication failed")[0] == ("auth_failure",)
    for line in (DEMO_KEK.hex(), "[TCP] Authenticated ACK sent EXTRA",
                 "[ASCON] Authenticated. Session key installed; seq=18446744073709551616, gateway UTC=0"):
        assert parse_line(line) == ((), None, {})


def test_serial_disconnect_reconnect_saves_only_allowlisted_lines(tmp_path, monkeypatch):
    path = tmp_path / "monitor.db"
    client = create_app(path).test_client()
    sample = (
        b"[TCP] Listening on port 9000 (STG2)\r\n" + DEMO_KEK.hex().encode() + b"\n"
        b"[ASCON] Authenticated. Session key installed; seq=123, gateway UTC=0\n"
        b"[TCP] Authenticated ACK sent\n[MONITOR] Decrypt seq=123 us=820\n"
    )
    opened = threading.Event()
    connections = []

    class FakePort:
        def __init__(self, **_kwargs):
            self.buffer = io.BytesIO(sample if not connections else b"")
            self.in_waiting = 512
            connections.append(self)

        def open(self):
            if len(connections) > 1:
                opened.set()

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

        def read(self, length):
            if len(connections) == 1:
                if data := self.buffer.read(length):
                    return data
                raise OSError("Unplugged")
            time.sleep(0.015)
            return b""

    monkeypatch.setattr("dashboard.serial_monitor.serial.Serial", FakePort)
    monitor = SerialMonitor(path)
    monitor.connect("COM9", 115200)
    try:
        wait_for(lambda: monitor.snapshot()["state"] == "retrying")
        wait_for(opened.is_set)
        assert monitor.snapshot()["state"] == "connected"
    finally:
        monitor.disconnect()
        monitor.worker.join(timeout=3)
    data = client.get("/api/events?source=hardware")
    assert DEMO_KEK.hex().encode() not in data.data
    assert monitor.snapshot()["omitted"] == 1
    events = {event["event_type"]: event for event in data.json["events"]}
    assert events["ack_sent"]["sequence"] == "123"
    assert events["receiver_timing"]["decryption_ms"] == 0.82


def test_logger_fails_open_when_database_path_is_unusable(tmp_path):
    blocked = tmp_path / "file"
    blocked.touch()
    batch = EventBatch("mock", "gateway", blocked / "monitor.db")
    batch.add("ack_verified")
    batch.flush()
    assert not batch.rows
