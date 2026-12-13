"""TEL2 in-memory validation and end-to-end loopback tests."""

import secrets
import socket
import threading
from types import SimpleNamespace

import pytest

from dashboard.app import create_app
from dashboard.database import connect
from gateway.protocol_v2 import DEMO_KEK
from gateway.telemetry import (
    READING, READING_SIZE, REQUEST, REQUEST_SIZE, SensorReading, Session, TelemetryRejected, read_frame,
)
from simulation.mock_esp32_v2 import MockReceiver
from tests.test_dashboard import wait_for

SAMPLE = SensorReading(2510, 4882, 3154, 17, 1760000000000)
SESSION_KEY = bytes(range(16))
CHALLENGE = bytes(range(16, 32))


def confirmed_pair(sequence=37, key=SESSION_KEY):
    gateway = Session(key, CHALLENGE, sequence)
    receiver = Session(key, CHALLENGE, sequence, receiver=True)
    gateway.confirm()
    receiver.confirm()
    return gateway, receiver


def frame(gateway, receiver):
    return receiver.respond(gateway.request(), lambda: SAMPLE)


def test_authenticated_reading_and_request_have_separate_keys():
    gateway, receiver = confirmed_pair()
    with gateway, receiver:
        request = gateway.request()
        assert len(request) == REQUEST_SIZE == 41
        with pytest.raises(RuntimeError, match="outstanding"):
            gateway.request()
        response = receiver.respond(request, lambda: SAMPLE)
        assert len(response) == READING_SIZE == 63
        assert gateway._key(READING).hex() == "ca7700448cf3ad623bccf6bb15ea5e72"  # OpenSSL HKDF fixture.
        assert len({gateway._key(REQUEST), gateway._key(READING), SESSION_KEY}) == 3
        assert gateway.counter == 0
        assert gateway.accept(response) == SAMPLE
        assert gateway.counter == receiver.counter == 1
        assert gateway.last_reading == SAMPLE
        assert gateway.established_at is not None
    assert not gateway.confirmed
    with pytest.raises(TelemetryRejected, match="telemetry_wrong_session"):
        gateway.request()


def test_pending_session_cannot_request_telemetry():
    with Session(SESSION_KEY, CHALLENGE, 37) as gateway:
        with pytest.raises(TelemetryRejected, match="telemetry_wrong_session"):
            gateway.request()
        assert gateway.counter == 0


@pytest.mark.parametrize(("offset", "reason"), [
    (-1, "telemetry_auth_failure"),  # Tag
    (25, "telemetry_auth_failure"),  # Ciphertext
    (24, "telemetry_auth_failure"),  # Authenticated counter metadata
    (6, "telemetry_wrong_device"),   # Sender ID
    (8, "telemetry_wrong_device"),   # Receiver ID
    (16, "telemetry_wrong_session"),
    (4, "telemetry_malformed"),      # Type
    (0, "telemetry_malformed"),      # Protocol identifier
])
def test_modified_reading_does_not_change_state(offset, reason):
    gateway, receiver = confirmed_pair()
    with gateway, receiver:
        valid = frame(gateway, receiver)
        changed = bytearray(valid)
        changed[offset] ^= 0x40
        with pytest.raises(TelemetryRejected, match=reason):
            gateway.accept(changed)
        assert gateway.counter == 0
        assert gateway.last_reading is None
        assert gateway.accept(valid) == SAMPLE


def test_wrong_key_and_malformed_frame():
    gateway, receiver = confirmed_pair()
    wrong = Session(b"different-key!!!", CHALLENGE, gateway.sequence)
    wrong.confirm()
    with gateway, receiver, wrong:
        valid = frame(gateway, receiver)
        wrong.request()
        with pytest.raises(TelemetryRejected, match="telemetry_auth_failure"):
            wrong.accept(valid)
        for invalid in (valid[:-1], valid + b"\x00", b""):
            with pytest.raises(TelemetryRejected, match="telemetry_malformed"):
                gateway.accept(invalid)
        assert wrong.counter == gateway.counter == 0


def test_stream_rejects_truncation_and_accepts_clean_close():
    sender, receiver = socket.socketpair()
    with sender, receiver:
        sender.sendall(b"TEL2")
        sender.shutdown(socket.SHUT_WR)
        with pytest.raises(TelemetryRejected, match="telemetry_malformed"):
            read_frame(receiver, READING_SIZE)
        assert read_frame(receiver, READING_SIZE) is None


def test_replay_and_replaced_session_are_rejected():
    first, receiver = confirmed_pair()
    second, replacement = confirmed_pair(sequence=first.sequence + 1, key=secrets.token_bytes(16))
    with first, receiver, second, replacement:
        request = first.request()
        original = receiver.respond(request, lambda: SAMPLE)
        first.accept(original)
        with pytest.raises(TelemetryRejected, match="telemetry_replay_rejected"):
            first.accept(original)
        with pytest.raises(TelemetryRejected, match="telemetry_replay_rejected"):
            receiver.respond(request, lambda: SAMPLE)
        fresh = frame(second, replacement)
        with pytest.raises(TelemetryRejected, match="telemetry_wrong_session"):
            second.accept(original)
        assert second._key(READING) != first._key(READING)
        assert second.accept(fresh) == SAMPLE
        assert second.counter == replacement.counter == 1


def test_tcp_collection_rotation_dashboard_and_no_secrets(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    db_path = tmp_path / "monitor.db"
    client = create_app(db_path).test_client()
    receiver = MockReceiver(monitor=True, monitor_db=db_path)
    generated_keys = []
    derived_keys = []
    permit_second = threading.Event()
    real_respond = Session.respond

    def generate_key(length):
        key = secrets.token_bytes(length)
        generated_keys.append(key)
        return key

    def observe_response(session, request, sample):
        if receiver.received == 1 and session.counter == 1:
            assert permit_second.wait(8)
        response = real_respond(session, request, sample)
        if session.counter == 1:
            derived_keys.append(session._key(READING))
        if receiver.received == 3:
            return response[:-1] + bytes([response[-1] ^ 1])
        return response

    monkeypatch.setattr("gateway.demo_ascon.secrets", SimpleNamespace(token_bytes=generate_key))
    monkeypatch.setattr(Session, "respond", observe_response)
    assert client.get("/api/telemetry").json["history"] == []
    assert client.post("/api/demo/exchange", json={"telemetry": True, "samples": 0}).status_code == 400
    assert client.post("/api/demo/exchange", json={"telemetry": True, "telemetry_interval": 11}).status_code == 400
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(12)
        endpoint = listener.getsockname()
        monkeypatch.setattr("dashboard.queries.target", lambda _settings: endpoint)

        def serve():
            for _ in range(3):
                conn, _ = listener.accept()
                with conn:
                    receiver.serve_connection(conn)

        worker = threading.Thread(target=serve, daemon=True)
        worker.start()

        def collect(samples):
            return client.post("/api/demo/exchange", json={
                "count": 1, "telemetry": True, "samples": samples, "telemetry_interval": 0,
            })

        def telemetry():
            return client.get("/api/telemetry").json

        def finished():
            return not client.get("/api/overview").json["job"]["running"]

        assert collect(2).status_code == 202
        try:
            wait_for(lambda: telemetry()["accepted"] == 1)
            active = telemetry()
            assert active["active_session_sequence"] == active["session_sequence"]
            assert client.get("/api/activity").json["active_session"] == active["session_sequence"]
            assert collect(1).status_code == 409
        finally:
            permit_second.set()
        wait_for(finished)
        original_sequence = telemetry()["session_sequence"]
        assert telemetry()["active_session_sequence"] is None

        assert collect(2).status_code == 202
        wait_for(finished)
        assert collect(1).status_code == 202
        wait_for(finished)
        worker.join(timeout=3)
        assert not worker.is_alive()

    data = create_app(db_path).test_client().get("/api/telemetry").json
    assert data["source"] == "simulated"
    assert (data["accepted"], data["rejected"]) == (4, 1)
    assert data["message_counter"] == 2
    assert data["session_sequence"] != original_sequence
    assert data["last_authentication"]["event_type"] == "telemetry_auth_failure"
    assert [row["message_counter"] for row in data["history"]] == [1, 2, 1, 2]
    for row in data["history"]:
        assert 20 <= row["temperature"] <= 35
        assert 30 <= row["humidity"] <= 70
        assert 3.0 <= row["battery_voltage"] <= 3.3
    assert client.get("/api/overview").json["successful"] == 3
    assert client.get("/api/overview").json["failed"] == 0
    assert len(set(generated_keys)) == len(set(derived_keys)) == 3
    activity = client.get("/api/activity").json
    assert activity["active_session"] is None
    assert {event["event_type"] for event in activity["events"]} >= {
        "tcp_closed", "telemetry_requested", "telemetry_sampled", "telemetry_authenticated",
    }
    initial = activity["events"][-3]["id"]
    assert client.get(f"/api/activity?after={initial}").json["events"] == activity["events"][-2:]
    assert client.get("/api/activity?after=-1").status_code == 400
    filtered = client.get("/api/events?protocol=TEL2&outcome=rejected").json["events"]
    assert [event["event_type"] for event in filtered] == ["telemetry_auth_failure"]

    with connect(db_path) as db:
        saved = "\n".join(db.iterdump()).encode()
        logged = {row["event_type"] for row in db.execute("SELECT event_type FROM events")}
    assert {"telemetry_encrypted", "telemetry_transmitted", "telemetry_authenticated",
            "telemetry_auth_failure"} <= logged
    console = capsys.readouterr().out.encode()
    for artifact in (saved, console, client.get("/api/telemetry").data, client.get("/api/events").data):
        for key in [DEMO_KEK, *generated_keys, *derived_keys]:
            assert key not in artifact
            assert key.hex().encode() not in artifact
