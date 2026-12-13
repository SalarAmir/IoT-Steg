"""Run against newly-flashed STG2 receiver: python -m tests.hardware_attack_v2

Expected results: accepted original, NAK on bit tampering, NAK on exact replay,
NAK on lower/equal counter even with a fresh challenge.
"""
import secrets
import socket
import struct
from dashboard.event_logger import EventBatch
from gateway.camera import capture_image
from gateway.config import ESP32_IP, ESP32_PORT
from gateway.demo_ascon import receiver_source
from gateway.exchange_lock import exchange_lock
from gateway.protocol_v2 import HEADER_SIZE, make_frame, next_counter, verify_ack
from gateway.stego_v2 import embed


def receive_exact(sock, size):
    out = bytearray()
    while len(out) < size:
        part = sock.recv(size - len(out))
        if not part:
            raise ConnectionError("Unexpected socket close")
        out.extend(part)
    return bytes(out)


def handshake():
    sock = socket.create_connection((ESP32_IP,ESP32_PORT),timeout=10)
    sock.settimeout(12)
    intro=receive_exact(sock,20)
    if intro[:4]!=b"CHL2":
        sock.close()
        raise RuntimeError("Not an STG2 receiver")
    return sock,intro[4:]


def transmit(sock, image):
    sock.sendall(struct.pack('!I',len(image))+image)
    response=receive_exact(sock,3)
    if response==b"NAK":
        return response
    if response!=b"ACK":
        raise ValueError(f"Unexpected reply {response!r}")
    return response+receive_exact(sock,35)


def run():
    events = EventBatch(receiver_source(ESP32_IP), "controlled_test")
    with exchange_lock():
        try:
            _run(events)
        except Exception:
            events.add("test_failed")
            raise
        finally:
            events.flush()


def _run(events):
    image=capture_image()
    key=secrets.token_bytes(16)
    # First authentic transfer.
    sock,challenge=handshake()
    with sock:
        counter=next_counter()
        frame=make_frame(key,challenge,counter=counter)
        saved=embed(image,frame,output='data/stego_images/attack_v2.bmp').read_bytes()
        response=transmit(sock,saved)
        if not verify_ack(response,key,frame[:HEADER_SIZE]):
            raise AssertionError('Authenticated original request must succeed')
    print('[PASS] Valid key transfer / authenticated ACK')
    events.sequence = counter
    events.add("test_valid")
    events.sequence = None

    # Replay captured BMP, even though receiver has issued a NEW challenge.
    sock,_=handshake()
    with sock:
        response=transmit(sock,saved)
        assert response==b'NAK',f'Replay accepted: {response[:3]!r}'
    print('[PASS] Exact saved image replay rejected')
    events.add("test_replay")

    # Flip a ciphertext bit in a new, otherwise valid challenged image.
    sock,challenge=handshake()
    with sock:
        frame=bytearray(make_frame(secrets.token_bytes(16),challenge,counter=next_counter()))
        frame[HEADER_SIZE] ^= 1
        stego=embed(image,bytes(frame),output='data/stego_images/attack_v2.bmp').read_bytes()
        response=transmit(sock,stego)
        assert response==b'NAK',f'Tampered key accepted: {response[:3]!r}'
    print('[PASS] Tampered Ascon ciphertext rejected')
    events.add("test_tamper")

    # Different valid payload, current challenge, but old sequence counter.
    sock,challenge=handshake()
    with sock:
        frame=make_frame(secrets.token_bytes(16),challenge,counter=counter)
        stego=embed(image,frame,output='data/stego_images/attack_v2.bmp').read_bytes()
        response=transmit(sock,stego)
        assert response==b'NAK',f'Old sequence accepted: {response[:3]!r}'
    print('[PASS] Nonmonotonic sequence rejected')
    events.sequence = counter
    events.add("test_sequence")
    print('[SUCCESS] STG2 hardware attack suite passed')

if __name__=='__main__':
    run()
