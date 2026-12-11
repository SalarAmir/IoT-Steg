"""Run: python -m pytest -q tests/test_security_v2.py"""
import socket
import struct
import threading
from pathlib import Path

import pytest
from PIL import Image
from gateway.ascon_aead128 import encrypt, decrypt
from gateway.protocol_v2 import (FRAME_SIZE, HEADER_SIZE, make_frame, verify_frame,
                                 create_ack, verify_ack, next_counter, DEMO_KEK)
from gateway.stego_v2 import embed, extract_bytes
from simulation.mock_esp32_v2 import MockReceiver

KAT_K = bytes(range(16))
KAT_N = bytes(range(16, 32))

@pytest.mark.parametrize("pt,ad,expected", [
    (b"", b"", "4F9C278211BEC9316BF68F46EE8B2EC6"),
    (b"", b"0", "CCCB674FE18A09A285D6AB11B35675C0"),
    (b" ", b"", "E8DD576ABA1CD3E6FC704DE02AEDB79588"),
    (b" ", b"0", "962B8016836C75A7D86866588CA245D886"),
])
def test_nist_official_kats(pt, ad, expected):
    result = encrypt(KAT_K, KAT_N, ad, pt)
    assert result.hex().upper() == expected
    assert decrypt(KAT_K, KAT_N, ad, result) == pt

@pytest.mark.parametrize("length", [0,1,3,15,16,17,31,32,33,64])
def test_roundtrips_and_tamper(length):
    msg = bytes(range(length))
    ad = bytes(range(58))
    ct = encrypt(KAT_K, KAT_N, ad, msg)
    assert decrypt(KAT_K,KAT_N,ad,ct) == msg
    broken = bytearray(ct)
    broken[0] ^= 1
    with pytest.raises(ValueError):
        decrypt(KAT_K,KAT_N,ad,broken)

@pytest.fixture
def image(tmp_path):
    cover = tmp_path / "cover.bmp"
    Image.new("RGB", (64,64), color=(150,100,50)).save(cover)
    return cover

def test_frame_stego_and_auth(image, tmp_path):
    nonce_challenge = b"C" * 16
    sk = b"K" * 16
    frame = make_frame(sk,nonce_challenge,counter=10,nonce=b"N"*16, timestamp=12345678)
    assert len(frame) == FRAME_SIZE
    out = embed(image,frame,output=tmp_path / "output.bmp")
    decoded = extract_bytes(out.read_bytes())
    assert decoded == frame
    recovered, seq, header = verify_frame(decoded,nonce_challenge,last_counter=9)
    assert (recovered,seq) == (sk,10)
    assert verify_ack(create_ack(sk,header),sk,header)
    assert not verify_ack(b"ACK" + b"\x00"*35,sk,header)
    with pytest.raises(ValueError,match="challenge"):
        verify_frame(decoded,b"D" * 16)
    with pytest.raises(ValueError,match="sequence"):
        verify_frame(decoded,nonce_challenge,last_counter=10)
    tampered=bytearray(decoded);tampered[-1]^=1
    with pytest.raises(ValueError,match="authentication"):
        verify_frame(tampered,nonce_challenge,last_counter=9)
    tampered=bytearray(decoded);tampered[7]^=1
    with pytest.raises(ValueError):
        verify_frame(tampered,nonce_challenge,last_counter=9)

def test_monotonic_persist(tmp_path):
    path=tmp_path / "counter.txt"
    a=next_counter(path)
    b=next_counter(path)
    assert b>a
    assert int(path.read_text()) == b


def _socketpair_request(receiver, image):
    c,s=socket.socketpair()
    t=threading.Thread(target=receiver.serve_connection,args=(s,),daemon=True)
    t.start()
    try:
        hello=c.recv(20)
        assert hello[:4]==b"CHL2"
        frame=make_frame(b"X"*16,hello[4:],counter=receiver.last_counter+1)
        stego=embed(image,frame,output=image.parent/"teststego.bmp")
        encoded=stego.read_bytes()
        c.sendall(struct.pack("!I",len(encoded))+encoded)
        answer=c.recv(3)
        if answer == b"ACK":
            answer += c.recv(35)
        assert verify_ack(answer,b"X"*16,frame[:HEADER_SIZE])
        return encoded
    finally:
        c.close();t.join(timeout=3);s.close()


def test_mock_success_then_saved_image_replay(image):
    receiver=MockReceiver()
    saved=_socketpair_request(receiver,image)
    assert receiver.received==1
    # Deliberately replay exact old BMP on a NEW challenged connection.
    c,s=socket.socketpair()
    t=threading.Thread(target=receiver.serve_connection,args=(s,),daemon=True)
    t.start()
    try:
        assert c.recv(20)[:4]==b"CHL2"
        c.sendall(struct.pack("!I",len(saved))+saved)
        assert c.recv(3)==b"NAK"
        assert receiver.received==1
    finally:
        c.close();t.join(timeout=3);s.close()


def test_mock_expired_challenge_returns_nak(image):
    receiver = MockReceiver()
    c, s = socket.socketpair()
    t = threading.Thread(target=lambda: receiver.serve_connection(s, freshness=-1), daemon=True)
    t.start()
    try:
        greeting = c.recv(20)
        frame = make_frame(b"X" * 16, greeting[4:], counter=1)
        bmp = embed(image, frame, output=image.parent / "stale.bmp").read_bytes()
        c.sendall(struct.pack("!I", len(bmp)) + bmp)
        assert c.recv(3) == b"NAK"
        assert receiver.received == 0
    finally:
        c.close(); t.join(timeout=3); s.close()
