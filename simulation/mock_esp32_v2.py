"""Python mock of the ESP32 v2 challenge/ACK protocol (testing only).

Unlike the ESP32, this mock stores anti-replay sequence only in process RAM.
"""
import argparse
import secrets
import socket
import struct
import time
from gateway.protocol_v2 import (CHALLENGE_MAGIC, create_ack, verify_frame)
from gateway.stego_v2 import extract_bytes


def recv_exact(sock, n):
    out = bytearray()
    while len(out) < n:
        data = sock.recv(n - len(out))
        if not data:
            raise ConnectionError("Unexpected EOF")
        out.extend(data)
    return bytes(out)


class MockReceiver:
    def __init__(self):
        self.last_counter = 0
        self.last_frame = None
        self.received = 0

    def serve_connection(self, conn, *, freshness=10):
        conn.settimeout(12)
        challenge = secrets.token_bytes(16)
        started = time.monotonic()
        conn.sendall(CHALLENGE_MAGIC + challenge)
        try:
            n = struct.unpack("!I", recv_exact(conn, 4))[0]
            if not 54 <= n <= 65536:
                raise ValueError("Bad image size")
            image = recv_exact(conn, n)
            if time.monotonic() - started > freshness:
                raise ValueError("Freshness timeout")
            frame = extract_bytes(image)
            session_key, seq, header = verify_frame(frame, challenge, last_counter=self.last_counter)
            self.last_counter = seq
            self.received += 1
            self.last_frame = image
            conn.sendall(create_ack(session_key, header))
            print("[MOCK V2] Ascon authentication OK; authenticated ACK")
        except (ValueError, ConnectionError, OSError) as exc:
            print(f"[MOCK V2] NAK: {exc}")
            try:
                conn.sendall(b"NAK")
            except OSError:
                pass


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=9000)
    args = p.parse_args()
    receiver = MockReceiver()
    with socket.socket() as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((args.host, args.port))
        server.listen(2)
        print(f"[MOCK V2] Listening on {args.host}:{args.port}")
        while True:
            client, _ = server.accept()
            with client:
                receiver.serve_connection(client)


if __name__ == "__main__":
    main()
