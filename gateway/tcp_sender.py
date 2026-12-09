import socket
import struct
from pathlib import Path


def send_image(image_path, host, port=9000):

    image_data = Path(image_path).read_bytes()

    with socket.create_connection(
        (host, port),
        timeout=10
    ) as client:

        print(f"[TCP] Connected to {host}:{port}")

        # Send image size as a 4-byte integer
        header = struct.pack("!I", len(image_data))

        client.sendall(header)

        # Send actual image
        client.sendall(image_data)

        print(f"[TCP] Sent {len(image_data)} bytes")

        response = b""

        while len(response) < 3:
            chunk = client.recv(3 - len(response))

            if not chunk:
                raise ConnectionError("Incomplete ACK")

            response += chunk

        print(f"[TCP] Response: {response.decode()}")

        return response == b"ACK"