import socket
import struct
from pathlib import Path

from gateway.steganography import extract_payload
from gateway.crypto import decrypt_session_key


HOST = "127.0.0.1"
PORT = 9000
MAX_IMAGE_SIZE = 65536


def receive_exact(client, size):

    data = bytearray()

    while len(data) < size:

        chunk = client.recv(size - len(data))

        if not chunk:
            raise ConnectionError("Connection closed")

        data.extend(chunk)

    return bytes(data)


def main():

    with socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    ) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        server.bind((HOST, PORT))
        server.listen(1)

        print("[MOCK ESP32] Receiver ready")
        print(f"[MOCK ESP32] Listening on {HOST}:{PORT}")

        while True:

            client, address = server.accept()

            with client:

                client.settimeout(10)

                try:

                    header = receive_exact(client, 4)

                    image_size = struct.unpack(
                        "!I", header
                    )[0]

                    if not 54 <= image_size <= MAX_IMAGE_SIZE:
                        raise ValueError("Invalid image size")

                    image_data = receive_exact(
                        client,
                        image_size
                    )

                    print(
                        f"[MOCK ESP32] Received "
                        f"{image_size} bytes"
                    )

                    path = Path(
                        "data/stego_images/received.bmp"
                    )

                    path.parent.mkdir(
                        parents=True,
                        exist_ok=True
                    )

                    path.write_bytes(image_data)

                    payload = extract_payload(path)

                    print("[MOCK ESP32] Payload extracted")

                    session_key = decrypt_session_key(
                        payload
                    )

                    print("[MOCK ESP32] Authentication passed")
                    print("[MOCK ESP32] Session key recovered")

                    client.sendall(b"ACK")

                    print("[MOCK ESP32] ACK sent")

                except Exception as error:

                    print(f"[ERROR] {error}")

                    try:
                        client.sendall(b"NAK")
                    except OSError:
                        pass


if __name__ == "__main__":
    main()