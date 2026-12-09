import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# PUBLIC TEST KEY ONLY — never use for real security
DEMO_KEK = bytes.fromhex(
    "00112233445566778899aabbccddeeff"
)


def encrypt_session_key(session_key):
    nonce = secrets.token_bytes(12)

    aes = AESGCM(DEMO_KEK)

    ciphertext = aes.encrypt(
        nonce,
        session_key,
        None
    )

    print("[CRYPTO] Session key encrypted")

    return nonce + ciphertext


def decrypt_session_key(payload):
    if len(payload) != 44:
        raise ValueError("Invalid payload size")

    nonce = payload[:12]
    ciphertext = payload[12:]

    aes = AESGCM(DEMO_KEK)

    return aes.decrypt(
        nonce,
        ciphertext,
        None
    )