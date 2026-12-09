import secrets


def generate_session_key():
    session_key = secrets.token_bytes(16)

    print("[SESSION] New 128-bit session key generated")

    return session_key