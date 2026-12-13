"""Serialize STG2 gateway commands that share the counter and output paths."""

import os
from contextlib import contextmanager

from gateway.protocol_v2 import COUNTER_FILE


class ExchangeBusy(RuntimeError):
    pass


@contextmanager
def exchange_lock():
    path = COUNTER_FILE.with_suffix(".lock")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as lock:
        try:
            if os.name == "nt":
                import msvcrt

                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ExchangeBusy("Another STG2 exchange is running.") from None
        except OSError as exc:
            if os.name == "nt" and exc.errno == 13:
                raise ExchangeBusy("Another STG2 exchange is running.") from None
            raise
        yield
