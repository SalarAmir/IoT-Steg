"""Fixed local demo actions and an explicitly illustrative image comparison."""

import subprocess
import sys
import threading
from functools import lru_cache
from pathlib import Path
from tempfile import TemporaryDirectory

from PIL import Image

from dashboard.database import ROOT
from dashboard.event_logger import EventBatch
from gateway.demo_ascon import exchange
from gateway.exchange_lock import ExchangeBusy
from gateway.metrics import calculate_metrics
from gateway.protocol_v2 import FRAME_SIZE
from gateway.stego_v2 import embed


class DemoJob:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.state = {"running": False, "kind": None, "message": None}

    def snapshot(self):
        with self.lock:
            return dict(self.state)

    def start(self, kind, action, *args):
        with self.lock:
            if self.state["running"]:
                raise ExchangeBusy("A dashboard operation is already running.")
            self.state = {"running": True, "kind": kind, "message": None}
            threading.Thread(target=self._run, args=(action, args), daemon=True).start()

    def _run(self, action, args):
        message = "Operation failed."
        try:
            message = action(*args)
        except ExchangeBusy:
            message = "Another gateway exchange is running. Try again when it finishes."
        except (OSError, ValueError, RuntimeError):
            message = "Operation failed. Check the receiver and security events."
        finally:
            with self.lock:
                self.state.update(running=False, message=message)

    def exchanges(self, host, port, source, count, telemetry=None):
        confirmed = 0
        for _ in range(count):
            try:
                confirmed += int(exchange(host, port, source=source, monitor_db=self.path, telemetry=telemetry))
            except ExchangeBusy:
                raise
            except (OSError, RuntimeError, ValueError):
                continue
        message = f"{confirmed} of {count} exchanges confirmed by authenticated ACK."
        return message + " See Telemetry for validated readings." if telemetry else message

    def security_tests(self):
        events = EventBatch("mock", "controlled_test", self.path)
        try:
            result = subprocess.run(
                [sys.executable, "-m", "pytest", "-q", "tests/test_security_v2.py"],
                cwd=ROOT, timeout=60, capture_output=True, check=False,
            )
            if result.returncode:
                events.add("test_failed")
                return "Offline STG2 regression suite failed. Run the tests locally for details."
            for event in ("test_frame_validation", "test_replay_validation", "test_freshness_validation"):
                events.add(event)
            events.add("test_passed")
            return "Offline STG2 security regression suite passed. Results are in mock events."
        except (OSError, subprocess.TimeoutExpired):
            events.add("test_failed")
            return "Offline STG2 regression suite could not finish."
        finally:
            events.flush()


@lru_cache(maxsize=1)
def image_sample():
    """Create only an inert sample carrying public text with no STG2 secrets."""
    with TemporaryDirectory() as folder:
        cover = Path(folder) / "cover.bmp"
        size = 64
        image = Image.new("RGB", (size, size))
        image.putdata([
            (35 + x * 3, 60 + y * 2, 145 + (x + y) // 2)
            for y in range(size) for x in range(size)
        ])
        image.save(cover)
        payload = b"IoT-Steg illustrative image sample".ljust(FRAME_SIZE, b".")
        stego = embed(cover, payload, output=Path(folder) / "stego.bmp")
        psnr, ssim = calculate_metrics(cover, stego, report=False)
        summary = dict(
            width=size, height=size, image_bytes=stego.stat().st_size,
            frame_bytes=len(payload), capacity_bytes=size * size * 3 // 8,
            psnr=float(psnr), ssim=float(ssim),
        )
        return {"cover": cover.read_bytes(), "stego": stego.read_bytes()}, summary
