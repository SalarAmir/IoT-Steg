"""Local IoT-Steg monitoring workstation. Run with python -m dashboard.app."""

import csv
import ipaddress
import os
import sqlite3
import threading
from io import BytesIO, StringIO
from pathlib import Path

from flask import Flask, Response, g, jsonify, render_template, request, send_file
from werkzeug.exceptions import BadRequest

from dashboard.database import EVENT_COLUMNS, ROOT, connect, database_path, initialize
from dashboard.demo import DemoJob, image_sample
from dashboard.event_logger import EVENTS
from dashboard.queries import MODES, Reading, rows
from dashboard.serial_monitor import SerialMonitor, available_ports
from gateway.exchange_lock import ExchangeBusy
from gateway.telemetry import Collection

DEFAULT_LAB_TARGET = "192.168.4.1:9000"


def lab_target(host, port):
    try:
        address = ipaddress.IPv4Address(host)
    except ValueError:
        raise ValueError("Enter a valid IPv4 address.") from None
    if not address.is_private or address.is_loopback or address.is_unspecified:
        raise ValueError("Use a private IPv4 address assigned to the lab receiver.")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("TCP port must be between 1 and 65535.")
    return f"{address}:{port}"


def create_app(path=None):
    path = (Path(path) if path is not None else database_path()).resolve()
    initialize(path)
    app = Flask(__name__)
    app.config.update(MAX_CONTENT_LENGTH=4096, TRUSTED_HOSTS=["127.0.0.1", "localhost"])
    job = DemoJob(path)
    monitor = SerialMonitor(path)
    command_lock = threading.Lock()
    authorized = {DEFAULT_LAB_TARGET, *os.getenv("IOT_STEG_LAB_RECEIVERS", "").replace(" ", "").split(",")}

    @app.before_request
    def local_requests():
        if request.remote_addr not in {"127.0.0.1", "::1"}:
            return jsonify(error="The monitoring workstation accepts loopback requests only."), 403
        if request.method == "POST":
            origin = request.headers.get("Origin")
            if origin and origin != request.host_url.rstrip("/"):
                return jsonify(error="Cross-origin controls are disabled."), 403
            if not request.is_json:
                return jsonify(error="Send a JSON request body."), 415
            g.body = request.get_json()
            if not isinstance(g.body, dict):
                raise BadRequest("Expected a JSON object.")

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; "
            "object-src 'none'; base-uri 'none'"
        )
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(ValueError)
    def invalid_input(error):
        return jsonify(error=str(error)), 400

    @app.errorhandler(BadRequest)
    def invalid_request(error):
        return jsonify(error=error.description), 400

    @app.errorhandler(sqlite3.Error)
    def database_error(_error):
        return jsonify(error="Monitoring database is temporarily unavailable."), 503

    @app.errorhandler(ExchangeBusy)
    def operation_busy(error):
        return jsonify(error=str(error)), 409

    @app.get("/")
    def index():
        return render_template("index.html", event_types=sorted(EVENTS))

    @app.get("/api/overview")
    def overview():
        with connect(path) as db:
            return jsonify(**Reading(db).overview(), job=job.snapshot())

    @app.get("/api/devices")
    def devices():
        with connect(path) as db:
            return jsonify(devices=Reading(db).devices(), serial=monitor.snapshot()["state"])

    @app.get("/api/metrics")
    def metrics():
        with connect(path) as db:
            return jsonify(Reading(db).metrics())

    @app.get("/api/sessions")
    def sessions():
        with connect(path) as db:
            return jsonify(**Reading(db).sessions(), job=job.snapshot())

    @app.get("/api/events")
    def events():
        try:
            limit = int(request.args.get("limit", 75))
        except ValueError:
            raise ValueError("Limit must be an integer.") from None
        if not 1 <= limit <= 500:
            raise ValueError("Limit must be between 1 and 500.")
        with connect(path) as db:
            clause, values = Reading(db).event_filter(request.args)
            return jsonify(events=rows(db, f"SELECT * {clause} LIMIT ?", (*values, limit)))

    @app.get("/api/activity")
    def activity():
        try:
            after = int(request.args.get("after", 0))
        except ValueError:
            raise ValueError("Activity cursor must be an integer.") from None
        if not 0 <= after < 2**63:
            raise ValueError("Activity cursor is out of range.")
        with connect(path) as db:
            return jsonify(Reading(db).activity(after))

    @app.get("/api/export")
    def export():
        with connect(path) as db:
            clause, values = Reading(db).event_filter(request.args)
            stream = StringIO()
            writer = csv.writer(stream)
            writer.writerow(EVENT_COLUMNS)
            writer.writerows(db.execute(f"SELECT {', '.join(EVENT_COLUMNS)} {clause}", values))
        return Response(stream.getvalue(), mimetype="text/csv", headers={
            "Content-Disposition": 'attachment; filename="iot-steg-events.csv"',
        })

    @app.get("/api/settings")
    def settings():
        with connect(path) as db:
            return jsonify(Reading(db).settings)

    @app.post("/api/settings")
    def save_settings():
        mode = g.body.get("mode")
        host, port = g.body.get("physical_host"), g.body.get("physical_port")
        if not isinstance(mode, str) or mode not in MODES:
            raise ValueError("Select a valid operating mode.")
        if not isinstance(host, str):
            raise ValueError("Use an IPv4 address for the lab receiver.")
        if lab_target(host, port) not in authorized:
            raise ValueError("Authorize this receiver in IOT_STEG_LAB_RECEIVERS before selecting it.")
        with command_lock:
            if job.snapshot()["running"]:
                raise ExchangeBusy("Wait for the current dashboard operation before changing mode.")
            with connect(path) as db:
                db.execute(
                    "UPDATE dashboard_settings SET mode = ?, physical_host = ?, physical_port = ? WHERE id = 1",
                    (mode, host, port),
                )
        return settings()

    @app.get("/api/telemetry")
    def telemetry():
        with connect(path) as db:
            return jsonify(Reading(db).telemetry())

    @app.get("/api/illustration")
    def illustration():
        return jsonify(source="illustrative", **image_sample()[1])

    @app.get("/samples/<name>.bmp")
    def sample(name):
        if name not in {"cover", "stego"}:
            return jsonify(error="Sample image unavailable."), 404
        return send_file(BytesIO(image_sample()[0][name]), mimetype="image/bmp", max_age=3600)

    @app.post("/api/demo/exchange")
    def start_exchange():
        count = g.body.get("count", 1)
        if type(count) is not int or count not in {1, 3}:
            raise ValueError("Exchange count must be 1 or 3.")
        collect = g.body.get("telemetry", False)
        if type(collect) is not bool:
            raise ValueError("Telemetry must be true or false.")
        options = Collection(g.body.get("samples", 10), g.body.get("telemetry_interval", 2)) if collect else None
        with command_lock:
            with connect(path) as db:
                reading = Reading(db)
            host, port = reading.host, reading.port
            if host is None:
                raise ValueError("Select Mock or Physical mode to start an STG2 exchange.")
            if collect and reading.mode != "mock":
                raise ValueError("Telemetry currently requires the local mock receiver.")
            if reading.mode == "hardware" and lab_target(host, port) not in authorized:
                return jsonify(error="This physical receiver is no longer authorized."), 403
            job.start("telemetry" if collect else "exchange", job.exchanges, host, port, reading.mode, count, options)
        return jsonify(status="started"), 202

    @app.post("/api/demo/security-test")
    def start_tests():
        with command_lock:
            job.start("security-test", job.security_tests)
        return jsonify(status="started"), 202

    @app.get("/api/serial")
    def serial_status():
        return jsonify(**monitor.snapshot())

    @app.get("/api/serial/ports")
    def serial_ports():
        try:
            return jsonify(ports=available_ports())
        except OSError:
            return jsonify(error="Serial ports could not be enumerated."), 503

    @app.post("/api/serial/connect")
    def serial_connect():
        port = g.body.get("port")
        baud = g.body.get("baud", 115200)
        if not isinstance(port, str) or not 1 <= len(port) <= 120:
            raise ValueError("Enter a serial port.")
        if type(baud) is not int or not 1200 <= baud <= 2_000_000:
            raise ValueError("Enter a baud rate from 1200 to 2000000.")
        monitor.connect(port, baud)
        return jsonify(status="connecting"), 202

    @app.post("/api/serial/disconnect")
    def serial_disconnect():
        monitor.disconnect()
        return jsonify(status="disconnecting"), 202

    return app


def main():
    os.chdir(ROOT)
    create_app().run(host="127.0.0.1", port=5000, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
