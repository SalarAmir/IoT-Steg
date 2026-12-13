"""Read-side views for the local monitoring API."""

from datetime import datetime, timedelta, timezone

from dashboard.event_logger import EVENTS
from gateway.demo_ascon import ROTATION_INTERVAL
from gateway.metrics import PSNR_MIN, SSIM_MIN
from gateway.protocol_v2 import FRAME_SIZE, RECEIVER_ID, SENDER_ID
from gateway.telemetry import FRAME_TIMEOUT, MAX_INTERVAL

ACTIVE_SECONDS = 120
EDGES = ("EDGE-01", "EDGE-02", "EDGE-03")
MODES = {
    "mock": "Mock receiver · simulation",
    "hardware": "Physical receiver · hardware",
    "illustrative": "Illustrative demo data",
}


def rows(db, sql, args=()):
    return [dict(row) for row in db.execute(sql, args)]


def first(db, sql, args=()):
    row = db.execute(sql, args).fetchone()
    return dict(row) if row is not None else None


def cutoff(seconds):
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat(
        timespec="milliseconds",
    ).replace("+00:00", "Z")


def timestamp_ms(epoch_ms):
    return (datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(milliseconds=epoch_ms)).isoformat(
        timespec="milliseconds",
    ).replace("+00:00", "Z")


def target(settings):
    if settings["mode"] == "mock":
        return "127.0.0.1", 9000
    if settings["mode"] == "hardware":
        return settings["physical_host"], settings["physical_port"]
    return None, None


class Reading:
    def __init__(self, db):
        self.db = db
        self.settings = first(db, "SELECT mode, physical_host, physical_port FROM dashboard_settings")
        self.mode = self.settings["mode"]
        self.host, self.port = target(self.settings)
        endpoint = f"{self.host}:{self.port}"
        self.scope = "source = ? AND (observer != 'gateway' OR endpoint = ?)"
        self.args = (self.mode, endpoint)

    def latest(self, *types):
        placeholders = ", ".join("?" for _ in types)
        return first(
            self.db,
            f"""SELECT * FROM events WHERE {self.scope} AND event_type IN ({placeholders})
                ORDER BY timestamp DESC, id DESC LIMIT 1""",
            (*self.args, *types),
        )

    def telemetry(self):
        data = dict(
            source="unavailable", temperature=None, humidity=None, battery_voltage=None,
            uptime_seconds=None, timestamp=None, message_counter=None, session_sequence=None,
            session_established_at=None, active_session_sequence=None, accepted=0, rejected=0,
            last_authentication=None, history=[],
        )
        if self.mode != "mock":
            return data

        _, endpoint = self.args
        history = rows(self.db, """
            SELECT * FROM telemetry_readings WHERE endpoint = ? ORDER BY id DESC LIMIT 60
        """, (endpoint,))
        if history:
            data["source"] = "simulated"
            for row in history:
                row["timestamp"] = timestamp_ms(row.pop("reading_timestamp_ms"))
                row["session_established_at"] = timestamp_ms(row.pop("session_established_ms"))
                row["temperature"] = row.pop("temperature_centi") / 100
                row["humidity"] = row.pop("humidity_centi") / 100
                row["battery_voltage"] = row.pop("voltage_mv") / 1000
                row["session_sequence"] = row.pop("sequence")
                row.pop("endpoint")
            for field in ("temperature", "humidity", "battery_voltage", "uptime_seconds",
                          "timestamp", "message_counter", "session_sequence", "session_established_at"):
                data[field] = history[0][field]
            data["history"] = list(reversed(history))
        data["accepted"] = self.db.execute(
            "SELECT COUNT(*) FROM telemetry_readings WHERE endpoint = ?", (endpoint,),
        ).fetchone()[0]
        gateway_events = """FROM events WHERE endpoint = ? AND observer = 'gateway'
                            AND event_type GLOB 'telemetry_*'"""
        data["rejected"] = self.db.execute(
            f"SELECT COUNT(*) {gateway_events} AND outcome = 'rejected'", (endpoint,),
        ).fetchone()[0]
        data["last_authentication"] = first(self.db, f"""
            SELECT event_type, outcome, timestamp {gateway_events}
            AND outcome IN ('accepted', 'rejected') ORDER BY id DESC LIMIT 1
        """, (endpoint,))
        data["active_session_sequence"] = self.active_telemetry()
        return data

    def active_telemetry(self):
        lifecycle = first(self.db, f"""
            SELECT event_type, sequence, timestamp FROM events WHERE {self.scope}
            AND observer = 'gateway'
            AND event_type IN ('telemetry_started', 'telemetry_authenticated', 'telemetry_closed', 'tcp_closed')
            AND (event_type != 'tcp_closed' OR sequence IS NOT NULL)
            ORDER BY id DESC LIMIT 1
        """, self.args)
        if (lifecycle and lifecycle["event_type"] in {"telemetry_started", "telemetry_authenticated"}
                and lifecycle["timestamp"] >= cutoff(MAX_INTERVAL + FRAME_TIMEOUT + 3)):
            return lifecycle["sequence"]
        return None

    def activity(self, after):
        columns = "id, timestamp, device_id, event_type, severity, outcome, sequence, exchange_id, source, observer"
        if after:
            events = rows(self.db, f"""
                SELECT {columns} FROM events WHERE {self.scope} AND id > ? ORDER BY id LIMIT 400
            """, (*self.args, after))
        else:
            events = rows(self.db, f"""
                SELECT * FROM (SELECT {columns} FROM events WHERE {self.scope}
                    ORDER BY id DESC LIMIT 400) ORDER BY id
            """, self.args)
        return dict(events=events, mode=self.mode, endpoint=self.args[1], active_session=self.active_telemetry())

    def overview(self):
        counts = dict(self.db.execute(
            f"SELECT event_type, COUNT(*) FROM events WHERE {self.scope} GROUP BY event_type", self.args,
        ))
        success = counts.get("ack_verified", 0)
        failed = counts.get("rotation_failure", 0)
        receiver_observed = self.mode == "mock" or any(
            counts.get(event) for event in ("auth_success", "auth_failure", "replay_rejected", "lsb_extracted")
        )
        auth_failures = counts.get("auth_failure", 0) + counts.get("ack_invalid", 0)
        average = self.db.execute(
            f"SELECT AVG(exchange_ms) FROM events WHERE {self.scope} AND event_type = 'ack_verified'",
            self.args,
        ).fetchone()[0]
        device = self.devices()[2]
        return dict(
            mode=self.mode, mode_label=MODES[self.mode],
            registered_nodes=len(EDGES), configured_nodes=int(self.host is not None),
            active_nodes=int(device["status"] == "Recently observed"),
            successful=success, failed=failed,
            replay_rejections=counts.get("replay_rejected", 0) if receiver_observed else None,
            auth_failures=auth_failures if receiver_observed or auth_failures else None,
            success_rate=100 * success / (success + failed) if success + failed else None,
            last_success=self.latest("ack_verified"), quality=self.latest("quality_pass", "quality_fail"),
            average_exchange_ms=average, tcp=device["tcp"],
        )

    def devices(self):
        observed = first(self.db, f"""
            SELECT timestamp FROM events WHERE {self.scope}
            AND observer != 'controlled_test'
            AND event_type IN ('stg2_ready', 'lsb_extracted', 'auth_success', 'ack_verified',
                'auth_failure', 'replay_rejected', 'key_installed', 'counter_observed')
            ORDER BY timestamp DESC, id DESC LIMIT 1
        """, self.args)
        last_seen = observed["timestamp"] if observed else None
        success = self.latest("ack_verified")
        seq = self.latest("key_installed", "ack_verified", "counter_observed")
        auth = self.latest("auth_success", "auth_failure", "ack_verified", "ack_invalid")
        tcp = first(self.db, f"""
            SELECT timestamp, event_type FROM events WHERE {self.scope} AND observer = 'gateway'
            AND event_type IN ('tcp_connected','tcp_unavailable')
            ORDER BY timestamp DESC, id DESC LIMIT 1
        """, self.args)
        configured = self.host is not None
        if not configured:
            status = "Unconfigured"
        elif last_seen and last_seen >= cutoff(ACTIVE_SECONDS):
            status = "Recently observed"
        else:
            status = "Last seen earlier" if last_seen else "Awaiting observation"
        return [
            dict(id="GATEWAY", name="Gateway", protocol_id=SENDER_ID, status="Single STG2 sender"),
            dict(id="WORKSTATION", name="Monitoring workstation", status="Local dashboard"),
            dict(id=EDGES[0], name="STG2 receiver", protocol_id=RECEIVER_ID,
                 ip=self.host, port=self.port, status=status, last_seen=last_seen,
                 last_success=success["timestamp"] if success else None,
                 sequence=seq["sequence"] if seq else None,
                 auth=auth["event_type"] if auth else None, tcp=tcp),
            *(dict(id=edge, name="Planned edge node", status="Unconfigured") for edge in EDGES[1:]),
        ]

    def metrics(self):
        def history(columns, kinds, limit=60):
            return rows(self.db, f"""
                SELECT * FROM (SELECT {columns} FROM events WHERE {self.scope}
                AND event_type IN ({kinds}) ORDER BY timestamp DESC, id DESC LIMIT ?)
                ORDER BY timestamp, id
            """, (*self.args, limit))

        return dict(
            quality=history("id, timestamp, psnr, ssim", "'quality_pass', 'quality_fail'"),
            latency=history("id, timestamp, exchange_ms", "'ack_verified'"),
            embedding=history("id, timestamp, embedding_ms", "'lsb_embedded'"),
            decryption=history("id, timestamp, decryption_ms", "'auth_success', 'receiver_timing'"),
            activity=rows(self.db, f"""
                SELECT substr(timestamp, 1, 13) || ':00Z' AS hour, COUNT(*) AS count
                FROM events WHERE {self.scope} AND timestamp >= ?
                GROUP BY hour ORDER BY hour
            """, (*self.args, cutoff(86400))),
            psnr_min=PSNR_MIN, ssim_min=SSIM_MIN, frame_bytes=FRAME_SIZE,
        )

    def sessions(self):
        latest = self.latest("rotation_success", "rotation_failure")
        confirmed = self.latest("ack_verified")
        return dict(
            algorithm="Ascon-AEAD128", key_bits=128, rotation_interval_seconds=ROTATION_INTERVAL,
            confirmed=confirmed, latest=latest,
            ack_sent=self.latest("ack_sent", "ack_send_failed"),
            installed=self.latest("key_installed", "mock_session_accepted"),
            mode=self.mode,
            history=rows(self.db, f"""
                SELECT * FROM events WHERE {self.scope}
                AND event_type IN ('rotation_success', 'rotation_failure')
                ORDER BY timestamp DESC, id DESC LIMIT 30
            """, self.args),
        )

    def event_filter(self, query):
        """Return SQL and bound values for filters shared by the table and export."""
        source = query.get("source", self.mode)
        if source not in (*MODES, "all"):
            raise ValueError("Invalid source.")
        conditions, values = [], []
        if source != "all":
            conditions.append("source = ?")
            values.append(source)
        for field, choices in (
            ("severity", {"info", "success", "warning", "error"}),
            ("device_id", set(EDGES)),
            ("event_type", EVENTS),
            ("outcome", {definition[1] for definition in EVENTS.values()}),
        ):
            value = query.get(field)
            if value:
                if value not in choices:
                    raise ValueError(f"Invalid {field}.")
                conditions.append(f"{field} = ?")
                values.append(value)
        protocol = query.get("protocol", "")
        if protocol:
            if protocol not in {"STG2", "TEL2"}:
                raise ValueError("Invalid protocol.")
            if protocol == "TEL2":
                conditions.append("event_type GLOB 'telemetry_*'")
            else:
                conditions.append("event_type NOT GLOB 'telemetry_*'")
        period = query.get("period", "")
        windows = {"1h": 3600, "24h": 86400, "7d": 604800}
        if period:
            if period not in windows:
                raise ValueError("Invalid time range.")
            conditions.append("timestamp >= ?")
            values.append(cutoff(windows[period]))
        where = " AND ".join(conditions) if conditions else "1 = 1"
        return f"FROM events WHERE {where} ORDER BY timestamp DESC, id DESC", values
