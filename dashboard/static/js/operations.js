"use strict";

const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)");
const svgNamespace = "http://www.w3.org/2000/svg";
const traceDefinitions = {
    STG2: [
        ["Generate session key", ["session_generated"]],
        ["Open TCP connection", ["tcp_connected"], ["tcp_unavailable"]],
        ["Receive challenge", ["stg2_ready"], ["stg2_greeting_missing", "incompatible_receiver"]],
        ["Encrypt with Ascon", ["ascon_encrypted"]],
        ["Embed protected frame", ["lsb_embedded"]],
        ["Validate image quality", ["quality_pass"], ["quality_fail"]],
        ["Transmit image", ["image_sent"]],
        ["Extract protected frame", ["lsb_extracted"], [], true],
        ["Authenticate at receiver", ["auth_success"], ["auth_failure", "replay_rejected"], true],
        ["Verify authenticated ACK", ["ack_verified"], ["ack_invalid", "ack_timeout", "nak"]],
    ],
    TEL2: [
        ["Request telemetry", ["telemetry_requested"]],
        ["Sample sensor", ["telemetry_sampled"], [], true],
        ["Encrypt reading", ["telemetry_encrypted"], [], true],
        ["Transmit encrypted frame", ["telemetry_transmitted"], [], true],
        ["Authenticate and decrypt", ["telemetry_authenticated"], [
            "telemetry_auth_failure", "telemetry_replay_rejected", "telemetry_wrong_session",
            "telemetry_wrong_device", "telemetry_unexpected_counter", "telemetry_malformed", "telemetry_transport_error",
        ]],
        ["Publish validated reading", ["telemetry_authenticated"]],
    ],
};

const wireSignals = {
    tcp_connecting: ["Opening TCP", "connecting"],
    image_sent: ["STG2 image → receiver", "image"],
    ack_verified: ["Verified ACK ← receiver", "ack"],
    telemetry_requested: ["TEL2 request → receiver", "telemetry", true],
    telemetry_transmitted: ["TEL2 reading ← receiver", "telemetry"],
    nak: ["Receiver rejected exchange", "rejected"],
    ack_invalid: ["ACK verification failed", "rejected"],
    ack_timeout: ["ACK timed out", "rejected"],
    tcp_unavailable: ["TCP connection failed", "rejected"],
    telemetry_auth_failure: ["TEL2 verification failed", "rejected"],
    telemetry_replay_rejected: ["TEL2 replay rejected", "rejected"],
};

function strip(container, entries) {
    const root = byId(container);
    const signature = JSON.stringify(entries);
    if (root.dataset.signature === signature) return;
    root.dataset.signature = signature;
    root.replaceChildren(...entries.map(([key, value, tone = ""]) => {
        const field = node("div");
        field.append(node("dt", key), node("dd", value, tone));
        return field;
    }));
}

function stageRow(index, title, state, detail = "") {
    const tones = {completed: "success", failed: "error", active: "info", pending: "warning"};
    const row = node("li");
    row.dataset.state = state;
    row.append(node("span", String(index + 1).padStart(2, "0"), "stage-index"), node("span", title),
        node("small", detail || label(state), `pill ${tones[state] || ""}`));
    return row;
}

class NetworkMap {
    constructor(root) {
        this.root = root;
        this.map = root.querySelector(".network-map");
        this.wires = new Map([...root.querySelectorAll("[data-wire]")].map(path => [path.dataset.wire, path]));
        this.buttons = new Map([...root.querySelectorAll("[data-node]")].map(button => [button.dataset.node, button]));
        this.selected = "EDGE-01";
        this.visible = false;
        this.signalToken = 0;
        this.signal = null;
        this.pending = [];
        for (const [id, button] of this.buttons) button.addEventListener("click", () => {
            this.selected = id;
            this.inspect();
        });
        new ResizeObserver(() => this.draw()).observe(this.map);
        new IntersectionObserver(([entry]) => {
            this.visible = entry.isIntersecting;
            if (!this.visible) this.pending = [];
        }).observe(this.map);
    }

    draw() {
        const board = this.map.getBoundingClientRect();
        if (!board.width) return;
        const gateway = this.buttons.get("GATEWAY").getBoundingClientRect();
        for (const [id, wire] of this.wires) {
            const box = this.buttons.get(id).getBoundingClientRect();
            const edge = id.startsWith("EDGE");
            const start = (edge ? gateway.right : gateway.left) - board.left;
            const end = (edge ? box.left : box.right) - board.left;
            const y1 = (gateway.top + gateway.height / 2) - board.top;
            const y2 = (box.top + box.height / 2) - board.top;
            const middle = (start + end) / 2;
            wire.setAttribute("d", `M${start} ${y1} C${middle} ${y1} ${middle} ${y2} ${end} ${y2}`);
        }
    }

    update(devices, overview, activeSession) {
        this.devices = new Map(devices.devices.map(device => [device.id, device]));
        this.serial = devices.serial;
        this.overview = overview;
        this.activeSession = activeSession;
        const receiver = this.devices.get("EDGE-01");
        const reachable = receiver.tcp?.event_type === "tcp_connected";
        const failed = receiver.tcp?.event_type === "tcp_unavailable";
        const observation = receiver.status === "Recently observed";
        let state = "idle";
        let status = "Awaiting observation";
        if (!receiver.ip) [state, status] = ["unconfigured", "Unconfigured"];
        else if (activeSession) [state, status] = ["connected", "TEL2 collecting"];
        else if (failed) [state, status] = ["offline", "Last TCP failed"];
        else if (observation || reachable) [state, status] = ["idle", "TCP idle"];
        this.linkState = state;
        this.status = status;
        for (const [id, button] of this.buttons) {
            const item = this.devices.get(id);
            if (id.startsWith("EDGE")) {
                button.dataset.state = id === "EDGE-01" ? state : "unconfigured";
                button.querySelector("[data-node-note]").textContent = item?.ip ? `${item.ip}:${item.port}` : "Unconfigured";
                button.querySelector(".dot").className = `dot ${id === "EDGE-01" ?
                    (activeSession ? "success" : failed ? "error" : observation ? "info" : "") : ""}`;
            }
        }
        this.root.querySelector("[data-map-mode]").textContent = status;
        this.applyWireState();
        this.inspect();
    }

    applyWireState() {
        this.wires.get("EDGE-01").setAttribute("class", `wire ${this.linkState === "unconfigured" ? "planned" : this.linkState} ${this.signal || ""}`);
    }

    inspect() {
        if (!this.devices) return;
        const id = this.selected;
        const item = this.devices.get(id);
        const facts = [];
        let status = "Local";
        let title = id;
        if (id === "EDGE-01") {
            status = this.status;
            facts.push(["Receiver", this.overview.mode === "mock" ? "Virtual ESP32" :
                this.overview.mode === "hardware" ? "ESP32-WROOM-32D" : "Unconfigured"],
            ["TCP endpoint", item.ip ? `${item.ip}:${item.port}` : "—"],
            ["TCP observation", item.tcp ? timestamp(item.tcp.timestamp) : "—"],
            ["USB serial", label(this.serial)],
            ["Verified ACK", timestamp(item.last_success)],
            ["Latest auth event", label(item.auth)],
            ["Observed sequence", item.sequence ?? "—"],
            ["Active TEL2 session", this.activeSession ?? "—"]);
        } else if (id.startsWith("EDGE")) {
            status = "Unconfigured";
            facts.push(["Receiver slot", id], ["TCP endpoint", "Unassigned"], ["USB serial", "Unassigned"]);
        } else if (id === "GATEWAY") {
            title = "Gateway";
            status = "On demand";
            facts.push(["Role", "Raspberry Pi gateway"], ["Transport", "TCP"], ["Protocol device ID", item.protocol_id],
                ["Exchange", this.overview.job.running ? "Operation running" : "Idle"]);
        } else if (id === "DATABASE") {
            title = "SQLite";
            facts.push(["Role", "Local persistence"], ["Records", "Events and validated readings"]);
        } else {
            title = "Workstation";
            facts.push(["Role", "Monitoring console"], ["Access", "Localhost"], ["Clock", "UTC"]);
        }
        const signature = JSON.stringify([title, status, facts]);
        if (this.signature === signature) return;
        this.signature = signature;
        for (const [name, button] of this.buttons) button.setAttribute("aria-pressed", String(name === id));
        this.root.querySelector("[data-inspect-title]").textContent = title;
        this.root.querySelector("[data-inspect-status]").textContent = status;
        this.root.querySelector("[data-inspect-facts]").replaceChildren(...facts.flatMap(([key, value]) => [
            node("dt", key), node("dd", value),
        ]));
    }

    enqueue(events) {
        if (!this.visible || document.hidden) return;
        this.pending.push(...events.filter(event => wireSignals[event.event_type] && event.observer !== "controlled_test"));
        this.pending = this.pending.slice(-8);
        if (!this.playing) this.playNext();
    }

    playNext() {
        const event = this.pending.shift();
        if (!event || !this.visible || document.hidden) {
            this.playing = false;
            return;
        }
        this.playing = true;
        this.showSignal(event).then(() => this.playNext());
    }

    async showSignal(event, replay = false) {
        const signal = wireSignals[event.event_type];
        if (!signal || !this.visible || document.hidden) return;
        const [title, tone, outbound] = signal;
        const token = ++this.signalToken;
        this.signal = tone === "rejected" || tone === "connecting" ? tone : "connected";
        const status = this.root.querySelector("[data-map-signal]");
        status.textContent = replay ? `Replay · ${title}` : `Observed · ${title}`;
        this.applyWireState();
        if (!reducedMotion.matches && ["image", "ack", "telemetry"].includes(tone)) {
            const wire = this.wires.get("EDGE-01");
            const packet = document.createElementNS(svgNamespace, "circle");
            packet.setAttribute("r", "4");
            packet.setAttribute("class", `packet ${tone}`);
            const length = wire.getTotalLength();
            this.root.querySelector("[data-packets]").append(packet);
            await new Promise(resolve => {
                const start = performance.now();
                const move = time => {
                    if (token !== this.signalToken || !this.visible || document.hidden || reducedMotion.matches) return resolve();
                    const progress = Math.min(1, (time - start) / 430);
                    const point = wire.getPointAtLength(length * (tone === "image" || outbound ? progress : 1 - progress));
                    packet.setAttribute("transform", `translate(${point.x} ${point.y})`);
                    if (progress === 1) resolve();
                    else requestAnimationFrame(move);
                };
                requestAnimationFrame(move);
            });
            packet.remove();
        } else if (!reducedMotion.matches) {
            await new Promise(resolve => setTimeout(resolve, 220));
        }
        if (token === this.signalToken) {
            this.signal = null;
            this.applyWireState();
        }
    }
}

class Operations {
    constructor() {
        this.maps = [...document.querySelectorAll("[data-topology]")].map(root => new NetworkMap(root));
        this.cursor = 0;
        this.scope = null;
        this.events = [];
        this.activeSession = null;
        this.protocol = "STG2";
        this.replay = null;
        this.buttons = [...document.querySelectorAll("[data-trace]")];
        for (const button of this.buttons) button.addEventListener("click", () => {
            this.stopReplay();
            this.protocol = button.dataset.trace;
            for (const tab of this.buttons) tab.setAttribute("aria-pressed", String(tab === button));
            this.renderTrace();
        });
        byId("trace-replay").addEventListener("click", () => this.replay ? this.stopReplay() : this.startReplay());
    }

    async update(overview, devices = null) {
        let result = await request(`/api/activity?after=${this.cursor}`);
        const scope = `${result.mode}:${result.endpoint}`;
        const changed = scope !== this.scope;
        if (changed) {
            if (this.cursor) result = await request("/api/activity");
            this.cursor = 0;
            this.scope = scope;
            this.events = [];
            this.stopReplay();
        }
        this.overview = overview;
        this.activeSession = result.active_session;
        for (const event of result.events) this.cursor = Math.max(this.cursor, event.id);
        this.events = [...this.events, ...result.events].slice(-500);
        for (const map of this.maps) if (devices) map.update(devices, overview, this.activeSession);
        if (!changed && !this.replay && result.events.length) {
            const recent = result.events.filter(event => Date.now() - Date.parse(event.timestamp) < 8000)
                .sort((a, b) => a.timestamp.localeCompare(b.timestamp) || a.id - b.id);
            for (const map of this.maps) map.enqueue(recent);
        }
        if (!this.replay) this.renderTrace();
        this.renderLifecycle();
    }

    currentTrace(protocol) {
        const sorted = [...this.events].sort((a, b) => a.timestamp.localeCompare(b.timestamp) || a.id - b.id);
        const gateway = sorted.findLast(event => event.observer === "gateway" &&
            (protocol === "STG2" ? event.event_type === "session_generated" : event.event_type === "telemetry_started"));
        if (!gateway) return {rows: [], sequence: null};
        const rows = sorted.filter(event => event.exchange_id === gateway.exchange_id);
        const sequence = rows.find(event => event.sequence !== null)?.sequence;
        if (sequence) {
            const related = new Set(sorted.filter(event => event.observer !== "gateway" &&
                event.observer !== "controlled_test" && event.sequence === sequence).map(event => event.exchange_id));
            rows.push(...sorted.filter(event => related.has(event.exchange_id)));
        }
        return {rows, sequence};
    }

    stages(protocol, rows, replaying = false) {
        const ended = rows.some(event => (protocol === "STG2" ? ["rotation_success", "rotation_failure"] :
            ["telemetry_closed"]).includes(event.event_type));
        const seen = new Set(rows.map(event => event.event_type));
        const monitoring = this.overview?.job.running && this.overview.job.kind !== "security-test";
        const pending = replaying || (!ended && (monitoring || protocol === "TEL2" && this.activeSession));
        return traceDefinitions[protocol].map(([title, pass, fail = [], receiver = false], index) => {
            const latest = rows.findLast(event => pass.includes(event.event_type) || fail.includes(event.event_type));
            let state = latest ? (fail.includes(latest.event_type) ? "failed" : "completed") : "unobserved";
            if (!latest && !receiver && pending) state = "pending";
            if (!latest && receiver && pending && this.overview?.mode === "mock") state = "pending";
            if (latest && state !== "failed" && replaying && latest === rows.at(-1)) state = "active";
            if (latest && state === "completed" && protocol === "TEL2" && this.activeSession &&
                latest.sequence === this.activeSession && index === 5) state = "active";
            if (protocol === "TEL2" && index === 5 && !seen.has("telemetry_authenticated")) state = pending ? "pending" : "unobserved";
            return stageRow(index, title, state, state === "active" && !replaying ? "Streaming" : "");
        });
    }

    renderTrace() {
        const view = this.replay ?? this.currentTrace(this.protocol);
        const prompt = this.protocol === "STG2" ? "Run an exchange to record a trace" :
            this.overview?.mode === "mock" ? "Collect telemetry to record a TEL2 trace" : "TEL2 is available in mock mode";
        const status = this.replay ? "Event replay · fixed playback speed" : view.sequence ?
            `Recorded session ${view.sequence}` : view.rows.length ? "Exchange observed · sequence unavailable" :
            (this.overview?.job.running ? "Waiting for recorded events" : prompt);
        const signature = JSON.stringify([this.protocol, this.replay !== null, status, view.rows.map(row => row.id),
            this.overview?.job.running, this.activeSession]);
        if (signature === this.traceSignature) return;
        this.traceSignature = signature;
        if (byId("trace-status").textContent !== status) text("trace-status", status);
        byId("trace-stages").replaceChildren(...this.stages(this.protocol, view.rows, Boolean(this.replay)));
        byId("trace-replay").disabled = !this.replay && !view.rows.length;
        byId("trace-replay").childNodes.forEach(child => {
            if (child.nodeType === Node.TEXT_NODE) child.nodeValue = this.replay ? " Stop replay" : " Event replay";
        });
    }

    async startReplay() {
        const trace = this.currentTrace(this.protocol);
        const stages = traceDefinitions[this.protocol].flatMap(([, okay, failed = []]) => [...okay, ...failed]);
        const events = trace.rows.filter(event => stages.includes(event.event_type))
            .sort((a, b) => a.timestamp.localeCompare(b.timestamp) || stages.indexOf(a.event_type) - stages.indexOf(b.event_type));
        if (!events.length) return;
        const replay = {sequence: trace.sequence, rows: []};
        this.replay = replay;
        for (const map of this.maps) map.pending = [];
        const replayEvents = this.protocol === "TEL2" ? events.slice(-24) : events;
        if (reducedMotion.matches) {
            replay.rows.push(...replayEvents);
            this.renderTrace();
            return;
        }
        for (const event of replayEvents) {
            if (this.replay !== replay || document.hidden || page !== "overview") break;
            replay.rows.push(event);
            this.renderTrace();
            for (const map of this.maps) void map.showSignal(event, true);
            await new Promise(resolve => setTimeout(resolve, 530));
        }
        if (this.replay === replay) this.stopReplay();
    }

    stopReplay() {
        if (!this.replay) return;
        this.replay = null;
        this.renderTrace();
    }

    renderLifecycle() {
        const {rows, sequence} = this.currentTrace("STG2");
        const types = new Set(rows.map(row => row.event_type));
        const entries = [
            ["Establishment", types.has("ascon_encrypted") ? "completed" : types.has("rotation_failure") ? "failed" : "pending"],
            ["Authenticated ACK", types.has("ack_verified") ? "completed" : types.has("rotation_failure") ? "failed" : "unobserved"],
            ["Telemetry collection", sequence && this.activeSession === sequence ? "active" :
                types.has("telemetry_started") ? "completed" : "unobserved"],
            ["Connection closure", types.has("tcp_closed") || types.has("telemetry_closed") ? "completed" : "unobserved"],
        ];
        const signature = JSON.stringify([sequence, entries]);
        if (signature === this.lifecycleSignature) return;
        this.lifecycleSignature = signature;
        text("lifecycle-sequence", sequence ?? "Awaiting sequence");
        byId("session-lifecycle").replaceChildren(...entries.map(([title, state], index) => stageRow(index, title, state)));
    }
}
