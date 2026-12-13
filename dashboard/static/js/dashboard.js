"use strict";

const byId = (id) => document.getElementById(id);
const unavailable = "Unavailable";
const text = (id, value) => { byId(id).textContent = value; };
const fmt = (value, digits, unit = "") => Number.isFinite(value) ? value.toFixed(digits) + unit : "—";
const timestamp = (value) => value ? value.replace("T", " ").replace(/\.\d{3}Z$/, " UTC") : "—";
const shortTime = (value) => value.slice(11, 19);
const label = (value) => value ? value.replaceAll("_", " ").replace(/^./, c => c.toUpperCase())
    .replace(/\b(ack|lsb|nak|stg2|tcp|utc)\b/gi, word => word.toUpperCase()) : "—";
const source = (event) => `${event.source === "hardware" ? "Physical" : "Mock"} · ${label(event.observer)}`;
const charts = {};
let page = "overview";
let polling = false;
let pollError = "";
let commandPending = false;

function node(tag, value = "", className = "") {
    const element = document.createElement(tag);
    element.textContent = value ?? "—";
    if (className) element.className = className;
    return element;
}

function cards(container, entries) {
    byId(container).replaceChildren(...entries.map(([key, value]) => {
        const card = node("div", "", "mini-card");
        card.append(node("small", key), node("strong", value));
        return card;
    }));
}

function table(container, records, format, columns, empty) {
    const body = byId(container);
    if (!records.length) {
        const row = node("tr");
        const cell = node("td", empty, "empty");
        cell.colSpan = columns;
        row.append(cell);
        body.replaceChildren(row);
        return;
    }
    body.replaceChildren(...records.map((record) => {
        const row = node("tr");
        row.append(...format(record).map((value) => {
            const cell = node("td");
            cell.append(value instanceof Node ? value : document.createTextNode(value ?? "—"));
            return cell;
        }));
        return row;
    }));
}

async function request(path, data) {
    const options = data === undefined ? {} : {
        method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(data),
    };
    const response = await fetch(path, options);
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "Request failed.");
    return result;
}

function showError(message) {
    text("api-error", message);
    byId("api-error").hidden = !message;
}

function renderOverview(data) {
    text("mode-label", data.mode_label);
    byId("mode-label").className = `pill ${data.mode === "illustrative" ? "warning" : "info"}`;
    const activeJob = data.job.running || commandPending;
    for (const button of document.querySelectorAll("[data-exchange]")) {
        button.disabled = activeJob || data.mode === "illustrative" ||
            (button.hasAttribute("data-telemetry") && data.mode !== "mock");
    }
    byId("run-tests").disabled = activeJob;
    const jobMessages = {
        exchange: "Exchange pending · awaiting confirmed outcome",
        telemetry: "Starting STG2 exchange and collecting authenticated telemetry…",
        "security-test": "Running offline STG2 regression suite…",
    };
    text("job-message", data.job.running ?
        jobMessages[data.job.kind] :
        (data.job.message || (data.mode === "illustrative" ?
            "Open Steganography to see the illustrative BMP comparison." : "Send a session key to the configured receiver.")));
    for (const [field, value, note] of [
        ["active", data.active_nodes, `${data.registered_nodes} registered · ${data.configured_nodes} configured`],
        ["success", data.successful, "Gateway verified the ACK"],
        ["failure", data.failed, "Unconfirmed rotations"],
        ["rate", fmt(data.success_rate, 1, "%"), "Of completed exchanges"],
        ["latency", fmt(data.average_exchange_ms, 2, " ms"), "Connect to verified ACK"],
    ]) {
        text(`ov-${field}`, value);
        text(`ov-${field}-note`, note);
    }
    cards("overview-detail", [
        ["Observed replay rejections", data.replay_rejections ?? unavailable],
        ["Observed authentication failures", data.auth_failures ?? unavailable],
        ["Last verified exchange", timestamp(data.last_success?.timestamp)],
        ["Latest PSNR", fmt(data.quality?.psnr, 2, " dB")],
        ["Latest SSIM", fmt(data.quality?.ssim, 6)],
    ]);
}

function tcpStatus(tcp) {
    if (!tcp) return "Awaiting observation";
    return `${tcp.event_type === "tcp_connected" ? "Reached" : "Unavailable"} · ${timestamp(tcp.timestamp)}`;
}

function renderDevices(data) {
    for (const device of data.devices.filter(item => item.id.startsWith("EDGE"))) {
        text(`topo-${device.id}`, device.status);
        byId(`dot-${device.id}`).className =
            `dot ${device.status === "Recently observed" ? "success" : device.ip ? "warning" : ""}`;
    }
    if (page !== "devices") return;
    byId("device-details").replaceChildren(...data.devices.map((device) => {
        const panel = node("article", "", "panel");
        const header = node("div", "", "panel-header");
        header.append(node("h2", device.id), node("span", device.status, `pill ${device.ip ? "info" : ""}`));
        const facts = node("dl", "", "facts");
        const fields = [["Role", device.name], ["Protocol device ID", device.protocol_id ?? "—"]];
        if (device.id.startsWith("EDGE")) fields.push(
            ["Configured TCP endpoint", device.ip ? `${device.ip}:${device.port}` : "—"],
            ["Latest TCP check", device.ip ? tcpStatus(device.tcp) : unavailable],
            ["Last seen", timestamp(device.last_seen)],
            ["Last verified exchange", timestamp(device.last_success)],
            ["Latest observed sequence", device.sequence ?? "—"],
            ["Authentication", label(device.auth)],
        );
        if (device.id === "EDGE-01") fields.push(["Physical USB serial", label(data.serial)]);
        for (const [key, value] of fields) facts.append(node("dt", key), node("dd", value));
        panel.append(header, facts);
        return panel;
    }));
}

function renderActivity(events) {
    const list = byId("recent-events");
    if (!events.length) {
        list.replaceChildren(node("li", "Waiting for STG2 activity.", "empty"));
        return;
    }
    list.replaceChildren(...events.map((event) => {
        const row = node("li");
        row.append(node("span", "", `dot ${event.severity}`), node("strong", label(event.event_type)),
            node("small", `${event.device_id} · ${shortTime(event.timestamp)} UTC`));
        return row;
    }));
}

function renderEvents(events) {
    table("events-table", events, event => [
        timestamp(event.timestamp), event.device_id, label(event.event_type),
        node("span", label(event.severity), `pill ${event.severity}`), label(event.outcome),
        event.description, node("span", event.sequence || event.exchange_id.slice(0, 10), "mono"),
        source(event),
    ], 8, "No events match these filters.");
}

function renderSessions(data) {
    const pending = data.job.running && data.job.kind === "exchange";
    const status = pending ? "Pending authenticated ACK" : label(data.latest?.outcome);
    cards("session-details", [
        ["Encryption algorithm", data.algorithm], ["Session key length", `${data.key_bits} bits`],
        ["Latest confirmed sequence", data.confirmed?.sequence ?? "—"], ["Latest exchange", status],
        ["Gateway ACK status", pending ? "Pending" : data.latest?.outcome === "failed" ? "Unconfirmed" :
            data.confirmed ? "Cryptographically verified" : "Awaiting exchange"],
        [data.mode === "mock" ? "Mock session accepted" : "Receiver key installed", timestamp(data.installed?.timestamp)],
        ["Receiver ACK report", data.ack_sent ? label(data.ack_sent.event_type) : unavailable],
        ["CLI rotation interval", `${data.rotation_interval_seconds} s (manual launch)`],
        ["Last successful rotation", timestamp(data.confirmed?.timestamp)],
    ]);
    table("rotation-table", data.history, event => [
        timestamp(event.timestamp), node("span", label(event.outcome), `pill ${event.severity}`),
        event.sequence, node("span", event.exchange_id, "mono"), source(event),
    ], 5, "No key rotations have been observed.");
}

function chart(id, labels, values, {color = "#82b8ff", type = "line", threshold} = {}) {
    const canvas = byId(`${id}-chart`);
    const populated = values.some(value => value !== null) && (type !== "doughnut" || values.some(Boolean));
    if (!populated || !window.Chart) {
        canvas.parentElement.dataset.empty = window.Chart ? "No measurements available" : "Chart library unavailable";
        return;
    }
    delete canvas.parentElement.dataset.empty;
    const datasets = [{
        data: values, borderColor: type === "doughnut" ? "#131c2b" : color,
        backgroundColor: type === "doughnut" ? ["#60d9ae", "#ff8e9c"] : color,
        borderWidth: 2, pointRadius: 2, tension: 0.22,
    }];
    if (threshold !== undefined) datasets.push({
        label: "Threshold", data: values.map(() => threshold), borderColor: "#f3c477",
        pointRadius: 0, borderDash: [4, 4], borderWidth: 1.5,
    });
    const signature = JSON.stringify([labels, values]);
    if (charts[id]) {
        const previous = charts[id];
        if (signature !== previous.signature) {
            previous.chart.data.labels = labels;
            previous.chart.data.datasets = datasets;
            previous.chart.update("none");
            previous.signature = signature;
        }
        return;
    }
    const axis = {ticks: {color: "#9baac0", maxTicksLimit: 7}, grid: {color: "#26344a"}};
    charts[id] = {signature, chart: new window.Chart(canvas, {
        type, data: {labels, datasets}, options: {
            responsive: true, maintainAspectRatio: false, animation: false,
            plugins: {legend: {display: type === "doughnut", labels: {color: "#c5d1e2"}}},
            scales: type === "doughnut" ? {} : {x: axis, y: {...axis, beginAtZero: threshold === undefined}},
        },
    })};
}

function metricSeries(id, events, metric, options) {
    chart(id, events.map(event => shortTime(event.timestamp)), events.map(event => event[metric]), options);
}

function imageFacts(data) {
    return [
        ["Resolution", data ? `${data.width} × ${data.height} px` : "—"],
        ["BMP size", data ? `${data.image_bytes.toLocaleString()} B` : "—"],
        ["Embedded bytes", data?.frame_bytes ?? "—"], ["Capacity", data ? `${data.capacity_bytes} B` : "—"],
        ["PSNR", fmt(data?.psnr, 2, " dB")], ["SSIM", fmt(data?.ssim, 6)],
    ];
}

function renderStego(overview, metrics, illustration) {
    cards("quality-details", [...imageFacts(overview.quality),
        ["Quality threshold", overview.quality ? label(overview.quality.outcome) : "Awaiting exchange"],
        ["Protocol frame size", `${metrics.frame_bytes} B`],
    ]);
    cards("preview-details", imageFacts(illustration));
    metricSeries("psnr", metrics.quality, "psnr", {threshold: metrics.psnr_min});
    metricSeries("ssim", metrics.quality, "ssim", {color: "#60d9ae", threshold: metrics.ssim_min});
}

function renderPerformance(overview, metrics) {
    metricSeries("latency", metrics.latency, "exchange_ms");
    metricSeries("embedding", metrics.embedding, "embedding_ms");
    metricSeries("decryption", metrics.decryption.filter(event => event.decryption_ms !== null), "decryption_ms");
    chart("outcomes", ["Confirmed", "Failed"], [overview.successful, overview.failed], {type: "doughnut"});
    chart("activity", metrics.activity.map(event => event.hour.slice(5)), metrics.activity.map(event => event.count), {type: "bar"});
}

function renderTelemetry(data, overview) {
    const simulated = data.source === "simulated";
    text("telemetry-source", simulated ? "Simulated · authenticated" : unavailable);
    byId("telemetry-source").className = `pill ${simulated ? "success" : "warning"}`;
    let note = "Select Mock receiver to collect simulated readings.";
    if (overview.mode === "hardware") note = "Physical ESP32 telemetry support is pending.";
    if (overview.mode === "mock") note = overview.job.running && overview.job.kind === "telemetry" ?
        "Collection running on the mock receiver." : "Encrypted TCP readings from the virtual ESP32.";
    text("telemetry-note", note);
    cards("telemetry-details", [
        ["Temperature", fmt(data.temperature, 2, " °C")], ["Humidity", fmt(data.humidity, 2, "%")],
        ["Battery voltage", fmt(data.battery_voltage, 3, " V")],
        ["Device uptime", fmt(data.uptime_seconds, 0, " s")], ["Reading timestamp", timestamp(data.timestamp)],
        ["Message counter", data.message_counter ?? "—"], ["Active session sequence", data.active_session_sequence ?? "—"],
        ["Latest reading session", data.session_sequence ?? "—"],
        ["Accepted readings", overview.mode === "mock" ? data.accepted : "—"],
        ["Rejected readings", overview.mode === "mock" ? data.rejected : "—"],
        ["Last authentication result", data.last_authentication?.outcome === "accepted" ?
            "Authenticated" : label(data.last_authentication?.event_type)],
    ]);
    metricSeries("telemetry-temperature", data.history, "temperature", {color: "#f3c477"});
    metricSeries("telemetry-humidity", data.history, "humidity", {color: "#82b8ff"});
    metricSeries("telemetry-voltage", data.history, "battery_voltage", {color: "#60d9ae"});
}

function renderSerial(data) {
    text("serial-state", `${label(data.state)}${data.port ? ` · ${data.port}` : ""}`);
    byId("serial-connect").disabled = data.state !== "disconnected";
    byId("serial-disconnect").disabled = ["disconnected", "disconnecting"].includes(data.state);
    text("firmware-state", data.firmware === "unidentified" ?
        "Firmware unidentified. The basic Arduino TCP test sketch is a communication-only prototype." :
        "Compatible STG2 firmware log observed.");
    text("serial-omitted", data.omitted ? `${data.omitted} unrecognized lines omitted` : "");
    const log = byId("serial-log");
    const contents = data.lines.map(line => {
        const sequence = line.sequence ? ` · seq ${line.sequence}` : "";
        const timing = line.decryption_ms === undefined ? "" : ` · ${line.decryption_ms.toFixed(3)} ms`;
        return `[${timestamp(line.timestamp)}] ${line.message}${sequence}${timing}`;
    }).join("\n") || "Waiting for recognized STG2 firmware events.";
    if (log.textContent !== contents) {
        const atEnd = log.scrollTop + log.clientHeight >= log.scrollHeight - 8;
        log.textContent = contents;
        if (atEnd) log.scrollTop = log.scrollHeight;
    }
}

async function populateSettings() {
    const data = await request("/api/settings");
    const form = byId("settings-form");
    form.elements.mode.value = data.mode;
    form.elements.physical_host.value = data.physical_host;
    form.elements.physical_port.value = data.physical_port;
}

async function populatePorts() {
    const {ports} = await request("/api/serial/ports");
    byId("serial-ports").replaceChildren(...ports.map((port) => {
        const option = node("option");
        option.value = port;
        return option;
    }));
}

function eventQuery() {
    const params = new URLSearchParams(new FormData(byId("event-filters")));
    for (const [key, value] of [...params]) if (!value) params.delete(key);
    return params.toString();
}

async function refresh() {
    if (polling) return;
    polling = true;
    try {
        const selected = page;
        const overview = await request("/api/overview");
        renderOverview(overview);
        if (selected === "overview") {
            const [devices, {events}] = await Promise.all([request("/api/devices"), request("/api/events?limit=5")]);
            renderDevices(devices);
            renderActivity(events);
        } else if (selected === "devices") {
            renderDevices(await request("/api/devices"));
        } else if (selected === "events") {
            const query = eventQuery();
            byId("filtered-export").href = `/api/export?${query}`;
            renderEvents((await request(`/api/events?${query}`)).events);
        } else if (selected === "sessions") {
            renderSessions(await request("/api/sessions"));
        } else if (selected === "stego") {
            const [metrics, illustration] = await Promise.all([request("/api/metrics"), request("/api/illustration")]);
            renderStego(overview, metrics, illustration);
        } else if (selected === "performance") {
            renderPerformance(overview, await request("/api/metrics"));
        } else if (selected === "telemetry") {
            renderTelemetry(await request("/api/telemetry"), overview);
        } else if (selected === "settings") {
            renderSerial(await request("/api/serial"));
        }
        if (pollError && byId("api-error").textContent === pollError) showError("");
        pollError = "";
    } catch (error) {
        pollError = error.message;
        showError(pollError);
    } finally {
        polling = false;
    }
}

function navigate() {
    const destinations = [...document.querySelectorAll("[data-nav]")];
    const destination = destinations.find(link => link.dataset.nav === location.hash.slice(1)) || destinations[0];
    page = destination.dataset.nav;
    for (const view of document.querySelectorAll("[data-page]")) view.hidden = view.dataset.page !== page;
    for (const link of destinations) {
        if (link === destination) link.setAttribute("aria-current", "page");
        else link.removeAttribute("aria-current");
    }
    text("page-name", destination.textContent.trim());
    showError("");
    if (page === "settings") {
        Promise.all([populateSettings(), populatePorts()]).catch(error => showError(error.message));
    }
    void refresh();
}

async function command(path, body) {
    if (commandPending) return;
    commandPending = true;
    showError("");
    try {
        await request(path, body);
    } catch (error) {
        showError(error.message);
    } finally {
        commandPending = false;
        void refresh();
    }
}

for (const button of document.querySelectorAll("[data-exchange]")) {
    button.addEventListener("click", () => command("/api/demo/exchange", {
        count: Number(button.dataset.exchange), telemetry: button.hasAttribute("data-telemetry"),
    }));
}
byId("run-tests").addEventListener("click", () => command("/api/demo/security-test", {}));
byId("refresh").addEventListener("click", () => { showError(""); void refresh(); });
byId("event-filters").addEventListener("change", refresh);
byId("settings-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const fields = event.currentTarget.elements;
    void command("/api/settings", {
        mode: fields.mode.value, physical_host: fields.physical_host.value.trim(),
        physical_port: Number(fields.physical_port.value),
    });
});
byId("serial-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const fields = event.currentTarget.elements;
    void command("/api/serial/connect", {port: fields.port.value.trim(), baud: Number(fields.baud.value)});
});
byId("serial-disconnect").addEventListener("click", () => command("/api/serial/disconnect", {}));
byId("scan-ports").addEventListener("click", () => populatePorts().catch(error => showError(error.message)));
window.addEventListener("hashchange", navigate);
navigate();
window.setInterval(refresh, 800);
