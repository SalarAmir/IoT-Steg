"use strict";

const byId = (id) => document.getElementById(id);
const unavailable = "Unavailable";
const text = (id, value) => {
    const element = byId(id);
    if (element.textContent !== String(value)) element.textContent = value;
};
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
let lastReading = null;
const operationMessages = {
    exchange: "Exchange pending · awaiting confirmed outcome",
    telemetry: "Starting STG2 exchange and collecting authenticated telemetry…",
    "security-test": "Running offline STG2 regression suite…",
};

function node(tag, value = "", className = "") {
    const element = document.createElement(tag);
    element.textContent = value ?? "—";
    if (className) element.className = className;
    return element;
}

function cards(container, entries) {
    const root = byId(container);
    const signature = JSON.stringify(entries);
    if (root.dataset.signature === signature) return;
    root.dataset.signature = signature;
    root.replaceChildren(...entries.map(([key, value]) => {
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
    byId("mode-label").className = data.mode === "illustrative" ? "warning" : "";
    const activeJob = data.job.running || commandPending;
    for (const button of document.querySelectorAll("[data-exchange]")) {
        button.disabled = activeJob || data.mode === "illustrative" ||
            (button.hasAttribute("data-telemetry") && data.mode !== "mock");
    }
    byId("run-tests").disabled = activeJob;
    byId("job-dot").className = `dot ${activeJob ? "warning pulse" : ""}`;
    text("job-message", data.job.running ?
        operationMessages[data.job.kind] :
        (data.job.message || (data.mode === "illustrative" ?
            "Open Steganography for the public BMP comparison." : "Ready for exchange")));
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
    byId("ov-success").className = data.successful ? "success" : "";
    byId("ov-failure").className = data.failed ? "error" : "";
    byId("ov-rate").className = data.failed ? "warning" : data.successful ? "success" : "";
    strip("security-summary", [
        ["Observed replay rejections", data.replay_rejections ?? unavailable, "error"],
        ["Observed authentication failures", data.auth_failures ?? unavailable, "error"],
        ["Last verified exchange", timestamp(data.last_success?.timestamp), "success"],
    ]);
}

function renderStatus(overview) {
    const active = operations.activeSession;
    const available = overview.tcp?.event_type === "tcp_connected";
    const failed = overview.tcp?.event_type === "tcp_unavailable";
    text("status-gateway", active ? "TCP observed" : "Control ready");
    text("status-receiver", active ? "TEL2 collecting" : failed ? "Last TCP failed" :
        overview.active_nodes ? "Recently seen" : available ? "Seen earlier" :
        (overview.configured_nodes ? "Unobserved" : "Unconfigured"));
    byId("status-receiver").className = active ? "success" : failed ? "error" : "";
    text("status-operation", overview.job.running ? ({
        exchange: "Key exchange", telemetry: "Collection", "security-test": "Offline tests",
    })[overview.job.kind] : active ? "Collection" : "Idle");
    byId("status-operation").className = overview.job.running ? "warning" : "";
    text("status-protocol", active ? "TEL2" : "STG2");
    text("status-updated", new Date().toISOString().slice(11, 19));
}

function tcpStatus(tcp) {
    if (!tcp) return "Awaiting observation";
    return `${tcp.event_type === "tcp_connected" ? "Reached" : "Unavailable"} · ${timestamp(tcp.timestamp)}`;
}

function renderDevices(data) {
    const root = byId("device-details");
    const signature = JSON.stringify(data);
    if (root.dataset.signature === signature) return;
    root.dataset.signature = signature;
    root.replaceChildren(...data.devices.map((device) => {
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
        for (const [key, value] of fields) facts.append(node("dt", key), node("dd", value, "mono"));
        panel.append(header, facts);
        return panel;
    }));
}

const eventProtocol = event => event.event_type.startsWith("telemetry_") ? "TEL2" : "STG2";

function renderActivity(events, id = "recent-events") {
    const list = byId(id);
    const signature = events.map(event => event.id).join(",");
    if (list.dataset.signature === signature) return;
    list.dataset.signature = signature;
    if (!events.length) {
        list.replaceChildren(node("li", id === "recent-events" ?
            "Run an exchange to record network activity." : "No non-informational events in this view.", "empty"));
        return;
    }
    list.replaceChildren(...events.map((event) => {
        const row = node("li");
        const description = node("div");
        description.append(node("strong", label(event.event_type)), node("p",
            `${eventProtocol(event)} · ${event.device_id} · ${source(event)}`));
        row.append(node("span", "", `dot ${event.severity}`), description,
            node("small", `${shortTime(event.timestamp)} UTC`));
        return row;
    }));
}

function renderEvents(events) {
    renderActivity(events.filter(event => event.severity !== "info").slice(0, 5), "security-timeline");
    const body = byId("events-table");
    const signature = events.map(event => event.id).join(",");
    if (body.dataset.signature === signature || body.contains(document.activeElement)) return;
    body.dataset.signature = signature;
    const opened = new Set([...body.querySelectorAll("details[open]")].map(detail => detail.dataset.event));
    table("events-table", events, event => {
        const detail = node("details");
        detail.dataset.event = event.id;
        detail.open = opened.has(String(event.id));
        detail.append(node("summary", label(event.event_type)), node("p", event.description),
            node("p", `Exchange ${event.exchange_id}`, "mono"));
        return [
            node("time", timestamp(event.timestamp), "mono"), node("span", event.device_id, "mono"),
            node("span", eventProtocol(event), "mono"), detail,
            node("span", label(event.severity), `pill ${event.severity}`), label(event.outcome),
            node("span", event.sequence || event.exchange_id.slice(0, 10), "mono"), source(event),
        ];
    }, 8, "No matching events. Try changing a filter.");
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

const sessionBoundaries = {
    id: "sessionBoundaries",
    beforeDatasetsDraw(chart) {
        const {sessions, data} = chart.data.datasets[0];
        if (!sessions) return;
        const {ctx, chartArea, scales} = chart;
        ctx.save();
        ctx.strokeStyle = "#738f94";
        ctx.setLineDash([3, 4]);
        for (let index = 1; index < sessions.length; index++) {
            if (sessions[index] === sessions[index - 1]) continue;
            const x = scales.x.getPixelForValue((data[index - 1].x + data[index].x) / 2);
            ctx.beginPath();
            ctx.moveTo(x, chartArea.top);
            ctx.lineTo(x, chartArea.bottom);
            ctx.stroke();
        }
        ctx.restore();
    },
};

function chart(id, labels, values, {color = "#6bd8d4", type = "line", threshold, sessions} = {}) {
    const canvas = byId(`${id}-chart`);
    const populated = values.some(value => value !== null) && (type !== "doughnut" || values.some(Boolean));
    if (!populated || !window.Chart) {
        canvas.parentElement.dataset.empty = window.Chart ? "No measurements available" : "Chart library unavailable";
        return;
    }
    delete canvas.parentElement.dataset.empty;
    const datasets = [{
        data: sessions ? values.map((value, index) => ({x: Date.parse(labels[index]), y: value})) : values,
        borderColor: type === "doughnut" ? "#151c22" : color,
        backgroundColor: type === "doughnut" ? ["#83d8a6", "#f394a0"] : color,
        borderWidth: 1.6, pointRadius: 2, tension: 0,
        sessions,
    }];
    if (sessions) datasets[0].segment = {
        borderColor: context => sessions[context.p0DataIndex] === sessions[context.p1DataIndex] ? color : "transparent",
    };
    if (threshold !== undefined) datasets.push({
        label: "Threshold", data: values.map(() => threshold), borderColor: "#f3c477",
        pointRadius: 0, borderDash: [4, 4], borderWidth: 1.5,
    });
    const signature = JSON.stringify([labels, values, sessions, threshold]);
    if (charts[id]) {
        const previous = charts[id];
        if (signature !== previous.signature) {
            previous.chart.data.labels = labels;
            previous.chart.data.datasets = datasets;
            previous.chart.options.animation = sessions && !reducedMotion.matches ? {duration: 160} : false;
            previous.chart.update(sessions && !reducedMotion.matches ? "default" : "none");
            previous.signature = signature;
        }
        return;
    }
    const axis = {ticks: {color: "#a4b4bf", maxTicksLimit: 6, font: {family: "monospace", size: 10}}, grid: {color: "#2b3841"}};
    const timeAxis = { ...axis, type: "linear", ticks: { ...axis.ticks,
        callback: value => shortTime(new Date(value).toISOString()),
    } };
    charts[id] = {signature, chart: new window.Chart(canvas, {
        type, data: {labels, datasets}, plugins: [sessionBoundaries], options: {
            responsive: true, maintainAspectRatio: false, animation: false,
            plugins: {
                legend: {display: type === "doughnut", labels: {color: "#c5d1e2"}},
                tooltip: {callbacks: {
                    title: items => sessions ? timestamp(new Date(items[0].parsed.x).toISOString()) : items[0].label,
                    afterLabel: item => item.dataset.sessions ? `Session ${item.dataset.sessions[item.dataIndex]}` : "",
                }},
            },
            scales: type === "doughnut" ? {} : {x: sessions ? timeAxis : axis, y: {...axis, beginAtZero: !sessions && threshold === undefined}},
        },
    })};
}

function metricSeries(id, events, metric, options) {
    chart(id, events.map(event => options?.sessions ? event.timestamp : shortTime(event.timestamp)),
        events.map(event => event[metric]), options);
}

function imageFacts(data) {
    return [
        ["Resolution", data ? `${data.width} × ${data.height} px` : "—"],
        ["BMP size", data ? `${data.image_bytes.toLocaleString()} B` : "—"],
        ["Embedded frame", data ? `${data.frame_bytes} B` : "—"],
        ["Capacity used", data?.capacity_bytes ? `${fmt(100 * data.frame_bytes / data.capacity_bytes, 1, "%")} / ${data.capacity_bytes} B` : "—"],
        ["PSNR", fmt(data?.psnr, 2, " dB")], ["SSIM", fmt(data?.ssim, 6)],
    ];
}

function renderStego(overview, metrics, illustration) {
    strip("quality-details", [...imageFacts(overview.quality),
        ["Quality threshold", overview.quality ? label(overview.quality.outcome) : "Awaiting exchange"],
        ["Protocol frame size", `${metrics.frame_bytes} B`],
    ]);
    strip("preview-details", imageFacts(illustration));
    text("quality-thresholds", `PSNR ≥ ${metrics.psnr_min} dB · SSIM ≥ ${metrics.ssim_min}`);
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
    const live = Boolean(data.active_session_sequence);
    text("telemetry-source", live ? "Live · simulated" : simulated ? "Recorded · simulated" : unavailable);
    byId("telemetry-source").className = `pill ${simulated ? "success" : "warning"}`;
    let note = "Select Mock receiver to collect simulated readings.";
    if (overview.mode === "hardware") note = "Physical ESP32 telemetry support is pending.";
    if (overview.mode === "mock") note = overview.job.running && overview.job.kind === "telemetry" ?
        "Collection running on the mock receiver." : "Encrypted TCP readings from the virtual ESP32.";
    text("telemetry-note", note);
    const readings = byId("telemetry-values");
    strip("telemetry-values", [
        ["Temperature", fmt(data.temperature, 2, " °C")], ["Humidity", fmt(data.humidity, 2, "%")],
        ["Battery voltage", fmt(data.battery_voltage, 3, " V")],
        ["Device uptime", fmt(data.uptime_seconds, 0, " s")],
    ]);
    const readingId = data.history.at(-1)?.id ?? null;
    if (readingId && lastReading && readingId !== lastReading && !reducedMotion.matches && !document.hidden) {
        readings.classList.add("arrived");
        setTimeout(() => readings.classList.remove("arrived"), 180);
    }
    lastReading = readingId;
    strip("telemetry-details", [
        ["Reading timestamp", timestamp(data.timestamp)],
        ["Message counter", data.message_counter ?? "—"], ["Active session sequence", data.active_session_sequence ?? "—", "sequence"],
        ["Latest reading session", data.session_sequence ?? "—", "sequence"],
        ["Accepted readings", overview.mode === "mock" ? data.accepted : "—"],
        ["Rejected readings", overview.mode === "mock" ? data.rejected : "—"],
        ["Last authentication result", data.last_authentication?.outcome === "accepted" ?
            "Authenticated" : label(data.last_authentication?.event_type)],
    ]);
    const sessions = data.history.map(row => row.session_sequence);
    byId("telemetry-boundaries").hidden = new Set(sessions).size < 2;
    metricSeries("telemetry-temperature", data.history, "temperature", {color: "#ebc582", sessions});
    metricSeries("telemetry-humidity", data.history, "humidity", {color: "#8db9fb", sessions});
    metricSeries("telemetry-voltage", data.history, "battery_voltage", {color: "#83d8a6", sessions});
    const tableBody = byId("telemetry-table");
    const signature = data.history.map(row => row.id).join(",");
    if (tableBody.dataset.signature !== signature) {
        tableBody.dataset.signature = signature;
        table("telemetry-table", [...data.history].reverse(), row => [
            node("span", timestamp(row.timestamp), "mono"), node("span", row.session_sequence, "mono"),
            node("span", row.message_counter, "mono"), fmt(row.temperature, 2), fmt(row.humidity, 2, "%"), fmt(row.battery_voltage, 3, " V"),
        ], 6, "Collect telemetry to view authenticated readings.");
    }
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
    const form = byId("settings-form");
    for (const field of form.elements) field.disabled = true;
    try {
        const data = await request("/api/settings");
        form.elements.mode.value = data.mode;
        form.elements.physical_host.value = data.physical_host;
        form.elements.physical_port.value = data.physical_port;
    } finally {
        for (const field of form.elements) field.disabled = false;
    }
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
    if (polling || document.hidden) return;
    polling = true;
    try {
        const selected = page;
        const overview = await request("/api/overview");
        if (page !== selected) return;
        renderOverview(overview);
        const network = selected === "overview" || selected === "devices";
        const devices = network ? await request("/api/devices") : null;
        await operations.update(overview, devices);
        if (page !== selected) return;
        renderStatus(overview);
        if (selected === "overview") {
            const {events} = await request("/api/events?limit=24");
            const notable = events.filter(event => event.severity !== "info" ||
                ["image_sent", "telemetry_requested", "telemetry_transmitted"].includes(event.event_type));
            renderActivity((notable.length ? notable : events).slice(0, 5));
        } else if (selected === "devices") {
            renderDevices(devices);
        } else if (selected === "events") {
            const query = eventQuery();
            byId("filtered-export").href = `/api/export?${query}`;
            renderEvents((await request(`/api/events?${query}`)).events);
        } else if (selected === "sessions") {
            renderSessions(await request("/api/sessions"));
        } else if (selected === "stego") {
            const [metrics, illustration] = await Promise.all([request("/api/metrics"), request("/api/illustration")]);
            renderStego(overview, metrics, illustration);
            void stegoInspector.load();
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
        text("status-gateway", "Data unavailable");
        showError(pollError);
    } finally {
        polling = false;
    }
}

function navigate() {
    operations.stopReplay();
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
        populateSettings().catch(error => actionError("settings-command-error", error.message));
        populatePorts().catch(error => actionError("serial-command-error", error.message));
    }
    void refresh();
}

function actionError(target, message) {
    text(target, message);
    byId(target).hidden = !message;
}

async function command(path, body, target = "overview-command-error") {
    if (commandPending) return;
    commandPending = true;
    actionError(target, "");
    try {
        await request(path, body);
    } catch (error) {
        actionError(target, error.message);
    } finally {
        commandPending = false;
        void refresh();
    }
}

for (const button of document.querySelectorAll("[data-exchange]")) {
    button.addEventListener("click", () => command("/api/demo/exchange", {
        count: Number(button.dataset.exchange), telemetry: button.hasAttribute("data-telemetry"),
    }, button.closest("[data-page]").dataset.page === "telemetry" ? "telemetry-command-error" : "overview-command-error"));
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
    }, "settings-command-error");
});
byId("serial-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const fields = event.currentTarget.elements;
    void command("/api/serial/connect", {port: fields.port.value.trim(), baud: Number(fields.baud.value)}, "serial-command-error");
});
byId("serial-disconnect").addEventListener("click", () => command("/api/serial/disconnect", {}, "serial-command-error"));
byId("scan-ports").addEventListener("click", () => {
    actionError("serial-command-error", "");
    populatePorts().catch(error => actionError("serial-command-error", error.message));
});

const sidebarMedium = matchMedia("(min-width: 701px) and (max-width: 850px)");
let sidebarPreference = localStorage.getItem("iot-steg-sidebar");
function renderSidebar() {
    const collapsed = sidebarPreference === "collapsed" || (sidebarPreference === null && sidebarMedium.matches);
    document.body.classList.toggle("sidebar-collapsed", collapsed);
    document.body.classList.toggle("sidebar-expanded", sidebarPreference === "expanded");
    const toggle = byId("sidebar-toggle");
    toggle.setAttribute("aria-expanded", String(!collapsed));
    toggle.setAttribute("aria-label", collapsed ? "Expand navigation" : "Collapse navigation");
    toggle.title = toggle.getAttribute("aria-label");
}
byId("sidebar-toggle").addEventListener("click", () => {
    sidebarPreference = document.body.classList.contains("sidebar-collapsed") ? "expanded" : "collapsed";
    localStorage.setItem("iot-steg-sidebar", sidebarPreference);
    renderSidebar();
});
sidebarMedium.addEventListener("change", renderSidebar);
renderSidebar();
document.querySelector(".skip-link").addEventListener("click", event => {
    event.preventDefault();
    byId("workspace").focus();
});

const operations = new Operations();
const stegoInspector = new StegoInspector();
new IntersectionObserver(([entry]) => {
    entry.target.style.animationPlayState = entry.isIntersecting ? "running" : "paused";
}).observe(byId("job-dot"));
window.addEventListener("hashchange", navigate);
document.addEventListener("visibilitychange", () => {
    if (document.hidden) operations.stopReplay();
    else void refresh();
});
navigate();
window.setInterval(refresh, 800);
