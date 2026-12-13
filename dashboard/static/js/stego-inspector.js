"use strict";

class StegoInspector {
    constructor() {
        this.images = [byId("sample-cover"), byId("sample-stego")];
        this.compare = byId("sample-compare");
        this.difference = byId("sample-difference");
        this.inputs = [byId("pixel-x"), byId("pixel-y")];
        this.split = byId("sample-split");
        this.next = byId("next-change");
        this.zoom = [byId("zoom-cover"), byId("zoom-stego")];
        this.coordinates = [0, 0];
        this.amplification = 255;
        this.ready = false;
        this.loading = false;
        this.split.addEventListener("input", () => this.drawComparison());
        for (const input of this.inputs) input.addEventListener("change", () => this.select(...this.inputs.map(field => field.valueAsNumber)));
        for (const surface of [this.compare, this.difference, ...this.images]) {
            surface.addEventListener("pointerdown", event => {
                if (!this.ready) return;
                const bounds = surface.getBoundingClientRect();
                this.select((event.clientX - bounds.left) * this.width / bounds.width,
                    (event.clientY - bounds.top) * this.height / bounds.height);
            });
        }
        this.next.addEventListener("click", () => {
            const current = this.coordinates[1] * this.width + this.coordinates[0];
            const pixel = this.changed.find(index => index > current) ?? this.changed[0];
            if (pixel !== undefined) this.select(pixel % this.width, Math.floor(pixel / this.width));
        });
    }

    async load() {
        if (this.ready || this.loading) return;
        this.loading = true;
        try {
            await Promise.all(this.images.map(image => image.decode()));
            this.width = this.images[0].naturalWidth;
            this.height = this.images[0].naturalHeight;
            if (!this.width || this.images[1].naturalWidth !== this.width || this.images[1].naturalHeight !== this.height) {
                throw new Error("Sample dimensions differ.");
            }
            this.pixels = this.images.map(image => {
                const canvas = node("canvas");
                canvas.width = this.width;
                canvas.height = this.height;
                const context = canvas.getContext("2d", {willReadFrequently: true});
                context.drawImage(image, 0, 0);
                return context.getImageData(0, 0, this.width, this.height).data;
            });
            for (const canvas of [this.compare, this.difference]) {
                canvas.width = this.width;
                canvas.height = this.height;
            }
            this.drawDifference();
            this.ready = true;
            this.split.disabled = false;
            this.inputs.forEach((input, index) => {
                input.max = (index ? this.height : this.width) - 1;
                input.disabled = false;
            });
            this.next.disabled = !this.changed.length;
            this.drawComparison();
            const first = this.changed[0] ?? 0;
            this.select(first % this.width, Math.floor(first / this.width));
        } catch {
            text("sample-result", "Demonstration pixels unavailable. Refresh to retry.");
        } finally {
            this.loading = false;
        }
    }

    drawComparison() {
        if (!this.ready) return;
        const context = this.compare.getContext("2d");
        const split = Math.round(this.width * Number(this.split.value) / 100);
        context.drawImage(this.images[1], 0, 0);
        if (split) context.drawImage(this.images[0], 0, 0, split, this.height, 0, 0, split, this.height);
        if (split && split < this.width) {
            context.fillStyle = "#ecf9f8";
            context.fillRect(split, 0, 1, this.height);
        }
        this.split.setAttribute("aria-valuetext", `${this.split.value}% original cover`);
    }

    drawDifference() {
        const context = this.difference.getContext("2d");
        const frame = context.createImageData(this.width, this.height);
        this.changed = [];
        for (let offset = 0; offset < frame.data.length; offset += 4) {
            let different = false;
            for (let channel = 0; channel < 3; channel++) {
                const index = offset + channel;
                const delta = Math.abs(this.pixels[1][index] - this.pixels[0][index]);
                frame.data[index] = Math.min(255, delta * this.amplification);
                different ||= delta > 0;
            }
            frame.data[offset + 3] = 255;
            if (different) this.changed.push(offset / 4);
        }
        context.putImageData(frame, 0, 0);
        text("sample-result", `${this.changed.length.toLocaleString()} of ${(this.width * this.height).toLocaleString()} pixels changed`);
    }

    select(x, y) {
        if (!this.ready) return;
        const clamp = (value, size) => Number.isFinite(value) ? Math.min(size - 1, Math.max(0, Math.floor(value))) : 0;
        this.coordinates = [clamp(x, this.width), clamp(y, this.height)];
        this.coordinates.forEach((coordinate, index) => { this.inputs[index].value = coordinate; });
        text("pixel-coordinates", `x:${this.coordinates[0]} y:${this.coordinates[1]}`);
        this.zoom.forEach((canvas, index) => this.drawZoom(canvas, this.images[index]));
        const offset = (this.coordinates[1] * this.width + this.coordinates[0]) * 4;
        const rows = ["Red", "Green", "Blue"].map((channel, index) => {
            const before = this.pixels[0][offset + index];
            const after = this.pixels[1][offset + index];
            const changed = (before & 1) !== (after & 1);
            const row = node("tr");
            row.append(node("th", channel));
            row.firstChild.scope = "row";
            for (const value of [before, after]) {
                const cell = node("td", value);
                const bits = value.toString(2).padStart(8, "0");
                const binary = node("span", bits.slice(0, 7), "mono");
                binary.append(node("mark", bits.at(-1), `lsb ${changed ? "changed" : ""}`));
                cell.append(binary);
                row.append(cell);
            }
            row.append(node("td", after - before, changed ? "success mono" : "mono"));
            return row;
        });
        byId("pixel-channels").replaceChildren(...rows);
    }

    drawZoom(canvas, image) {
        const context = canvas.getContext("2d");
        const size = 9;
        const center = Math.floor(size / 2);
        const step = canvas.width / size;
        const [x, y] = this.coordinates;
        context.clearRect(0, 0, canvas.width, canvas.height);
        context.imageSmoothingEnabled = false;
        const startX = Math.max(0, x - center);
        const startY = Math.max(0, y - center);
        const endX = Math.min(this.width, x + center + 1);
        const endY = Math.min(this.height, y + center + 1);
        const width = endX - startX;
        const height = endY - startY;
        context.drawImage(image, startX, startY, width, height,
            (startX - x + center) * step, (startY - y + center) * step, width * step, height * step);
        context.strokeStyle = "#15242a";
        context.lineWidth = 2;
        context.strokeRect(center * step, center * step, step, step);
        context.strokeStyle = "#ffffff";
        context.lineWidth = 1;
        context.strokeRect(center * step + 1.5, center * step + 1.5, step - 3, step - 3);
    }
}
