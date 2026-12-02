"""Export PNG previews from the synthetic egui frames produced by Windows UI CI."""

import argparse
import base64
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile


FRAMES = ("remote-light", "remote-dark", "remote-small", "remote-files", "session-dark",
          "connect-light", "signin-light", "signin-error-small")
VIEWER = r"""<!doctype html><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'">
<script type="application/octet-stream" id="frame">FRAME_BASE64</script>
<canvas></canvas><output></output><script>
function render(frame) {
    const canvas = document.querySelector("canvas");
    const scale = frame.pixels_per_point;
    const width = Math.round(frame.size[0] * scale);
    const height = Math.round(frame.size[1] * scale);
    if (frame.kind !== "synthetic-egui-frame" || !(width > 0 && width <= 4096 && height > 0 && height <= 4096)) {
        throw Error("Unsupported frame or dimensions");
    }
    canvas.width = width;
    canvas.height = height;
    const gl = canvas.getContext("webgl2", {antialias: false, preserveDrawingBuffer: true});
    if (!gl) throw Error("WebGL 2 unavailable");
    const program = gl.createProgram();
    function shader(type, source) {
        const stage = gl.createShader(type);
        gl.shaderSource(stage, "#version 300 es\n" + source);
        gl.compileShader(stage);
        if (!gl.getShaderParameter(stage, gl.COMPILE_STATUS)) throw Error(gl.getShaderInfoLog(stage));
        gl.attachShader(program, stage);
    }
    shader(gl.VERTEX_SHADER, `
        in vec2 position; in vec2 uv; in vec4 color;
        uniform vec2 extent; out vec2 texcoord; out vec4 tint;
        void main() {
            gl_Position = vec4(position / extent * vec2(2., -2.) + vec2(-1., 1.), 0., 1.);
            texcoord = uv; tint = color;
        }`);
    shader(gl.FRAGMENT_SHADER, `
        precision highp float;
        uniform sampler2D atlas; in vec2 texcoord; in vec4 tint; out vec4 pixel;
        void main() { pixel = texture(atlas, texcoord) * tint; }`);
    gl.linkProgram(program);
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) throw Error(gl.getProgramInfoLog(program));
    gl.useProgram(program);
    gl.uniform2fv(gl.getUniformLocation(program, "extent"), frame.size);
    gl.viewport(0, 0, width, height);
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
    gl.enable(gl.SCISSOR_TEST);
    const textures = new Map();
    for (const [id, atlas] of Object.entries(frame.textures)) {
        const [w, h] = atlas.size;
        const bytes = Uint8Array.from(atob(atlas.rgba), c => c.charCodeAt(0));
        if (bytes.length !== w * h * 4) throw Error("Incomplete texture");
        const texture = gl.createTexture();
        textures.set(id, texture);
        gl.bindTexture(gl.TEXTURE_2D, texture);
        gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, w, h, 0, gl.RGBA, gl.UNSIGNED_BYTE, bytes);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
    }
    gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
    gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, gl.createBuffer());
    for (const [name, size, offset] of [["position", 2, 0], ["uv", 2, 8], ["color", 4, 16]]) {
        const location = gl.getAttribLocation(program, name);
        gl.enableVertexAttribArray(location);
        gl.vertexAttribPointer(location, size, gl.FLOAT, false, 32, offset);
    }
    for (const mesh of frame.meshes) {
        const texture = textures.get(mesh.texture);
        if (!texture) throw Error("Missing mesh texture");
        gl.bindTexture(gl.TEXTURE_2D, texture);
        const vertices = new Float32Array(mesh.vertices.length * 8);
        mesh.vertices.forEach(([x, y, u, v, color], i) =>
            vertices.set([x, y, u, v, ...color.map(c => c / 255)], i * 8));
        gl.bufferData(gl.ARRAY_BUFFER, vertices, gl.STREAM_DRAW);
        gl.bufferData(gl.ELEMENT_ARRAY_BUFFER, new Uint32Array(mesh.indices), gl.STREAM_DRAW);
        const [left, top, right, bottom] = mesh.clip.map((n, i) =>
            Math.max(0, Math.min(i % 2 ? height : width, Math.round(n * scale))));
        gl.scissor(left, height - bottom, right - left, bottom - top);
        gl.drawElements(gl.TRIANGLES, mesh.indices.length, gl.UNSIGNED_INT, 0);
    }
    const pixels = new Uint8Array(width * height * 4);
    gl.readPixels(0, 0, width, height, gl.RGBA, gl.UNSIGNED_BYTE, pixels);
    if (gl.isContextLost() || gl.getError() !== gl.NO_ERROR) throw Error("Frame replay failed");
    const visibleColors = new Set();
    for (let i = 0; i < pixels.length; i += 4 * 17) {
        if (pixels[i + 3] > 128) visibleColors.add(pixels[i] << 16 | pixels[i + 1] << 8 | pixels[i + 2]);
    }
    if (visibleColors.size < 8) throw Error("Blank or uniform UI frame");
    return canvas.toDataURL("image/png");
}
const data = document.getElementById("frame");
const output = document.querySelector("output");
try {
    const png = render(JSON.parse(atob(data.textContent)));
    output.textContent = png;
} catch (error) {
    output.textContent = "Render failed: " + error.message;
}
document.documentElement.replaceChildren(output);
</script>"""


def browser_executable():
    for vendor, name in (("Google/Chrome", "chrome"), ("Microsoft/Edge", "msedge")):
        for key in ("ProgramFiles", "ProgramFiles(x86)"):
            if root := os.environ.get(key):
                browser = Path(root) / vendor / "Application" / (name + ".exe")
                if browser.is_file():
                    return str(browser)
        if executable := shutil.which(name):
            return executable
    raise RuntimeError("A Chromium browser with WebGL 2 is required")


def render(browser, frame_path, preview, temp):
    if frame_path.stat().st_size > 16 * 1024 * 1024:
        raise ValueError(f"Oversized UI frame: {frame_path.name}")
    # The browser receives a short file URI. The payload cannot enter the
    # command line or close a script element, including in PR-generated data.
    encoded = base64.b64encode(frame_path.read_bytes()).decode("ascii")
    page = temp / "review.html"
    page.write_text(VIEWER.replace("FRAME_BASE64", encoded), encoding="utf-8")
    command = [
        browser, "--headless", "--no-first-run", "--disable-extensions", "--disable-background-networking",
        "--use-angle=swiftshader", "--enable-unsafe-swiftshader",
        "--user-data-dir=" + str(temp / ("profile-" + frame_path.stem)), "--dump-dom", page.as_uri(),
    ]
    result = subprocess.run(command, capture_output=True, timeout=90, check=True)
    image = re.search(rb"<output>data:image/png;base64,([A-Za-z0-9+/=]+)</output>", result.stdout)
    if not image:
        failure = re.search(rb"<output>(Render failed: [^<]{1,200})</output>", result.stdout)
        detail = failure[1].decode("utf-8", "replace") if failure else "browser returned no rendered frame"
        raise RuntimeError(f"{frame_path.name}: {detail}")
    png = base64.b64decode(image[1], validate=True)
    if png[:8] != b"\x89PNG\r\n\x1a\n" or not all(struct.unpack(">II", png[16:24])):
        raise ValueError(f"Invalid rendered PNG: {frame_path.name}")
    preview.write_bytes(png)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("frame_directory", type=Path)
    args = parser.parse_args()
    out = args.frame_directory / "previews"
    out.mkdir(exist_ok=True)
    browser = browser_executable()
    with tempfile.TemporaryDirectory(prefix="nl-ui-", ignore_cleanup_errors=True) as scratch:
        for name in FRAMES:
            render(browser, args.frame_directory / (name + ".json"), out / (name + ".png"), Path(scratch))
            print(f"Rendered {name}.png", flush=True)


if __name__ == "__main__":
    main()
