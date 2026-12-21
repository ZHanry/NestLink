"""Collect the license texts of the packages resolved for the WASM target."""
import json
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[1]
metadata = json.loads(subprocess.check_output([
    "cargo", "metadata", "--manifest-path", str(root / "browser-login/Cargo.toml"),
    "--format-version", "1", "--locked", "--offline", "--filter-platform", "wasm32-unknown-unknown",
]))
sections = {}
for pkg in metadata["packages"]:
    if not pkg["source"]:
        continue
    folder = Path(pkg["manifest_path"]).parent
    label = f"{pkg['name']} {pkg['version']} ({pkg['license']})"
    texts = [file.read_text(encoding="utf-8").strip() for file in sorted(folder.iterdir())
             if file.is_file() and file.name.lower().startswith(("license", "licence", "copying", "notice", "copyright"))]
    if not texts:
        # Some dual-licensed crates publish the expression without the text.
        if "Apache-2.0" not in pkg["license"] or " AND " in pkg["license"]:
            raise RuntimeError(f"Please supply the license for {label}")
        texts = [(root / "LICENSE").read_text(encoding="utf-8").strip()]
    for text in texts:
        sections.setdefault(text, []).append(label)
with (root / "build/login/NOTICE.txt").open("w", encoding="utf-8", newline="\n") as file:
    for text, packages in sections.items():
        file.write("\n".join(packages) + "\n\n" + text + "\n\n")
