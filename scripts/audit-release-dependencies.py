"""Audit the locked product graphs with the upstream dalek workaround tied to the release inputs."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib


def audit(executable, offline):
    version = tomllib.loads(Path("rust-toolchain.toml").read_text())["toolchain"]["channel"]
    compiler = subprocess.check_output(["rustc", "-vV"], text=True).splitlines()
    if version != "1.96.0" or f"release: {version}" not in compiler:
        raise ValueError("The reviewed curve25519-dalek configuration requires the pinned stable compiler")
    if any(os.environ.get(key) for key in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_BOOTSTRAP", "CARGO_BUILD_RUSTFLAGS")):
        raise ValueError("Unexpected compiler override for the reviewed stable build")
    config = tomllib.loads(Path(".cargo/config.toml").read_text())
    flags = config["target"]['cfg(target_arch = "x86_64")']["rustflags"]
    if flags != ["--cfg", 'curve25519_dalek_backend="serial"']:
        raise ValueError("Reviewed x86_64 dalek backend selection changed")

    shell = Path("apps/shell/Cargo.toml")
    manifests = [Path("Cargo.toml"), Path("scripts/fixtures/browser-native-host/Cargo.toml"), shell]
    for manifest in manifests:
        packages = tomllib.loads(manifest.with_name("Cargo.lock").read_text())["package"]
        dalek = [(p["version"], p.get("source"), p.get("checksum")) for p in packages if p["name"] == "curve25519-dalek"]
        if dalek != [("4.1.3", "registry+https://github.com/rust-lang/crates.io-index",
                      "97fb8b7c4503de7d6ae7b42ab72a5a59857b4c937ec27a3d4539dba95b5ab2be")]:
            raise ValueError(f"Re-review the dalek dependency in {manifest}")

    # https://rustsec.org/advisories/RUSTSEC-2026-0620 documents both stable and serial as workarounds.
    # cargo-deny matches advisories by version, independent of the compiled backend.
    # Only grant this advisory exception after verifying the exact source, compiler and workaround.
    policy = Path("deny.toml").read_text()
    marker = "ignore = ["
    if policy.count(marker) != 1:
        raise ValueError("Review the advisory policy layout")
    exception = '{ id = "RUSTSEC-2026-0620", reason = "Reviewed stable 4.1.3 serial backend excludes AVX-512" },'
    with tempfile.TemporaryDirectory() as directory:
        checked = Path(directory) / "deny.toml"
        checked.write_text(policy.replace(marker, marker + "\n    " + exception))
        for manifest in manifests:
            command = [executable, "--manifest-path", str(manifest), "--locked", "--all-features", "--config", str(checked)]
            if offline:
                command.append("--offline")
            # cargo-deny accepts one target per invocation. Audit both the host
            # and the UI graph and fail closed if either invocation fails.
            targets = ("x86_64-pc-windows-msvc", "wasm32-unknown-unknown") if manifest == shell else (None,)
            for target in targets:
                platform = ["--workspace", "--target", target] if target else []
                subprocess.run([*command, *platform, "check", "--hide-inclusion-graph"], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--audit-executable", default="cargo-deny")
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args()
    audit(args.audit_executable, args.offline)
