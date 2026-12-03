"""Development candidate integrity and separation from production release trust."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import tempfile
import textwrap
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("candidate_producer_test", ROOT / "scripts/refactor-candidate-producer.py")
P = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(P)
SOURCE = "1" * 40


class CandidateTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="candidate-contract-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.original_clean = P.clean_source
        self.clean = patch.object(P, "clean_source").start()
        self.addCleanup(patch.stopall)
        patch.dict(os.environ, {"GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "2"}).start()
        self.cohort_path = self.root / "cohort/candidate-cohort.json"
        index = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": [
            {"digest": "sha256:" + digit * 64, "size": 100, "platform": {"os": "linux", "architecture": architecture}}
            for digit, architecture in (("2", "amd64"), ("3", "arm64"))]}
        P.write_json(self.cohort_path.parent / "oci-base-index.json", index)
        self.value = {"schema_version": 1, "kind": "nestlink-development-candidate",
                      "repository_node_id": P.REPOSITORY_ID, "version": P.VERSION,
                      "product": "NestLink", "repository": P.REPOSITORY,
                      "configuration_sha256": P.digest(ROOT / "config/candidate-producer.json"),
                      "source_revision": SOURCE, "sequence": 1, "run_id": 123, "run_attempt": 2,
                      "source_epoch": 1700000000, "oci_base": "ubuntu:24.04@sha256:" + P.digest(self.cohort_path.parent / "oci-base-index.json"),
                      "signing": P.SIGNING, "production_update_eligible": False,
                      "final_user_acceptance": "pending", "required_parts": sorted(P.EXPECTED),
                      "required_roles": sorted(P.CURRENT_ROLES)}
        P.write_json(self.cohort_path, self.value)
        self.bundle = self.root / "parts-bundle"

    def write(self, path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
        return path

    def make_part(self, name):
        artifacts = []
        for role in sorted(P.EXPECTED[name]):
            raw = {"packages": [], "relationships": []} if role == "sbom-input" else (role + " fixture").encode()
            path = self.write(self.bundle / "files" / (role + ".bin"), raw)
            artifacts.append(P.record(self.bundle, path, role, SOURCE))
        payload = []
        if name in P.NATIVE:
            for role in P.NATIVE[name][2]:
                path = self.write(self.bundle / "native" / name / ("nestlink-" + role), (name + role).encode())
                payload.append(P.record(self.bundle, path, "native-" + name + "-" + role, SOURCE))
        libraries = {}
        if name == "windows-x64":
            for filename in ("nestlink_minirtc.dll", "fixture-dependency.dll"):
                path = self.write(self.bundle / "native" / P.NATIVE[name][1] / filename, filename.encode())
                library = P.record(self.bundle, path, "native-windows-x64-library-" + filename, SOURCE)
                payload.append(library)
                libraries["install/bin/" + filename] = {key: library[key] for key in ("bytes", "sha256")}
        evidence = []
        for filename in sorted(P.EVIDENCE[name]):
            raw = {"fixture": name}
            if filename == name + "-readback.json" and name.startswith("oci-"):
                raw = {"manifest_digest": "sha256:" + "4" * 64,
                       "os_packages": [{"name": "libc6", "version": "2.39-fixture", "source": "glibc"}]}
            if filename == "minirtc-origin.json":
                raw = {"files": libraries, "xmake_packages": [
                    {"name": "fixture-ice", "version": "2.0", "manifest_sha256": "3" * 64}]}
            path = self.write(self.bundle / "evidence" / filename, raw)
            evidence.append(P.record(self.bundle, path, "evidence-" + filename.replace(".", "-"), SOURCE))
        receipt = {"schema_version": 1, "kind": "nestlink-development-candidate-part", "part": name,
                   "cohort_sha256": P.digest(self.cohort_path), "source_revision": SOURCE,
                   "artifacts": artifacts, "payload": payload, "evidence": evidence}
        self.write(self.bundle / "parts" / (name + ".json"), receipt)
        return receipt

    def parts(self):
        return {name: self.make_part(name) for name in P.EXPECTED}

    def test_preflight_needs_no_production_secret_and_preserves_base_index(self):
        output = self.root / "preflight"
        args = argparse.Namespace(source=SOURCE, sequence=1, run_id=123, run_attempt=2,
                                  oci_base=self.value["oci_base"], oci_index=self.cohort_path.parent / "oci-base-index.json", output=output)
        with patch.object(P.TOOLS, "run", return_value=b"1700000000\n"), patch.dict(os.environ, {}, clear=True):
            P.preflight(args)
        actual = P.cohort(output / "candidate-cohort.json")
        self.assertEqual(actual, self.value)
        self.assertEqual(P.digest(output / "oci-base-index.json"), args.oci_base.rsplit(":", 1)[1])
        self.assertFalse(actual["production_update_eligible"])
        self.assertEqual(set(actual["signing"]), {"windows", "linux_update", "oci"})

    def test_cohort_rejects_production_claims_missing_platforms_or_other_ci_execution(self):
        for field, invalid in (("signing", {**P.SIGNING, "windows": "passed"}),
                               ("production_update_eligible", True),
                               ("required_parts", ["windows-x64"]), ("required_roles", []),
                               ("repository_node_id", "R_kgDOTz-mRQ"),
                               ("version", "15.0.0"),
                               ("final_user_acceptance", "passed"), ("run_id", 999)):
            self.write(self.cohort_path, {**self.value, field: invalid})
            with self.subTest(field=field), self.assertRaises(ValueError):
                P.cohort(self.cohort_path)

    def test_base_proof_rejects_tamper_and_single_architecture(self):
        index = self.cohort_path.parent / "oci-base-index.json"
        index.write_bytes(index.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "digest"):
            P.cohort(self.cohort_path)
        data = json.loads(index.read_bytes())
        data["manifests"] = data["manifests"][:1]
        self.write(index, data)
        with self.assertRaises(ValueError):
            P.oci_index(index, "ubuntu:24.04@sha256:" + P.digest(index))

    def test_no_part_or_windows_setup_role_can_be_omitted(self):
        self.parts()
        windows = self.bundle / "parts/windows-x64.json"
        saved = windows.read_bytes()
        windows.unlink()
        with self.assertRaises(OSError):
            P.read_parts(self.cohort_path, self.bundle)
        windows.write_bytes(saved)
        receipt = json.loads(saved)
        receipt["artifacts"] = receipt["artifacts"][:1]
        self.write(windows, receipt)
        with self.assertRaisesRegex(ValueError, "platform/ABI"):
            P.read_parts(self.cohort_path, self.bundle)

    def test_cross_source_and_changed_bytes_are_rejected(self):
        receipt = self.make_part("web")
        part_path = self.bundle / "parts/web.json"
        for changed in ({**receipt, "source_revision": "2" * 40},
                        {**receipt, "cohort_sha256": "3" * 64}):
            self.write(part_path, changed)
            with self.assertRaisesRegex(ValueError, "source/cohort"):
                P.read_parts(self.cohort_path, self.bundle, {"web"})
        self.write(part_path, receipt)
        artifact = self.bundle / receipt["artifacts"][0]["path"]
        artifact.write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "bytes changed"):
            P.read_parts(self.cohort_path, self.bundle, {"web"})

    def test_native_payload_missing_executable_is_rejected(self):
        receipt = self.make_part("linux-arm64")
        receipt["payload"].pop()
        self.write(self.bundle / "parts/linux-arm64.json", receipt)
        with self.assertRaisesRegex(ValueError, "executable matrix"):
            P.read_parts(self.cohort_path, self.bundle, {"linux-arm64"})

    def test_native_materials_cannot_omit_a_shipped_minirtc_dependency(self):
        receipt = self.make_part("windows-x64")
        receipt["payload"] = [item for item in receipt["payload"] if not item["path"].endswith("fixture-dependency.dll")]
        self.write(self.bundle / "parts/windows-x64.json", receipt)
        with self.assertRaisesRegex(ValueError, "native library"):
            P.read_parts(self.cohort_path, self.bundle, {"windows-x64"})

    def test_collision_traversal_and_unrecorded_oci_provenance_are_rejected(self):
        receipt = self.make_part("windows-x64")
        first, second = receipt["artifacts"]
        receipt["artifacts"][1] = {**first, "id": second["id"], "role": second["role"]}
        self.write(self.bundle / "parts/windows-x64.json", receipt)
        with self.assertRaisesRegex(ValueError, "collide"):
            P.read_parts(self.cohort_path, self.bundle, {"windows-x64"})
        receipt["artifacts"][1] = {**second, "path": "../escape.exe"}
        self.write(self.bundle / "parts/windows-x64.json", receipt)
        with self.assertRaises(ValueError):
            P.read_parts(self.cohort_path, self.bundle, {"windows-x64"})
        oci = self.make_part("oci-x64")
        oci["evidence"] = [item for item in oci["evidence"] if not item["path"].endswith("-readback.json")]
        self.write(self.bundle / "parts/oci-x64.json", oci)
        with self.assertRaisesRegex(ValueError, "provenance"):
            P.read_parts(self.cohort_path, self.bundle, {"oci-x64"})

    def test_source_must_match_head_and_remain_clean(self):
        for head, status in (("2" * 40, b""), (SOURCE, b" M Cargo.toml\n"), (SOURCE, b"?? unknown.txt\n")):
            with self.subTest(head=head, status=status), patch.object(P.TOOLS, "run", side_effect=[head.encode(), status]), self.assertRaises(ValueError):
                self.original_clean(SOURCE, P.VERSION)

    def test_new_rc_source_version_is_unified_and_protocol_namespace_is_independent(self):
        source = self.root / "source-fixture"
        source.mkdir()
        (source / "Cargo.toml").write_text('[workspace.package]\nversion="1.0.0-rc.2"\n[workspace.dependencies]\nnestlink-fixture={path="crates/fixture",version="=1.0.0-rc.2"}\n', encoding="utf-8")
        self.write(source / "compatibility.json", {"version": P.VERSION, "namespace": "v15"})
        self.write(source / "protocol-spec/contract.json", {"product_version": P.VERSION, "namespace": "v15"})
        metadata = source / "protocol-spec/openapi.json"
        self.write(metadata, {"info": {"version": P.VERSION}})
        with patch.object(P, "ROOT", source), patch.object(P.TOOLS, "run", side_effect=[SOURCE.encode(), b""]):
            self.original_clean(SOURCE, P.VERSION)
        self.write(metadata, {"info": {"version": "15.0.0"}})
        with patch.object(P, "ROOT", source), patch.object(P.TOOLS, "run", side_effect=[SOURCE.encode(), b""]), self.assertRaisesRegex(ValueError, "version metadata"):
            self.original_clean(SOURCE, P.VERSION)

    def test_zip_readback(self):
        inputs = self.root / "archive-input"
        self.write(inputs / "nested/run", b"executable fixture")
        self.write(inputs / "readme.txt", b"candidate")
        output = self.root / "material.zip"
        P.zip_tree(inputs, output, self.value["source_epoch"])
        with zipfile.ZipFile(output) as archive:
            self.assertEqual(archive.read("nested/run"), b"executable fixture")
            self.assertEqual(set(archive.namelist()), {"nested/run", "readme.txt"})

    def pe_fixture(self, machine=0x014c, magic=0x010b, subsystem=2, characteristics=0x0102):
        raw = bytearray(64 + 24 + 224)
        raw[:2] = b"MZ"
        raw[60:64] = (64).to_bytes(4, "little")
        raw[64:68] = b"PE\0\0"
        raw[68:70] = machine.to_bytes(2, "little")
        raw[84:86] = (224).to_bytes(2, "little")
        raw[86:88] = characteristics.to_bytes(2, "little")
        raw[88:90] = magic.to_bytes(2, "little")
        raw[156:158] = subsystem.to_bytes(2, "little")
        return bytes(raw)

    def test_inno6_bootstrap_requires_x86_pe32_gui_and_payload_checker_stays_x64(self):
        path = self.write(self.root / "bootstrap.exe", self.pe_fixture())
        P.inno6_bootstrap_x86(path)
        with self.assertRaisesRegex(ValueError, "not x64"):
            P.TOOLS.pe_x64(path)
        for raw in (b"MZ", b"not a PE" + bytes(320), self.pe_fixture(machine=0x8664, magic=0x020b),
                    self.pe_fixture(machine=0xaa64), self.pe_fixture(magic=0x020b),
                    self.pe_fixture(subsystem=3), self.pe_fixture(characteristics=0x2102),
                    self.pe_fixture(characteristics=0), self.pe_fixture()[:-1]):
            with self.subTest(header=raw[:90]):
                path.write_bytes(raw)
                with self.assertRaises(ValueError):
                    P.inno6_bootstrap_x86(path)
        for position, raw in ((60, (32).to_bytes(4, "little")), (60, (1024 * 1024 + 1).to_bytes(4, "little")),
                              (64, b"NOPE"), (84, (240).to_bytes(2, "little"))):
            mutated = bytearray(self.pe_fixture())
            mutated[position:position + len(raw)] = raw
            path.write_bytes(mutated)
            with self.subTest(position=position), self.assertRaises(ValueError):
                P.inno6_bootstrap_x86(path)

    def test_both_setup_roles_check_the_inno_bootstrap_after_compilation(self):
        payload = self.root / "payload"
        payload.mkdir()
        for role, privileged in (("desktop", "0"), ("privileged", "1")):
            output = self.root / (role + ".exe")
            def compile_fixture(command):
                self.assertIn("/DPrivileged=" + privileged, command)
                output.write_bytes(self.pe_fixture())
            with self.subTest(role=role), patch.object(P, "execute", side_effect=compile_fixture):
                P.setup_candidate(payload, output, role, P.VERSION, "owned-fixture-ISCC")
            with patch.object(P, "execute", side_effect=lambda command: output.write_bytes(self.pe_fixture(machine=0x8664, magic=0x020b))):
                with self.assertRaisesRegex(ValueError, "x86 PE32"):
                    P.setup_candidate(payload, output, role, P.VERSION, "owned-fixture-ISCC")

    def test_minirtc_runtime_and_source_must_match_this_build(self):
        source = self.root / "engine"
        upstream = P.read_json(ROOT / "third-party/minirtc/UPSTREAM.json")
        dll = "install/bin/nestlink_minirtc.dll"
        files = {
            dll: self.pe_fixture(machine=0x8664, magic=0x020b),
            P.MINIRTC_SOURCE: b"owned fixture corresponding sources",
            "UPSTREAM.json": json.dumps(upstream).encode(),
            "LICENSE": b"owned license fixture", "THIRD_PARTY_NOTICES.md": b"owned notice fixture",
        }
        origin = {"source_revision": SOURCE, "upstream_revision": upstream["revision"],
                  "run_id": 123, "run_attempt": 2, "runner_environment": "github-hosted", "files": {}}
        cases = []
        for video, prefer, codec in [(False, False, None), (True, False, None),
                                    (True, True, "AV1"), (True, True, "H264")]:
            cases.append({"video": video, "prefer_av1": prefer, "receiver_codec": codec,
                          "offered_codecs": ["AV1", "H264"] if prefer else ["H264"] if video else [],
                          "selected_pair_locked": True, "sctp": "connected", "file_bytes": 4,
                          "sent_sha256": "a" * 64, "browser_sha256": "a" * 64, "native_echo_sha256": "a" * 64,
                          "tracks": int(video), "transceivers": int(video), "frames_rendered": 4 * int(video),
                          "frames_decoded": 3 * int(video), "packets_received": 7 * int(video),
                          "profile": "balanced" if video else "file-only-rejected", "low_rendered": 2 * int(video),
                          "low_min_input_interval_ms": 67 * int(video),
                          "width": 320 * int(video), "height": 180 * int(video), "left_luma": 32,
                          "right_luma": 208, "codec": "video/" + (codec or "H264") if video else None})
        receipt = {"passed": True, "schema_version": 1, "source_revision": SOURCE,
                   "run_id": 123, "run_attempt": 2, "dll_sha256": hashlib.sha256(files[dll]).hexdigest(),
                   "browsers": {brand: {"version": "fixture", "cases": cases} for brand in ("chrome", "msedge")}}
        files[P.MINIRTC_INTEROP] = json.dumps(receipt).encode()
        for name, content in files.items():
            path = self.write(source / name, content)
            origin["files"][name] = {"bytes": len(content), "sha256": P.digest(path)}
        self.write(source / "origin.json", origin)
        staged, evidence = self.root / "payload", self.root / "proof"
        self.assertEqual(P.stage_minirtc(source, staged, evidence, self.value), [staged / "nestlink_minirtc.dll"])
        self.assertEqual((staged / "nestlink_minirtc.dll").read_bytes(), files[dll])
        self.assertEqual((evidence / P.MINIRTC_SOURCE).read_bytes(), files[P.MINIRTC_SOURCE])
        self.assertEqual((evidence / P.MINIRTC_INTEROP).read_bytes(), files[P.MINIRTC_INTEROP])
        cases[2]["codec"] = "video/H264"
        with self.assertRaisesRegex(ValueError, "selected codec"):
            P.verify_browser_interop(receipt, origin, receipt["dll_sha256"])
        origin["source_revision"] = "2" * 40
        self.write(source / "origin.json", origin)
        with self.assertRaisesRegex(ValueError, "different source"):
            P.stage_minirtc(source, self.root / "stale", self.root / "stale-proof", self.value)

    def test_original_command_owner_retains_exit_code_for_installation_diagnostics(self):
        output = self.root / "candidate-command.log"
        command = [sys.executable, "-c", "import sys; print('owned-candidate-output'); sys.exit(7)"]
        with output.open("wb") as log:
            code = P.execute(command, stdout=log, stderr=P.subprocess.STDOUT, timeout=10, check=False)
        self.assertEqual(code, 7)
        self.assertEqual(output.read_bytes().splitlines(), [b"owned-candidate-output"])
        with self.assertRaisesRegex(ValueError, "Candidate build command failed"):
            P.execute(command, stdout=P.subprocess.DEVNULL, stderr=P.subprocess.DEVNULL, timeout=10)

    def test_each_native_windows_payload_still_rejects_x86_before_packaging(self):
        inputs = self.root / "windows-input"
        roles = P.NATIVE["windows-x64"][2]
        supplier = SimpleNamespace(verify_receipt=lambda *args: None)
        for rejected_role in roles:
            for role in roles:
                self.write(inputs / ("nestlink-" + role + ".exe"),
                           self.pe_fixture() if role == rejected_role else self.pe_fixture(machine=0x8664, magic=0x020b))
            args = argparse.Namespace(cohort=self.cohort_path, input=inputs, output=self.root / ("wrong-payload-" + rejected_role),
                                      target="windows-x64", codec_prefix=self.root / "unused-codec", iscc="must-not-run")
            with self.subTest(role=rejected_role), patch.object(P, "module", return_value=supplier), patch.object(P, "setup_candidate") as setup:
                with self.assertRaisesRegex(ValueError, "not x64"):
                    P.collect_native(args)
                setup.assert_not_called()











    def test_real_symlink_cannot_be_archived(self):
        inputs = self.root / "linked-input"
        self.write(inputs / "target", b"must not duplicate")
        try:
            (inputs / "link").symlink_to(inputs / "target")
        except OSError:
            self.skipTest("Host lacks symbolic-link creation permission")
        with self.assertRaises(ValueError):
            P.zip_tree(inputs, self.root / "linked.zip", self.value["source_epoch"])

    @unittest.skipUnless(shutil.which("dpkg-deb"), "Requires native Debian packaging tools")
    def test_actual_deb_rc_version_and_isolated_files(self):
        inputs = self.root / "linux-input"
        self.write(inputs / "nestlink-server", b"server fixture bytes")
        output = self.root / "candidate.deb"
        site = self.root / "web-input"
        self.write(site / "index.html", b"same-origin Web entry")
        self.write(site / "app.wasm", b"same-source wasm")
        archive = self.root / "web.tar.gz"
        P.TOOLS.pack_tree(site, archive, self.value["source_epoch"])
        P.deb_candidate(inputs, output, "server", "arm64", self.value, archive)
        fields = P.TOOLS.run(["dpkg-deb", "--field", output, "Version", "Architecture", "Package"]).decode()
        self.assertIn("Version: 1.0.0~rc.2", fields)
        self.assertIn("Architecture: arm64", fields)
        self.assertIn("Package: nestlink-rc-server", fields)
        extracted = self.root / "installed"
        P.TOOLS.run(["dpkg-deb", "--extract", output, extracted])
        self.assertEqual((extracted / "opt/nestlink-rc/server/nestlink-server").read_bytes(), b"server fixture bytes")
        for name in ("index.html", "app.wasm"):
            self.assertEqual((extracted / "opt/nestlink-rc/server/web" / name).read_bytes(),
                             (site / name).read_bytes())
        self.assertTrue((extracted / "opt/nestlink-rc/server/nestlink-server").stat().st_mode & 0o111)
        self.assertFalse((extracted / "etc/systemd").exists())

    @unittest.skipUnless(shutil.which("dpkg-deb"), "Requires native Debian packaging tools")
    def test_actual_headless_network_deb_contains_only_ordinary_daemon_without_activation(self):
        inputs = self.root / "linux-network-input"
        self.write(inputs / "nestlink-daemon", b"headless network fixture bytes")
        for architecture in ("amd64", "arm64"):
            with self.subTest(architecture=architecture):
                output = self.root / ("network-" + architecture + ".deb")
                P.deb_candidate(inputs, output, "network", architecture, self.value)
                fields = P.TOOLS.run(["dpkg-deb", "--field", output, "Architecture", "Package", "Depends"]).decode()
                self.assertIn("Architecture: " + architecture, fields)
                self.assertIn("Package: nestlink-rc-network", fields)
                self.assertIn("libpipewire-0.3-0", fields)
                extracted = self.root / ("network-installed-" + architecture)
                P.TOOLS.run(["dpkg-deb", "--extract", output, extracted])
                executable = extracted / "opt/nestlink-rc/network/nestlink-daemon"
                self.assertEqual(executable.read_bytes(), b"headless network fixture bytes")
                self.assertTrue(executable.stat().st_mode & 0o111)
                self.assertFalse((extracted / "etc").exists())
                self.assertFalse((extracted / "var").exists())
                self.assertFalse((extracted / "opt/nestlink-rc/server").exists())
                control = self.root / ("network-control-" + architecture)
                P.TOOLS.run(["dpkg-deb", "--control", output, control])
                self.assertEqual({path.name for path in control.iterdir()}, {"control"})

    def test_hashed_trunk_stylesheets_are_accepted_and_missing_references_rejected(self):
        inputs = self.root / "web"
        self.write(inputs / "index.html", b'<link rel="stylesheet" href="/nestlink-cafef00d.css"><script type="module">import "./app.js";</script>')
        css = self.write(inputs / "nestlink-cafef00d.css", b"body{color:black}")
        self.write(inputs / "app.js", b"// bootstrap")
        self.write(inputs / "app.wasm", b"\x00asm")
        args = argparse.Namespace(cohort=self.cohort_path, input=inputs, output=self.root / "web-output")
        with patch.object(P.TOOLS, "tool_facts", return_value=[{"tool": "fixture"}]):
            P.collect_web(args)
        self.assertIn("web", P.read_parts(self.cohort_path, args.output, {"web"})[1])
        css.unlink()
        args.output = self.root / "web-missing-css"
        with self.assertRaises(OSError):
            P.collect_web(args)

    def test_freeze_keeps_every_role_and_all_user_acceptance_pending(self):
        self.parts()
        output = self.root / "frozen"
        P.freeze(argparse.Namespace(cohort=self.cohort_path, bundle=self.bundle, output=output, acceptance_evidence=None))
        manifest = P.read_json(output / "candidate-build-manifest.json")
        self.assertEqual({item["role"] for item in manifest["artifacts"]}, P.CURRENT_ROLES)
        self.assertEqual(len(manifest["artifacts"]), 16)
        self.assertFalse(manifest["production_update_eligible"])
        self.assertEqual(manifest["user_full_functional_acceptance"], "pending")
        for artifact in manifest["artifacts"]:
            self.assertEqual(artifact["source_revision"], SOURCE)
            P.verify_record(output, artifact, SOURCE)
        self.assertEqual(manifest["repository_node_id"], "R_kgDOVNHMvg")
        self.assertEqual(manifest["version"], "1.0.0-rc.2")
        self.assertEqual(manifest["product"], "NestLink")
        self.assertEqual({path.name for path in output.iterdir()}, {"files", "candidate-build-manifest.json"})
        self.assertEqual(len(manifest["acceptance_cases"]), 21)
        self.assertTrue(all(item["status"] == "pending" for item in manifest["acceptance_cases"]))
        self.assertIn("90-minute-soak", {item["id"] for item in manifest["acceptance_cases"]})
        self.assertNotIn("72-hour-soak", {item["id"] for item in manifest["acceptance_cases"]})
        with zipfile.ZipFile(output / "files/NestLink-candidate-materials.zip") as archive:
            self.assertEqual(P.digest(self.cohort_path.parent / "oci-base-index.json"), hashlib.sha256(archive.read("oci-base-index.json")).hexdigest())
            self.assertTrue(any(name.startswith("native/linux-arm64/") for name in archive.namelist()))
            native = P.read_json(output / "files/NestLink-candidate-native-payload.json")["artifacts"]
            libraries = [item for item in native if item["path"].endswith(".dll")]
            self.assertEqual(len(libraries), 2)
            for library in libraries:
                self.assertEqual(hashlib.sha256(archive.read(library["path"])).hexdigest(), library["sha256"])
        sbom = P.read_json(output / "files/NestLink-candidate-sbom.spdx.json")
        dependency = next(package for package in sbom["packages"] if package["name"] == "fixture-ice")
        self.assertIn("dependencies/fixture-ice/2.0/", dependency["sourceInfo"])
        self.assertIn({"spdxElementId": dependency["SPDXID"], "relationshipType": "BUILD_DEPENDENCY_OF",
                       "relatedSpdxElement": "SPDXRef-MiniRTC"}, sbom["relationships"])
        payload = P.read_json(output / "files/NestLink-candidate-native-payload.json")
        self.assertEqual(payload["purpose"], "development-candidate-native-payload")
        self.assertFalse(payload["production_update_eligible"])

    def test_freeze_refuses_existing_or_source_tree_outputs(self):
        self.parts()
        for output in (self.bundle, ROOT / "candidate-output-forbidden"):
            with self.subTest(output=output), self.assertRaises(ValueError):
                P.freeze(argparse.Namespace(cohort=self.cohort_path, bundle=self.bundle, output=output, acceptance_evidence=None))

    def test_workflow_preserves_matrix_bounds_and_has_no_publication_or_secrets(self):
        workflow = (ROOT / ".github/workflows/v15-candidate-build.yml").read_text(encoding="utf-8")
        for platform in ("windows-2022", "ubuntu-24.04", "ubuntu-24.04-arm"):
            self.assertIn(platform, workflow)
        limits = re.findall(r"timeout-minutes: ([0-9]+)", workflow)
        self.assertEqual(len(limits), 5)
        self.assertTrue(all(0 < int(limit) <= 90 for limit in limits))
        self.assertNotIn("secrets.", workflow)
        self.assertNotIn("contents: write", workflow)
        # Exercise the binary DLL shipped by this producer with the real SDK
        # peers. The normal quality matrix continues to run before packaging.
        check = "scripts/acceptance/minirtc-product.ps1"
        self.assertIn("./" + check + " -RuntimeDirectory", workflow)
        product = (ROOT / check).read_text(encoding="utf-8")
        self.assertIn("--files-only --require-minirtc-host-offer", product)
        self.assertEqual(re.findall(r"^\s*(cargo test[^\n]+)$", product, re.MULTILINE), [
            "cargo test --release --locked --target $env:RUST_TARGET -p nestlink-sdk --test native_session "
            "-- --ignored --exact packaged_minirtc_native_endpoints_prove_and_exchange_authorized_frames --nocapture"
        ])
        self.assertNotIn("refactor-release-publish.py", workflow)
        self.assertNotIn("R_kgDOTz-mRQ", workflow)
        self.assertNotIn("ZHanry/home-tunnel", workflow)
        self.assertIn("R_kgDOVNHMvg", workflow)
        self.assertIn('"--locked=true"', workflow)
        self.assertNotIn("apps/android", workflow)
        self.assertNotIn("gradle", workflow)
        # Local reusable workflows execute at the candidate commit. Their
        # external actions must meet the same immutable-reference requirement.
        local_workflow = "./.github/workflows/minirtc-windows.yml"
        references = re.findall(r"uses: ([^\s]+)", workflow)
        self.assertEqual(references.count(local_workflow), 1)
        references.remove(local_workflow)
        minirtc = (ROOT / local_workflow).read_text(encoding="utf-8")
        self.assertIn("workflow_call:", minirtc)
        references.extend(re.findall(r"uses: ([^\s]+)", minirtc))
        for reference in references:
            self.assertRegex(reference, r"@[0-9a-f]{40}$")
        # Compile every embedded Python action without executing CI commands.
        lines, blocks = workflow.splitlines(), []
        for index, line in enumerate(lines):
            if line.strip() != "shell: python":
                continue
            cursor = index + 1
            while lines[cursor] != "        run: |":
                cursor += 1
            cursor += 1
            block = []
            while cursor < len(lines) and (lines[cursor].startswith("          ") or not lines[cursor]):
                block.append(lines[cursor])
                cursor += 1
            blocks.append("\n".join(block) + "\n")
        self.assertGreaterEqual(len(blocks), 8)
        for index, block in enumerate(blocks):
            compile(textwrap.dedent(block), "candidate-workflow-python-" + str(index), "exec")


if __name__ == "__main__":
    unittest.main()
