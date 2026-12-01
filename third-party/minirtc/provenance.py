"""Package precisely the source inputs of the DLL built in this hosted job."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

root = Path(os.environ["GITHUB_WORKSPACE"])
output = root / "out"
upstream = root / "upstream-minirtc"
registry = root / "xmake-packages"
adapter = root / "third-party/minirtc"
pin = json.loads((adapter / "UPSTREAM.json").read_text())
cache = Path(os.environ["XMAKE_PKG_CACHEDIR"])
installed = Path(os.environ["XMAKE_PKG_INSTALLDIR"])


def rev(tree):
    return subprocess.check_output(["git", "-C", tree, "rev-parse", "HEAD"], text=True).strip()


def git_files(tree):
    listing = subprocess.check_output(["git", "-C", tree, "ls-files", "-z", "--recurse-submodules"])
    return [Path(os.fsdecode(name)) for name in listing.split(b"\0") if name]


def metadata(path):
    with path.open("rb") as stream:
        return {"bytes": path.stat().st_size, "sha256": hashlib.file_digest(stream, "sha256").hexdigest()}


def license_files(source):
    roots = [source, *[p for p in sorted(source.iterdir()) if p.is_dir() and p.name != ".git"]]
    terms = set()
    for level in roots:
        # REUSE projects such as GLib point COPYING at LICENSES/LGPL-*.txt.
        # Windows archive extraction need not preserve that upstream symlink.
        for folder in (level / "LICENSES", level / "LICENCES"):
            if folder.is_dir():
                terms.update(p for p in folder.rglob("*") if p.is_file() and p.suffix.lower() in {"", ".txt", ".md", ".rst"})
        for p in sorted(level.glob("*")):
            if p.is_file() and re.fullmatch(r"(?:licen[sc]e|copying|copyright|notices?|patents)(?:[-._].+)?", p.name, re.I):
                terms.add(p)
    return sorted(terms)


def source_archives(directory):
    return [p for p in sorted(directory.iterdir()) if p.is_file() and p.name.lower().endswith(
        (".tar", ".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst", ".tgz", ".zip", ".7z", ".tar.lz"))]


if rev(upstream) != pin["revision"] or rev(registry) != pin["xmake_repo_revision"]:
    raise RuntimeError("source or build recipe revision differs from the checked-in pin")
if os.environ["RUNNER_ENVIRONMENT"] != "github-hosted":
    raise RuntimeError("hosted build provenance is required")

notices = [ (upstream / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8") ]
packages = set()
source_file = output / "minirtc-corresponding-source.tar.gz"
with tarfile.open(source_file, "w:gz", compresslevel=4) as archive:
    for part in git_files(upstream):
        if "nvcodec" not in part.parts:
            archive.add(upstream / part, "minirtc/" + part.as_posix(), recursive=False)
    archive.add(upstream / "nestlink", "minirtc/nestlink")
    archive.add(adapter, "adapter")
    # Include the immutable registry, including every applied package recipe and patch.
    with tempfile.TemporaryDirectory() as directory:
        recipes = Path(directory) / "xmake-packages.tar"
        subprocess.run(["git", "-C", registry, "archive", "--output", recipes, "HEAD"], check=True)
        archive.add(recipes, "xmake-packages.tar")
    for manifest in sorted(installed.glob("*/*/*/*/manifest.txt")):
        prefix = manifest.parent
        name, version = prefix.parent.parent.name, prefix.parent.name
        if (name, version) in packages:
            continue
        if not (prefix / "include").is_dir() and not any((prefix / "lib").glob("*.lib")):
            continue
        info = manifest.read_text(encoding="utf-8")
        if re.search(r'\bkind\s*=\s*"binary"', info):
            continue
        packages.add((name, version))
        destination = f"dependencies/{name}/{version}"
        archive.add(manifest, destination + "/xmake-manifest.txt")
        choices = list(cache.glob(f"*/{name[0]}/{name}/{version}/source"))
        if len(choices) != 1:
            raise RuntimeError(f"cannot identify the source checkout of {name} {version}")
        source = choices[0]
        downloads = source_archives(source.parent)
        if downloads:
            for dist in downloads:
                archive.add(dist, destination + "/" + dist.name)
        else:
            git_roots = [p.parent for p in [source / ".git", *source.glob("*/.git")] if p.exists()]
            if len(git_roots) != 1:
                raise RuntimeError(f"cannot identify a source distribution of {name} {version}")
            checkout = git_roots[0]
            for path in git_files(checkout):
                file = checkout / path
                if file.is_file():
                    archive.add(file, destination + "/source/" + path.as_posix(), recursive=False)
        terms = list(license_files(source))
        # Some release archives put a dedication or license in their public header/README.
        if not terms:
            alternatives = {"sqlite3": ["sqlite3.h"], "zlib": ["README", "zlib.h"], "ca-certificates": ["cacert.pem"]}
            for filename in alternatives.get(name, []):
                terms.extend(source.rglob(filename))
                if terms:
                    break
        if not terms:
            raise RuntimeError(f"cannot identify license material for {name} {version}")
        notices.append(f"\n## {name} {version}\n")
        for term in terms:
            data = term.read_bytes()
            archive.add(term, destination + "/licenses/" + term.relative_to(source).as_posix())
            if term.suffix.lower() in {".h", ".pem"}:
                data = b"\n".join(data.splitlines()[:40])
            notices.append(data.decode("utf-8", errors="replace"))
    expected = {"libnice", "libdatachannel", "glib", "libsoup", "gupnp", "gssdp", "gupnp-igd", "dav1d", "libopus", "openh264", "svt-av1"}
    missing = expected - {name for name, _ in packages}
    if missing:
        raise RuntimeError("missing linked source packages: " + ", ".join(sorted(missing)))
for name in ("thirdparty/webrtc/LICENSE", "thirdparty/webrtc/PATENTS", "src/inih/LICENSE"):
    notices.extend([f"\n## {name}\n", (upstream / name).read_text(encoding="utf-8")])
(output / "THIRD_PARTY_NOTICES.md").write_text("\n\n".join(notices), encoding="utf-8")
files = [source_file, output / "minirtc-browser-interop.json", output / "LICENSE", output / "THIRD_PARTY_NOTICES.md", output / "UPSTREAM.json",
         *sorted((output / "install/bin").glob("*.dll"))]
if not any(p.name.lower() == "nestlink_minirtc.dll" for p in files):
    raise RuntimeError("missing installed MiniRTC DLL")
origin = {"source_revision": os.environ["GITHUB_SHA"], "upstream_revision": rev(upstream),
          "run_id": os.environ["GITHUB_RUN_ID"], "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"],
          "runner_environment": os.environ["RUNNER_ENVIRONMENT"],
          "files": {p.relative_to(output).as_posix(): metadata(p) for p in files}}
(output / "origin.json").write_text(json.dumps(origin, indent=2) + "\n", encoding="utf-8")
