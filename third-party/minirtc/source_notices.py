"""Read original license bytes from Xmake's source cache or its release archive."""
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tarfile
import zipfile


def notice_path(raw):
    path = PurePosixPath(raw)
    if path.is_absolute() or ".." in path.parts or "\\" in raw or ":" in raw:
        return False
    if re.fullmatch(r"(?:licen[sc]e|copying|copyright|notices?|patents)(?:[-._].+)?", path.name, re.I):
        return True
    return (any(part.casefold() in {"licenses", "licences"} for part in path.parts[:-1])
            and path.suffix.casefold() in {"", ".txt", ".md", ".rst"})


def archive_notices(dist):
    """Read ordinary files only. Archive member names never become filesystem paths."""
    if dist.suffix.lower() == ".zip":
        with zipfile.ZipFile(dist) as source:
            for item in source.infolist():
                if not item.is_dir() and not stat.S_ISLNK(item.external_attr >> 16) and notice_path(item.filename):
                    yield item.filename, source.read(item)
    elif dist.name.lower().endswith((".tar.zst", ".tar.lz", ".7z")):
        # Windows ships bsdtar/libarchive for these formats outside Python 3.11.
        listing = subprocess.check_output(["tar", "-tf", dist], encoding="utf-8")
        for name in listing.splitlines():
            if not name.endswith("/") and notice_path(name):
                data = subprocess.check_output(["tar", "-xOf", dist, "--", name])
                if data:
                    yield name, data
    else:
        with tarfile.open(dist, "r|*") as source:
            for item in source:
                if item.isfile() and notice_path(item.name):
                    yield item.name, source.extractfile(item).read()


def original_notices(source, downloads, package):
    # Xmake may wrap a release in additional source directories. Walk the actual
    # source without descending into Git metadata or relying on a wrapper depth.
    terms = {}
    for directory, dirs, files in os.walk(source):
        dirs[:] = sorted(name for name in dirs if name not in {".git", ".xmake"})
        for name in sorted(files):
            path = Path(directory) / name
            relative = path.relative_to(source).as_posix()
            if notice_path(relative) and path.is_file() and not path.is_symlink():
                data = path.read_bytes()
                if data:
                    terms[relative] = data
    if not terms:
        for dist in downloads:
            for name, data in archive_notices(dist):
                if data:
                    key = f"{dist.name}/{PurePosixPath(name).as_posix()}"
                    if key in terms and terms[key] != data:
                        raise ValueError(f"ambiguous source notice {key}")
                    terms[key] = data
    if not terms:
        alternatives = {"sqlite3": ["sqlite3.h"], "zlib": ["README", "zlib.h"], "ca-certificates": ["cacert.pem"]}
        for name in alternatives.get(package, []):
            for path in sorted(source.rglob(name)):
                if path.is_file() and not path.is_symlink():
                    terms[path.relative_to(source).as_posix()] = path.read_bytes()
            if terms:
                break
    return sorted(terms.items())
