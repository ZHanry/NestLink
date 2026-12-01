from io import BytesIO
from pathlib import Path
import tarfile
import tempfile
import unittest
import zipfile

from source_notices import original_notices


class OriginalNoticeTests(unittest.TestCase):
    def test_nested_glib_reuse_material_survives_excluded_copying(self):
        with tempfile.TemporaryDirectory() as location:
            source = Path(location)
            folder = source / "wrapper" / "glib-2.84.1" / "LICENSES"
            folder.mkdir(parents=True)
            materials = {"LGPL-2.1-or-later.txt": b"grant\r\n", "MIT.txt": b"other grant\n"}
            for name, data in materials.items():
                (folder / name).write_bytes(data)
            expected = {(folder / name).relative_to(source).as_posix(): data for name, data in materials.items()}
            self.assertEqual(dict(original_notices(source, [], "glib")), expected)

    def test_release_tar_and_zip_preserve_bytes_when_extraction_omits_terms(self):
        with tempfile.TemporaryDirectory() as location:
            base = Path(location)
            source = base / "extracted"
            source.mkdir()
            filename = "release/LICENSES/LGPL-2.1-or-later.txt"
            data = b"original\r\nterms\xff\n"
            dist = base / "glib.tar.xz"
            with tarfile.open(dist, "w:xz") as writer:
                for name in (filename, "../outside/COPYING"):
                    item = tarfile.TarInfo(name)
                    item.size = len(data)
                    writer.addfile(item, BytesIO(data))
                link = tarfile.TarInfo("release/COPYING")
                link.type = tarfile.SYMTYPE
                link.linkname = filename
                writer.addfile(link)
            zipped = base / "glib.zip"
            with zipfile.ZipFile(zipped, "w") as writer:
                writer.writestr(filename, data)
                writer.writestr("../outside/COPYING", data)
            for archive in (dist, zipped):
                with self.subTest(archive=archive.name):
                    self.assertEqual(dict(original_notices(source, [archive], "glib")),
                                     {archive.name + "/" + filename: data})
            self.assertEqual(original_notices(source, [], "glib"), [])


if __name__ == "__main__":
    unittest.main()
