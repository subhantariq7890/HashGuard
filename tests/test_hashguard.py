import io
import tempfile
import unittest
from pathlib import Path
from hashguard import (hash_stream, hash_file, verify_digest, create_baseline,
                       validate_baseline, compare_baselines, scan_directory, MAX_FILE_BYTES)

SHA = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


class HashTests(unittest.TestCase):
    def test_known_hashes(self):
        result = hash_stream(io.BytesIO(b"abc"), 3)
        self.assertEqual(result["size"], 3)
        self.assertEqual(result["hashes"], {
            "sha256": SHA, "sha1": "a9993e364706816aba3e25717850c26c9cd0d89d",
            "md5": "900150983cd24fb0d6963f7d28e17f72"})

    def test_empty(self):
        result = hash_stream(io.BytesIO(b""), 0)
        self.assertEqual(result["hashes"]["sha256"],
                         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

    def test_incomplete(self):
        with self.assertRaises(ValueError):
            hash_stream(io.BytesIO(b"abc"), 4)

    def test_limit(self):
        with self.assertRaises(ValueError):
            hash_stream(io.BytesIO(), MAX_FILE_BYTES + 1)

    def test_match(self):
        result = hash_stream(io.BytesIO(b"abc"))
        self.assertTrue(verify_digest(result, " "+SHA.upper()+" ")["match"])
        self.assertEqual(verify_digest(result, result["hashes"]["md5"])["algorithm"], "md5")

    def test_mismatch(self):
        self.assertFalse(verify_digest(hash_stream(io.BytesIO(b"abc")), "0"*64)["match"])

    def test_invalid_expected(self):
        for digest in ("z"*64, "abc", None, ""):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                verify_digest(hash_stream(io.BytesIO(b"abc")), digest)

    def test_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample"
            path.write_bytes(b"abc")
            self.assertEqual(hash_file(path)["hashes"]["sha256"], SHA)


def entry(path, digest=SHA, size=3):
    return {"path": path, "sha256": digest, "size": size}


class IntegrityTests(unittest.TestCase):
    def test_compare(self):
        before = create_baseline([entry("a"),entry("b"),entry("c")])
        after = create_baseline([entry("a", "0"*64),entry("c"),entry("d")])
        result = compare_baselines(before, after)
        self.assertEqual(result["counts"], {"added":1,"modified":1,"deleted":1,"unchanged":1})
        self.assertEqual([r["status"] for r in result["changes"]], ["modified","deleted","unchanged","added"])

    def test_empty_baseline(self):
        self.assertEqual(compare_baselines(create_baseline([]), create_baseline([]))["changes"], [])

    def test_invalid_paths(self):
        for path in ("../secret", "/absolute", "a//b", "C:/file", "a\\b", "a/./b"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                create_baseline([entry(path)])

    def test_invalid_entries(self):
        for files in ([entry("a"),entry("a")],[entry("a","bad")],[entry("a",size=-1)],[entry("a",size=True)]):
            with self.subTest(files=files), self.assertRaises(ValueError):
                create_baseline(files)

    def test_invalid_schema(self):
        with self.assertRaises(ValueError):
            validate_baseline({"schema":"unknown","files":[]})

    def test_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/"sub").mkdir()
            (root/"sub"/"keep.txt").write_bytes(b"abc")
            (root/"gone.txt").write_bytes(b"abc")
            before = scan_directory(root)
            (root/"gone.txt").unlink()
            (root/"sub"/"keep.txt").write_bytes(b"changed")
            (root/"new.txt").write_bytes(b"new")
            counts = compare_baselines(before, scan_directory(root))["counts"]
            self.assertEqual(counts, {"added":1,"modified":1,"deleted":1,"unchanged":0})

    def test_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/"file").write_text("data")
            try:
                (root/"link").symlink_to(root/"file")
            except OSError:
                self.skipTest("Symbolic links unavailable.")
            with self.assertRaises(ValueError):
                scan_directory(root)


if __name__ == "__main__":
    unittest.main()
