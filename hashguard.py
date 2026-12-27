"""Hashing and portable SHA-256 file integrity manifests."""
import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path

ALGORITHMS = {"sha256": 64, "sha1": 40, "md5": 32}
MAX_FILES = 1000
MAX_FILE_BYTES = 128 * 1024 * 1024
CHUNK_SIZE = 1024 * 1024
SCHEMA = "hashguard-baseline-v1"


def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def hash_stream(stream, size=None):
    """Read incrementally; when size is supplied, read exactly that many bytes."""
    if size is not None and not 0 <= size <= MAX_FILE_BYTES:
        raise ValueError("File exceeds the 128 MiB limit.")
    hashes = {name: hashlib.new(name, usedforsecurity=(name == "sha256"))
              for name in ALGORITHMS}
    count = 0
    while size is None or count < size:
        chunk = stream.read(CHUNK_SIZE if size is None else min(CHUNK_SIZE, size - count))
        if not chunk:
            break
        count += len(chunk)
        if count > MAX_FILE_BYTES:
            raise ValueError("File exceeds the 128 MiB limit.")
        for digest in hashes.values():
            digest.update(chunk)
    if size is not None and count != size:
        raise ValueError("File ended before its declared size.")
    return {"size": count, "hashes": {name: digest.hexdigest() for name, digest in hashes.items()}}


def hash_file(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError("Select a regular file, not a symbolic link.")
    before = path.stat()
    with path.open("rb") as file:
        result = hash_stream(file, before.st_size)
        if file.read(1):
            raise ValueError("File changed while being read.")
    after = path.stat()
    if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino):
        raise ValueError("File changed while being read.")
    return result


def verify_digest(result, expected):
    if not isinstance(expected, str):
        raise ValueError("Expected digest must be text.")
    expected = expected.strip().lower()
    if not re.fullmatch(r"[0-9a-f]+", expected):
        raise ValueError("Enter a hexadecimal MD5, SHA-1 or SHA-256 digest.")
    algorithm = next((name for name, length in ALGORITHMS.items() if len(expected) == length), None)
    if algorithm is None:
        raise ValueError("Expected digest must contain 32, 40 or 64 hex characters.")
    return {"algorithm": algorithm, "expected": expected, "actual": result["hashes"][algorithm],
            "match": result["hashes"][algorithm] == expected}


def validate_path(path):
    if (not isinstance(path, str) or not 0 < len(path) <= 512
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in path)
            or "\\" in path or ":" in path
            or any(part in ("", ".", "..") for part in path.split("/"))):
        raise ValueError("Invalid relative file path.")
    return path


def validate_entries(entries):
    if not isinstance(entries, list) or len(entries) > MAX_FILES:
        raise ValueError("A baseline must contain at most 1,000 file entries.")
    result = {}
    for item in entries:
        if not isinstance(item, dict):
            raise ValueError("Invalid manifest entry.")
        path = validate_path(item.get("path"))
        digest, size = item.get("sha256"), item.get("size")
        if path in result:
            raise ValueError("Duplicate relative file path.")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
            raise ValueError("Invalid SHA-256 digest in manifest.")
        if type(size) is not int or not 0 <= size <= MAX_FILE_BYTES:
            raise ValueError("Invalid file size in manifest.")
        result[path] = {"path": path, "sha256": digest.lower(), "size": size}
    return result


def create_baseline(entries, label="Selected folder"):
    if not isinstance(label, str) or not 0 < len(label) <= 250 or any(ord(ch) < 32 for ch in label):
        raise ValueError("Invalid folder label.")
    files = validate_entries(entries)
    return {"schema": SCHEMA, "algorithm": "sha256", "created_at": timestamp(),
            "label": label, "files": [files[path] for path in sorted(files)]}


def validate_baseline(manifest):
    if (not isinstance(manifest, dict) or manifest.get("schema") != SCHEMA
            or manifest.get("algorithm") != "sha256"
            or not isinstance(manifest.get("label"), str) or not 0 < len(manifest["label"]) <= 250
            or not isinstance(manifest.get("created_at"), str) or not 0 < len(manifest["created_at"]) <= 80):
        raise ValueError("Select a valid HashGuard SHA-256 baseline JSON file.")
    return validate_entries(manifest.get("files"))


def compare_baselines(baseline, current):
    old, new = validate_baseline(baseline), validate_baseline(current)
    counts = dict.fromkeys(("added", "modified", "deleted", "unchanged"), 0)
    rows = []
    for path in sorted(old.keys() | new.keys()):
        before, after = old.get(path), new.get(path)
        if before is None:
            status = "added"
        elif after is None:
            status = "deleted"
        elif before["sha256"] != after["sha256"] or before["size"] != after["size"]:
            status = "modified"
        else:
            status = "unchanged"
        counts[status] += 1
        rows.append({"path": path, "status": status, "before": before, "after": after})
    return {"schema": "hashguard-report-v1", "checked_at": timestamp(), "counts": counts,
            "baseline_files": len(old), "current_files": len(new), "changes": rows}


def scan_directory(directory):
    """Snapshot file content by relative path. Fail instead of omitting unreadable entries."""
    root = Path(directory)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("Select a directory, not a symbolic link.")
    entries = []
    # Path.walk is only available in Python 3.12; use os.walk for Python 3.10+.
    import os
    def raise_error(error):
        raise error
    for folder, dirs, files in os.walk(root, followlinks=False, onerror=raise_error):
        for name in dirs:
            if (Path(folder) / name).is_symlink():
                raise ValueError("Symbolic links are not supported in folder snapshots.")
        for name in files:
            if len(entries) >= MAX_FILES:
                raise ValueError("Folder exceeds the 1,000-file limit.")
            path = Path(folder) / name
            result = hash_file(path)
            entries.append({"path": path.relative_to(root).as_posix(), "sha256": result["hashes"]["sha256"],
                            "size": result["size"]})
    return create_baseline(entries, root.name or "Selected folder")
