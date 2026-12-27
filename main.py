"""HashGuard local web server and command-line interface (Python 3.10+)."""
import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from hashguard import (MAX_FILE_BYTES, hash_stream, hash_file, verify_digest,
                       create_baseline, compare_baselines, scan_directory, validate_baseline)

STATIC = Path(__file__).resolve().parent / "static"
ROUTES = {"/": ("index.html", "text/html; charset=utf-8"),
          "/style.css": ("style.css", "text/css; charset=utf-8"),
          "/app.js": ("app.js", "text/javascript; charset=utf-8")}
MAX_JSON = 4 * 1024 * 1024


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(30)

    def respond(self, status, body, mime="application/json; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status, result):
        self.respond(status, json.dumps(result, ensure_ascii=True).encode("utf-8"))

    def valid_host(self):
        port = self.server.server_port
        return self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}")

    def do_GET(self):
        if not self.valid_host():
            return self.send_json(403, {"error": "This server is local only."})
        route = ROUTES.get(self.path)
        if not route:
            return self.send_json(404, {"error": "Not found."})
        name, mime = route
        self.respond(200, (STATIC / name).read_bytes(), mime)

    def do_POST(self):
        origin = self.headers.get("Origin")
        host = self.headers.get("Host")
        if (not self.valid_host() or self.headers.get("X-HashGuard") != "1"
                or (origin is not None and origin != "http://" + host)):
            return self.send_json(403, {"error": "Local HashGuard requests only."})
        if self.path not in ("/api/hash", "/api/baseline", "/api/compare", "/api/verify"):
            return self.send_json(404, {"error": "Not found."})
        try:
            length = int(self.headers.get("Content-Length", "-1"))
            if self.headers.get("Transfer-Encoding"):
                raise ValueError("Chunked requests are not supported.")
            if self.path == "/api/hash":
                if not 0 <= length <= MAX_FILE_BYTES:
                    raise ValueError("File exceeds the 128 MiB limit or has no declared size.")
                return self.send_json(200, hash_stream(self.rfile, length))
            if not 0 < length <= 2 * MAX_JSON + 1024:
                raise ValueError("Invalid JSON request size.")
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise ValueError("Incomplete request.")
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError("Expected a JSON object.")
            if self.path == "/api/baseline":
                result = create_baseline(data.get("files"), data.get("label", "Selected folder"))
            elif self.path == "/api/compare":
                result = compare_baselines(data.get("baseline"), data.get("current"))
            else:
                hashes = data.get("hashes")
                if not isinstance(hashes, dict):
                    raise ValueError("Calculate file hashes first.")
                # Validate supplied digest values before comparing.
                from hashguard import ALGORITHMS
                import re
                if any(not isinstance(hashes.get(k), str) or not re.fullmatch(r"[0-9a-f]{%d}" % n, hashes[k])
                       for k, n in ALGORITHMS.items()):
                    raise ValueError("Invalid calculated digest.")
                result = verify_digest({"hashes": hashes}, data.get("expected"))
            self.send_json(200, result)
        except (ValueError, UnicodeError, TimeoutError) as exc:
            self.send_json(400, {"error": "Invalid JSON." if isinstance(exc, json.JSONDecodeError) else str(exc)})

    def log_message(self, *args):
        # Avoid logging file-related requests; the app keeps no server-side history.
        pass


def write_json(path, payload):
    # Baselines should not accidentally overwrite an earlier trusted record.
    with Path(path).open("x", encoding="utf-8") as stream:
        json.dump(payload, stream, indent=2, ensure_ascii=True)
        stream.write("\n")


def read_baseline(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(MAX_JSON + 1)
    if len(raw) > MAX_JSON:
        raise ValueError("Baseline exceeds 4 MiB.")
    manifest = json.loads(raw)
    validate_baseline(manifest)
    return manifest


def main():
    parser = argparse.ArgumentParser(description="HashGuard — local file integrity verification")
    parser.add_argument("--port", type=int, default=8766)
    commands = parser.add_subparsers(dest="command")
    cmd = commands.add_parser("hash", help="Hash a file and optionally verify a digest")
    cmd.add_argument("file")
    cmd.add_argument("--expected")
    cmd = commands.add_parser("baseline", help="Create a SHA-256 folder baseline")
    cmd.add_argument("folder")
    cmd.add_argument("output")
    cmd = commands.add_parser("compare", help="Compare a directory against a baseline")
    cmd.add_argument("baseline")
    cmd.add_argument("folder")
    cmd.add_argument("--output")
    args = parser.parse_args()
    try:
        if args.command == "hash":
            result = hash_file(args.file)
            if args.expected is not None:
                result["verification"] = verify_digest(result, args.expected)
            print(json.dumps(result, indent=2))
            return 1 if result.get("verification", {}).get("match") is False else 0
        if args.command == "baseline":
            root, output = Path(args.folder).resolve(), Path(args.output).resolve()
            if output.is_relative_to(root):
                raise ValueError("Save the baseline outside the monitored directory.")
            manifest = scan_directory(args.folder)
            write_json(args.output, manifest)
            print(f"Baseline saved: {len(manifest['files'])} files.")
            return 0
        if args.command == "compare":
            result = compare_baselines(read_baseline(args.baseline), scan_directory(args.folder))
            if args.output:
                if Path(args.output).resolve().is_relative_to(Path(args.folder).resolve()):
                    raise ValueError("Save the report outside the monitored directory.")
                write_json(args.output, result)
            print(json.dumps(result, indent=2))
            return 1 if any(result["counts"][k] for k in ("added", "modified", "deleted")) else 0
        if not 1 <= args.port <= 65535:
            raise ValueError("Port must be between 1 and 65535.")
        server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
        print(f"HashGuard is running at http://127.0.0.1:{args.port}", flush=True)
        print("Open this address in your browser. Press Ctrl+C to stop.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nHashGuard stopped.")
        finally:
            server.server_close()
        return 0
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    raise SystemExit(main())
