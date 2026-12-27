import http.client
import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from main import Handler


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def request(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        try:
            connection.request(method, path, body, headers or {})
            response = connection.getresponse()
            return response.status, response.read(), dict(response.getheaders())
        finally:
            connection.close()

    def post(self, path, payload, binary=False):
        status, body, _ = self.request("POST", path, payload if binary else json.dumps(payload),
                                       {"X-HashGuard":"1", "Content-Type":"application/octet-stream" if binary else "application/json"})
        return status, json.loads(body)

    def test_static(self):
        status, body, headers = self.request("GET","/")
        self.assertEqual(status,200)
        self.assertIn(b"HashGuard",body)
        self.assertIn("frame-ancestors 'none'",headers["Content-Security-Policy"])
        self.assertEqual(self.request("GET","/main.py")[0],404)

    def test_hash_verify(self):
        status, data = self.post("/api/hash", b"abc", True)
        self.assertEqual(status,200)
        status, data = self.post("/api/verify", {"hashes":data["hashes"], "expected":data["hashes"]["sha256"]})
        self.assertEqual(status,200)
        self.assertTrue(data["match"])

    def test_baseline_compare(self):
        status, baseline = self.post("/api/baseline", {"label":"test","files":[]})
        self.assertEqual(status,200)
        status, result = self.post("/api/compare", {"baseline":baseline,"current":baseline})
        self.assertEqual(status,200)
        self.assertEqual(result["counts"]["modified"],0)

    def test_empty_file(self):
        status, result = self.post("/api/hash", b"", True)
        self.assertEqual(status,200)
        self.assertEqual(result["size"],0)

    def test_bad_json(self):
        status, _, _ = self.request("POST","/api/baseline","{",{"X-HashGuard":"1"})
        self.assertEqual(status,400)

    def test_restrict_origin_and_host(self):
        for headers in ({"X-HashGuard":"1","Origin":"https://example.com"},
                        {"X-HashGuard":"1","Host":"attacker.example"},
                        {}):
            self.assertEqual(self.request("POST","/api/hash",b"abc",headers)[0],403)

    def test_path_traversal(self):
        self.assertEqual(self.request("GET","/../hashguard.py")[0],404)


if __name__ == "__main__":
    unittest.main()
