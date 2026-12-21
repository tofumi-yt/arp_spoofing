import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from arpguard import store  # noqa: E402

KEY = b"test-key-123456"


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "baseline.json")

    def tearDown(self):
        self.dir.cleanup()

    def test_roundtrip(self):
        data = {"10.0.0.1": "AA:AA:AA:AA:AA:01"}
        store.save_baseline(self.path, data, KEY)
        self.assertEqual(store.load_baseline(self.path, KEY), {"10.0.0.1": "aa:aa:aa:aa:aa:01"})

    def test_tamper_detected(self):
        store.save_baseline(self.path, {"10.0.0.1": "aa:aa:aa:aa:aa:01"}, KEY)
        with open(self.path) as f:
            doc = json.load(f)
        doc["bindings"]["10.0.0.1"] = "cc:cc:cc:cc:cc:99"
        with open(self.path, "w") as f:
            json.dump(doc, f)
        with self.assertRaises(store.IntegrityError):
            store.load_baseline(self.path, KEY)

    def test_wrong_key_rejected(self):
        store.save_baseline(self.path, {"10.0.0.1": "aa:aa:aa:aa:aa:01"}, KEY)
        with self.assertRaises(store.IntegrityError):
            store.load_baseline(self.path, b"another-key-9999")

    def test_missing_key(self):
        os.environ.pop(store.KEY_ENV, None)
        with self.assertRaises(store.StoreError):
            store.get_key()

    def test_invalid_entries_rejected(self):
        with self.assertRaises(store.StoreError):
            store.validate_bindings({"999.1.1.1": "aa:aa:aa:aa:aa:01"})
        with self.assertRaises(store.StoreError):
            store.validate_bindings({"10.0.0.1": "not-a-mac"})

    def test_trusted_file(self):
        p = os.path.join(self.dir.name, "t.json")
        with open(p, "w") as f:
            json.dump({"bindings": {"10.0.0.1": "aa:aa:aa:aa:aa:01"}, "proxy_macs": ["aa:aa:aa:aa:aa:02"]}, f)
        b, pm = store.load_trusted(p)
        self.assertEqual(b, {"10.0.0.1": "aa:aa:aa:aa:aa:01"})
        self.assertEqual(pm, ["aa:aa:aa:aa:aa:02"])

    def test_bad_json(self):
        p = os.path.join(self.dir.name, "bad.json")
        with open(p, "w") as f:
            f.write("{oops")
        with self.assertRaises(store.StoreError):
            store.load_trusted(p)


if __name__ == "__main__":
    unittest.main()
