"""verify.py: the published file passes, and every kind of damage to it fails (positive controls of the checker)."""
import base64
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import verify  # noqa: E402

with open(verify.DEFAULT, encoding="utf-8") as fh:
    DOC = json.load(fh)


def first(doc, cid):
    return next(c for c in doc["cases"] if c["id"] == cid)


class File(unittest.TestCase):
    def test_published_file_passes(self):
        self.assertEqual(verify.check_file(DOC), [])

    def test_counts_per_profile(self):
        def count(k):
            out = {}
            for c in DOC["cases"]:
                v = str(c[k]["equals_output_hash"])
                out[v] = out.get(v, 0) + 1
            return out
        self.assertEqual(len(DOC["cases"]), 31)
        self.assertEqual(count("capsule"), {"True": 12, "False": 9, "None": 10})
        self.assertEqual(count("rfc8785"), {"True": 14, "False": 11, "None": 6})

    def test_damage_fails(self):
        def broken(change):
            d = copy.deepcopy(DOC)
            change(d)
            return verify.check_file(d)
        changes = {
            "stored byte": lambda d: first(d, "C01").update(stored_b64=base64.b64encode(b"x").decode()),
            "output_hash": lambda d: first(d, "C01").update(output_hash="0" * 64),
            "equals flag": lambda d: first(d, "C02")["rfc8785"].update(equals_output_hash=True),
            "digest case": lambda d: first(d, "C01")["capsule"].update(digest=first(d, "C01")["capsule"]["digest"].upper()),
            "unknown top member": lambda d: d.update(extra=1),
            "unknown case member": lambda d: first(d, "C01").update(note="x"),
            "unknown column member": lambda d: first(d, "C01")["rfc8785"].update(why="x"),
            "refusal without reason": lambda d: first(d, "N02")["capsule"].pop("refused"),
            "digest for non-JSON": lambda d: first(d, "T01")["rfc8785"].update(digest="0" * 64, equals_output_hash=False),
            "json label": lambda d: first(d, "T03").update(json="not one JSON value: ValueError"),
            "repeated id": lambda d: first(d, "C02").update(id="C01"),
            "base64 not canonical": lambda d: first(d, "T02").update(stored_b64="===="),
            "format": lambda d: d.update(format="jcs-bytes-vectors/2"),
        }
        for name, change in changes.items():
            with self.subTest(name):
                self.assertNotEqual(broken(change), [], name)


class Implementations(unittest.TestCase):
    def test_a_naive_jcs_is_caught(self):
        naive = lambda v: json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()  # noqa: E731
        bad = verify.check_impl(DOC, naive, "rfc8785")
        self.assertIn("K01", " ".join(bad))
        self.assertIn("N08", " ".join(bad))

    def test_refusing_everything_is_caught(self):
        def never(_v):
            raise ValueError("no")
        self.assertEqual(len(verify.check_impl(DOC, never, "capsule")), 21)


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, os.path.join(ROOT, "verify.py"), *args],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)

    def test_exit_codes(self):
        self.assertEqual(self.run_cli().returncode, 0)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "v.json")
            doc = copy.deepcopy(DOC)
            first(doc, "C01")["output_hash"] = "0" * 64
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(doc, fh)
            self.assertEqual(self.run_cli("--file", p).returncode, 1)
            with open(p, "wb") as fh:
                fh.write(b'{"format":1,"format":2}')
            self.assertEqual(self.run_cli("--file", p).returncode, 2)
        self.assertEqual(self.run_cli("--file", os.path.join(ROOT, "absent.json")).returncode, 2)
        self.assertEqual(self.run_cli("--jcs", "json:dumps").returncode, 2)


if __name__ == "__main__":
    unittest.main()
