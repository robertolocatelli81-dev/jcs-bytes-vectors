"""verify.py: the published file passes, and every kind of damage to it fails (positive controls of the checker)."""
import base64
import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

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
        self.assertEqual(len(DOC["cases"]), 35)
        self.assertEqual(count("capsule"), {"True": 14, "False": 9, "None": 12})
        self.assertEqual(count("rfc8785"), {"True": 18, "False": 11, "None": 6})

    def test_v1_is_the_file_of_0_1_0_and_v2_extends_it(self):
        # v1 is pinned by its sha256 elsewhere (AP2#290): never rewritten; v2 = its 31 cases, then N10-N13
        v1 = os.path.join(ROOT, "vectors", "jcs-bytes-v1.json")
        with open(v1, "rb") as fh:
            raw = fh.read()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), "6252f3dc67491822382a72a4cb5e072fddbe4ee93b38026667a6796c9bdf0dae")
        old = json.loads(raw)
        self.assertEqual(verify.check_file(old), [])
        self.assertEqual(DOC["cases"][:31], old["cases"])
        self.assertEqual([c["id"] for c in DOC["cases"][31:]], ["N10", "N11", "N12", "N13"])
        with open(verify.DEFAULT, "rb") as fh:            # v2 is frozen the same way: titles and reasons included
            self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), "8e3fb22db49a17325059eed06bb5306800b1a32e8966ed52ab9103d17106fee6")

    def test_the_bound_of_the_safe_range(self):
        # 2^53 is exact as a double (RFC 8785 serializes it); agent-action-capsule 0.19.0 refuses outside +/-(2^53-1)
        got = {c["id"]: (json.loads(base64.b64decode(c["stored_b64"]))["n"], c["rfc8785"]["digest"] is not None,
                         c["capsule"]["digest"] is not None) for c in DOC["cases"] if c["id"] in ("N10", "N11", "N12", "N13", "N07")}
        self.assertEqual(got, {"N10": (2**53 - 1, True, True), "N11": (2**53, True, False), "N12": (-(2**53 - 1), True, True),
                               "N13": (-(2**53), True, False), "N07": (2**53 + 1, False, False)})

    def test_the_two_profiles_agree_where_both_give_a_digest(self):
        both = [c for c in DOC["cases"] if c["rfc8785"]["digest"] and c["capsule"]["digest"]]
        self.assertEqual(len(both), 23)
        self.assertEqual([c["id"] for c in both if c["rfc8785"]["digest"] != c["capsule"]["digest"]], [])
        # the Capsule profile only narrows RFC 8785: it never gives a digest where the RFC 8785 column has none
        self.assertEqual([c["id"] for c in DOC["cases"] if c["capsule"]["digest"] and not c["rfc8785"]["digest"]], [])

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
            "about not a text": lambda d: d.update(about=5),
            "about empty": lambda d: d.update(about=""),
            "generated_with unknown member": lambda d: d["generated_with"].update(extra="x"),
            "generated_with member missing": lambda d: d["generated_with"].pop("agreement"),
            "generated_with member not a text": lambda d: d["generated_with"].update(capsule=7),
            "generated_with not an object": lambda d: d.update(generated_with=["x"]),
            "cases not a list": lambda d: d.update(cases={"C01": 1}),
            "cases empty": lambda d: d.update(cases=[]),
            "case not an object": lambda d: d["cases"].__setitem__(0, ["C01"]),
            "id not a text": lambda d: first(d, "C01").update(id=7),
            "id empty": lambda d: first(d, "C01").update(id=""),
            "id a list": lambda d: first(d, "C01").update(id=["C01"]),
            "title not a text": lambda d: first(d, "C01").update(title=None),
            "stored_b64 not a text": lambda d: first(d, "C01").update(stored_b64=5),
            "stored_b64 with a newline": lambda d: first(d, "C01").update(stored_b64=first(d, "C01")["stored_b64"] + "\n"),
            "column not an object": lambda d: first(d, "C01").update(capsule=None),
            "digest not a text": lambda d: first(d, "C01")["capsule"].update(digest=5),
            "digest with a trailing newline": lambda d: first(d, "C01")["capsule"].update(
                digest=first(d, "C01")["capsule"]["digest"] + "\n"),
            # C02 differs from output_hash, so only the shape of the digest is wrong in these four
            "digest upper-case, flag right": lambda d: first(d, "C02")["capsule"].update(
                digest=first(d, "C02")["capsule"]["digest"].upper()),
            "digest and a newline, flag right": lambda d: first(d, "C02")["capsule"].update(
                digest=first(d, "C02")["capsule"]["digest"] + "\n"),
            "digest of 65 digits, flag right": lambda d: first(d, "C02")["capsule"].update(
                digest=first(d, "C02")["capsule"]["digest"] + "0"),
            "digest of 63 digits, flag right": lambda d: first(d, "C02")["capsule"].update(
                digest=first(d, "C02")["capsule"]["digest"][:63]),
            "case member missing": lambda d: first(d, "C01").pop("title"),
            "equals missing with a digest": lambda d: first(d, "C01")["capsule"].pop("equals_output_hash"),
            "equals 1 for true": lambda d: first(d, "C01")["capsule"].update(equals_output_hash=1),
            "equals 0 for false": lambda d: first(d, "C02")["capsule"].update(equals_output_hash=0),
            "refused with a digest": lambda d: first(d, "C01")["capsule"].update(refused="x"),
            "refused empty": lambda d: first(d, "N02")["capsule"].update(refused=""),
            "refused not a text": lambda d: first(d, "N02")["capsule"].update(refused=5),
            "equals false without a digest": lambda d: first(d, "N02")["capsule"].update(equals_output_hash=False),
            "unknown member without a digest": lambda d: first(d, "N02")["capsule"].update(why="x"),
        }
        for name, change in changes.items():
            with self.subTest(name):
                self.assertNotEqual(broken(change), [], name)
        self.assertEqual(len(changes), 44)

    def restored(self, raw, label, digest):
        """The file with C01 holding other bytes; label and digest as a correct file would state them."""
        d = copy.deepcopy(DOC)
        col = {"digest": None, "refused": "x", "equals_output_hash": None}
        if digest:
            col = {"digest": hashlib.sha256(raw).hexdigest(), "equals_output_hash": True}
        first(d, "C01").update(stored_b64=base64.b64encode(raw).decode(), output_hash=hashlib.sha256(raw).hexdigest(),
                               json=label, rfc8785=dict(col), capsule=dict(col))
        return d

    def test_each_failure_names_its_cause(self):
        # one failure, with the expected words: a check that fails for another reason does not pass here
        def only(d, words):
            bad = verify.check_file(d)
            self.assertEqual(len(bad), 1, bad)
            self.assertIn(words, bad[0])
        d = self.restored(b'"ab"', "one JSON value", True)
        self.assertEqual(verify.check_file(d), [])                        # the helper builds a file that passes
        self.assertEqual(first(d, "C01")["stored_b64"], "ImFiIg==")
        first(d, "C01")["stored_b64"] = "ImFiIh=="                        # the same four bytes, unused bits not zero
        self.assertEqual(base64.b64decode("ImFiIh==", validate=True), b'"ab"')
        only(d, "not in canonical form")
        d = copy.deepcopy(DOC)
        first(d, "C01")["stored_b64"] = "===="
        only(d, "is not base64")
        d = copy.deepcopy(DOC)
        first(d, "C02")["id"] = "C01"
        only(d, "repeated")
        d = copy.deepcopy(DOC)
        first(d, "C01")["id"] = ["C01"]
        only(d, "id is not a text")
        d = copy.deepcopy(DOC)
        first(d, "T01")["rfc8785"] = {"digest": "0" * 64, "equals_output_hash": False}
        only(d, "a digest for bytes that are not one JSON value")
        d = copy.deepcopy(DOC)
        d["format"] = "jcs-bytes-vectors/2"
        only(d, "format")
        d = copy.deepcopy(DOC)
        first(d, "T03")["json"] = "not one JSON value: ValueError"
        only(d, "json says 'not one JSON value: ValueError', the bytes give 'one JSON value'")
        d = copy.deepcopy(DOC)
        first(d, "T01")["json"] = "one JSON value"
        only(d, "json says 'one JSON value', the bytes give 'not one JSON value: JSONDecodeError'")
        self.assertEqual(len(verify.check_file(dict(DOC, cases=[]))), 1)
        d = copy.deepcopy(DOC)
        d["format"] = 1
        d["cases"] = []
        self.assertEqual(len(verify.check_file(d)), 2)                    # the format failure is kept
        for top in (None, 5, "x", [DOC], dict(DOC, extra=1), {k: v for k, v in DOC.items() if k != "about"}):
            self.assertEqual(len(verify.check_file(top)), 1, top)

    def test_what_python_json_accepts_and_json_does_not(self):
        for raw in (b"NaN", b"[Infinity]", b'{"n":-Infinity}', b"[" * 100000 + b"]" * 100000, b"\xef\xbb\xbf{}", b"\xff"):
            with self.subTest(raw[:12]):
                self.assertNotEqual(verify.check_file(self.restored(raw, "one JSON value", True)), [])
                self.assertEqual(verify.check_file(self.restored(raw, verify.parse_value(raw)[1], False)), [])
        self.assertEqual(verify.parse_value(b"NaN"), (None, "not one JSON value: ValueError"))
        self.assertEqual(verify.parse_value(b"[" * 100000 + b"]" * 100000), (None, "not one JSON value: ValueError"))

    def test_the_two_bounds_are_the_formats_own(self):
        # the same answer on every interpreter: CPython 3.14.10 on Linux and macOS reads 100000 levels, the 3.9-3.13 of
        # the CI, 3.14.8 and 3.14.10 on Windows stop at a recursion limit
        nest = lambda n: b"[" * n + b"]" * n                                                       # noqa: E731
        self.assertIsNone(verify.parse_value(nest(verify.MAX_DEPTH))[1])
        self.assertEqual(verify.parse_value(nest(verify.MAX_DEPTH + 1)), (None, "not one JSON value: ValueError"))
        self.assertEqual(verify.parse_value(b'{"s":"' + b"[" * 1000 + b'"}')[1], None)          # brackets in a string
        self.assertEqual(verify.parse_value(b'["\\"' + b"[" * 1000 + b'"]')[1], None)          # ... after an escaped quote
        deep = lambda n: b'["\\\\"' + b",[0" * n + b"]" * n + b"]"                           # noqa: E731
        self.assertEqual(verify.parse_value(deep(200))[1], "not one JSON value: ValueError")   # an escaped backslash
        self.assertEqual(verify.parse_value(deep(verify.MAX_DEPTH))[1], "not one JSON value: ValueError")
        self.assertEqual(verify.parse_value(deep(verify.MAX_DEPTH - 1))[1], None)
        old = sys.getrecursionlimit()
        sys.setrecursionlimit(max(old, 20000))
        try:
            self.assertEqual(verify.parse_value(nest(5000))[1], "not one JSON value: ValueError")
        finally:
            sys.setrecursionlimit(old)
        digits = b"9" * verify.MAX_INT_DIGITS
        self.assertEqual(verify.parse_value(b"[" + digits + b"]")[0], [int(digits)])
        self.assertEqual(verify.parse_value(b"[-" + digits + b"]")[0], [-int(digits)])
        self.assertEqual(verify.parse_value(b"[" + digits + b"9]")[1], "not one JSON value: ValueError")
        if hasattr(sys, "set_int_max_str_digits"):        # the interpreter's own limit off: the bound still holds
            old = sys.get_int_max_str_digits()
            sys.set_int_max_str_digits(0)
            try:
                self.assertEqual(verify.parse_value(b"[" + digits + b"9]")[1], "not one JSON value: ValueError")
            finally:
                sys.set_int_max_str_digits(old)
    def test_depth_is_one_pass_also_on_text_that_is_not_json(self):
        bs = b"\\"
        for t, want in (("[]", 1), ("[[]]", 2), ('{"a":[{}]}', 3), ("7", 0), ('"[[["', 0), ("][[", 1), ("]]]", 0),
                        ('["\\\\",[[]]]', 3), ('["\\"[["]', 1), ('["\\u0022[["]', 1), ('{"[[":[]}', 2),
                        ('"[[', 0), ('["a"[["b"[[', 5), ("[" * 1000, verify.MAX_DEPTH + 1),
                        ("[[],[],[{},{}]]", 3), ('[["]]",[[]]]', 4), ('["\\\\","[[[[["]', 1), ('["a\\n\\"[[",[]]', 2),
                        ('{"a":' * 129 + "1" + "}" * 129, verify.MAX_DEPTH + 1)):
            self.assertEqual(verify.depth(t), want, t[:20])
        # a string never closed, made of escaped quotes: a regex retried from every quote takes hours on this
        self.assertEqual(verify.parse_value(b'["' + (bs + b'"') * 200000)[1], "not one JSON value: JSONDecodeError")
        self.assertEqual(verify.parse_value(b'["' + (bs + b'"') * 200000 + b'"]')[0], ['"' * 200000])
        big = b'"' + b"a" * (verify.MAX_BYTES - 2) + b'"'       # one string of 16 MiB is one JSON value
        self.assertEqual(verify.parse_value(big)[1], None)
        obj = lambda n: b'{"a":' * n + b"1" + b"}" * n                                             # noqa: E731
        self.assertEqual(verify.parse_value(obj(128))[1], None)
        self.assertEqual(verify.parse_value(obj(129))[1], "not one JSON value: ValueError")
        self.assertEqual(verify.parse_value(b"[" + b"[]," * 500 + b"[]]")[1], None)                 # side by side: 2 levels
        self.assertEqual((verify.MAX_DEPTH, verify.MAX_INT_DIGITS), (128, 4300))
        with unittest.mock.patch.object(verify.json, "loads", side_effect=RecursionError):
            self.assertEqual(verify.parse_value(b"[]"), (None, "not one JSON value: ValueError"))

    def test_other_ways_of_not_being_json(self):
        self.assertEqual(verify.parse_value(b"\xff"), (None, "not one JSON value: UnicodeDecodeError"))
        self.assertEqual(verify.parse_value(b'{"a":1,"a":2}'), (None, "not one JSON value: ValueError"))
        self.assertEqual(verify.parse_value(b""), (None, "not one JSON value: JSONDecodeError"))
        self.assertEqual(verify.parse_value(b'{"n":1e400}')[1], None)     # read as a float, refused by both profiles


class Implementations(unittest.TestCase):
    def test_a_naive_jcs_is_caught(self):
        naive = lambda v: json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()  # noqa: E731
        bad = verify.check_impl(DOC, naive, "rfc8785")
        self.assertIn("K01", " ".join(bad))
        self.assertIn("N08", " ".join(bad))

    def test_refusing_everything_is_caught(self):
        def never(_v):
            raise ValueError("no")
        self.assertEqual(len(verify.check_impl(DOC, never, "capsule")), 23)
        self.assertEqual(len(verify.check_impl(DOC, never, "rfc8785")), 29)

        def never_another_way(_v):                    # any subclass of Exception is a refusal
            raise KeyError("no")
        self.assertEqual(len(verify.check_impl(DOC, never_another_way, "capsule")), 23)
        accepts = [b for b in verify.check_impl(DOC, lambda v: b"x", "capsule") if b.startswith("N02")]
        self.assertEqual(accepts, ["N02: gave %s, expected a refusal (FloatInDigestError)" % hashlib.sha256(b"x").hexdigest()])

    def test_a_result_that_is_not_bytes_is_not_a_refusal(self):
        # 32 cases hold one JSON value: each must fail, also those where a refusal is expected
        for result in ("text", None, 5):
            bad = verify.check_impl(DOC, lambda v: result, "capsule")
            self.assertEqual(len(bad), 32, bad)
            self.assertTrue(all("returned %s, not bytes" % type(result).__name__ in b for b in bad), bad)

    def test_an_exit_is_not_a_refusal(self):
        for exc in (SystemExit(0), GeneratorExit()):
            def leave(_v, exc=exc):
                raise exc
            bad = verify.check_impl(DOC, leave, "rfc8785")
            self.assertEqual(len(bad), 32, bad)
            self.assertTrue(all("left with %s, which is not a refusal" % type(exc).__name__ in b for b in bad), bad)

        def interrupt(_v):
            raise KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            verify.check_impl(DOC, interrupt, "rfc8785")

    def test_the_messages_of_a_wrong_implementation(self):
        def wrong(v):
            if v == {"n": 100}:
                return bytearray(b'{"n":100}')                # N01: right, and a bytearray is accepted
            if v == {"n": 9007199254740993}:
                return b"x"                                   # N07: a digest where a refusal is expected
            if v == {"value": "4250.00"}:
                raise ValueError("no")                        # N09: a refusal where a digest is expected
            return b"y"
        bad = verify.check_impl(DOC, wrong, "rfc8785")
        by_id = {b.split(":")[0]: b for b in bad}
        self.assertNotIn("N01", by_id)
        self.assertEqual(by_id["N07"], "N07: gave %s, expected a refusal (ValueError)" % hashlib.sha256(b"x").hexdigest())
        self.assertEqual(by_id["N09"], "N09: refused (ValueError), expected digest %s" % first(DOC, "N09")["output_hash"])
        self.assertEqual(by_id["N04"], "N04: gave %s, expected %s" % (hashlib.sha256(b"y").hexdigest(),
                                                                    first(DOC, "N04")["rfc8785"]["digest"]))
        # 32 cases hold one JSON value; right on N01, N02 and N03 (100, 100.0 and 1e2 are equal values in Python)
        self.assertEqual(len(bad), 29)


class Cli(unittest.TestCase):
    def run_cli(self, *args, **env):
        p = subprocess.run([sys.executable, os.path.join(ROOT, "verify.py"), *args], env=dict(os.environ, **env),
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        self.assertNotIn(b"Traceback", p.stderr)
        return p

    def test_help_names_the_default_file(self):
        name = ("vectors/" + os.path.basename(verify.DEFAULT)).encode()
        out = b" ".join(self.run_cli("--help", COLUMNS="400").stdout.split())
        self.assertEqual(out.count(name), 2, out)                         # the description and --file
        self.assertEqual(name, b"vectors/jcs-bytes-v2.json")

    def test_exit_codes(self):
        self.assertEqual(self.run_cli().returncode, 0)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "v.json")
            doc = copy.deepcopy(DOC)
            first(doc, "C01")["output_hash"] = "0" * 64
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(doc, fh)
            r = self.run_cli("--file", p)
            self.assertEqual(r.returncode, 1)
            self.assertEqual(r.stdout.splitlines()[-1], b"v.json: 35 cases, 3 failures")   # the hash and the two flags that compare with it
            for raw, last in ((b"[]", b"v.json: 0 cases, 1 failures"), (b'{"cases":[1,2]}', b"v.json: 2 cases, 1 failures"),
                              (b'{"cases":{"a":1}}', b"v.json: 0 cases, 1 failures")):
                with open(p, "wb") as fh:
                    fh.write(raw)
                r = self.run_cli("--file", p)
                self.assertEqual((r.returncode, r.stdout.splitlines()[-1]), (1, last))
            with open(p, "wb") as fh:
                fh.write(b'{"format":1,"format":2}')
            self.assertEqual(self.run_cli("--file", p).returncode, 2)
        self.assertEqual(self.run_cli("--file", os.path.join(ROOT, "absent.json")).returncode, 2)
        self.assertEqual(self.run_cli("--jcs", "json:dumps").returncode, 2)

    def test_files_that_cannot_be_read(self):
        text = json.dumps(DOC)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "v.json")
            self.assertEqual(self.run_cli("--file", d).returncode, 2)             # a directory
            self.assertEqual(self.run_cli("--file", "").returncode, 2)            # not the default file
            if hasattr(os, "mkfifo"):
                os.mkfifo(os.path.join(d, "fifo"))
                self.assertEqual(self.run_cli("--file", os.path.join(d, "fifo")).returncode, 2)   # and no wait
            for raw in (b"\xff" + text.encode(), b"\xef\xbb\xbf" + text.encode(), b"", text.encode() + b"x",
                        b"[" * 100000 + b"]" * 100000, text.replace('"cases"', '"zz": NaN, "cases"').encode(),
                        text.encode() + b" " * (verify.MAX_BYTES + 1 - len(text))):
                with open(p, "wb") as fh:
                    fh.write(raw)
                r = self.run_cli("--file", p)
                self.assertEqual(r.returncode, 2, raw[:20])
                self.assertTrue(r.stdout.startswith(b"cannot read "), r.stdout)
            if os.name != "nt" and os.geteuid() != 0:     # a file that is there and cannot be opened (POSIX permissions)
                os.chmod(p, 0)
                r = self.run_cli("--file", p)
                self.assertEqual(r.returncode, 2)
                self.assertTrue(r.stdout.startswith(b"cannot read "), r.stdout)
                os.chmod(p, 0o600)
            for raw, rc in ((b"[" * 129 + b"]" * 129, 2), (b"[" * 128 + b"]" * 128, 1),      # the two bounds, from the file
                            (b"[" + b"1" * 4301 + b"]", 2), (b"[" + b"1" * 4300 + b"]", 1)):
                with open(p, "wb") as fh:
                    fh.write(raw)
                r = self.run_cli("--file", p)
                self.assertEqual(r.returncode, rc, raw[:20])
                self.assertEqual(r.stdout.startswith(b"cannot read "), rc == 2, r.stdout)
            with open(p, "wb") as fh:
                fh.write(text.encode() + b" " * (verify.MAX_BYTES - len(text)))   # exactly the limit: read
            self.assertEqual(self.run_cli("--file", p).returncode, 0)
            with open(p, "wb") as fh:
                fh.write(json.dumps(DOC, indent=1).replace("\n", "\r\n").encode())
            self.assertEqual(self.run_cli("--file", p).returncode, 0)             # CRLF between tokens is JSON
        self.assertEqual(verify.MAX_BYTES, 16 * 1024 * 1024)

    def test_usage(self):
        for args in (["--profile", "capsule"], ["--jcs", "json:dumps", "--profile", "other"], ["--zz"], ["x"],
                     ["--file"], ["--file", "a", "--file", "b"], ["--fil", verify.DEFAULT],
                     ["--jcs", "a:b", "--jcs", "c:d", "--profile", "capsule"],
                     ["--jcs", "a:b", "--profile", "capsule", "--profile", "capsule"]):
            r = self.run_cli(*args)
            self.assertEqual((r.returncode, r.stdout), (2, b""), args)

    def test_functions_that_cannot_be_loaded_and_functions_that_leave(self):
        with tempfile.TemporaryDirectory() as d:
            for name, body in (("jbv_impls", "import sys\nfive = 5\n"
                                             "def never(v):\n    raise ValueError\n"
                                             "def leave(v):\n    sys.exit(0)\n"
                                             "def text(v):\n    return 'x'\n"),
                               ("jbv_exit", "import sys\nsys.exit(0)\n"), ("jbv_boom", "1 / 0\n"), ("jbv_syntax", "def (\n")):
                with open(os.path.join(d, name + ".py"), "w", encoding="utf-8") as fh:
                    fh.write(body)
            for spec, why in (("jbv_absent:f", "ModuleNotFoundError"), ("jbv_impls:absent", "AttributeError"),
                              ("jbv_impls:", "AttributeError"), ("jbv_impls", "AttributeError"), (":f", "ValueError"),
                              (".jbv_impls:f", "TypeError"), ("a..b:f", "ModuleNotFoundError"),
                              ("jbv_impls:five", "TypeError: not callable"), ("jbv_impls:never.__name__", "AttributeError"),
                              ("jbv_exit:f", "SystemExit"), ("jbv_boom:f", "ZeroDivisionError"), ("jbv_syntax:f", "SyntaxError")):
                r = self.run_cli("--jcs", spec, "--profile", "rfc8785", PYTHONPATH=d)
                self.assertEqual(r.returncode, 2, spec)
                self.assertTrue(r.stdout.startswith(("cannot load %s: %s" % (spec, why)).encode()), r.stdout)
            for spec, failures in (("jbv_impls:leave", 32), ("jbv_impls:text", 32), ("jbv_impls:never", 29)):
                r = self.run_cli("--jcs", spec, "--profile", "rfc8785", PYTHONPATH=d)
                self.assertEqual(r.returncode, 1, spec)
                self.assertTrue(r.stdout.endswith(("jcs-bytes-v2.json: 35 cases, %d failures (%s, profile rfc8785)\n"
                                                   % (failures, spec)).encode().replace(b"\n", os.linesep.encode())), r.stdout)
            # a file that fails its own checks: the function is not run, and the last line says so
            p = os.path.join(d, "v.json")
            doc = copy.deepcopy(DOC)
            first(doc, "C01")["title"] = ""
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(doc, fh)
            r = self.run_cli("--file", p, "--jcs", "jbv_exit:f", "--profile", "rfc8785", PYTHONPATH=d)
            self.assertEqual(r.returncode, 1)
            self.assertIn(b"1 failures (jbv_exit:f not run: the file fails its own checks)", r.stdout)

    def test_output_in_a_code_page_without_the_name(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "v.json")
            doc = copy.deepcopy(DOC)
            first(doc, "C01")["\u4e2d\U0001f600"] = 1
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(doc, fh)
            r = self.run_cli("--file", p, PYTHONIOENCODING="cp1252")
            self.assertEqual(r.returncode, 1)
            self.assertIn(b"\\u4e2d\\U0001f600", r.stdout)


if __name__ == "__main__":
    unittest.main()
