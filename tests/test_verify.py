"""verify.py: the published file passes, and every kind of damage to it fails (positive controls of the checker)."""
import base64
import copy
import hashlib
import json
import os
import shutil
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
V2_PATH = os.path.join(ROOT, "vectors", "jcs-bytes-v2.json")
with open(V2_PATH, encoding="utf-8") as fh:
    V2 = json.load(fh)
SHA_V2 = "8e3fb22db49a17325059eed06bb5306800b1a32e8966ed52ab9103d17106fee6"
SHA_V3 = "311b3ea739dc2026ec5996a3cfb861342e45796ec5e05ad3fe5c56d133e95133"
N11_BYTES = b'{"n":9007199254740992}'                   # what a reader of doubles gives on N07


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
        self.assertEqual([c["id"] for c in V2["cases"][31:]], ["N10", "N11", "N12", "N13"])
        for path, sha in ((V2_PATH, SHA_V2), (verify.DEFAULT, SHA_V3)):   # v2 and v3 are frozen the same way
            with open(path, "rb") as fh:
                self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), sha)
        self.assertEqual(verify.check_file(V2), [])
        self.assertEqual(V2["cases"][:31], old["cases"])

    def test_v3_is_v2_with_the_outcomes_that_rfc_8785_also_allows(self):
        # the same 35 cases, in format 2; nothing else differs but one sentence in about and also_allowed on three columns
        self.assertEqual((V2["format"], DOC["format"]), (verify.FORMAT_1, verify.FORMAT_2))
        self.assertTrue(DOC["about"].startswith(V2["about"] + " A column may carry 'also_allowed'"))
        self.assertEqual(DOC["generated_with"], V2["generated_with"])
        also = {}
        stripped = copy.deepcopy(DOC["cases"])
        for c in stripped:
            for k in ("rfc8785", "capsule"):
                if "also_allowed" in c[k]:
                    also[c["id"], k] = c[k].pop("also_allowed")
        self.assertEqual(stripped, V2["cases"])
        self.assertEqual(sorted(also), [("N05", "capsule"), ("N05", "rfc8785"), ("N07", "rfc8785")])
        self.assertIsNone(also["N05", "capsule"]["digest"])          # the Capsule profile is plain JCS on -0: same erratum
        self.assertIn("erratum 7920", also["N05", "capsule"]["why"])
        self.assertEqual(first(DOC, "N05")["capsule"]["digest"], first(DOC, "N05")["rfc8785"]["digest"])
        self.assertIsNone(also["N05", "rfc8785"]["digest"])                                  # a refusal: erratum 7920
        self.assertIn("Erratum 7920", also["N05", "rfc8785"]["why"])
        self.assertEqual(first(DOC, "N05")["rfc8785"]["digest"], hashlib.sha256(b'{"n":0}').hexdigest())
        self.assertEqual(json.loads(base64.b64decode(first(DOC, "N07")["stored_b64"])), {"n": 2**53 + 1})
        self.assertEqual(float(2**53 + 1), 2.0**53)                                          # the nearest double is 2^53
        self.assertEqual(also["N07", "rfc8785"]["digest"], hashlib.sha256(N11_BYTES).hexdigest())
        self.assertEqual(base64.b64decode(first(DOC, "N11")["stored_b64"]), N11_BYTES)
        self.assertIsNone(first(DOC, "N07")["rfc8785"]["digest"])
        # format 1 does not know also_allowed: the three columns fail, and nothing else; format 2 reads a file without it
        self.assertEqual(len(verify.check_file(dict(DOC, format=verify.FORMAT_1))), 3)
        self.assertEqual(verify.check_file(dict(V2, format=verify.FORMAT_2)), [])
        d = copy.deepcopy(V2)
        first(d, "N07")["rfc8785"]["also_allowed"] = dict(also["N07", "rfc8785"])
        self.assertEqual(len(verify.check_file(d)), 1)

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
            "format": lambda d: d.update(format="jcs-bytes-vectors/3"),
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
        d = copy.deepcopy(V2)                                              # no also_allowed, which an unknown format does not know
        d["format"] = "jcs-bytes-vectors/3"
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
        self.assertEqual(len(verify.check_impl(V2, never, "capsule")), 23)
        self.assertEqual(len(verify.check_impl(DOC, never, "capsule")), 22)      # v3: on N05 a refusal is also allowed
        self.assertEqual(len(verify.check_impl(V2, never, "rfc8785")), 29)
        self.assertEqual(len(verify.check_impl(DOC, never, "rfc8785")), 28)   # v3: on N05 a refusal is also allowed

        def never_another_way(_v):                    # any subclass of Exception is a refusal
            raise KeyError("no")
        self.assertEqual(len(verify.check_impl(DOC, never_another_way, "capsule")), 22)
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
        self.assertEqual(by_id["N07"], "N07: gave %s, expected a refusal (ValueError) or %s"
                         % (hashlib.sha256(b"x").hexdigest(), hashlib.sha256(N11_BYTES).hexdigest()))
        self.assertEqual({b.split(":")[0]: b for b in verify.check_impl(V2, wrong, "rfc8785")}["N07"],
                         "N07: gave %s, expected a refusal (ValueError)" % hashlib.sha256(b"x").hexdigest())
        self.assertEqual(by_id["N09"], "N09: refused (ValueError), expected digest %s" % first(DOC, "N09")["output_hash"])
        self.assertEqual(by_id["N04"], "N04: gave %s, expected %s" % (hashlib.sha256(b"y").hexdigest(),
                                                                    first(DOC, "N04")["rfc8785"]["digest"]))
        # 32 cases hold one JSON value; right on N01, N02 and N03 (100, 100.0 and 1e2 are equal values in Python)
        self.assertEqual(len(bad), 29)


def table(doc, profile, on=None):
    """An implementation made of the file itself: for each value, the bytes whose SHA-256 is the digest of the column
    (the bytes are those of the cases stored in canonical form, plus two literals), a refusal where it is null.
    on = {id: bytes or an exception} replaces the outcome of single cases."""
    pool = {hashlib.sha256(b).hexdigest(): b for b in
            [base64.b64decode(c["stored_b64"]) for c in doc["cases"]] + [b'{"n":0}', b'{"s":"a/b"}']}
    out = {}
    for c in doc["cases"]:
        value, why = verify.parse_value(base64.b64decode(c["stored_b64"]))
        if why is None:
            d = c[profile]["digest"]
            out[repr(value)] = (on or {}).get(c["id"], pool[d] if d else ValueError("no"))

    def fn(value):
        r = out[repr(value)]
        if isinstance(r, Exception):
            raise r
        return r
    return fn


class AlsoAllowed(unittest.TestCase):
    def ids(self, doc, fn, profile="rfc8785"):
        return [b.split(":")[0] for b in verify.check_impl(doc, fn, profile)]

    def test_the_table_is_an_implementation_that_passes(self):
        for doc in (V2, DOC):
            for profile in ("rfc8785", "capsule"):
                self.assertEqual(self.ids(doc, table(doc, profile), profile), [])
        self.assertEqual(self.ids(DOC, table(DOC, "rfc8785"), "capsule"), ["N02", "N03", "N04", "N06", "N11", "N13"])

    def test_an_implementation_that_reads_doubles_passes_on_v3_and_failed_on_v2(self):
        doubles = {"N07": N11_BYTES}
        self.assertEqual(self.ids(DOC, table(DOC, "rfc8785", doubles)), [])
        self.assertEqual(self.ids(V2, table(V2, "rfc8785", doubles)), ["N07"])
        self.assertEqual(verify.check_impl(V2, table(V2, "rfc8785", doubles), "rfc8785"),
                         ["N07: gave %s, expected a refusal (ValueError)" % hashlib.sha256(N11_BYTES).hexdigest()])

    def test_a_refusal_of_minus_zero_passes_on_v3_and_failed_on_v2(self):
        # -0, 0 and the 0 of other cases are one value in Python: here only N05 holds it
        strict = {"N05": ValueError("-0")}
        self.assertEqual(self.ids(DOC, table(DOC, "rfc8785", strict)), [])
        self.assertEqual(verify.check_impl(V2, table(V2, "rfc8785", strict), "rfc8785"),
                         ["N05: refused (ValueError), expected digest %s" % first(V2, "N05")["rfc8785"]["digest"]])
        both = {"N05": ValueError("-0"), "N07": N11_BYTES}
        self.assertEqual(self.ids(DOC, table(DOC, "rfc8785", both)), [])

    def test_no_third_outcome(self):
        other = hashlib.sha256(b"x").hexdigest()
        n05, n07 = first(DOC, "N05")["rfc8785"]["digest"], hashlib.sha256(N11_BYTES).hexdigest()
        self.assertEqual(verify.check_impl(DOC, table(DOC, "rfc8785", {"N05": b"x", "N07": b"x"}), "rfc8785"),
                         ["N05: gave %s, expected %s or a refusal" % (other, n05),
                          "N07: gave %s, expected a refusal (ValueError) or %s" % (other, n07)])
        # where the column has no also_allowed there is one outcome: the rounding of N07 is not a pass for another case
        for cid in ("N08", "U09"):
            self.assertEqual(self.ids(DOC, table(DOC, "rfc8785", {cid: N11_BYTES})), [cid])
        for cid in ("N11", "N13", "T03"):
            self.assertEqual(self.ids(DOC, table(DOC, "rfc8785", {cid: ValueError("no")})), [cid])
        # the Capsule column has none on N07: its profile refuses N07 and does not round it
        self.assertEqual(self.ids(DOC, table(DOC, "capsule", {"N07": N11_BYTES}), "capsule"), ["N07"])
        # on N05 the Capsule column has the refusal of the erratum too, and no third outcome
        self.assertEqual(self.ids(DOC, table(DOC, "capsule", {"N05": ValueError("-0")}), "capsule"), [])
        self.assertEqual(self.ids(V2, table(V2, "capsule", {"N05": ValueError("-0")}), "capsule"), ["N05"])
        self.assertEqual(self.ids(DOC, table(DOC, "capsule", {"N05": b"x"}), "capsule"), ["N05"])

    def test_the_message_names_both_digests_when_a_refusal_is_neither(self):
        # no column of v3 has two digests: the format allows it, so the message of a refusal is checked on a made one
        d = copy.deepcopy(V2)
        d["format"] = verify.FORMAT_2
        other = hashlib.sha256(b"y").hexdigest()
        first(d, "N01")["rfc8785"]["also_allowed"] = {"digest": other, "why": "x"}
        self.assertEqual(verify.check_file(d), [])
        self.assertEqual(verify.check_impl(d, table(d, "rfc8785", {"N01": ValueError("no")}), "rfc8785"),
                         ["N01: refused (ValueError), expected digest %s or %s" % (first(d, "N01")["rfc8785"]["digest"], other)])
        self.assertEqual(self.ids(d, table(d, "rfc8785", {"N01": b"y"})), [])


JUNK = (None, True, False, 0, 1, -1, 1.5, "", "x", "A" * 64, "0" * 63, "0" * 65, [], ["x"], {}, {"digest": None},
        {"digest": None, "why": "x"}, "jcs-bytes-vectors/1", "one JSON value", "eA==")
FREE_TEXT = {"about", "title", "refused", "why", "rfc8785 of generated_with", "capsule of generated_with",
             "agreement of generated_with"}


class Closed(unittest.TestCase):
    """Format 2 is closed like format 1: generated damage at every level of v3, each one must be a failure."""

    def nodes(self, doc):
        """Every (container, key, name) of the file: members of the top, of generated_with, of each case, of each column
        and of each also_allowed."""
        out = [(doc, k, k) for k in doc] + [(doc["generated_with"], k, k + " of generated_with") for k in doc["generated_with"]]
        for c in doc["cases"]:
            out += [(c, k, k) for k in c]
            for col in (c["rfc8785"], c["capsule"]):
                out += [(col, k, k) for k in col]
                if "also_allowed" in col:
                    out += [(col["also_allowed"], k, k) for k in col["also_allowed"]]
        return out

    def test_a_value_of_another_type_or_shape_fails_at_every_member(self):
        n = passed = 0
        d = copy.deepcopy(DOC)
        for box, key, name in self.nodes(d):
            keep = box[key]
            for junk in JUNK:
                if junk == keep and type(junk) is type(keep):
                    continue
                box[key] = junk
                bad = verify.check_file(d)
                # a text member takes any text and an id any new text (7 of the 20 values, on 60 + 35 members); on N05
                # another also_allowed of the right shape is one
                fine = isinstance(junk, str) and junk != "" and (name in FREE_TEXT or name == "id") \
                    or name == "also_allowed" and junk == {"digest": None, "why": "x"} and box["digest"] is not None
                self.assertEqual(bad == [], fine, (name, junk, bad[:1]))
                n += 1
                passed += fine
            box[key] = keep
        self.assertEqual(verify.check_file(d), [])                        # every member was put back
        self.assertEqual((len(self.nodes(d)), n, passed), (419, 8257, 667))

    def test_a_member_removed_fails_at_every_level(self):
        d = copy.deepcopy(DOC)
        n = 0
        for box, key, name in self.nodes(d):
            keep = box.pop(key)
            fine = name == "also_allowed"                                 # the one optional member: without it, v2's column
            self.assertEqual(verify.check_file(d) == [], fine, name)
            box[key] = keep
            n += 1
        self.assertEqual(n, 419)

    def test_a_new_member_fails_at_every_level(self):
        d = copy.deepcopy(DOC)
        boxes = [d, d["generated_with"]]
        for c in d["cases"]:
            boxes += [c, c["rfc8785"], c["capsule"]] + [col["also_allowed"] for col in (c["rfc8785"], c["capsule"])
                                                         if "also_allowed" in col]
        self.assertEqual(len(boxes), 2 + 35 * 3 + 3)
        n = 0
        for box in boxes:
            for name in ("x", "", "Digest", "digest ", "also_allowed2", "ALSO_ALLOWED", "why2", "\u00e9", "refused2", "id2"):
                for value in (None, "x", 1, {}, {"digest": None, "why": "x"}):
                    self.assertNotIn(name, box)
                    box[name] = value
                    self.assertNotEqual(verify.check_file(d), [], (name, value))
                    del box[name]
                    n += 1
        self.assertEqual(n, 110 * 10 * 5)
        self.assertEqual(verify.check_file(d), [])

    def test_also_allowed_on_every_column(self):
        # on each of the 70 columns: an outcome other than the column's passes if the bytes are one JSON value, the
        # column's own outcome never, and no outcome where the bytes are not one JSON value
        other = hashlib.sha256(b"x").hexdigest()
        n = 0
        for i, case in enumerate(DOC["cases"]):
            for k in ("rfc8785", "capsule"):
                for digest in (None, other, case[k]["digest"]):
                    d = copy.deepcopy(DOC)
                    d["cases"][i][k]["also_allowed"] = {"digest": digest, "why": "x"}
                    fine = digest != case[k]["digest"] and case["json"] == "one JSON value"
                    bad = verify.check_file(d)
                    self.assertEqual(bad == [], fine, (case["id"], k, digest))
                    if not fine:
                        self.assertEqual(len(bad), 1)
                        self.assertIn("%s.also_allowed: needs exactly why" % k, bad[0])
                    d["format"] = verify.FORMAT_1                          # format 1 never takes it
                    self.assertNotEqual(verify.check_file(d), [])
                    n += 1
        self.assertEqual(n, 35 * 2 * 3)

    def test_a_member_name_twice_is_refused_at_every_level(self):
        with open(verify.DEFAULT, encoding="utf-8") as fh:
            lines = fh.read().split("\n")
        n = 0
        levels = set()
        for i, line in enumerate(lines):
            body = line.strip()
            if not body.startswith('"') or body.endswith(("{", "[")):         # a member whose value is on its line
                continue
            twice = lines[:i] + [line.rstrip(",") + ","] + lines[i:]
            with self.assertRaises(ValueError) as e:
                verify.loads("\n".join(twice).encode())
            self.assertIn("duplicate member name", str(e.exception))
            levels.add(len(line) - len(line.lstrip()))
            n += 1
        self.assertEqual(verify.loads("\n".join(lines).encode()), DOC)
        # by indentation: the top, generated_with, a case, a column, also_allowed
        self.assertEqual((n, sorted(levels)), (344, [1, 2, 3, 4, 5]))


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
        self.assertEqual(name, b"vectors/jcs-bytes-v3.json")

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

    def test_a_private_key_as_an_argument_is_not_repeated(self):
        """0.2.1: in every place, exit 2 with the usage error alone. The keys are made here"""
        raw = os.urandom(64)
        b64 = base64.b64encode(b"\x00\xff" + raw[:30]).decode()          # letters of both cases, always
        pem = "-----BEGIN " + "PRIVATE KEY-----\n" + b64 + "\n-----END " + "PRIVATE KEY-----\n"
        keys = {"hex": [raw[:32].hex()], "b64": [b64], "pem": [pem], "words": pem.split(), "list": [json.dumps(list(raw))]}
        for name, key in keys.items():
            secret = "".join("".join(key).split()).replace("-----BEGINPRIVATEKEY-----", "")[:40]
            one, rest = key[0], key[1:]
            for args in (key, ["--file", *key], ["--file=" + one, *rest], ["--jcs", *key, "--profile", "rfc8785"],
                         ["--jcs", "json:" + one, *rest, "--profile", "rfc8785"], ["--profile", *key], ["--profile=" + one, *rest],
                         ["--" + one, *rest], ["--zz=" + one, *rest], ["--file", "a", "--file", *key]):
                r = self.run_cli(*args)
                out = "".join((r.stdout + r.stderr).decode().split())
                self.assertEqual((r.returncode, r.stdout), (2, b""), name)
                self.assertIn("theformofaprivatekey", out)
                self.assertFalse([i for i in range(21) if secret[i:i + 20] in out], name)

    def test_the_rule_is_found_also_by_python_isolated(self):
        p = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "verify.py"), "--file", "0f" * 32], stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=120)
        self.assertEqual((p.returncode, b"form of a private key" in p.stderr, b"0f0f" in p.stderr + p.stdout), (2, True, False), p.stderr)

    def test_what_is_not_a_key_is_named_as_before(self):
        r = self.run_cli("--file", "absent.json")
        self.assertEqual((r.returncode, r.stdout.startswith(b"cannot read absent.json: "), r.stderr), (2, True, b""))
        long = "./" + "aB" * 22                                           # the form of a key, with ./ before it: a name
        self.assertTrue(self.run_cli("--file", long).stdout.startswith(("cannot read %s: " % long).encode()))

    def test_verify_copied_alone(self):
        with tempfile.TemporaryDirectory() as d:
            shutil.copy(os.path.join(ROOT, "verify.py"), d)
            p = subprocess.run([sys.executable, os.path.join(d, "verify.py"), "--file", verify.DEFAULT], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=120)
        self.assertEqual((p.returncode, p.stderr.count(b"nucleo_arguments.py is not beside verify.py")), (0, 1), p.stderr)

    def test_another_file_in_the_place_of_the_rule_is_not_run(self):
        """absent for verify.py, so the warning and the check of the vectors: no code of others, no exit 1 that is not of the vectors"""
        with tempfile.TemporaryDirectory() as d:
            shutil.copy(os.path.join(ROOT, "verify.py"), d)
            for body in ("print('not ours')\nKeyParser = None\n", "", "def ("):
                with open(os.path.join(d, "nucleo_arguments.py"), "w") as fh:
                    fh.write(body)
                p = subprocess.run([sys.executable, "-I", os.path.join(d, "verify.py"), "--file", verify.DEFAULT], stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, timeout=120)
                self.assertEqual((p.returncode, b"not ours" in p.stdout, p.stderr.count(b"or is not the file of this release")), (0, False, 1), body)
            os.remove(os.path.join(d, "nucleo_arguments.py"))
            if hasattr(os, "mkfifo"):                                     # not read: it would wait for ever
                os.mkfifo(os.path.join(d, "nucleo_arguments.py"))
                p = subprocess.run([sys.executable, os.path.join(d, "verify.py"), "--file", verify.DEFAULT], stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, timeout=120)
                self.assertEqual((p.returncode, b"warning" in p.stderr), (0, True))
                os.remove(os.path.join(d, "nucleo_arguments.py"))
            with open(os.path.join(ROOT, "nucleo_arguments.py"), "rb") as fh, open(os.path.join(d, "nucleo_arguments.py"), "wb") as out:
                out.write(fh.read().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))   # as git writes it on Windows: the same rule
            p = subprocess.run([sys.executable, os.path.join(d, "verify.py"), "--file", "0f" * 32], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=120)
            self.assertEqual((p.returncode, b"0f0f" in p.stdout + p.stderr), (2, False))

    def test_run_by_a_link(self):
        with tempfile.TemporaryDirectory() as d:
            link = os.path.join(d, "check.py")
            try:
                os.symlink(os.path.join(ROOT, "verify.py"), link)
            except (OSError, NotImplementedError) as e:
                self.skipTest("no symbolic link here: %s" % type(e).__name__)
            for args, rc in (([], 0), (["--file", "0f" * 32], 2)):
                p = subprocess.run([sys.executable, link, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
                self.assertEqual((p.returncode, b"0f0f" in p.stdout + p.stderr, b"warning" in p.stderr), (rc, False, False), p.stderr)

    def test_the_rule_on_keys_is_the_file_of_the_tag(self):
        with open(os.path.join(ROOT, "nucleo_arguments.py"), "rb") as fh:   # omega-nucleo-comune v0.11.2, nucleo/arguments.py
            self.assertEqual(hashlib.sha256(fh.read().replace(b"\r\n", b"\n")).hexdigest(), verify.RULE_SHA256)

    def test_the_answer_without_the_c_module_of_json(self):
        """json written in Python (PyPy, some builds), up to 3.11, took "\\u+041" for "A" and a digit of any script for a digit"""
        code = ("import sys\nif sys.argv[2] == 'no': sys.modules['_json'] = None\nsys.path.insert(0, sys.argv[1])\nimport verify\n"
                "for t in sys.argv[3:]:\n    print(verify.parse_value(t.encode('ascii').decode('unicode_escape').encode())[1] is None)\n")
        good = [r'"\\u0041"', r'"\\\\u+041"', "[10, 1.25, -3e2]"]
        bad = [r'"\\u+041"', r'"\\u 041"', r'"\\u0_41"', r'"\\\\\\u+041"', r"1\u0662", r"1.\u0662", r"1e\u0662"]
        for c in ("yes", "no"):
            p = subprocess.run([sys.executable, "-c", code, ROOT, c, *good, *bad], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
            self.assertEqual(p.stdout.split(), [b"True"] * len(good) + [b"False"] * len(bad), (c, p.stderr))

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
            for spec, failures, file in (("jbv_impls:leave", 32, "v3"), ("jbv_impls:text", 32, "v3"),
                                         ("jbv_impls:never", 28, "v3"), ("jbv_impls:never", 29, "v2")):
                more = [] if file == "v3" else ["--file", V2_PATH]                    # v3 is the default file
                r = self.run_cli("--jcs", spec, "--profile", "rfc8785", *more, PYTHONPATH=d)
                self.assertEqual(r.returncode, 1, spec)
                self.assertTrue(r.stdout.endswith(("jcs-bytes-%s.json: 35 cases, %d failures (%s, profile rfc8785)\n"
                                                   % (file, failures, spec)).encode().replace(b"\n", os.linesep.encode())), r.stdout)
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
