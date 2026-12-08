"""Check vectors/jcs-bytes-v1.json, and optionally a JCS implementation against it. Python standard library only.

  python3 verify.py                                   integrity of the file (exit 0 = every check holds)
  python3 verify.py --jcs MODULE:FUNCTION --profile rfc8785|capsule
                                                      run FUNCTION(value) -> bytes on every case that holds one JSON
                                                      value; its SHA-256 must be the expected digest, and an
                                                      exception must occur exactly where the expected digest is null

Exit 0 = all checks hold, 1 = a check failed (each failure is printed), 2 = usage or a file that cannot be read.
The file is closed: a member this script does not know is a failure, at every level."""
import argparse
import base64
import binascii
import hashlib
import importlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT = os.path.join(HERE, "vectors", "jcs-bytes-v1.json")
TOP = {"format", "about", "generated_with", "cases"}
CASE = {"id", "title", "stored_b64", "output_hash", "json", "rfc8785", "capsule"}
COLUMN_DIGEST = {"digest", "equals_output_hash"}
COLUMN_REFUSED = {"digest", "refused", "equals_output_hash"}
HEX64 = re.compile(r"[0-9a-f]{64}")


def no_duplicates(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate member name %r" % k)
        out[k] = v
    return out


def parse_value(raw):
    """One JSON value from bytes (UTF-8, no duplicate member names), else the reason it is not one."""
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicates), None
    except (UnicodeDecodeError, ValueError) as e:     # JSONDecodeError is a ValueError
        return None, "not one JSON value: " + type(e).__name__


def check_file(doc):
    bad = []
    if not isinstance(doc, dict) or set(doc) != TOP:
        return ["top level: members %s, expected %s" % (sorted(doc) if isinstance(doc, dict) else type(doc).__name__,
                                                         sorted(TOP))]
    if doc["format"] != "jcs-bytes-vectors/1":
        bad.append("format: %r" % (doc["format"],))
    if not isinstance(doc["cases"], list) or not doc["cases"]:
        return bad + ["cases: not a non-empty list"]
    seen = set()
    for i, c in enumerate(doc["cases"]):
        where = "cases[%d]" % i
        if not isinstance(c, dict) or set(c) != CASE:
            bad.append("%s: members %s, expected %s" % (where, sorted(c) if isinstance(c, dict) else type(c).__name__,
                                                        sorted(CASE)))
            continue
        where = "%s (%s)" % (where, c["id"])
        if not isinstance(c["id"], str) or c["id"] in seen:
            bad.append(where + ": id missing or repeated")
        seen.add(c["id"])
        try:
            raw = base64.b64decode(c["stored_b64"], validate=True)
        except (binascii.Error, TypeError, ValueError):
            bad.append(where + ": stored_b64 is not base64")
            continue
        if base64.b64encode(raw).decode() != c["stored_b64"]:
            bad.append(where + ": stored_b64 is not in canonical form")
        if c["output_hash"] != hashlib.sha256(raw).hexdigest():
            bad.append(where + ": output_hash is not the SHA-256 of the stored bytes")
        _value, why = parse_value(raw)
        if c["json"] != (why or "one JSON value"):
            bad.append(where + ": json says %r, the bytes give %r" % (c["json"], why or "one JSON value"))
        for k in ("rfc8785", "capsule"):
            col = c[k]
            if not isinstance(col, dict):
                bad.append("%s.%s: not an object" % (where, k))
                continue
            d = col.get("digest")
            if d is None:
                if set(col) != COLUMN_REFUSED or not isinstance(col["refused"], str) or not col["refused"] \
                        or col["equals_output_hash"] is not None:
                    bad.append("%s.%s: a null digest needs exactly refused (a text) and equals_output_hash null" % (where, k))
            elif set(col) != COLUMN_DIGEST or not isinstance(d, str) or not HEX64.fullmatch(d) \
                    or col["equals_output_hash"] is not (d == c["output_hash"]):
                bad.append("%s.%s: digest must be 64 lower-case hex and equals_output_hash its comparison" % (where, k))
            if why is not None and d is not None:
                bad.append("%s.%s: a digest for bytes that are not one JSON value" % (where, k))
    return bad


def check_impl(doc, fn, profile):
    bad = []
    for c in doc["cases"]:
        raw = base64.b64decode(c["stored_b64"])
        value, why = parse_value(raw)
        if why is not None:
            continue
        want = c[profile]["digest"]
        try:
            got = hashlib.sha256(fn(value)).hexdigest()
        except Exception as e:                        # noqa: BLE001 - any refusal of the implementation counts
            if want is not None:
                bad.append("%s: refused (%s), expected digest %s" % (c["id"], type(e).__name__, want))
            continue
        if want is None:
            bad.append("%s: gave %s, expected a refusal (%s)" % (c["id"], got, c[profile]["refused"]))
        elif got != want:
            bad.append("%s: gave %s, expected %s" % (c["id"], got, want))
    return bad


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--file", default=DEFAULT)
    ap.add_argument("--jcs", help="MODULE:FUNCTION taking a JSON value, returning bytes")
    ap.add_argument("--profile", choices=("rfc8785", "capsule"))
    a = ap.parse_args(argv)
    if bool(a.jcs) != bool(a.profile):
        ap.error("--jcs and --profile go together")
    try:
        with open(a.file, "rb") as fh:
            doc = json.loads(fh.read().decode("utf-8"), object_pairs_hook=no_duplicates)
    except (OSError, UnicodeDecodeError, ValueError) as e:
        print("cannot read %s: %s" % (a.file, e))
        return 2
    bad = check_file(doc)
    if not bad and a.jcs:
        mod, _, name = a.jcs.partition(":")
        try:
            fn = getattr(importlib.import_module(mod), name)
        except (ImportError, AttributeError, ValueError) as e:
            print("cannot load %s: %s" % (a.jcs, e))
            return 2
        bad = check_impl(doc, fn, a.profile)
    for b in bad:
        print("FAIL", b)
    n = len(doc["cases"]) if isinstance(doc, dict) and isinstance(doc.get("cases"), list) else 0
    print("%s: %d cases, %d failures%s" % (os.path.basename(a.file), n, len(bad),
                                          " (%s, profile %s)" % (a.jcs, a.profile) if a.jcs else ""))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
