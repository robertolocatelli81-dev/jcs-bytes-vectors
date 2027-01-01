"""Check vectors/jcs-bytes-v3.json (or --file another), and optionally a JCS implementation against it. Python standard library only.

  python3 verify.py                                   integrity of the file (exit 0 = every check holds)
  python3 verify.py --jcs MODULE:FUNCTION --profile rfc8785|capsule
                                                      run FUNCTION(value) -> bytes on every case that holds one JSON
                                                      value; its SHA-256 must be the expected digest, and an
                                                      exception (a subclass of Exception) must occur exactly where
                                                      the expected digest is null. Where the column has
                                                      also_allowed, that outcome passes too. A result that is not
                                                      bytes, or an exit (SystemExit and the like), is always a
                                                      failure.

Exit 0 = all checks hold, 1 = a check failed (each failure is printed), 2 = usage, a file that cannot be read (absent,
not a regular file, over 16 MiB, not UTF-8, not JSON, a duplicate member name, nesting deeper than 128 levels, an
integer of more than 4300 digits) or a function that cannot be loaded. An argument with the form of a private key is a
usage error too: nothing is read and it is not repeated (nucleo_arguments.py, beside this file, holds the rule).
The file is closed: a member this script does not know, or one of the wrong type, is a failure, at every level.
Formats: jcs-bytes-vectors/1 (v1, v2) and jcs-bytes-vectors/2 (v3), which adds also_allowed to a column (README)."""
import argparse
import base64
import binascii
import hashlib
import importlib
import json
import os
import re
import sys
import types

HERE = os.path.dirname(os.path.realpath(__file__))      # realpath: verify.py may be run by a link to it
RULE_FILE = os.path.join(HERE, "nucleo_arguments.py")
RULE_SHA256 = "e012fbdc06c56f5c3b3ded8453bed76805bee1bcab2d1a19fcba2d953b020980"   # omega-nucleo-comune v0.11.2, nucleo/arguments.py


def key_parser():
    """KeyParser of nucleo_arguments.py, by its path (also with python -I) and only if it is the file of the release: in a
    folder where others can write, a file with that name is not run. None: absent, or another file."""
    try:
        if not os.path.isfile(RULE_FILE):             # a FIFO would block the read
            return None
        with open(RULE_FILE, "rb") as fh:
            source = fh.read().replace(b"\r\n", b"\n")
    except OSError:
        return None
    if hashlib.sha256(source).hexdigest() != RULE_SHA256:
        return None
    module = types.ModuleType("nucleo_arguments")
    exec(compile(source, RULE_FILE, "exec"), module.__dict__)   # noqa: S102 - the bytes just compared
    return module.KeyParser


KeyParser = key_parser()
DEFAULT = os.path.join(HERE, "vectors", "jcs-bytes-v3.json")    # v1 and v2 stay as published
MAX_BYTES = 16 * 1024 * 1024
FORMAT_1, FORMAT_2 = "jcs-bytes-vectors/1", "jcs-bytes-vectors/2"
TOP = {"format", "about", "generated_with", "cases"}
GENERATED = {"rfc8785", "capsule", "agreement"}
CASE = {"id", "title", "stored_b64", "output_hash", "json", "rfc8785", "capsule"}
COLUMN_DIGEST = {"digest", "equals_output_hash"}
COLUMN_REFUSED = {"digest", "refused", "equals_output_hash"}
ALSO = {"digest", "why"}                              # also_allowed, format 2 only: one more outcome of the column
HEX64 = re.compile(r"[0-9a-f]{64}")
MAX_DEPTH = 128                                       # draft-mih-scitt-agent-action-capsule-06 and -07, section 2
MAX_INT_DIGITS = 4300                                 # Python's default int_max_str_digits, fixed here for every version
TOKEN = re.compile(r'\\.|["\[\]{}]')                # an escape pair, a quote or a bracket: one pass, no backtracking
# json without its C module, up to Python 3.11, reads "\u+041" as "A" and a digit of any script as a digit (RFC 8259: 4HEXDIG, 0-9)
ESCAPE_NOT_HEX = re.compile(r"(?<!\\)(?:\\\\)*\\u(?![0-9A-Fa-f]{4})")


def no_duplicates(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate member name %r" % k)
        out[k] = v
    return out


def no_constant(name):
    raise ValueError("%s is not JSON (RFC 8259)" % name)


def ascii_float(s):
    if not s.isascii():
        raise ValueError("a digit that is not 0-9")
    return float(s)


def no_long_int(s):
    if not s.isascii():
        raise ValueError("a digit that is not 0-9")
    if len(s.lstrip("-")) > MAX_INT_DIGITS:
        raise ValueError("an integer of more than %d digits" % MAX_INT_DIGITS)
    return int(s)


def depth(t):
    """Deepest nesting of arrays and objects in JSON text, strings left out ([] is 1, [[]] is 2). Linear in the text,
    also when a string is not closed. Stops at the first level beyond MAX_DEPTH."""
    deepest = level = 0
    in_string = False
    for m in TOKEN.finditer(t):
        c = m.group()
        if c == '"':
            in_string = not in_string
        elif not in_string and c in "[{":
            level += 1
            if level > deepest:
                deepest = level
                if deepest > MAX_DEPTH:
                    break
        elif not in_string and c in "]}":
            level -= 1
    return deepest


def loads(raw):
    """The JSON value in bytes: UTF-8, no duplicate member names, no NaN or Infinity literal, nesting at most
    MAX_DEPTH, integers of at most MAX_INT_DIGITS digits. ValueError otherwise. The two bounds are this format's own,
    so the answer does not depend on the interpreter's default recursion or digit limits (limits set lower than these
    two bounds still refuse)."""
    t = raw.decode("utf-8")
    if depth(t) > MAX_DEPTH:
        raise ValueError("nested deeper than %d levels" % MAX_DEPTH)
    try:
        v = json.loads(t, object_pairs_hook=no_duplicates, parse_constant=no_constant, parse_float=ascii_float, parse_int=no_long_int)
    except RecursionError:                            # only with a recursion limit set below what MAX_DEPTH needs
        raise ValueError("nested too deeply for this interpreter's recursion limit") from None
    if ESCAPE_NOT_HEX.search(t):
        raise ValueError("an escape \\u without four hexadecimal digits")
    return v


def parse_value(raw):
    """One JSON value from bytes, else the reason it is not one."""
    try:
        return loads(raw), None
    except ValueError as e:                           # UnicodeDecodeError and JSONDecodeError are ValueErrors
        return None, "not one JSON value: " + type(e).__name__


def text(v):
    return isinstance(v, str) and v != ""


def check_file(doc):
    bad = []
    if not isinstance(doc, dict) or set(doc) != TOP:
        return ["top level: members %s, expected %s" % (sorted(doc) if isinstance(doc, dict) else type(doc).__name__,
                                                         sorted(TOP))]
    if doc["format"] not in (FORMAT_1, FORMAT_2):
        bad.append("format: %r" % (doc["format"],))
    if not text(doc["about"]):
        bad.append("about: not a text")
    g = doc["generated_with"]
    if not isinstance(g, dict) or set(g) != GENERATED or not all(text(v) for v in g.values()):
        bad.append("generated_with: needs exactly %s, each a text" % sorted(GENERATED))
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
        if not text(c["id"]) or c["id"] in seen:
            bad.append(where + ": id is not a text or is repeated")
        else:
            seen.add(c["id"])
        if not text(c["title"]):
            bad.append(where + ": title is not a text")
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
            members = set(col)
            if doc["format"] == FORMAT_2 and "also_allowed" in col:
                members.discard("also_allowed")
                a = col["also_allowed"]
                if not isinstance(a, dict) or set(a) != ALSO or not text(a["why"]) or a["digest"] == d or why is not None \
                        or not (a["digest"] is None or isinstance(a["digest"], str) and HEX64.fullmatch(a["digest"])):
                    bad.append("%s.%s.also_allowed: needs exactly why (a text) and digest (64 lower-case hex, or null for "
                               "a refusal), an outcome other than the column's, on bytes that are one JSON value" % (where, k))
            if d is None:
                if members != COLUMN_REFUSED or not text(col["refused"]) or col["equals_output_hash"] is not None:
                    bad.append("%s.%s: a null digest needs exactly refused (a text) and equals_output_hash null" % (where, k))
            elif members != COLUMN_DIGEST or not isinstance(d, str) or not HEX64.fullmatch(d) \
                    or col["equals_output_hash"] is not (d == c["output_hash"]):
                bad.append("%s.%s: digest must be 64 lower-case hex and equals_output_hash its comparison" % (where, k))
            if why is not None and d is not None:
                bad.append("%s.%s: a digest for bytes that are not one JSON value" % (where, k))
    return bad


def expected(col):
    """The outcomes a column allows, in words: its digest or its refusal, then also_allowed if it has one."""
    out = col["digest"] or "a refusal (%s)" % col["refused"]
    if "also_allowed" in col:
        out += " or " + (col["also_allowed"]["digest"] or "a refusal")
    return out


def check_impl(doc, fn, profile):
    bad = []
    for c in doc["cases"]:
        raw = base64.b64decode(c["stored_b64"])
        value, why = parse_value(raw)
        if why is not None:
            continue
        col = c[profile]
        allowed = [col["digest"]] + ([col["also_allowed"]["digest"]] if "also_allowed" in col else [])
        try:
            out = fn(value)
        except KeyboardInterrupt:
            raise
        except Exception as e:                        # noqa: BLE001 - any refusal of the implementation counts
            if None not in allowed:
                bad.append("%s: refused (%s), expected digest %s" % (c["id"], type(e).__name__, expected(col)))
            continue
        except BaseException as e:                    # noqa: BLE001 - sys.exit(0) in fn must not end this check green
            bad.append("%s: left with %s, which is not a refusal" % (c["id"], type(e).__name__))
            continue
        if not isinstance(out, (bytes, bytearray)):
            bad.append("%s: returned %s, not bytes" % (c["id"], type(out).__name__))
            continue
        got = hashlib.sha256(out).hexdigest()
        if got not in allowed:
            bad.append("%s: gave %s, expected %s" % (c["id"], got, expected(col)))
    return bad


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error("%s given more than once" % option_string)
        setattr(namespace, self.dest, values)


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):            # a name outside the code page must not end in a traceback
        sys.stdout.reconfigure(errors="backslashreplace")
    if KeyParser is None:
        print("warning: nucleo_arguments.py is not beside verify.py, or is not the file of this release: a private key given as an argument by mistake would be repeated", file=sys.stderr)
    ap = (KeyParser or argparse.ArgumentParser)(description=__doc__.splitlines()[0], allow_abbrev=False)
    ap.add_argument("--file", action=Once, help="default: vectors/jcs-bytes-v3.json next to this script")
    ap.add_argument("--jcs", action=Once, help="MODULE:FUNCTION taking a JSON value, returning bytes")
    ap.add_argument("--profile", action=Once, choices=("rfc8785", "capsule"))
    a = ap.parse_args(argv)
    if bool(a.jcs) != bool(a.profile):
        ap.error("--jcs and --profile go together")
    path = DEFAULT if a.file is None else a.file
    try:
        if not os.path.isfile(path):                  # also keeps a FIFO or a device from blocking the read
            raise ValueError("not a regular file, or absent")
        with open(path, "rb") as fh:
            raw = fh.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("larger than %d bytes" % MAX_BYTES)
        doc = loads(raw)
    except (OSError, ValueError) as e:
        print("cannot read %s: %s" % (path, e))
        return 2
    bad = check_file(doc)
    ran = ""
    if a.jcs and bad:
        ran = " (%s not run: the file fails its own checks)" % a.jcs
    elif a.jcs:
        mod, _, name = a.jcs.partition(":")
        try:
            fn = getattr(importlib.import_module(mod), name)
            if not callable(fn):
                raise TypeError("not callable")
        except (Exception, SystemExit) as e:          # noqa: BLE001 - whatever the import of a foreign module raises
            print("cannot load %s: %s: %s" % (a.jcs, type(e).__name__, e))
            return 2
        bad = check_impl(doc, fn, a.profile)
        ran = " (%s, profile %s)" % (a.jcs, a.profile)
    for b in bad:
        print("FAIL", b)
    n = len(doc["cases"]) if isinstance(doc, dict) and isinstance(doc.get("cases"), list) else 0
    print("%s: %d cases, %d failures%s" % (os.path.basename(path), n, len(bad), ran))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
