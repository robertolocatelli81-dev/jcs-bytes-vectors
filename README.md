# jcs-bytes-vectors

Two records can commit to "the same output" with two different byte rules:

- **exact bytes**: the SHA-256 of the bytes as they were stored or received (the AER-1 `output_hash` rule);
- **JCS**: the SHA-256 of the RFC 8785 serialization of the JSON value those bytes hold (the Agent Action Capsule
  `response_digest` rule, which also forbids floating-point values and integers outside the IEEE-754 safe range,
  draft-mih-scitt-agent-action-capsule-06 section 2; revision -07 of 2026-12-19, the current one on 2026-12-24, has
  the same sentences).

Where a profile gives a digest, the two are equal only when the stored bytes are already that profile's JCS
serialization. These 35 cases pin where they agree, where they differ, and where one of them does not exist, so a
mapping between the two records, or a JCS implementation, can be checked against fixed answers.

## Run

```
python3 verify.py                                                     # the file checks itself
python3 verify.py --jcs your_module:your_jcs --profile rfc8785        # your JCS against the RFC 8785 column
python3 verify.py --jcs your_module:your_jcs --profile capsule        # ... or against the Capsule column
```

Python 3.9 or later, standard library only. Exit 0 = every check holds, 1 = a check failed (each failure is printed),
2 = usage error (also an argument with the form of a private key: nothing is read and it is not repeated), a file that cannot be read (absent, not a regular file, over 16 MiB, not UTF-8, not JSON, a duplicate
member name) or a function that cannot be loaded. `--jcs` takes a function from one JSON value to bytes; an exception
(a subclass of `Exception`) counts as a refusal. A case passes when the outcome is the column's (its digest, or a
refusal where the digest is null) or, where the column has one, its `also_allowed` outcome. A result that is not
bytes, or a function that exits (`sys.exit`), is a failure on every case.

`nucleo_arguments.py` holds the rule on keys: keep it beside `verify.py`. A name of 43 or more letters, digits, `_`, `/` or `-` in a
row with letters of both cases has the form of a key too: for a file write `./` before it; for a module of `--jcs`, which cannot have `./`, import it
from a module with a shorter name. Not recognised, and repeated as before: a secret shorter than 43 characters; a key with an extension (`KEY.json`); a key
that is the whole name of a file in a folder that is there; a hexadecimal key after a `/`; a seed of Stellar after a `/` or a `-`. The shell and its history have seen
the key all the same: replace it.

## What is in `vectors/jcs-bytes-v3.json`

Each case has the stored bytes (`stored_b64`), their SHA-256 (`output_hash`), whether they hold one JSON value
(UTF-8, read by Python's `json` with duplicate member names refused), and two columns, `rfc8785` and `capsule`, each
with the expected `digest` (or `null` and, in `refused`, the error class that the reference implementation raised,
or `not one JSON value` when the bytes hold none) and `equals_output_hash`. A column may also have `also_allowed`
(next section). The file is closed: `verify.py` fails on any member it does not know or whose type is wrong, at every
level.

| Profile | equal to output_hash | different | no digest | with `also_allowed` |
|---|---|---|---|---|
| capsule | 14 | 9 | 12 | 1 (N05) |
| rfc8785 | 18 | 11 | 6 | 2 (N05, N07) |

The cases cover a payment result stored six ways (C01-C06), numbers (N01-N13, including `100`, `100.0`, `1e2`, `-0`, 2^53+1,
`1e400`, a decimal string, and the bound of the safe range: 2^53-1, 2^53, -(2^53-1), -2^53), strings (U01-U10: raw and escaped non-ASCII, NFD, U+2028, `\/`, control characters with
upper- and lower-case hex, DEL, a lone surrogate, an astral character), key order by code point and by UTF-16 code
units (K01, K02), a duplicate member name (D01) and outputs that are not one JSON value or are a bare string
(T01-T03). `tests/test_verify.py` pins the counts above and checks that damage to the file is caught.

Among integers, the two columns part from 2^53 and -2^53: both are exact as doubles, so RFC 8785 serializes them
(its Appendix B lists them), and agent-action-capsule 0.19.0 refuses them, so the Capsule column has no digest. The
-06 text says "outside the IEEE-754 safe range" and gives no bound; 0.19.0 applies +/-(2^53-1), the range of
RFC 7493 section 2.2. An RFC 8785 implementation
run against the Capsule column fails on N11 and N13 too: on v1 the reference one fails on N02, N03, N04 and
N06, on v2 and v3 on those and N11 and N13.

## Files and formats

| File | `format` | Since | Cases | sha256 |
|---|---|---|---|---|
| `vectors/jcs-bytes-v1.json` | `jcs-bytes-vectors/1` | 0.1.0 | 31 | `6252f3dc…0dae` |
| `vectors/jcs-bytes-v2.json` | `jcs-bytes-vectors/1` | 0.2.0 | 35 | `8e3fb22d…fee6` |
| `vectors/jcs-bytes-v3.json` | `jcs-bytes-vectors/2` | 0.2.1 | 35 | `311b3ea7…5133` |

A published file is never rewritten: v1 and v2 are kept byte for byte, and whoever pinned one by its sha256 keeps the
same answers. v2 is the 31 cases of v1 in the same order followed by N10-N13. v3 is the 35 cases of v2 with the same
stored bytes and the same two columns; it differs in `format`, in one sentence added to `about` and in `also_allowed`
on three columns. `python3 verify.py --file vectors/jcs-bytes-v2.json` checks an older file. `verify.py` reads these two
formats and refuses any other value of `format`.

**Format 2** (`jcs-bytes-vectors/2`, since 0.2.1) is format 1 plus one optional member of a column:

```
"also_allowed": {"digest": <64 lower-case hex, or null for a refusal>, "why": <text>}
```

It is one more outcome that the specification of that profile allows on that case; `why` names the passage. It has
exactly these two members, its outcome is not the column's own, and it is not allowed where the bytes are not one
JSON value. The members `digest`, `refused` and `equals_output_hash` of the column keep the meaning of format 1: the
outcome of the reference implementation. In a file of format 1 `also_allowed` is an unknown member, so the file fails.

## RFC 8785 column: where the RFC allows one outcome and where two

In v1 and v2 every column has one outcome. On two cases RFC 8785 does not exclude another one, and against v2 an
implementation that takes it is reported as a failure: N07, where v2 expects a refusal that the RFC does not require,
and N05, where v2 does not take into account a verified erratum. v3 lists both outcomes on these two cases. To judge
an RFC 8785 implementation, use v3.

Read on 2026-12-24 from rfc-editor.org: RFC 8785 (Informational, Independent stream, June 2020, not obsoleted, not
updated), its two errata, both Verified (7920, technical, and 6292, editorial, a section number of ECMA-262), and
RFC 7493 (Proposed Standard, March 2015, not obsoleted, not updated; two errata, both Reported and not Verified). All
35 cases were checked again against these texts:

| Cases | Outcomes of the RFC 8785 column | Passage |
|---|---|---|
| N05 `-0` | the digest of `{"n":0}`; **also a refusal** | Appendix B serializes "Minus zero" as `0`. Erratum 7920 (Verified 2024-05-15) adds to section 5 that a JSON parser following the specification "SHOULD generate an error condition" when it encounters -0. |
| N07 2^53+1 | a refusal; **also the digest of `{"n":9007199254740992}`**, the bytes of N11 | Section 3.1 requires of the data that numbers be "expressible as IEEE 754 [IEEE754] double-precision values" and recommends to write longer integers as JSON strings; Appendix D, whose sample has `9223372036854775807`, says that "numbers that do not have a natural place in the current JSON ecosystem MUST be wrapped using the JSON string type". Both are rules on the data: neither says whether an implementation that receives such an integer as a number rounds it or refuses it. Section 3.2.2 parses `333333333.33333329`, serializes `333333333.3333333` and says that "numbers are subject to rounding as well". The RFC has two notes that require an implementation to terminate with an error: lone surrogates (3.2.2.2) and NaN and Infinity (3.2.2.3). Section 5 is about the application and not about the canonicalization: in a signature scheme it MUST "Parse the JSON data and verify that it adheres to I-JSON" before acting on received data, and abort if that fails. RFC 7493 section 2.2 has a recommendation on such a number, not a prohibition: I-JSON messages "SHOULD NOT include numbers that express greater magnitude or precision than an IEEE 754 double precision number provides". |
| N08 `1e400` | a refusal | As a double it is Infinity, and section 3.2.2.3 says that NaN or Infinity "MUST cause a compliant JCS implementation to terminate with an appropriate error". No serialization of it is defined. |
| U09 lone surrogate | a refusal | Section 3.2.2.2: lone surrogates "MUST cause a compliant JCS implementation to terminate with an appropriate error". |
| N11, N13 (2^53, -2^53) | a digest | Both are exact as doubles and Appendix B gives their serialization. Its note (1) says that true integers SHOULD be within +/-9007199254740991 and that "how numbers are used in applications does not affect the JCS algorithm". An implementation that refuses them applies a rule of its own; the Capsule column pins that rule. |
| T03, a bare string | a digest | RFC 8785 has no rule on the type of the top-level value, and RFC 7493 section 4.1 says: "An I-JSON message can be any JSON value" (its SHOULD NOT there is addressed to protocol designers). |
| D01, a duplicate name | none: the case is not given to the implementation | Section 3.1 (data "MUST NOT exhibit duplicate property names") and RFC 7493 section 2.3. In this format the bytes are not one JSON value. |
| T01, T02 | none: not JSON | RFC 8259 section 2. |
| the other 25 | a digest | Sections 3.2.1 to 3.2.4: whitespace, literals, strings, numbers that are exact doubles or are printed in the shortest form that reads back to the same double, order of the names by UTF-16 code units, UTF-8. |

On N07 the refusal is the safer outcome, and it is the one of the column. After rounding, `9007199254740993` and
`9007199254740992` have the same canonical bytes, so a signature over one also verifies over the other, while a
reader that keeps integers exact (Python, a 64-bit integer type) acts on a number that was not the one signed. On N05
the erratum recommends the refusal and gives its reason: -0 "is a valid JSON Number but is serialized as 0".

Where the RFC is silent (N07) this is the reading of this work, made on 2026-12-24 and stated with its passages so
that it can be checked; it is not a rule of the RFC. An outcome is listed only when the text of the specification or a
verified erratum leads to it.

Measured on 2026-12-24 on the stored bytes of N07: cryptovalid-opencore 0.30.0 and rfc8785 0.1.4 (Python), which
receive the integer as Python reads it, refuse; gowebpki/jcs 1.0.2 (Go), rfc8785 0.1.4 when the number is first read
as a float, and the sample canonicalizer of RFC 8785 Appendix A after `JSON.parse` (Node.js 22.23.2) give the bytes of
N11. gowebpki/jcs 1.0.2, which parses the bytes itself, agrees with the RFC 8785 column on 34 of the 35 cases of v2
(all but N07) and on the 35 of v3. On N05, gowebpki/jcs and the Appendix A code give `{"n":0}`: no implementation
measured here refuses `-0`, so the refusal of N05 is in the file because of the erratum and not because of a
measurement.

Measured again on 2027-01-01 with the versions then current: cryptovalid-opencore 0.35.0 (RFC 8785 column) and agent-action-capsule
0.30.0 (Capsule column) give the outcome of their column on every case. Two differences do not change a column. rfc8785 0.1.4 refuses N11 and N13 too
when it receives the integers: its bound is 2^53-1, a rule of its own (the row of N11 and N13). The sample code of RFC 8785
Appendix A does not refuse N08 (it gives `{"n":null}`) and U09 (it gives the escape `\ud800`): its first comment says that "error handling and UTF-8
generation were not implemented", and the two notes of section 3.2.2 decide.

The Capsule column has `also_allowed` on N05 and not on N07. On N05 the profile computes its digests "with plain JSON
Canonicalization Scheme (JCS) [RFC8785]" (section 2 of the draft, -06 and -07) and has no rule of its own on -0, so
the erratum applies to it as to the RFC 8785 column: a refusal is allowed there too. agent-action-capsule 0.19.0 and
0.25.0, which receive the value as Python reads it, give the digest of `{"n":0}`. On N07 the profile has its own rule:
it refuses integers outside the safe range.

## Where the expected values come from

Two independent JCS implementations: cryptovalid-opencore 0.30.0 (`cryptovalid_acta.jcs`) for the RFC 8785
column and agent-action-capsule 0.19.0 (`agent_action_capsule.canonical.jcs`) for the Capsule column. Both give the
same digest on the 23 cases where both give one. No code of either is included. Run again on 2026-12-24 against v3,
the versions then current, cryptovalid-opencore 0.32.0 and agent-action-capsule 0.25.0, give the same outcome on
every case of their column. The measurement behind the 31 cases
of v1 is described in https://github.com/google-agentic-commerce/AP2/issues/290#issuecomment-7533042856. The three
`also_allowed` outcomes of v3 come from the passages above: a refusal (N05, both columns) has no digest, and the
digest of N07 is the SHA-256 of the stored bytes of N11.

## Limits

- "One JSON value" is decided by Python's `json` module with duplicate names and the literals `NaN` and `Infinity`
  refused; another parser may accept or refuse the lone surrogate of U09 differently. Both reference implementations
  refuse U09. Two bounds of this format also count as "not one JSON value", with the same answer on CPython 3.9 to
  3.14 at their default limits: nesting deeper than 128 levels (the bound of
  draft-mih-scitt-agent-action-capsule-06 and -07 section 2) and an integer of more than 4300 digits. An interpreter whose
  recursion or integer-digit limit is set below these bounds refuses earlier.
- The `--jcs` function receives the value as Python reads it: `100.0` and `1e2` are floats, `-0` is the integer 0,
  `1e400` is infinity, 2^53+1 is an exact integer. An implementation whose parser does not tell `100.0` from `100`
  cannot refuse N02 and N03 for being floats; none was measured here. A function called by `verify.py` never sees the
  minus sign of N05, so it cannot refuse it: an implementation with its own parser is run on the stored bytes outside
  `verify.py`, and its outcome compared with the column and with `also_allowed`.
- The file has no case for `-0.0`, for a fraction with more digits than a double keeps, or for a duplicate name
  given to the implementation.
- The `refused` member is informative: `verify.py` checks only that a refusal occurs. `why` is informative too.
- `verify.py` checks every case that is in the file, and the shape of every digest, not its value; that the cases and
  the digests are these (v1 the 31 of 0.1.0, v2 and v3 the 35) is pinned by `tests/test_verify.py`, which holds the
  sha256 of the three files.

## License

Apache License 2.0 (LICENSE). Values from other works are listed in NOTICE.
