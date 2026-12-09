# jcs-bytes-vectors

Two records can commit to "the same output" with two different byte rules:

- **exact bytes**: the SHA-256 of the bytes as they were stored or received (the AER-1 `output_hash` rule);
- **JCS**: the SHA-256 of the RFC 8785 serialization of the JSON value those bytes hold (the Agent Action Capsule
  `response_digest` rule, which also forbids floating-point values and integers outside the IEEE-754 safe range,
  draft-mih-scitt-agent-action-capsule-06 section 2).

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
2 = usage error, a file that cannot be read (absent, not a regular file, over 16 MiB, not UTF-8, not JSON, a duplicate
member name) or a function that cannot be loaded. `--jcs` takes a function from one JSON value to bytes; an exception
(a subclass of `Exception`) counts as a refusal, and a refusal is expected exactly where the expected digest is null.
A result that is not bytes, or a function that exits (`sys.exit`), is a failure on every case.

## What is in `vectors/jcs-bytes-v2.json`

Each case has the stored bytes (`stored_b64`), their SHA-256 (`output_hash`), whether they hold one JSON value
(UTF-8, read by Python's `json` with duplicate member names refused), and two columns, `rfc8785` and `capsule`, each
with the expected `digest` (or `null` and, in `refused`, the error class that the reference implementation raised,
or `not one JSON value` when the bytes hold none) and `equals_output_hash`. The file is closed: `verify.py` fails on
any member it does not know or whose type is wrong, at every level.

| Profile | equal to output_hash | different | no digest |
|---|---|---|---|
| capsule | 14 | 9 | 12 |
| rfc8785 | 18 | 11 | 6 |

The cases cover a payment result stored six ways (C01-C06), numbers (N01-N13, including `100`, `100.0`, `1e2`, `-0`, 2^53+1,
`1e400`, a decimal string, and the bound of the safe range: 2^53-1, 2^53, -(2^53-1), -2^53), strings (U01-U10: raw and escaped non-ASCII, NFD, U+2028, `\/`, control characters with
upper- and lower-case hex, DEL, a lone surrogate, an astral character), key order by code point and by UTF-16 code
units (K01, K02), a duplicate member name (D01) and outputs that are not one JSON value or are a bare string
(T01-T03). `tests/test_verify.py` pins the counts above and checks that damage to the file is caught.

Among integers, the two columns part from 2^53 and -2^53: both are exact as doubles, so RFC 8785 serializes them
(its Appendix B lists them), and agent-action-capsule 0.19.0 refuses them, so the Capsule column has no digest. The
-06 text says "outside the IEEE-754 safe range" and gives no bound; 0.19.0 applies +/-(2^53-1), the range of
RFC 7493 section 2.2. An RFC 8785 implementation
run against the Capsule column now fails on N11 and N13 too: on v1 the reference one fails on N02, N03, N04 and
N06, on v2 on those and N11 and N13.

`vectors/jcs-bytes-v1.json` is the file of 0.1.0 (31 cases, sha256 `6252f3dc…0dae`), kept byte for byte: v2 is its
31 cases in the same order followed by N10-N13. `python3 verify.py --file vectors/jcs-bytes-v1.json` checks it.

## Where the expected values come from

Two independent JCS implementations: cryptovalid-opencore 0.30.0 (`cryptovalid_acta.jcs`) for the RFC 8785
column and agent-action-capsule 0.19.0 (`agent_action_capsule.canonical.jcs`) for the Capsule column. Both give the
same digest on the 23 cases where both give one. No code of either is included. The measurement behind the 31 cases
of v1 is described in https://github.com/google-agentic-commerce/AP2/issues/290#issuecomment-7533042856.

## Limits

- "One JSON value" is decided by Python's `json` module with duplicate names and the literals `NaN` and `Infinity`
  refused; another parser may accept or refuse the lone surrogate of U09 differently. Both reference implementations
  refuse U09. Two bounds of this format also count as "not one JSON value", with the same answer on CPython 3.9 to
  3.14 at their default limits: nesting deeper than 128 levels (the bound of
  draft-mih-scitt-agent-action-capsule-06 section 2) and an integer of more than 4300 digits. An interpreter whose
  recursion or integer-digit limit is set below these bounds refuses earlier.
- The `--jcs` function receives the value as Python reads it: `100.0` and `1e2` are floats, `-0` is the integer 0,
  `1e400` is infinity. An implementation whose parser does not tell `100.0` from `100` cannot refuse N02 and N03 for
  being floats; none was measured here.
- RFC 8785 section 3.1 requires numbers that are expressible as IEEE 754 doubles. The reference implementation of the
  RFC 8785 column refuses 2^53+1 (N07) and `1e400` (N08). An implementation that first reads numbers into doubles
  rounds N07 to 9007199254740992 and gives a digest: against the RFC 8785 column that is reported as a failure.
- The `refused` member is informative: `verify.py` checks only that a refusal occurs.
- `verify.py` checks every case that is in the file; that the cases are these 35 (and v1 the 31 of 0.1.0) is pinned by
  `tests/test_verify.py`, which holds the sha256 of both files.

## License

Apache License 2.0 (LICENSE). Values from other works are listed in NOTICE.
