# Changelog

## 0.2.1 (2027-01-01)

Security: a private key given to `verify.py` by mistake as an argument, in the place of a file's name or of a value, was repeated in the
error, so on the screen and in the log of a CI. Now it is a usage error, exit 2 as before, nothing is read and the key is not repeated.
0.1.0 and 0.2.0 have the defect. The form of a key: a PEM, 43 or more hexadecimal or base64 digits, a list of 31 or more bytes, a secret seed
of Stellar; what is not recognised is in the README. A name
with that form that is not there is refused too; for a file write `./` before it. The rule is in the new file `nucleo_arguments.py`, a copy of
omega-nucleo-comune v0.11.2: keep it beside `verify.py`, which copied alone works as before and says on standard error that it does not
look for keys. `verify.py` loads it by its path and only if its sha256 is the one of that release: another file with that name, in a folder where
others can write, is not run.

Fixed: on a Python without the C module of `json`, up to 3.11, `verify.py` read `"\u+041"` as `"A"` and a digit of any script as a digit. Both are
not JSON (RFC 8259), and now not for `verify.py` on any Python. No case of v1, v2 or v3 changes.

Corrected: on two cases v2 has one outcome where RFC 8785 does not exclude a second one, so an implementation that
takes the other one is reported as a failure.

- N07 (2^53+1): v2 expects a refusal. RFC 8785 does not require it: section 3.1 puts the requirement on the data, and
  section 3.2.2 shows a number rounded on parsing. An implementation that reads numbers as doubles gives the bytes of
  N11. Both outcomes are now allowed; the refusal stays the outcome of the column and is the safer one (README).
- N05 (`-0`): erratum 7920 of RFC 8785 (technical, Verified 2024-05-15) says that a parser SHOULD generate an error
  on -0. v2 allows only the digest of `{"n":0}` (Appendix B). Both outcomes are now allowed, in the RFC 8785 column
  and in the Capsule column, whose profile computes its digests with plain RFC 8785 and has no rule of its own on -0.

How: vectors/jcs-bytes-v3.json, format `jcs-bytes-vectors/2`: the 35 cases of v2, same stored bytes and same columns,
plus the optional member `also_allowed` (`digest`, `why`) on three columns (N05 in both, N07 in RFC 8785). verify.py
reads v3 by default, accepts either outcome where `also_allowed` is present, and is closed on the new member as on the
others. v1 and v2 are unchanged (sha256 6252f3dc…0dae and 8e3fb22d…fee6) and still readable with `--file`; tests pin
the three files.
The other 33 cases were checked again against RFC 8785, its two verified errata and RFC 7493 as of 2026-12-24: one
outcome each in the RFC 8785 column, with the passage in the README.

Measured on 2026-12-24: gowebpki/jcs 1.0.2 (Go) agrees with the RFC 8785 column on 34 of 35 cases of v2 (all but N07)
and on 35 of 35 of v3.

tests/test_verify.py: 41 tests (0.2.0: 22). Most of the new ones generate damage at every level of v3 (a value of another
type at each of its 419 members, each member removed, new members, a member name twice, `also_allowed` on each of the
70 columns) and each must be a failure.

CI: the macOS jobs are a job of their own, at most 5 at a time, with the oldest and the newest Python (the author runs 3.9 to 3.14 on a Mac
before a release); Linux and Windows on ARM64, macOS 15 and macOS on Intel
added; ruff. Dependabot, and SOURCES.json with a weekly check of the pinned sources, among them the errata pages of
RFC 8785 and RFC 7493 and the revision of the Capsule draft (-07 since 2026-12-19; its section 2 has the same JCS
rules as -06).

## 0.2.0 (2026-12-09)

vectors/jcs-bytes-v2.json: the 31 cases of v1 followed by four at the bound of the IEEE-754 safe range, N10 2^53-1,
N11 2^53, N12 -(2^53-1), N13 -2^53 (no case sat on that bound; noted by zambodotdev in AP2#290). On N11 and N13
the RFC 8785 column has a digest and the Capsule column none. Expected values from the same two implementations
as 0.1.0. verify.py reads v2 by default; v1 is unchanged (sha256 6252f3dc…0dae), and a test pins it.

## 0.1.0 (2026-12-09)

First release: vectors/jcs-bytes-v1.json, 31 cases, and verify.py (Python standard library only). verify.py is closed
on member names and on types at every level, refuses the literals NaN and Infinity, counts nesting deeper than 128
levels and integers of more than 4300 digits as not one JSON value on CPython 3.9 to 3.14 (default limits), in one
pass over the text, reads only a regular file of at most 16 MiB, takes each option once, and with --jcs counts a
result that is not bytes or an exit of the function as a failure.
