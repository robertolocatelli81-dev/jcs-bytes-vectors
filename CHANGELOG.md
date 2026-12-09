# Changelog

## 0.2.0 (unreleased)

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
