# Changelog

## 0.1.0 (2026-12-09)

First release: vectors/jcs-bytes-v1.json, 31 cases, and verify.py (Python standard library only). verify.py is closed
on member names and on types at every level, refuses the literals NaN and Infinity, counts nesting deeper than 128
levels and integers of more than 4300 digits as not one JSON value on CPython 3.9 to 3.14 (default limits), in one
pass over the text, reads only a regular file of at most 16 MiB, takes each option once, and with --jcs counts a
result that is not bytes or an exit of the function as a failure.
