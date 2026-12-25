---
system: dns-protocol
test-system: dns-protocol/tests
brief: docs/brief-string-rest.md
---

The `:string-rest` field kind for `define-record-type` (dns-protocol#44): one
character-string to the end of the RDATA, no length octet (URI target, RFC
7553), with presentation text both ways so `parse-record-text` reads back
what `record-text` prints.

Implement what `docs/brief-string-rest.md` specifies, in `src/records.lisp`
next to the `:strings` and `:octets` kinds (reuse their scanner and quoting),
and list the kind in `define-record-type`'s docstring. Bump the version to
0.14.0; README (the kind in the `define-record-type` text) and a changelog
line.

`tests/string-rest-test.lisp` is the spec (19 failing cases at contract time,
counting each parametrized case; the other 246 pass and stay green). The test
type `test-target-record` (code 65284) is defined in that file inside a
`handler-case`, so until the kind exists each case fails on its own.
