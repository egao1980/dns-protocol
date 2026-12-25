---
system: dns-protocol
test-system: dns-protocol/tests
brief: docs/brief-record-from-text.md
---

A typed record from presentation text or RDATA octets (dns-protocol#37), for
dns-backend-system's ABCL JNDI reader.

Implement what `docs/brief-record-from-text.md` specifies: `make-record`'s
`:text` and `:rdata` keys and the exported `parse-record-text`, in
`src/records.lisp` / `src/wire.lisp` / `src/svcb.lisp` (each field kind and
SvcParam key gets the inverse of its text). Export `parse-record-text`,
docstrings. Bump the version to the next minor (0.12.0, or 0.13.0 if #36 is
already released); README section, drop the out-of-scope line, changelog.

`tests/record-text-test.lisp` is the spec (94 failing cases at contract time,
counting each parametrized case; the other 144 pass and stay green). The
tests call `parse-record-text` unqualified: it must be exported from
`dns-protocol`.
