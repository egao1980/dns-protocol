---
system: dns-protocol
test-system: dns-protocol/tests
brief: docs/brief-ddr.md
---

Discovery of designated resolvers (dns-protocol#8, RFC 9462) in dns-protocol 0.11.0.

Implement what `docs/brief-ddr.md` specifies, in a new `src/ddr.lisp` (after
`servers`): `discover-designated-resolvers`, the `dns-designation` classes and
readers, `designation-url`, the generic `make-designated-resolver` with its
`dns-designation-unsupported` method, `ddr-resolver` / `make-ddr-resolver`
with TTL re-discovery and `dns-no-designation` / `use-plain-resolver`, and
the two new rules in `*dns-privacy-policy*`. Export every symbol the brief
lists. Bump the version to 0.11.0; README section.

`tests/ddr-test.lisp` is the spec (30 failing cases at contract time; the
other 113 pass and stay green). Do not define DoH / DoT methods here: they
land in dns-backend-doh and dns-backend-dot.
