---
system: dns-protocol
test-system: dns-protocol/tests
brief: docs/brief-response-lifetime.md
---

A public hook for a backend to lower one answer's cache lifetime
(dns-protocol#36, for DoH max-age, dns-backend-doh#5) in dns-protocol 0.12.0.

Implement what `docs/brief-response-lifetime.md` specifies in `src/cache.lisp`:
the exported generic `resolver-response-lifetime (resolver query response
lifetime)` with its default method on `dns-resolver` (returns LIFETIME), called
by the cache before it stores a response the cache rule would keep; the cache
keeps `(min result lifetime)`, stores nothing for NIL or an integer <= 0, and
signals `type-error` (datum the value, expected type `(or null integer)`) for
anything else. Export the symbol, docstring it. Bump the version to 0.12.0;
README section and changelog line.

`tests/lifetime-test.lisp` is the spec (8 failing deftests at contract time;
the other 143 pass and stay green). Do not define a DoH method here: that lands
in dns-backend-doh (#5).
