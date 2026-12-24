---
system: dns-protocol
test-system: dns-protocol/tests
brief: docs/brief-serve-stale.md
---

Implement serve-stale for the answer cache (egao1980/dns-protocol#27, RFC 8767) in `src/`, exactly as `docs/brief-serve-stale.md` locks it:

- `make-dns-cache` keys `:stale-window` (default 0, off) and `:stale-ttl` (default 30), with the readers `dns-cache-stale-window` and `dns-cache-stale-ttl`, plus the counter `dns-cache-stale-hits`.
- The warning `dns-stale-answer`, with the readers `-name`, `-rr-type`, `-age` and `-cause`.
- Stale entries are kept in `src/cache.lisp` and served from the `resolver-query :around` method after a qualifying failure.
- Export the new symbols from `src/package.lisp`.
- Bump the minor version (0.10.0, or the next one if main moved). Update the README (cache section) and add a changelog line.

Done when `tests/` passes: the new `tests/stale-test.lisp` and every existing test. Do not edit `tests/`, this file or `docs/brief-serve-stale.md`.
