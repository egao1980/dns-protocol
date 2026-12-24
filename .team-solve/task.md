---
system: dns-protocol
test-system: dns-protocol/tests
brief: docs/brief-cache.md
---

Implement the answer cache (egao1980/dns-protocol#9) in `src/`, exactly as `docs/brief-cache.md` locks it: `dns-cache`, `make-dns-cache`, the `dns-cache-*` readers, `dns-cache-flush`, and `resolver-cache` (initarg `:cache`) on `dns-resolver`, applied by an `:around` method on `resolver-query`.

- A new file `src/cache.lisp` after `protocol.lisp` (before `servers.lisp`) in `dns-protocol.asd`; exports in `src/package.lisp`.
- Add `(:version "concurrency-protocol" "0.2.0")` to the `dns-protocol` system's `:depends-on`; locks through its exported API only.
- Bump the system to 0.7.0; README section and a changelog line.

Done when `tests/` passes: `tests/cache-test.lisp` (new) and every existing test. Do not edit `tests/`, this file or `docs/brief-cache.md`.
