---
system: dns-protocol
test-system: dns-protocol/tests
brief: docs/brief-svcb.md
---

Implement typed SVCB and HTTPS records (egao1980/dns-protocol#28) in `src/`, exactly as `docs/brief-svcb.md` locks them: `svcb-record`, `https-record`, `svcb-priority`, `svcb-target`, `svcb-params`, `svcb-param`, `svcb-alias-mode-p`, through `define-record-type` and new field kinds in `src/records.lisp` / `src/wire.lisp`.

- Add `(:version "encoding-protocol" "0.19.0")` to the `dns-protocol` system's `:depends-on` (base64, UTF-8), through its exported API only.
- Bump the minor version (0.7.0, or the next one if main moved); README (record list, field kinds, "Not yet") and a changelog line.

Done when `tests/` passes: `tests/svcb-test.lisp` with `tests/svcb-gold.sexp` (new) and every existing test. Do not edit `tests/`, `parity/svcb-gold.py`, this file or `docs/brief-svcb.md`.
