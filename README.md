# dns-protocol

DNS record queries for cl-stack: A, AAAA, MX, TXT, SRV, CNAME, PTR, NS, SOA.
The CLOS protocol, a strict wire codec and the conditions. Python's
[dnspython](https://www.dnspython.org/) is the reference: the codec is checked
against it, both ways.

| Backend | What |
|---------|------|
| [dns-backend-stub](https://github.com/egao1980/dns-backend-stub) | Pure-Lisp stub resolver over io-socket: UDP, TCP fallback, resolv.conf / Windows settings |

Loading `dns-backend-stub` sets `*dns-resolver*`.

## Use

```lisp
(dns-protocol:resolve "example.com" :mx)
;; → (#<MX-RECORD example.com. 300 IN MX 10 mail.example.com.>), response

(mapcar #'dns-protocol:mx-exchange (dns-protocol:resolve "example.com" :mx))
(dns-protocol:resolve-addresses "example.com")      ; A then AAAA → ip-protocol addresses
(dns-protocol:reverse-lookup "192.0.2.1")           ; PTR → ("host.example.com")
(dns-protocol:txt-text (first (dns-protocol:resolve "example.com" :txt)))
```

Names are strings without the final dot, in presentation form (`a\.b`,
`\032`). Types are keywords (`:srv`), codes (`33`) or text (`"SRV"`,
`"TYPE65"`). Each record has `record-name`, `record-type`, `record-class` and
`record-ttl`, and its own slots (`record-address`, `mx-preference`,
`srv-port`, `txt-data`, …). Types without a class here come back as
`generic-record` with the raw `record-data`.

`resolve` follows CNAMEs in the answer and applies the resolver's search list
(`:search nil` turns it off).

## Conditions

All are `dns-error`s.

| Condition | When |
|-----------|------|
| `dns-name-error` | NXDOMAIN |
| `dns-no-answer` | the name exists, no records of the type |
| `dns-server-failure`, `dns-refused`, `dns-response-error` | other response codes (`dns-response-error-rcode`) |
| `dns-timeout` | no server answered in time |
| `dns-no-nameservers` | every server failed (`dns-no-nameservers-errors`) |
| `dns-format-error` | a message that does not decode (`dns-format-error-offset`) |
| `dns-syntax-error` | a bad name or type from the caller |

`resolve` offers `use-value` (return these records instead) and `retry`.

```lisp
(handler-bind ((dns-protocol:dns-name-error (lambda (c) (use-value '() c))))
  (dns-protocol:resolve "missing.example" :a))   ; → NIL
```

## Wire codec

`make-query`, `encode-message`, `decode-message`, `message-text` (dnspython's
`Message.to_text()` form). EDNS0 (`dns-edns`: payload size, DO bit, options,
extended rcodes). Names are compressed when encoding (not the SRV target, RFC
2782).

Decoding is for untrusted input: every read is bounds-checked, compression
pointers must point backward (no loops), label and name limits hold, RDATA
must be used exactly, at most one OPT record, nothing after the last record,
section counts must fit the message before anything is allocated. Anything
else signals `dns-format-error`.

## Backends

A backend subclasses `dns-resolver` and implements `resolver-query` (query
message in, response out). `resolver-candidate-names` gives the search list
expansion. `resolver-make-query` *(0.2.0)* builds the queries `resolve` sends
(default `make-query` with EDNS, UDP size 1232); a backend specializes it to
apply its own EDNS settings.

## Tests

- `tests/gold.sexp`: 20 messages dnspython built, encoded and printed, plus
  17 malformed ones dnspython refuses. We decode each to the same text,
  encode it back to the same octets, and refuse the bad ones. Regenerate
  with `uv run --no-project --with dnspython python -I parity/dnspython-gold.py > tests/gold.sexp`
- Live parity (`dns-protocol/parity`): dnspython decodes what we encode and
  prints the same text. Needs uv; skipped without it, fails in CI without it.
- A fuzz pass: random and corrupted messages only ever signal `dns-format-error`.

## Not yet

- DNS over HTTPS / TLS backends, an OS resolver backend (getaddrinfo / res_query / DnsQuery).
- DNSSEC validation; record types beyond the list above decode as `generic-record`.
- IDNA: convert internationalized names to A-labels first (`cl-stack-idna`).

## Changes

- 0.1.0: first release.
