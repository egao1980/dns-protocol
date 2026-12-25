# dns-protocol

DNS record queries for cl-stack: A, AAAA, MX, TXT, SRV, CNAME, PTR, NS, SOA,
SVCB and HTTPS.
The CLOS protocol, a strict wire codec and the conditions. Python's
[dnspython](https://www.dnspython.org/) is the reference: the codec is checked
against it, both ways.

| Backend | What |
|---------|------|
| [dns-backend-stub](https://github.com/egao1980/dns-backend-stub) | Pure-Lisp stub resolver over io-socket: UDP, TCP fallback, resolv.conf / Windows settings |
| [dns-backend-doh](https://github.com/egao1980/dns-backend-doh) | DNS over HTTPS (RFC 8484) on http-backend-async |
| [dns-backend-dot](https://github.com/egao1980/dns-backend-dot) | DNS over TLS (RFC 7858) on io-socket/tls |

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

A new type is one form *(0.5.0)*: its RDATA fields in wire order. It gets the
class, the codec, `make-record`'s coercion and the presentation text.

```lisp
(dns-protocol:define-record-type naptr-like-record 65280
  (order :u16) (preference :u16)
  (replacement :name :compress nil))     ; accessors naptr-like-order, …
```

Field kinds: `:u8 :u16 :u32 :name :ipv4 :ipv6`, `:strings` (character-strings
to the end), `:string-rest` (one character-string to the end, no length octet:
URI's target, CAA's value) *(0.14.0)*, `:octets` (the rest),
`:uncompressed-name` (never compressed, a compression pointer refused when
reading) and `:svc-params` (SVCB SvcParams to the end) *(0.8.0)*.

```lisp
(dns-protocol:define-record-type uri-record 256     ; URI, RFC 7553
  (priority :u16) (weight :u16) (target :string-rest))
(dns-protocol:parse-record-text "_http._tcp.example. 60 IN TYPE256 10 1 \"https://x/\"")
;; → #<URI-RECORD _http._tcp.example. 60 IN TYPE256 10 1 "https://x/">, uri-target = octets
```

### SVCB and HTTPS *(0.8.0)*

`svcb-record` (RFC 9460) and its subclass `https-record`: `svcb-priority`
(0 = AliasMode, `svcb-alias-mode-p`), `svcb-target` (`"."` for the root) and
`svcb-params`, an alist in key order. `svcb-param` takes a keyword, a code or
text (`"alpn"`, `"ALPN"`, `"key667"`) and returns `(values value present-p)`.

| key (code) | value |
|---|---|
| `:mandatory` (0) | list of keys |
| `:alpn` (1) | list of strings |
| `:no-default-alpn` (2), `:ohttp` (8) | `t` |
| `:port` (3) | integer |
| `:ipv4hint` (4), `:ipv6hint` (6) | list of ip-protocol addresses |
| `:ech` (5) | octets (an ECHConfigList) |
| `:dohpath` (7, RFC 9461) | string |
| any other code | integer key, raw octets |

```lisp
(dns-protocol:make-record :https "example.com" :ttl 300 :priority 1 :target "."
                          :params '((:port . 443) (:alpn "h2" "h3")))
;; → #<HTTPS-RECORD example.com. 300 IN HTTPS 1 . alpn="h2,h3" port="443">
```

`make-record` sorts the params by key, sorts the mandatory keys and parses hint
addresses from text. The decoder refuses what dnspython refuses (key order,
value lengths, the mandatory rules, a compressed TargetName) with
`dns-format-error`; an AliasMode record with params decodes and keeps them
(RFC 9460 §2.4.2). Base64 (ech) and UTF-8 (dohpath) come from encoding-protocol.

### Records from text or RDATA octets *(0.13.0)*

`make-record` also takes the data in presentation form (`:text`, the inverse of
`rdata-text`) or as RDATA octets (`:rdata`), for every registered type and for
types from `define-record-type` (each field kind reads its own text back).
`parse-record-text` reads a whole master-file line, the inverse of
`record-text`.

```lisp
(dns-protocol:make-record :mx "example.com" :text "10 mail.example.com.")
(dns-protocol:make-record :https "example.com" :text "1 . alpn=h2,h3 port=8443")
(dns-protocol:make-record :a "example.com" :rdata #(192 0 2 1))
(dns-protocol:make-record 65282 "example.com" :text "\\# 3 abcdef")   ; RFC 3597
(dns-protocol:parse-record-text "example.com. 300 IN MX 10 mail.example.com.")
```

- Text is one line: words split by blanks, quoted or bare character-strings
  (`\"`, `\\`, `\X`, `\DDD`; `:string-rest` takes exactly one, no 255-octet
  limit), hex for `:octets`, SvcParams as RFC 9460
  Appendix A writes them (any order, any case, `keyNNNN`). No parentheses,
  `;` comments, `$ORIGIN`, `@` or TTL units; every name is absolute, the
  final dot optional.
- `\# LENGTH HEX` works for any type and is the only form for a type with no
  layout.
- Bad text signals `dns-syntax-error` (a `\#` form that does not decode keeps
  the `dns-format-error` as its cause). Bad octets signal `dns-format-error`
  with offsets from the RDATA start; a compression pointer is refused.
- `:text`, `:rdata` and field initargs exclude each other
  (`dns-syntax-error`); a `:text` that is not a string or `:rdata` that is not
  a vector of octets is a `type-error`.

`resolve` follows CNAMEs in the answer and applies the resolver's search list
(`:search nil` turns it off).
A candidate that exists with no records of the type (NODATA) does not end the
search: the next one is asked, as glibc does; `dns-no-answer` names the first
NODATA candidate when none had records.

Query ids come from `secrets-protocol:random-bytes` (a CSPRNG): the bound
`*secrets-backend*`, or the OS when it is `nil`. A backend that cannot supply
the bytes signals `secrets-protocol:secrets-error`; there is no weaker fallback.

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
2782). A field value that does not fit (a port over 65535, a negative TTL, an
IPv6 address in an A record, an empty TXT, a missing field) signals
`dns-syntax-error` naming the record and the field; nothing is cut to width.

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

## Server lists and privacy *(0.3.0)*

`server-resolver` is a `dns-resolver` with a list of servers. A backend
subclasses it and implements one method, `resolver-exchange` (one query, one
server, one try). The class does the rest, the same for every transport:

- Asks the servers in order (`:rotate t`: from a random one), `:attempts`
  rounds, `:timeout` seconds per exchange, `:lifetime` for the whole query.
  A server that failed below DNS (connection, TLS, HTTP) is not asked again;
  one that timed out is. SERVFAIL, REFUSED, NOTIMP and FORMERR move on to the
  next server.
- Search list: `:search` and `:ndots`, the resolv.conf rules.
- `:padding 128` pads each query with the EDNS Padding option (RFC 7830) to a
  multiple of 128 octets (RFC 8467). `pad-message` and `message-padding` do it
  by hand.
- `:privacy :strict` (default, RFC 8310): an unauthenticated server is a
  failure and nothing goes out in clear. `:privacy :opportunistic`: an
  authentication failure goes on encrypted but unchecked, and once every
  server failed the `:fallback` resolver (a plain one) is asked. Each step
  warns with `dns-privacy-downgrade` (`dns-privacy-downgrade-kind`:
  `:unauthenticated` or `:cleartext`). A `:fallback` in strict mode is an error.
- Both downgrades are decided by one policy, `*dns-privacy-policy*`
  (policy-protocol), at the time of the query: strict mode is a forbid rule,
  also after `(setf resolver-privacy)`. The decision travels with the
  outcome: `dns-privacy-downgrade-decision` (the permit),
  `dns-no-nameservers-refusals` (the forbids). `policy-protocol:policy-explain`
  prints why. A refused fallback is always `dns-no-nameservers`, also when
  every server timed out *(0.6.0)*.
- `server-label` *(0.6.0)* names a server in those decisions and in the
  downgrade report: `host:port` for a `(host . port)`, `princ` otherwise.
  Backends specialize it on their server class.

Each failed exchange is announced with `dns-exchange-failed`, a plain
condition (`signal`, so a `handler-case` on `error` around `resolve` does not
stop the failover). It carries the server, the error, the round
(`dns-exchange-failed-attempt`) and the seconds left
(`dns-exchange-failed-time-left`) *(0.9.0)*. Restarts around that exchange:

- `try-next-server`: this server is not asked again for this query.
- `retry-exchange`: the same server again, within the lifetime.
- `use-value`: a `dns-message` taken as this server's response.

Declining is the usual failover. `resolve`'s `use-value` and `retry` are
further out. When every server failed: `dns-no-nameservers` with each
`(server . error)`.

Every response is checked once against its query *(0.9.0)*: QR set, same id,
same question (`response-matches-query-p`). One that does not match is a
failed exchange (`dns-format-error`) and the next server is asked. A
transport that relaxes a rule specializes `resolver-response-matches-p`.

```lisp
(handler-bind ((dns-protocol:dns-exchange-failed
                 (lambda (c) (log-it (dns-protocol:dns-exchange-failed-error c))))
               (dns-protocol:dns-privacy-downgrade #'muffle-warning))
  (dns-protocol:resolve "example.com" :a :resolver r))
```

| Transport condition (`dns-transport-error`, a `dns-error`) | When |
|-----------|------|
| `dns-http-error` | DoH: HTTP status other than 200 (`dns-http-error-status`), or a body that is not `application/dns-message` (`dns-http-error-content-type`) |
| `dns-tls-error` | the TLS handshake or session failed |
| `dns-tls-authentication-error` | the certificate is not trusted or not for the server's name |
| `dns-tls-pin-error` | the server's key is not one of the SPKI pins (`dns-tls-pin-error-pins`, `-actual`) |

## Answer cache *(0.7.0)*

Any `dns-resolver` keeps answers when given a cache: `:cache t` (a fresh
`make-dns-cache`), or a `dns-cache` object, which several resolvers may share.
Default `:cache nil`: no cache. `(setf resolver-cache)` turns it on or off.

```lisp
(let ((r (make-instance 'my-resolver :cache (dns-protocol:make-dns-cache :max-entries 1024))))
  (dns-protocol:resolve "example.com" :a :resolver r)   ; asks the server
  (dns-protocol:resolve "example.com" :a :resolver r))  ; from the cache, TTLs counted down
```

- Key: the only question's name (without case, RFC 4343), type and class,
  and the query's DO and CD bits *(0.9.0)*. Other question counts and opcodes
  pass through.
- Positive answers live for their smallest answer TTL (`:max-ttl`, default
  86400); NXDOMAIN and NODATA for min(SOA TTL, SOA MINIMUM) (RFC 2308,
  `:max-negative-ttl`, default 10800). TTL 0, TC, other rcodes and conditions
  are not kept.
- A hit is a fresh message with the query's id; caller changes never reach
  the cache. LRU bound `:max-entries` (default 4096), O(1) per lookup and
  store. A stored answer that does not decode counts as a miss. A hit warns
  again with each `dns-privacy-downgrade` its answer came with *(0.9.0)*.
- `dns-cache-size`, `dns-cache-hits`, `dns-cache-misses`;
  `dns-cache-flush` (all, by `:name`, or `:name` + `:type` [+ `:class`]).
- Thread safe through a `concurrency-protocol` lock. `:clock` (seconds,
  a real) for tests.
- Serve-stale (RFC 8767) *(0.10.0)*, off by default. `:stale-window`
  (seconds, default 0 = off) keeps an expired entry that long; it is served
  only after the resolver was asked and failed with `dns-timeout`,
  `dns-no-nameservers`, `dns-transport-error` or a SERVFAIL response. Every
  record then gets TTL `:stale-ttl` (default 30). The caller sees a
  `dns-stale-answer` warning (`-name`, `-rr-type`, `-age`, `-cause`) before
  the answer, plus the entry's privacy downgrades. A stale lookup counts as a
  miss; `dns-cache-stale-hits` counts stale answers served. Serving does not
  refresh the entry; a fresh cacheable answer replaces it.

### Lowering one answer's lifetime *(0.12.0)*

A backend that knows more about an answer (DoH `cache-control: max-age`,
RFC 8484 §5.1) lowers its lifetime with a method on
`resolver-response-lifetime`:

```lisp
(defmethod dns-protocol:resolver-response-lifetime ((r my-resolver) query response lifetime)
  (let ((max-age (max-age-of response)))          ; what the backend learnt
    (if max-age (min max-age lifetime) lifetime)))
```

- Called by the cache once per answer its rule would keep, before the
  store, with the query, the response the backend returned and the rule's
  lifetime. Not on a hit, without a cache, or for a stale answer.
- Lower only: the cache keeps min(result, LIFETIME). That lifetime drives
  expiry, the TTLs of a hit and the start of the stale window.
- NIL or an integer of 0 or less: not stored (the caller still gets the
  answer; an entry already there stays). Anything else: `type-error`.

## Designated resolvers (DDR) *(0.11.0)*

RFC 9462: ask the plain resolver, known by IP, for `_dns.resolver.arpa`
SVCB and learn the DoH / DoT resolvers that stand for it. dns-protocol
returns them as data; `dns-backend-doh` and `dns-backend-dot` build the
resolvers.

```lisp
(multiple-value-bind (designations skipped ttl)
    (dns-protocol:discover-designated-resolvers plain "192.168.1.1" :privacy :opportunistic)
  (let ((d (first designations)))
    (list (dns-protocol:designation-protocol d)   ; :doh
          (dns-protocol:designation-url d)        ; "https://dns.example/dns-query{?dns}"
          (dns-protocol:designation-mode d))))    ; :opportunistic (private address)

;; with dns-backend-doh and / or dns-backend-dot loaded:
(let ((r (dns-protocol:make-ddr-resolver plain "8.8.8.8")))
  (dns-protocol:resolve "example.com" :a :resolver r))  ; discovers, then asks the designation
```

- One query, `_dns.resolver.arpa` SVCB. NXDOMAIN / NODATA: no designations;
  other failures are signalled. ADDRESS must be an IP (`ip-parse-error`).
- Per record, in alpn order: one DoH (`"h2"`, `"http/1.1"`) and one DoT
  (`"dot"`). Skipped records come back with a reason: `:alias-mode`,
  `:bad-target`, `:unknown-mandatory`, `:no-alpn`, `:no-dohpath`,
  `:unsupported-alpn`. Order: SvcPriority, answer order, alpn order.
- Mode from `*dns-privacy-policy*` (action `"unverified-designation"`):
  `:opportunistic` only with `:privacy :opportunistic` and a private or
  link-local ADDRESS; then `designation-addresses` is ADDRESS alone.
  Otherwise `:verified`: hints, then A / AAAA glue; the backend also checks
  that the certificate names ADDRESS.
- `make-ddr-resolver`: discovers on the first query, again after the SVCB
  TTL; passes over designations whose backend is missing
  (`dns-designation-unsupported`). None usable: `dns-no-designation`,
  restart `use-plain-resolver`. The `ddr-resolver` lock is not recursive:
  a MAKER that queries the same DDR resolver gets
  `concurrency-protocol:lock-already-owned` (nothing is stored; query the
  plain resolver instead). A replaced resolver
  is dropped, not closed.

## Tests

- `tests/svcb-gold.sexp` *(0.8.0)*: SVCB / HTTPS messages and 23 malformed
  ones from dnspython (`parity/svcb-gold.py`), checked the same way.
- `tests/gold.sexp`: 20 messages dnspython built, encoded and printed, plus
  17 malformed ones dnspython refuses. We decode each to the same text,
  encode it back to the same octets, and refuse the bad ones. Regenerate
  with `uv run --no-project --with dnspython python -I parity/dnspython-gold.py > tests/gold.sexp`
- Live parity (`dns-protocol/parity`): dnspython decodes what we encode and
  prints the same text. Needs uv; skipped without it, fails in CI without it.
- A fuzz pass: random and corrupted messages only ever signal `dns-format-error`.

## Not yet

- An OS resolver backend (getaddrinfo / res_query / DnsQuery).
- DNSSEC validation; record types beyond the list above decode as `generic-record`.
- IDNA: convert internationalized names to A-labels first (`cl-stack-idna`).
- Serve-stale extras: RFC 8767's client-response timer (stale before the
  resolver gives up), the failure-recheck timer, EDE code 3 in the reply.

## Changes

- 0.14.0: `define-record-type` field kind `:string-rest`, one character-string
  to the end of the RDATA with text both ways (#44).
- 0.13.0: records from presentation text or RDATA octets: `make-record`
  `:text` and `:rdata`, `parse-record-text` (#37).
- 0.12.0: `resolver-response-lifetime`, a backend lowers one answer's cache
  lifetime (#36).
- 0.11.1: a MAKER that queries its own `ddr-resolver` signals
  `concurrency-protocol:lock-already-owned` (documented as a deadlock) (#40).
- 0.11.0: discovery of designated resolvers, RFC 9462
  (`discover-designated-resolvers`, `dns-designation`,
  `make-designated-resolver`, `make-ddr-resolver`) (#8).
- 0.10.0: serve-stale for the answer cache, RFC 8767 (`:stale-window`,
  `:stale-ttl`, `dns-cache-stale-hits`, `dns-stale-answer`) (#27).
- 0.9.0 (breaking): condition messages build under `*print-readably*` t
  (#34); cache key has DO and CD, O(1) LRU, bad hits count as misses, hits
  re-warn privacy downgrades (#30); the DO bit lives in `dns-edns-flags`
  only, `dns-edns-dnssec-ok` is a function with a `setf` (#22); exchange
  restarts `try-next-server`, `retry-exchange`, `use-value` (#21);
  `response-matches-query-p` and `resolver-response-matches-p`: every
  response checked once in `server-resolver` (#19); one code-table contract
  for types, classes, opcodes and rcodes, new `rcode-text`, `opcode-text`
  (#16).

- 0.8.1: SVCB / HTTPS `make-record` without `:params` gives no params (was
  an unbound slot); `define-record-type` specs take `:initform` (#32).
- 0.8.0: typed SVCB and HTTPS records (RFC 9460, dohpath, ohttp), field kinds
  `:uncompressed-name` and `:svc-params`; new dependency encoding-protocol (#28).
- 0.7.0: answer cache on every `dns-resolver` (`:cache`, `make-dns-cache`,
  `dns-cache-flush`), RFC 2308 negative caching, LRU bound (#9).
- 0.6.0: a refused cleartext fallback after timeouts signals
  `dns-no-nameservers` with the refusal; `server-label` for servers in
  decisions and reports; encoder errors print addresses as text (#24).
- 0.5.0: `define-record-type` (#15); the encoder refuses values that do not
  fit their field (#13); `answer-records` takes a type keyword, code or text,
  third value: CNAME chain too long (#14); `server-resolver`'s privacy
  downgrades decided by `*dns-privacy-policy*`, with the decisions in the
  conditions (#18); one table for header flags and sections (#20); A / AAAA
  through ip-protocol 0.3.0's octets API (#17); needs `secrets-protocol` 0.4.0,
  where a `nil` backend means the OS CSPRNG (#12). New dependencies:
  `policy-protocol`, `logic-backend-datalog`.

- 0.4.0: the search list goes on after NODATA; `random-message-id` draws from
  secrets-protocol's CSPRNG (new dependency `secrets-protocol` 0.2.0) instead
  of a shared `random-state`.
- 0.3.0: `server-resolver` (failover, retries, search list, padding, strict
  and opportunistic privacy) with the `resolver-exchange` hook; transport
  conditions; `pad-message`; `message-text` prints EDNS options as dnspython
  prints unknown ones (`option Generic 12`).
- 0.2.0: `resolver-make-query`.
- 0.1.0: first release.
