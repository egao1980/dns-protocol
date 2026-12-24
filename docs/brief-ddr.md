# Discovery of designated resolvers (dns-protocol#8, DDR): contract

Release: dns-protocol **0.11.0**. Tests: `tests/ddr-test.lisp`. Builds on
SVCB records (`docs/brief-svcb.md`, 0.8.0) and the privacy policy of
SERVER-RESOLVER (`*dns-privacy-policy*`, 0.5.0). Later this section moves into
`cl-stack/docs/capabilities/dns.md`.

RFC 9462: a client that knows its plain resolver by IP asks it for
`_dns.resolver.arpa` SVCB and learns the encrypted resolvers (DoH, DoT) that
stand for it. dns-protocol returns those designations as data; DoH and DoT
backends turn one into a resolver (user decision 2026-12-24: option A, no new
repo).

## API (all exported from `dns-protocol`)

```lisp
(discover-designated-resolvers resolver address &key (privacy :strict))
  ;; RESOLVER: the plain resolver to ask (any DNS-RESOLVER) for ADDRESS,
  ;;   its IP (an ip-protocol address or text).
  ;; → (values designations skipped ttl)
  ;;   DESIGNATIONS: DNS-DESIGNATIONs, in use order;
  ;;   SKIPPED: ((svcb-record . reason) …) in answer order;
  ;;   TTL: the smallest TTL of the SVCB answer records, NIL with none.

(defclass dns-designation () ...)        ; one designated resolver, as data
(defclass doh-designation (dns-designation) ...)
(defclass dot-designation (dns-designation) ...)
(designation-protocol d)          ; :doh | :dot
(designation-target d)            ; TargetName, no final dot: "dns.example"
(designation-port d)              ; integer; default 443 (DoH), 853 (DoT)
(designation-dohpath d)           ; "/dns-query{?dns}" for DoH, NIL for DoT
(designation-alpn d)              ; this protocol's alpn ids, record order: ("h2"), ("dot")
(designation-addresses d)         ; ip-protocol addresses to connect to (see Modes)
(designation-priority d)          ; SvcPriority
(designation-resolver-address d)  ; ADDRESS, parsed: the IP the certificate must name
(designation-mode d)              ; :verified | :opportunistic
(designation-decision d)          ; the *dns-privacy-policy* decision on the mode
(designation-ttl d)               ; the record's TTL
(designation-record d)            ; the SVCB-RECORD
(designation-url d)               ; DoH: "https://dns.example/dns-query{?dns}"
                                  ;   (":8443" when the port is not 443); DoT: NIL

(defgeneric make-designated-resolver (designation &rest initargs &key &allow-other-keys))
  ;; → a DNS-RESOLVER for DESIGNATION. dns-backend-doh specializes
  ;;   DOH-DESIGNATION, dns-backend-dot DOT-DESIGNATION. The method on
  ;;   DNS-DESIGNATION signals DNS-DESIGNATION-UNSUPPORTED.
(define-condition dns-designation-unsupported (dns-error) ...)
  ;; reader: dns-designation-unsupported-designation; the report names the
  ;; system to load ("dns-backend-doh", "dns-backend-dot").

(make-ddr-resolver resolver address &key (privacy :strict) clock
                                         (maker #'make-designated-resolver) initargs)
  ;; → a DDR-RESOLVER (a DNS-RESOLVER) that discovers through RESOLVER, builds
  ;;   the first designation MAKER accepts and sends every query to it.
  ;; MAKER is called as (apply maker designation :privacy privacy initargs).
  ;; CLOCK: a function of no arguments → seconds; default monotonic.
(ddr-resolver-designation r)   ; the designation in use, or NIL
(ddr-resolver-current r)       ; the resolver MAKER built for it, or NIL
(ddr-resolver-discoveries r)   ; discoveries run so far
(define-condition dns-no-designation (dns-error) ...)
  ;; no designation could be used; restart USE-PLAIN-RESOLVER.
```

## Locked decisions

- **The query.** `(resolve "_dns.resolver.arpa" :svcb :resolver resolver :search nil)`.
  NXDOMAIN or NODATA: `(values nil nil nil)`. Any other condition
  (`dns-timeout`, `dns-no-nameservers`, …) is signalled as RESOLVE signals it.
  ADDRESS that is not an IP: `ip-protocol:ip-parse-error` (RFC 9462 §5,
  resolvers known by name, is not in this slice). PRIVACY not `:strict` or
  `:opportunistic`: `type-error`.
- **A record becomes designations** (RFC 9461 §4, §5; RFC 9460 §8). One per
  supported protocol in its alpn, in alpn order: `"dot"` → DoT; `"h2"`,
  `"http/1.1"` → DoH (one DoH designation, its alpn the HTTP ids in record
  order). `"h3"` (no QUIC in the stack) and `"doq"` (no DoQ backend) give
  nothing; neither do unknown ids. Skipped records and their reason, checked in
  this order:
  - `:alias-mode`: priority 0 (following AliasMode is not in this slice);
  - `:bad-target`: TargetName `"."` or `"resolver.arpa"` (RFC 9462 §4);
  - `:unknown-mandatory`: `mandatory` lists a key other than alpn, port,
    ipv4hint, ipv6hint, dohpath;
  - `:no-alpn`: no alpn (RFC 9461 §4.1: no default protocol; no-default-alpn
    means nothing here);
  - `:no-dohpath`: an HTTP alpn id without dohpath (RFC 9461 §5 MUST): the
    whole record, its DoT designation too;
  - `:unsupported-alpn`: no supported id.

  Answer records that are not SVCB for `_dns.resolver.arpa` are ignored (not
  in SKIPPED).
- **Order:** SvcPriority ascending, then answer order, then alpn order within
  a record. `make-ddr-resolver` tries them in that order.
- **Port:** the port key, else 443 for DoH and 853 for DoT (RFC 9461 §4.2).
- **Modes** (RFC 9462 §4.2, §4.3), decided per designation by
  `*dns-privacy-policy*`, action `"unverified-designation"`, resource the
  TargetName, context `(privacy strict|opportunistic)` and `(local-address)`
  when ADDRESS is private (RFC 1918, ULA) or link-local (ip-protocol's
  `ip-private-p`, `ip-link-local-p`; loopback is not local here: RFC 9462 lists
  it nowhere). New rules in the policy:
  - `(forbid :id "not-local-address" :action "unverified-designation" :when (not (local-address)))`
  - `(permit :id "opportunistic-designation" :action "unverified-designation" :when (privacy opportunistic))`

  and the existing `strict-privacy` forbids it under `:strict`. The decision is
  kept in `designation-decision`.
  - Permitted → `:opportunistic`: `designation-addresses` is `(ADDRESS)` alone,
    hints dropped (§4.3: same IP as the plain resolver).
  - Forbidden → `:verified`: `designation-addresses` is the record's ipv4hint
    then ipv6hint addresses, then A / AAAA records for the TargetName in the
    additional section (RFC 9462 §4), duplicates dropped; NIL when there are
    none (the backend resolves the TargetName).
- **Verified mode lives in the backends.** A `:verified` designation's resolver
  is authenticated as now (chain, TargetName) and its certificate must also
  list `designation-resolver-address` as an IP address entry (OpenSSL's
  X509_check_ip_asc through cl-stack-ssl; no DER parsing in Lisp). Its privacy
  is `:strict` whatever MAKER was given. An `:opportunistic` one gets
  `:privacy :opportunistic`: it tries the same checks and, failing, goes on
  unauthenticated with a `dns-privacy-downgrade` (the existing
  `opportunistic-unauthenticated` rule).
- **`make-designated-resolver`** on a designation whose backend is not loaded
  signals `dns-designation-unsupported`; nothing in dns-protocol defines a
  method for DoH or DoT.
- **DDR-RESOLVER.**
  - The first query discovers; every query after it uses the same resolver
    until the clock reaches discovery time + TTL (the SVCB answer's smallest
    TTL), then the next query discovers again and builds again.
  - A designation whose MAKER call signals `dns-designation-unsupported` is
    passed over; any other condition from MAKER is signalled.
  - No usable designation (empty answer, all skipped or unsupported): the
    query signals `dns-no-designation` (message names ADDRESS), with restart
    `use-plain-resolver` that sends this query to RESOLVER. Nothing is kept:
    the next query discovers again.
  - A failed discovery (`dns-timeout`, …) is signalled out of the query.
  - Discovery and the swap run under one lock (concurrency-protocol).
  - The resolver replaced at re-discovery is dropped, not closed:
    dns-protocol has no close protocol (follow-up).

References: RFC 9462 §4 (query, glue in additional), §4.2 (verified: chain
plus IP SAN of the plain resolver), §4.3 (opportunistic: private, ULA,
link-local; same IP), §7 (re-sending periodically); RFC 9461 §4.1 (alpn, no
default), §4.2 (ports), §5 (dohpath MUST); RFC 9460 §8 (mandatory).

## Lands in the backends afterwards (filed)

- **cl-stack-ssl#72:** `certificate-names-host-p (der host)`: the IP (or DNS)
  check of `ssl-verify-peer` on a DER certificate, for http-backend-async's
  `:tls-peer-check`, which gets DER octets only.
- **dns-backend-doh#7:** `make-designated-resolver ((d doh-designation) &key …)`
  → `make-doh-resolver` over `designation-url` with `:addresses`, a peer check
  that adds the IP check, privacy per mode.
- **dns-backend-dot#11:** `make-designated-resolver ((d dot-designation) &key …)`
  → `make-dot-resolver` (name, port, addresses), `%authenticate` also runs
  `ssl-verify-peer` with the IP literal (already public), privacy per mode.

## Not in this slice

- AliasMode chains; resolvers known by name (§5); DNR (RFC 9463).
- Re-discovery on network change (the caller makes a new DDR-RESOLVER).
- Suppressing discovery for a TTL after a verification failure (§4.2).
- DoQ and DoH over HTTP/3.
