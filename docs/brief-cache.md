# Answer cache (dns-protocol#9) — contract

Release: dns-protocol **0.7.0**. Tests: `tests/cache-test.lisp` (12 deftests).
Later this section moves into `cl-stack/docs/capabilities/dns.md`.

## API (all exported from `dns-protocol`)

```lisp
(make-dns-cache &key (max-entries 4096) (max-ttl 86400) (max-negative-ttl 10800) clock)
  ;; → DNS-CACHE. MAX-ENTRIES (integer 1), the TTL caps (integer 0); else TYPE-ERROR.
  ;; CLOCK: a function of no arguments → seconds (a real). Default: a monotonic
  ;; clock (get-internal-real-time / internal-time-units-per-second).
(dns-cache-max-entries c) (dns-cache-max-ttl c) (dns-cache-max-negative-ttl c)
(dns-cache-size c)      ; entries held
(dns-cache-hits c) (dns-cache-misses c)
(dns-cache-flush c &key name type (class :in))  ; → number of entries removed
  ;; no NAME: everything; NAME: every type and class of NAME; NAME + TYPE: that key.
(resolver-cache r) (setf (resolver-cache r) …)  ; on DNS-RESOLVER, initarg :cache
  ;; NIL (default): no cache; T: a fresh (make-dns-cache) at initialize-instance;
  ;; a DNS-CACHE (may be shared by several resolvers). Anything else: TYPE-ERROR.
```

## Locked decisions

- **Where:** the slot is on `dns-resolver`, the lookup is an `:around` method on
  `resolver-query` for `dns-resolver`. So every backend gets it (stub, DoH, DoT,
  any later one; the stub is not a `server-resolver`). `query` and `resolve`
  go through it. A hit calls no primary method (no server is asked).
- **Key:** (name without case, ASCII downcase of `normalize-name` — RFC 4343;
  qtype; qclass) of the only question. A query with other than one question,
  or opcode other than `:query`, passes through and counts as neither hit nor
  miss.
- **Positive lifetime:** rcode NOERROR with a non-empty answer section: the
  smallest TTL in the answer section (RFC 2181 §5.2; a CNAME chain included),
  capped at `max-ttl`.
- **Negative lifetime (RFC 2308 §5):** NXDOMAIN, or NOERROR with an empty answer
  (NODATA): min(SOA TTL, SOA MINIMUM) of the SOA in the authority section,
  capped at `max-negative-ttl`. No SOA: not cached.
- **Never cached:** lifetime 0 (RFC 1035 §3.2.1), TC set, any other rcode
  (SERVFAIL, REFUSED, …), and conditions (timeouts, transport errors,
  `dns-no-nameservers`): they propagate as before and the next query asks again.
- **Expiry:** a hit while `now − stored < lifetime`; at `lifetime` it is a miss
  (and the entry is dropped).
- **A hit returns** a fresh `dns-message`: the query's id, every record of the
  answer, authority and additional sections a copy with
  TTL = min(its TTL, lifetime) − floor(now − stored). The cache keeps its own
  copy: what the caller does to a returned message or record does not change it.
  A negative hit gives back the NXDOMAIN / NODATA reply, so `resolve` signals
  `dns-name-error` / `dns-no-answer` as without a cache.
- **Bound:** least recently used goes first; a hit makes an entry the most
  recent; inserting past `max-entries` evicts one.
- **Threads:** one `dns-cache` may be used from several threads at once; it
  guards its state with a `concurrency-protocol` lock (new dependency,
  cl-stack core: `(:version "concurrency-protocol" "0.2.0")`). No `sb-thread`.
- **Rules:** cacheability is three branches (positive / negative / none) on the
  rcode, the answer count and the SOA. It stays one small function, below the
  logic-family threshold (rule rules-and-logic); no policy object.

References: RFC 1035 §3.2.1, §7.4; RFC 2181 §5.2, §8; RFC 2308 §3, §5;
RFC 4343. dnspython `dns.resolver.LRUCache` (LRU, `flush(key)`, hits/misses);
Java `InetAddress` caches positive answers 30 s and negative 10 s by default
(`networkaddress.cache.ttl`), with no TTL from the answer — we follow the
answer's TTL like dnspython.

## Not in this slice (follow-ups)

- Serve-stale (RFC 8767).
- DoH `cache-control: max-age` (RFC 8484 §5.1) — dns-backend-doh.
- `:cache` key on `make-stub-resolver`, `make-doh-resolver`, `make-dot-resolver`
  (each backend's factory has fixed keys; `make-instance … :cache` works at once).

## For the user to confirm

- Defaults: 4096 entries, `max-ttl` 1 day (Unbound's `cache-max-ttl`),
  `max-negative-ttl` 3 h (RFC 2308 §5 "one to three hours").
- No cache unless asked (`:cache nil` default), also for the stub resolver.
- The cache is per resolver object, not a global shared default.
