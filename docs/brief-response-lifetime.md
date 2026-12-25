# Response lifetime hook (dns-protocol#36): contract

Release: dns-protocol **0.12.0**. Tests: `tests/lifetime-test.lisp`. Builds on
the answer cache (`docs/brief-cache.md`, 0.7.0) and serve-stale
(`docs/brief-serve-stale.md`, 0.10.0). Later this section moves into
`cl-stack/docs/capabilities/dns.md`.

Why: RFC 8484 §5.1. A DoH answer may be kept for no longer than its HTTP
freshness lifetime (`cache-control: max-age`) allows. Only the backend sees
the HTTP response, and the cache's lifetime rule is internal. This gives a
backend one public way to lower the lifetime of one answer
(dns-backend-doh#5).

## API (exported from `dns-protocol`)

```lisp
(defgeneric resolver-response-lifetime (resolver query response lifetime))
  ;; → an integer (seconds) or NIL.
  ;; RESOLVER: the resolver whose cache is about to store RESPONSE.
  ;; QUERY: the DNS-MESSAGE given to RESOLVER-QUERY.
  ;; RESPONSE: the DNS-MESSAGE it returned.
  ;; LIFETIME: the lifetime the cache rule gave (a positive integer).

(defmethod resolver-response-lifetime ((r dns-resolver) query response lifetime)
  lifetime)   ; the default: no change
```

## Locked decisions

- **When it is called:** by the cache, once per response it would store, after
  the cache rule (positive / negative, the `max-ttl` and `max-negative-ttl`
  caps) gave a positive lifetime, and before the store. Never for a response
  the rule keeps out (TTL 0, TC, SERVFAIL, no SOA, …), never on a cache hit,
  never for a resolver without a cache, never for a stale answer served after
  a failure.
- **It can only lower.** The cache keeps `(min result lifetime)`. A result
  above LIFETIME keeps LIFETIME.
- **NIL or an integer of 0 or less:** the response is not stored. It is still
  returned to the caller as usual. An entry already in the cache for that key
  is left alone.
- **Anything else** (a string, a ratio, a float): the cache signals
  `type-error` with that value as datum, expected type `(or null integer)`.
  Nothing is stored.
- **The lowered lifetime is the lifetime.** It drives expiry, the TTLs of a
  hit (min(TTL, lifetime) − age, as now), and the serve-stale window, which
  starts when the lowered lifetime ends.
- **Conditions from a method** propagate from `resolver-query` as they are.
  Nothing is stored.
- **Who passes max-age:** the backend. The hook gets the RESPONSE object that
  the backend's `resolver-exchange` returned (`server-resolver` passes it on
  unchanged), so a backend can key what it learnt from the HTTP response on
  that object. dns-protocol does not know about HTTP.
- No new condition, no new restart, no new dependency.

## Tests (`tests/lifetime-test.lisp`)

A `zone-resolver` subclass (`capped-resolver`) whose method records each call
and returns its `cap` (an integer, NIL, a string, or a function of LIFETIME).
The test clock of `cache-test.lisp` drives the time.

- the symbol is exported, the default method returns LIFETIME;
- a cap below the TTL shortens the lifetime and the TTLs of a hit;
- a cap above the TTL changes nothing;
- NIL and 0 keep the answer out of the cache, the caller still gets it;
- the method sees the TTL-rule lifetime (after `max-ttl`) and the response,
  for positive and negative answers;
- it is not called on a hit, for uncacheable responses, or without a cache;
- a bad return value signals `type-error`, nothing stored;
- the serve-stale window starts at the lowered lifetime.

## Not in this slice

- DoH's `max-age` method and how it carries max-age to the hook:
  dns-backend-doh#5.
- HTTP `Age` / `Expires`: the backend's business, inside the integer it returns.
