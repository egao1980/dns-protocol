# Serve-stale (dns-protocol#27): contract

Release: dns-protocol **0.10.0**. Tests: `tests/stale-test.lisp`. Builds on the
answer cache (`docs/brief-cache.md`, 0.7.0; key, LRU ring and re-warned
downgrades from 0.9.0). Later this section moves into
`cl-stack/docs/capabilities/dns.md`.

RFC 8767: when no server gives an answer, a resolver may answer from an
expired cache entry for a while, with a short TTL, instead of failing.

## API (all exported from `dns-protocol`)

```lisp
(make-dns-cache &key (max-entries 4096) (max-ttl 86400) (max-negative-ttl 10800)
                     (stale-window 0) (stale-ttl 30) clock)
  ;; STALE-WINDOW: seconds an expired entry stays usable for serve-stale,
  ;;   (integer 0); 0 (default) turns serve-stale off.
  ;; STALE-TTL: the TTL of every record in a stale answer, (integer 1).
  ;; Anything else: TYPE-ERROR (as the other keys).
(dns-cache-stale-window c) (dns-cache-stale-ttl c)
(dns-cache-stale-hits c)     ; stale answers served

(define-condition dns-stale-answer (warning) ...)
  ;; readers: dns-stale-answer-name dns-stale-answer-rr-type
  ;;          dns-stale-answer-age dns-stale-answer-cause
  ;; signalled with WARN; MUFFLE-WARNING silences it.
```

## Locked decisions

- **Off by default.** `:stale-window 0` keeps 0.9.0 behaviour exactly: an
  entry is dropped when its lifetime is used up.
- **Entry states** (age = now − stored, lifetime as in brief-cache):
  - fresh, `age < lifetime`: a hit, as now;
  - stale, `lifetime ≤ age < lifetime + stale-window`: the lookup is a miss
    (counted in `dns-cache-misses`), the resolver is asked, the entry is kept;
  - past `lifetime + stale-window`: dropped at lookup, a miss.
- **When a stale entry is served.** Only after the resolver was asked for this
  query and the asking failed with one of:
  - a `dns-timeout`, `dns-no-nameservers` or `dns-transport-error` signalled
    out of the next method;
  - a response with rcode `:servfail`.

  Anything else is returned or signalled as without serve-stale: an answer of
  any other rcode (NOERROR, NXDOMAIN, REFUSED, ...) and other conditions
  (`dns-format-error`, ...). A cacheable fresh answer replaces the stale entry.
- **The stale answer** is built like a hit (the query's id and questions, its
  RD and CD, AA clear, no EDNS unless the query had it), and every record in
  the answer, authority and additional sections gets TTL = `stale-ttl`
  (RFC 8767 §4: 30 s). A stale negative entry gives back its NXDOMAIN or NODATA
  reply, so `resolve` signals `dns-name-error` or `dns-no-answer`.
- **The caller sees it** through a `dns-stale-answer` warning, signalled with
  `warn` before the answer is returned:
  - `name`: the question's name as in the query; `rr-type`: its type keyword;
  - `age`: `floor(now − stored)`, an integer, seconds since the answer was
    stored;
  - `cause`: the failure. For a signalled failure, that condition. For a
    SERVFAIL response, a `dns-server-failure` whose `dns-response-error-response`
    is that response.
  The `dns-privacy-downgrade` warnings kept with the entry are warned again,
  as for a hit.
- **Counting:** the lookup counted its miss; serving stale adds one to
  `dns-cache-stale-hits`. `dns-cache-hits` does not change.
- **No refresh:** serving does not touch the stored time; the next query for
  that key asks the resolver again (and may be served stale again).
- **The window is per cache**, read at each lookup. `dns-cache-size` counts
  stale entries; `dns-cache-flush` removes them like any other.
- **Rules:** which outcomes qualify is one small predicate (three condition
  types and one rcode), below the logic-family threshold (rule
  rules-and-logic); no policy object.

References: RFC 8767 §4 (stale TTL 30 s, a client-response timer, "only if no
fresh answer"), §5 (stale window "1 to 3 days" suggested, retry after
failure). Unbound `serve-expired`, `serve-expired-ttl` (default 86400),
`serve-expired-reply-ttl` (default 30); BIND `stale-answer-enable`,
`max-stale-ttl`, `stale-answer-ttl` (default 30).

## Not in this slice

- RFC 8767's client-response timer (answer stale *before* the resolver gives
  up, after 1.8 s): needs an asynchronous query; here stale is served only
  after the failure.
- A failure-recheck timer (RFC 8767 §5 "30 seconds" before asking again):
  every query asks again.
- EDE "Stale Answer" (RFC 8914, code 3) in the stale reply.
