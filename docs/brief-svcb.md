# SVCB and HTTPS records (dns-protocol#28) — contract

Release: the next minor of dns-protocol (0.7.0, or 0.8.0 if #9 lands first). Prerequisite of DDR (#8).
Tests: `tests/svcb-test.lisp` (9 deftests; `svcb-gold-encode` already passes on generic records and stays as a guard) over `tests/svcb-gold.sexp`
(dnspython 2.9.2, generator `parity/svcb-gold.py`). Later this section moves
into `cl-stack/docs/capabilities/dns.md`.

## API (exported from `dns-protocol`)

```lisp
svcb-record                ; type 64, RFC 9460
https-record               ; type 65, a subclass of svcb-record
(svcb-priority r)          ; u16; 0 = AliasMode
(svcb-target r)            ; name, presentation form without the final dot ("." for the root)
(svcb-params r)            ; alist ((key . value) …) in key order
(svcb-param r key)         ; → (values value present-p); KEY: keyword, code, or text ("alpn", "ALPN", "key667")
(svcb-alias-mode-p r)      ; priority = 0

(make-record :https "example.com" :ttl 300 :priority 1 :target "."
             :params '((:port . 443) (:alpn "h2" "h3")))   ; params sorted by key
```

Keys and values:

| key (code) | value |
|---|---|
| `:mandatory` (0) | list of keys (keywords / codes), key order |
| `:alpn` (1) | list of strings, each 1–255 octets |
| `:no-default-alpn` (2) | `t` (no value on the wire) |
| `:port` (3) | integer, u16 |
| `:ipv4hint` (4) / `:ipv6hint` (6) | list of ip-protocol addresses (`make-record` takes text too) |
| `:ech` (5) | octets: an ECHConfigList (2-octet length prefix that matches) |
| `:dohpath` (7, RFC 9461 §5) | string (UTF-8 on the wire) |
| `:ohttp` (8, RFC 9540) | `t` |
| any other code | integer key, raw octets; text `keyNNNNN` |

## Locked decisions

- **Decoder (untrusted input, `dns-format-error`):** keys strictly increasing
  (RFC 9460 §2.2), each value exactly as long as its key allows: port 2;
  ipv4hint / ipv6hint a non-empty multiple of 4 / 16; alpn non-empty, ids
  non-empty and inside the value; no-default-alpn and ohttp empty; mandatory
  a non-empty even length, keys strictly increasing, never `mandatory`
  itself, every listed key present (§8); ech non-empty with a matching
  length prefix; a value past the RDATA. All 23 malformed fixtures dnspython
  refuses are refused.
- **TargetName:** never compressed when writing, and a compression pointer in
  it is refused when reading (§2.2; dnspython `DecompressionForbidden`). It is
  not offered as a compression target to later names (dnspython's octets).
- **AliasMode with SvcParams:** decodes, params kept; RFC 9460 §2.4.2 says
  recipients MUST ignore them. dnspython refuses it: the one known difference.
- **Encoder (`dns-syntax-error`, the existing "record … field … is not …"
  path):** unknown keyword key, key code over 65535, a key twice, port over
  65535, empty alpn list or id, mandatory listing itself or a key not
  present, wrong address family, empty address list.
- **`make-record`** coerces: params sorted by key code, mandatory keys sorted,
  hint addresses parsed from text.
- **Text:** dnspython's `to_text()`: `priority target key="value" …`, every
  value quoted, valueless keys bare (`no-default-alpn`, `ohttp`); lists joined
  with `,`; in alpn ids `,` and `\` are escaped before the presentation
  escaping (RFC 9460 Appendix A.1); ech in base64; unknown keys `keyNNNNN`
  with character-string escapes (`\210`). No trailing space when there are no
  params.
- **Field kinds:** the codec goes through `define-record-type` (new kinds for
  SvcParams and the uncompressed TargetName); the `define-record-type`
  docstring and the README list them.
- **New dependency:** `encoding-protocol` (base64 for ech, UTF-8 for
  dohpath): `(:version "encoding-protocol" "0.19.0")`. No private base64.
- Presentation-format **parsing** (`from_text`) is not in this slice: no
  other record type parses text either.

References: RFC 9460 §2.1, §2.2, §2.4.2, §7, §8, Appendix A.1, Appendix D
(D.1, D.2 vectors in the fixtures); RFC 9461 §5 (dohpath); RFC 9462 §4
(`_dns.resolver.arpa`); RFC 9540 (ohttp); dnspython 2.9.2
`dns.rdtypes.svcbbase`. Java has no SVCB in the JDK (dnsjava `SVCBRecord`
is the same model: ordered params, key codes, mandatory check).

## For the user to confirm

- AliasMode with params is accepted (RFC) where dnspython refuses.
- `svcb-params` is an alist with keyword keys (unknown keys as integers),
  not a param object per key.
- `encoding-protocol` as a new dependency of dns-protocol.
