# Brief: a typed record from presentation text or RDATA octets (#37)

dns-backend-system on ABCL reads records through JNDI. JNDI gives presentation
text for the types it knows (A, NS, CNAME, SOA, PTR, MX, TXT, AAAA, SRV, …) and
the raw RDATA octets (`byte[]`) for the others (SVCB, HTTPS, CAA, …). Today the
backend parses six types itself (`*jndi-fields*`) and fails every other one.
dns-protocol gets both inverses, so the backend drops its table and covers
every type dns-protocol knows.

Tests: `tests/record-text-test.lisp`. Release: the next minor version
(0.12.0; 0.13.0 if #36 ships first).

## API

```lisp
(make-record type name :text "10 mail.example.com." [:ttl :class])  ; → record
(make-record type name :rdata #(0 10 4 109 …)       [:ttl :class])  ; → record
(parse-record-text "example.com. 300 IN MX 10 mail.example.com.")   ; → record
```

- `make-record` gains two keys, `:text` (RDATA in presentation form: the
  inverse of `rdata-text`) and `:rdata` (RDATA octets, uncompressed: decoded by
  the type's codec). TYPE as today (keyword, code or text); `:ttl`, `:class` as
  today.
- `parse-record-text` (new export): one master-file line, the inverse of
  `record-text`: owner, TTL, class, type, RDATA text.
- Both work for every type `define-record-type` registered (the built-in ones,
  SVCB / HTTPS, user types) from its layout; each field kind gets the inverse of
  its `:text`. Types not registered: `generic-record`.

## Locked decisions

Presentation text (`:text`, the RDATA part of `parse-record-text`):

- Words are separated by spaces or tabs; leading and trailing blanks ignored.
  One line: no `( … )` continuation, no `;` comments, no `$ORIGIN` / `@`:
  either is `dns-syntax-error`.
- Fields in layout order, one word each, except the kinds that run to the end
  of the RDATA (`:strings`, `:octets`, `:svc-params`). Words left over or
  missing: `dns-syntax-error`.
- `:u8` `:u16` `:u32`: decimal digits only, in range.
- `:name`, `:uncompressed-name`: as `name-labels` reads names (escapes `\.`,
  `\DDD`), final dot optional, same normal form as `make-record` gives.
- `:ipv4`, `:ipv6`: `ip-protocol:parse-ip`, of the right family.
- `:strings`: one or more character-strings, quoted (`"…"`) or bare words;
  escapes `\"`, `\\`, `\X`, `\DDD` (a digit after `\` starts it: three digits, ≤ 255). At most 255 octets
  each. None, an unterminated quote, a bad escape: `dns-syntax-error`.
- `:octets`: hex digits, any case, blanks allowed between them.
- `:svc-params` (RFC 9460 Appendix A): `key` or `key=value`, value quoted or
  not, keys in any order and any case, `keyNNNN` for others; the result is
  sorted by key code. Values: `mandatory` and `alpn` comma lists (alpn escapes
  `\,` `\\`), `port` decimal u16, hints comma lists of addresses of their
  family, `ech` base64, `dohpath` UTF-8, `no-default-alpn` / `ohttp` bare.
  Unknown key name, duplicate key, a value for a bare key or none for one that
  needs it, a bad value, a mandatory key not in the record: `dns-syntax-error`.
- RFC 3597 generic form `\# LENGTH HEX…` for any type, known types too (decoded
  as `:rdata`). A length that does not match the hex, or RDATA that does not
  decode: `dns-syntax-error` (with the `dns-format-error` as `:cause`). A type
  that is not registered takes the generic form only.

RDATA octets (`:rdata`):

- Any vector of `(unsigned-byte 8)`; anything else: `type-error`.
- Decoded as the message decoder decodes RDATA: wrong fixed size, short data,
  octets left over: `dns-format-error` (offset counted from the RDATA start).
- No message around it, so any compression pointer: `dns-format-error`.

`make-record` arguments:

- `:text` must be a string (`type-error`), as must `parse-record-text`'s argument.
- `:text`, `:rdata` and the type's own field initargs exclude each other:
  `dns-syntax-error`.

`parse-record-text`:

- All five parts in `record-text`'s order: owner (as `:name`), TTL (decimal u32,
  no `1h` units), class (`rr-class-code` text: `IN`, `CH`, `CLASS3`), type
  (`rr-type-code` text: `MX`, `TYPE65282`, any case), then RDATA text as above.
  A part missing or bad: `dns-syntax-error`.
- Round trip: for every record R the decoder gives (all records in
  `tests/gold.sexp` and `tests/svcb-gold.sexp`), `(parse-record-text
  (record-text r))` has R's class, R's text and R's wire form.

Out of scope: `$ORIGIN`, relative names, multi-line records, TTL units, types
whose `rdata-text` was specialized to print something the layout cannot read
back (only SVCB's spacing method exists and it stays readable).

## Docs

README: a section on the two new inputs; drop "Presentation-format parsing of
records" from the out-of-scope list; a changelog line.
