# Brief: the `:string-rest` field kind (#44)

Some RDATA ends in one character-string with no length octet: it runs to the
end of the RDATA. URI's target (RFC 7553: `10 1 "https://x/"`) and CAA's value
(RFC 8659) are written that way. `define-record-type` had no kind for it, so a
type that printed its own quoted form (cl-stack-demos `harness/dns` section 13)
could not read its text back. A new field kind gives such types text both
ways from the layout, with no `rdata-text` method.

Tests: `tests/string-rest-test.lisp`. Release: the next minor version (0.14.0).

## API

```lisp
(define-record-type uri-record :uri
  (priority :u16) (weight :u16) (target :string-rest))

(make-record :uri "_http._tcp.example" :priority 10 :weight 1 :target "https://x/")
;; rdata-text → "10 1 \"https://x/\""
(parse-record-text "_http._tcp.example. 60 IN URI 10 1 \"https://x/\"")  ; reads back
```

- `define-record-type` gains the kind `:string-rest`; the docstring lists it.

## Locked decisions

- Option one of the issue: a field kind. No reader hook GF paired with
  `rdata-text` (not added).
- Wire: the rest of the RDATA as it is, no length octet. Zero octets allowed
  (an empty CAA value is legal; a type that needs a non-empty value checks it
  itself). No 255-octet limit.
- Value: an octet vector, as each `:strings` element is. `make-record` takes a
  string (its octets, as `:strings` coerces one) or an octet vector.
- Text out: one quoted character-string, the escapes `:strings` writes
  (`\"`, `\\`, `\DDD` for octets outside printable ASCII). Empty: `""`.
- Text in (`:text`, `parse-record-text`): exactly one character-string, quoted
  or bare, read as `:strings` reads one (escapes `\"`, `\\`, `\X`, `\DDD`), no
  255-octet limit. None, a second word, an unterminated quote, a bad escape or
  an unquoted `"` inside a bare word: `dns-syntax-error`.
- Like `:strings` and `:octets` it runs to the end of the RDATA, so it is the
  last field of a layout.
- Round trip: for a record R of such a type, `(parse-record-text (record-text
  R))` has R's class, R's text and R's wire form.

Out of scope: adding URI or CAA as built-in types; CAA's tag field (a
character-string without quotes in text: a separate kind if ever needed).

## Docs

README: the kind in the `define-record-type` section; a changelog line.
