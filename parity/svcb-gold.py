"""SVCB / HTTPS gold fixtures for dns-protocol (#28) from dnspython.

Run: uv run --no-project --with dnspython python -I parity/svcb-gold.py > tests/svcb-gold.sexp

Same shape as tests/gold.sexp: (:good ((id hex text) ...) :bad ((id hex dnspython-error) ...)).
Good: the RFC 9460 Appendix D presentation vectors and DDR-style answers
(RFC 9461 dohpath, RFC 9462 _dns.resolver.arpa), built by dnspython, encoded,
decoded and printed. Bad: hand-made RDATA dnspython must refuse (RFC 9460 §2.2).
"""
import struct
import sys
import dns.flags
import dns.message
import dns.rrset
import dns.version

sys.stdout.reconfigure(newline="\n")


def lisp(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def query(name, rdtype, qid):
    q = dns.message.make_query(name, rdtype, use_edns=False)
    q.id = qid
    return q


def response(q, *sections):
    r = dns.message.make_response(q)
    for section, owner, ttl, rdtype, rdatas in sections:
        for rdata in rdatas:
            getattr(r, section).append(dns.rrset.from_text(owner, ttl, "IN", rdtype, rdata))
    return r


# RFC 9460 Appendix D.1 / D.2 presentation forms (D.2 uses SVCB; the
# HTTPS ones are the same RDATA under type 65).
VECTORS = [
    ("d1-alias", "HTTPS", "0 foo.example.com."),
    ("d2-root-target", "SVCB", "1 ."),
    ("d2-target", "SVCB", "1 foo.example.com."),
    ("d2-port", "SVCB", "16 foo.example.com. port=53"),
    ("d2-generic-key", "SVCB", "1 foo.example.com. key667=hello"),
    ("d2-generic-escaped", "SVCB", '1 foo.example.com. key667="hello\\210qoo"'),
    ("d2-ipv6hint-two", "SVCB", '1 foo.example.com. ipv6hint="2001:db8::1,2001:db8::53:1"'),
    ("d2-ipv6hint-v4-mapped", "SVCB", '1 example.com. ipv6hint="2001:db8:122:344::192.0.2.33"'),
    ("d2-mandatory-unsorted", "SVCB", "16 foo.example.org. alpn=h2,h3-19 mandatory=ipv4hint,alpn ipv4hint=192.0.2.1"),
    ("d2-alpn-escapes", "SVCB", '16 foo.example.org. alpn="f\\\\\\\\oo\\\\,bar,h2"'),
    ("https-all-keys", "HTTPS",
     "1 . alpn=h2,h3 no-default-alpn port=443 ipv4hint=192.0.2.1,192.0.2.2 ech=AAT+DQAA ipv6hint=2001:db8::1"),
    ("https-ohttp", "HTTPS", "1 . ohttp"),
    # tests/svcb-test.lisp builds these two with MAKE-RECORD and compares octets
    ("built-https", "HTTPS", "1 . alpn=h2,h3 port=443"),
    ("built-svcb", "SVCB", "1 dns.example.net. mandatory=port alpn=dot port=853 ipv4hint=192.0.2.53"),
]


def good():
    out = []

    def add(name, msg):
        wire = msg.to_wire()
        out.append((name, wire.hex(), dns.message.from_wire(wire).to_text()))

    for i, (name, rdtype, rdata) in enumerate(VECTORS):
        owner = "example.com." if rdtype == "HTTPS" else "_8443._foo.api.example.com."
        q = query(owner, rdtype, 100 + i)
        add(name, response(q, ("answer", owner, 300, rdtype, [rdata])))
    add("query-https", query("example.com", "HTTPS", 200))
    # RFC 9462 §4: the DDR answer, one DoH and one DoT designation, with glue
    q = query("_dns.resolver.arpa", "SVCB", 201)
    add("ddr-answer", response(
        q,
        ("answer", "_dns.resolver.arpa.", 300, "SVCB",
         ["1 dns.example.net. alpn=h2,h3 dohpath=/dns-query{?dns} ipv4hint=192.0.2.53 ipv6hint=2001:db8::53"]),
        ("answer", "_dns.resolver.arpa.", 300, "SVCB",
         ["2 dns.example.net. alpn=dot port=853 ipv4hint=192.0.2.53"]),
        ("additional", "dns.example.net.", 300, "A", ["192.0.2.53"])))
    # the target equals the owner: the owner is compressed, the target never (RFC 9460 §2.2)
    q = query("svc.example.com", "HTTPS", 202)
    add("target-not-compressed", response(
        q, ("answer", "svc.example.com.", 60, "HTTPS", ["1 svc.example.com. alpn=h2"])))
    return out


def rr_message(rdtype, rdata_hex):
    """A response for foo. with one RR of RDTYPE (64 or 65) and the given RDATA."""
    rdata = bytes.fromhex(rdata_hex)
    header = struct.pack("!HHHHHH", 1, 0x8180, 1, 1, 0, 0)
    question = bytes.fromhex("03666f6f00") + struct.pack("!HH", rdtype, 1)
    rr = bytes.fromhex("c00c") + struct.pack("!HHIH", rdtype, 1, 60, len(rdata)) + rdata
    return (header + question + rr).hex()


def p(key, value_hex):
    v = bytes.fromhex(value_hex)
    return (struct.pack("!HH", key, len(v)) + v).hex()


S = "000100"  # priority 1, target "."
BAD = [
    ("keys-out-of-order", 64, S + p(3, "01bb") + p(1, "026832")),
    ("key-repeated", 64, S + p(1, "026832") + p(1, "026833")),
    ("port-length-3", 64, S + p(3, "01bb00")),
    ("ipv4hint-length-5", 64, S + p(4, "c000020101")),
    ("ipv4hint-empty", 64, S + p(4, "")),
    ("ipv6hint-length-15", 64, S + p(6, "20010db8000000000000000000000001"[:30])),
    ("no-default-alpn-value", 64, S + p(1, "026832") + p(2, "00")),
    ("alpn-empty", 64, S + p(1, "")),
    ("alpn-id-empty", 64, S + p(1, "00")),
    ("alpn-id-past-value", 64, S + p(1, "05683268")),
    ("mandatory-odd-length", 64, S + p(0, "000100") + p(1, "026832")),
    ("mandatory-lists-mandatory", 64, S + p(0, "0000")),
    ("mandatory-key-missing", 64, S + p(0, "0003")),
    ("mandatory-unsorted", 64, S + p(0, "00040001") + p(1, "026832") + p(4, "c0000201")),
    ("mandatory-repeated", 64, S + p(0, "00010001") + p(1, "026832")),
    ("ohttp-value", 65, S + p(8, "00")),
    ("ech-empty", 65, S + p(5, "")),
    ("ech-length-mismatch", 65, S + p(5, "0001")),
    ("target-compressed", 64, "0001c00c"),
    ("value-past-rdata", 64, S + "000100ff" + "026832"),
    ("key-header-cut", 64, S + "0001"),
    ("target-cut", 65, "0001" + "03666f"),
    ("priority-cut", 65, "00"),
]


def bad():
    out = []
    for name, rdtype, rdata_hex in BAD:
        hexs = rr_message(rdtype, rdata_hex)
        try:
            dns.message.from_wire(bytes.fromhex(hexs))
            err = "accepted"
        except Exception as e:  # noqa: BLE001 - record the class name
            err = type(e).__name__
        out.append((name, hexs, err))
    return out


def main():
    w = sys.stdout.write
    w(";;; Generated by parity/svcb-gold.py with dnspython %s. Do not edit.\n" % dns.version.version)
    w("(:good (\n")
    for name, hexs, text in good():
        w(" (%s\n  %s\n  %s)\n" % (lisp(name), lisp(hexs), lisp(text)))
    w(" )\n :bad (\n")
    for name, hexs, err in bad():
        w(" (%s %s %s)\n" % (lisp(name), lisp(hexs), lisp(err)))
    w(" ))\n")


main()
