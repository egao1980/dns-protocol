"""Gold fixtures for dns-protocol from dnspython.

Run: uv run --no-project --with dnspython python -I parity/dnspython-gold.py > tests/gold.sexp

Prints a Lisp plist: (:good ((id hex text) ...) :bad ((id hex dnspython-error) ...)).
Good: dnspython builds the message, encodes it, decodes its own octets and
prints them. Bad: hand-made octets dnspython must refuse.
"""
import sys
import dns.edns
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rrset
import dns.version

# LF on every OS (Windows text mode would write CRLF)
sys.stdout.reconfigure(newline="\n")


def lisp(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def query(name, rdtype, qid, **kw):
    q = dns.message.make_query(name, rdtype, **kw)
    q.id = qid
    return q


def response(q, *sections, rcode=0, flags=None):
    r = dns.message.make_response(q)
    # one RRset per rdata: an RRset keeps its rdatas in hash order, the
    # section list keeps ours, so the octets repeat from run to run
    for section, owner, ttl, rdclass, rdtype, rdatas in sections:
        for rdata in rdatas:
            getattr(r, section).append(dns.rrset.from_text(owner, ttl, rdclass, rdtype, rdata))
    r.set_rcode(rcode)
    if flags is not None:
        r.flags |= flags
    return r


def good():
    out = []

    def add(name, msg):
        wire = msg.to_wire()
        out.append((name, wire.hex(), dns.message.from_wire(wire).to_text()))

    add("query-a-edns", query("example.com", "A", 1, use_edns=0, payload=1232))
    add("query-mx-plain", query("example.org.", "MX", 2, use_edns=False))
    add("query-do-cd", query("example.net", "AAAA", 3, use_edns=0, payload=4096,
                             want_dnssec=True, flags=dns.flags.RD | dns.flags.CD))
    add("query-root-ns", query(".", "NS", 4, use_edns=False))
    add("query-chaos", query("version.bind", "TXT", 5, use_edns=False, rdclass="CH"))
    q = query("www.example.com", "A", 6, use_edns=0, payload=1232)
    add("cname-chain", response(
        q,
        ("answer", "www.example.com.", 300, "IN", "CNAME", ["web.example.com."]),
        ("answer", "web.example.com.", 300, "IN", "CNAME", ["example.com."]),
        ("answer", "example.com.", 60, "IN", "A", ["93.184.215.14"]),
        ("answer", "example.com.", 60, "IN", "A", ["93.184.215.15"]),
        flags=dns.flags.RA))
    q = query("example.com", "AAAA", 7, use_edns=False)
    add("aaaa", response(q, ("answer", "example.com.", 3600, "IN", "AAAA",
                             ["2001:db8::1", "2606:2800:21f:cb07:6820:80da:af6b:8b2c", "::1", "fe80::"])))
    q = query("example.com", "MX", 8, use_edns=0)
    add("mx", response(q,
                       ("answer", "example.com.", 300, "IN", "MX", ["10 mail.example.com."]),
                       ("answer", "example.com.", 300, "IN", "MX", ["20 MX2.EXAMPLE.com."]),
                       ("additional", "mail.example.com.", 300, "IN", "A", ["192.0.2.25"]),
                       flags=dns.flags.RA | dns.flags.AA))
    q = query("example.com", "TXT", 9, use_edns=False)
    add("txt", response(q, ("answer", "example.com.", 300, "IN", "TXT",
                            ['"v=spf1 include:_spf.example.com -all"']),
                        ("answer", "s1._domainkey.example.com.", 300, "IN", "TXT",
                         ['"a\\"b\\\\c" "" "\\000\\200\\255 tab\\009"', '"' + "x" * 255 + '" "tail"'])))
    q = query("_sip._tcp.example.com", "SRV", 10, use_edns=False)
    add("srv", response(q, ("answer", "_sip._tcp.example.com.", 60, "IN", "SRV",
                            ["10 60 5060 bigbox.example.com."]),
                        ("answer", "_sip._tcp.example.com.", 60, "IN", "SRV",
                         ["10 20 5060 smallbox1.example.com."]),
                        ("answer", "_sip._tcp.example.com.", 60, "IN", "SRV", ["0 0 0 ."])))
    q = query("4.3.2.1.in-addr.arpa", "PTR", 11, use_edns=False)
    add("ptr", response(q, ("answer", "4.3.2.1.in-addr.arpa.", 86400, "IN", "PTR", ["host.example.com."])))
    q = query("b.a.9.8.7.6.5.0.4.0.0.0.3.0.0.0.2.0.0.0.1.0.0.0.0.0.0.0.1.2.3.4.ip6.arpa", "PTR", 12,
              use_edns=False)
    add("ptr6", response(q, ("answer", q.question[0].name.to_text(), 60, "IN", "PTR", ["v6.example.com."])))
    q = query("nope.example.com", "A", 13, use_edns=0)
    add("nxdomain", response(q, ("authority", "example.com.", 900, "IN", "SOA",
                                 ["ns.icann.org. noc\\.dns.icann.org. 2024081419 7200 3600 1209600 3600"]),
                             rcode=dns.rcode.NXDOMAIN))
    q = query("example.com", "NS", 14, use_edns=False)
    add("ns-glue", response(q, ("answer", "example.com.", 86400, "IN", "NS",
                                ["a.iana-servers.net.", "b.iana-servers.net."]),
                            ("additional", "a.iana-servers.net.", 60, "IN", "A", ["199.43.135.53"]),
                            ("additional", "a.iana-servers.net.", 60, "IN", "AAAA", ["2001:500:8f::53"])))
    q = query("example.com", "A", 15, use_edns=0, want_dnssec=True)
    add("servfail-ad", response(q, rcode=dns.rcode.SERVFAIL, flags=dns.flags.AD | dns.flags.RA))
    q = query("example.com", "A", 16, use_edns=0)
    add("badvers", response(q, rcode=dns.rcode.BADVERS))
    q = query("example.com", "TYPE999", 17, use_edns=False)
    add("generic", response(q, ("answer", "example.com.", 5, "IN", "TYPE999", ["\\# 3 abcdef"]),
                            ("answer", "example.com.", 5, "IN", "TYPE999", ["\\# 70 " + "ab" * 70])))
    q = query("a\\.b.\\032sp.\\200hi.example.com", "A", 18, use_edns=False)
    add("escaped-names", response(q, ("answer", "a\\.b.\\032sp.\\200hi.example.com.", 1, "IN", "A", ["10.0.0.1"])))
    q = query("many.example.com", "A", 19, use_edns=0, payload=1232)
    add("forty-a", response(q, ("answer", "many.example.com.", 30, "IN", "A",
                                ["10.1.0.%d" % i for i in range(40)])))
    long_name = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61]) + "."
    add("max-name", query(long_name, "A", 20, use_edns=False))
    return out


# Hand-made malformed messages (hex). Header: id 0x0001, flags 0x8180 (QR RD RA).
H = "00018180"
BAD = [
    ("short-header", "0001818000010000"),
    ("pointer-loop", H + "0001000000000000" + "c00c" + "00010001"),
    ("pointer-forward", H + "0001000000000000" + "c012" + "00010001" + "00"),
    ("pointer-self-chain", H + "0001000000000000" + "0161c00c" + "00010001"),
    ("label-type-01", H + "0001000000000000" + "41" + "00010001"),
    ("label-past-end", H + "0001000000000000" + "05616263"),
    ("name-over-255", H + "00010000000000" + "00" + ("3f" + "61" * 63) * 4 + "00" + "00010001"),
    ("question-truncated", H + "000100000000000003666f6f0000"),
    ("count-overflow", H + "0001ffff000000000003666f6f0000010001"),
    ("a-rdlength-5", H + "000100010000000003666f6f0000010001" + "c00c000100010000003c0005" + "0102030405"),
    ("rdata-past-end", H + "000100010000000003666f6f0000010001" + "c00c000100010000003c0004" + "0102"),
    ("mx-rdata-left-over", H + "000100010000000003666f6f00000f0001" + "c00c000f00010000003c0006" + "000ac00c" + "ffff"),
    ("txt-string-past-rdata", H + "000100010000000003666f6f0000100001" + "c00c001000010000003c0002" + "0561"),
    ("trailing-junk", H + "000100000000000003666f6f0000010001" + "deadbeef"),
    ("two-opt", H + "000100000000000203666f6f0000010001" + "0000290200000000000000" * 2),
    ("opt-in-answer", H + "000100010000000003666f6f0000010001" + "0000290200000000000000"),
    ("opt-owner-not-root", H + "000100000000000103666f6f0000010001" + "c00c290200000000000000"),
]


def bad():
    out = []
    for name, hexs in BAD:
        try:
            dns.message.from_wire(bytes.fromhex(hexs))
            err = "accepted"
        except Exception as e:  # noqa: BLE001 - record the class name
            err = type(e).__name__
        out.append((name, hexs, err))
    return out


def main():
    w = sys.stdout.write
    w(";;; Generated by parity/dnspython-gold.py with dnspython %s. Do not edit.\n" % dns.version.version)
    w("(:good (\n")
    for name, hexs, text in good():
        w(" (%s\n  %s\n  %s)\n" % (lisp(name), lisp(hexs), lisp(text)))
    w(" )\n :bad (\n")
    for name, hexs, err in bad():
        w(" (%s %s %s)\n" % (lisp(name), lisp(hexs), lisp(err)))
    w(" ))\n")


main()
