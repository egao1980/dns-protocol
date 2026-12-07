"""Decode DNS messages made by dns-protocol with dnspython.

stdin: one message per line, "<case-name> <hex>".
stdout: a Lisp list of (case-name text) or (case-name :error "ExceptionName").
"""
import sys
import dns.message

# LF on every OS (Windows text mode would write CRLF)
sys.stdout.reconfigure(newline="\n")


def lisp(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


sys.stdout.write("(\n")
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    name, hexs = line.split()
    try:
        text = dns.message.from_wire(bytes.fromhex(hexs)).to_text()
        sys.stdout.write(" (%s %s)\n" % (lisp(name), lisp(text)))
    except Exception as e:  # noqa: BLE001 - report the class name
        sys.stdout.write(" (%s :error %s)\n" % (lisp(name), lisp(type(e).__name__)))
sys.stdout.write(")\n")
