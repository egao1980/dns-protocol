(in-package #:dns-protocol/tests)

;;; #16: one contract for the four code tables.

(deftest-parametrize code-table-contract
    ((code keyword text kw int mnemonic numbered unknown unknown-text too-big)
     ('rr-type-code 'rr-type-keyword 'rr-type-text :mx 15 "mx" "TYPE15" 65280 "TYPE65280" 65536)
     ('rr-class-code 'rr-class-keyword 'rr-class-text :ch 3 "CH" "CLASS3" 7 "CLASS7" 65536)
     ('opcode-code 'opcode-keyword 'opcode-text :notify 4 "notify" "OPCODE4" 3 "OPCODE3" 16)
     ('rcode-code 'rcode-keyword 'rcode-text :nxdomain 3 "NXDOMAIN" "RCODE3" 11 "RCODE11" 4096))
  (dolist (designator (list kw int mnemonic numbered))
    (ok (= int (funcall code designator)) (princ-to-string designator))
    (ok (eq kw (funcall keyword designator)))
    (ok (string= (symbol-name kw) (funcall text designator))))
  (ok (eql unknown (funcall keyword unknown)))
  (ok (string= unknown-text (funcall text unknown)))
  (ok (eql unknown (funcall code unknown-text)))
  (dolist (bad (list too-big -1 :bogus "BOGUS" 1.5 nil))
    (ok (signals (funcall code bad) 'dns-syntax-error) (prin1-to-string bad))))
