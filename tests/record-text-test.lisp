(in-package #:dns-protocol/tests)

;;; #37: a typed record from presentation text (MAKE-RECORD :TEXT,
;;; PARSE-RECORD-TEXT) or from RDATA octets (MAKE-RECORD :RDATA).
;;; Contract: docs/brief-record-from-text.md.

(defvar *sink* nil "Keeps a call's value so the compiler cannot drop it.")

(defun gold-records ()
  "Every record in tests/gold.sexp and tests/svcb-gold.sexp good messages."
  (loop for (nil hex) in (append (gold) (svcb-gold))
        for m = (decode-message (hex-octets hex))
        append (append (dns-message-answers m) (dns-message-authority m)
                       (dns-message-additional m))))

(defun record-wire (record)
  "RECORD alone in a message, encoded, as hex."
  (octets-hex (encode-message (make-dns-message :id 1 :answers (list record)))))

(deftest record-text-round-trip-gold
  ;; the inverse of RECORD-TEXT, on every record dnspython built
  (let ((records (gold-records)))
    (ok (>= (length records) 80))
    (dolist (r records)
      (let* ((text (record-text r))
             (back (parse-record-text text)))
        (ok (eq (class-of r) (class-of back)) (format nil "~a: same class" text))
        (ok (equal text (record-text back)) (format nil "~a: same text" text))
        (ok (equal (record-wire r) (record-wire back)) (format nil "~a: same octets" text))))))

(deftest record-text-round-trip-defined-types
  ;; types from DEFINE-RECORD-TYPE parse from their layout (codec-test.lisp)
  (dolist (r (list (make-record 65280 "svc.example" :ttl 30 :priority 1 :weight 2
                                                   :host "Target.Example" :address "192.0.2.7"
                                                   :notes '("a b" "c"))
                   (make-record 65281 "svc.example" :flag 7 :number 70000
                                                   :address "2001:db8::5" :blob #(1 2 255))))
    (let ((back (parse-record-text (record-text r))))
      (ok (eq (class-of r) (class-of back)))
      (ok (equal (record-text r) (record-text back)))
      (ok (equal (record-wire r) (record-wire back))))))

(deftest-parametrize make-record-from-text
    ((type text expected)
     (:a "192.0.2.1" "192.0.2.1")
     (:a "  192.0.2.1  " "192.0.2.1")
     (:aaaa "2001:db8::1" "2001:db8::1")
     (:mx "10 mail.example.com." "10 mail.example.com.")
     (:mx "10 mail.example.com" "10 mail.example.com.")
     (:srv "0 5 5060 sip.example.com." "0 5 5060 sip.example.com.")
     (:soa "ns.example.com. host.example.com. 2024010101 7200 3600 1209600 300"
           "ns.example.com. host.example.com. 2024010101 7200 3600 1209600 300")
     (:txt "\"v=spf1 -all\"" "\"v=spf1 -all\"")
     (:txt "hello world" "\"hello\" \"world\"")
     (:txt "\"a\\\"b\\\\c\" \"\\200\\010\"" "\"a\\\"b\\\\c\" \"\\200\\010\"")
     (:txt "\"\"" "\"\"")
     (:cname "target.example." "target.example.")
     (:ptr "a\\.b.example." "a\\.b.example.")
     (:svcb "0 foo.example.com." "0 foo.example.com.")
     (:https "1 . alpn=\"h2,h3\" ipv4hint=\"192.0.2.1\""
             "1 . alpn=\"h2,h3\" ipv4hint=\"192.0.2.1\"")
     ;; values unquoted, keys out of order, any case: RFC 9460 Appendix A
     (:https "1 . ipv4hint=192.0.2.1 ALPN=h2,h3" "1 . alpn=\"h2,h3\" ipv4hint=\"192.0.2.1\"")
     (:svcb "1 . mandatory=alpn alpn=h2 ech=AAEH dohpath=/q{?dns} ohttp key667=hi"
            "1 . mandatory=\"alpn\" alpn=\"h2\" ech=\"AAEH\" dohpath=\"/q{?dns}\" ohttp key667=\"hi\"")
     (:svcb "16 foo.example.com. port=53" "16 foo.example.com. port=\"53\"")
     ;; RFC 3597 generic form, for a known type too
     (:a "\\# 4 c0000201" "192.0.2.1")
     (:mx "\\# 16 000a046d 61696c07 6578616d 706c6500" "10 mail.example.")
     (65282 "\\# 3 abcdef" "\\# 3 abcdef")
     (65282 "\\# 3 ABCDEF" "\\# 3 abcdef")
     (65282 "\\# 0" "\\# 0 ")
     (65281 "7 70000 2001:db8::5 0102ff" "7 70000 2001:db8::5 0102ff"))
  (let ((r (make-record type "owner.example" :ttl 60 :text text)))
    (ok (typep r (if (eql type 65282) 'generic-record 'dns-record)))
    (ok (equal "owner.example" (record-name r)))
    (ok (= 60 (record-ttl r)))
    (ok (equal expected (rdata-text r)) (format nil "~s → ~s" text expected))))

(deftest make-record-from-text-typed-values
  (let ((mx (make-record :mx "example.com" :text "10 mail.example.com."))
        (txt (make-record :txt "example.com" :text "\"a b\" c"))
        (a (make-record "A" "example.com" :class :ch :text "192.0.2.1"))
        (https (make-record :https "example.com" :text "1 . alpn=h2 port=8443")))
    (ok (typep mx 'mx-record))
    (ok (= 10 (mx-preference mx)))
    (ok (equal "mail.example.com" (mx-exchange mx)))
    (ok (equal '("a b" "c") (txt-strings txt)))
    (ok (typep a 'a-record))
    (ok (eq :ch (record-class a)))
    (ok (typep (record-address a) 'ip-protocol:ipv4-address))
    (ok (typep https 'https-record))
    (ok (equal '("h2") (svcb-param https :alpn)))
    (ok (eql 8443 (svcb-param https :port)))))

(deftest-parametrize make-record-from-text-errors
    ((type text)
     (:a "192.0.2")
     (:a "")
     (:a "192.0.2.1 192.0.2.2")
     (:aaaa "192.0.2.1")
     (:mx "10")
     (:mx "10 a.example. extra")
     (:mx "70000 a.example.")
     (:mx "-1 a.example.")
     (:mx "x a.example.")
     (:soa "a. b. 1 2 3 4")
     (:soa "a. b. 4294967296 2 3 4 5")
     (:txt "")
     (:txt "\"unterminated")
     (:txt "\"\\300\"")
     (:txt "\"\\12\"")
     (:cname "a..example.")
     (65282 "\\# 3 abcd")
     (65282 "\\# 2 zzzz")
     (65282 "\\# x")
     (65282 "plain words")
     (:a "\\# 3 c00002")
     (:svcb "1")
     (:svcb "1 . alpn")
     (:svcb "1 . port=x")
     (:svcb "1 . port=70000")
     (:svcb "1 . port=1 port=2")
     (:svcb "1 . nokey=1")
     (:svcb "1 . mandatory=alpn")
     (:svcb "1 . ipv4hint=2001:db8::1")
     (:svcb "1 . ech=!!!")
     (:svcb "1 . alpn=\"h2"))
  (ok (signals (setf *sink* (make-record type "owner.example" :text text))
               'dns-syntax-error)
      (format nil "~s ~s" type text)))

(deftest txt-text-strings-of-255-octets
  (let ((long (make-string 255 :initial-element #\x)))
    (ok (= 255 (length (first (txt-strings (make-record :txt "t.example"
                                                        :text (format nil "~s" long))))))))
  (ok (signals (setf *sink* (make-record :txt "t.example"
                                         :text (format nil "~s" (make-string 256 :initial-element #\x))))
               'dns-syntax-error)))

(deftest-parametrize make-record-from-rdata
    ((type hex expected)
     (:a "c0000201" "192.0.2.1")
     (:aaaa "20010db8000000000000000000000001" "2001:db8::1")
     (:mx "000a046d61696c076578616d706c6500" "10 mail.example.")
     (:txt "0568656c6c6f00" "\"hello\" \"\"")
     (:srv "0000000513c403736970076578616d706c6500" "0 5 5060 sip.example.")
     (:svcb "001003666f6f076578616d706c6503636f6d00000300020035"
            "16 foo.example.com. port=\"53\"")
     (65282 "abcdef" "\\# 3 abcdef")
     (65282 "" "\\# 0 ")
     (65281 "070001117020010db80000000000000000000000050102ff" "7 70000 2001:db8::5 0102ff"))
  (let ((r (make-record type "owner.example" :ttl 60 :class :in :rdata (hex-octets hex))))
    (ok (equal "owner.example" (record-name r)))
    (ok (= 60 (record-ttl r)))
    (ok (equal expected (rdata-text r)) (format nil "~a → ~s" hex expected))))

(deftest make-record-from-rdata-any-octet-vector
  (let ((r (make-record :a "owner.example" :rdata (vector 192 0 2 1))))
    (ok (typep r 'a-record))
    (ok (equal "192.0.2.1" (rdata-text r))))
  (let ((g (make-record 65282 "owner.example" :rdata (vector 1 2))))
    (ok (typep g 'generic-record))
    (ok (equalp #(1 2) (record-data g)))))

(deftest-parametrize make-record-from-rdata-errors
    ((type hex)
     (:a "c00002")
     (:a "c000020101")
     (:mx "000ac00c")
     (:mx "000ac000")
     (:mx "000a00ff")
     (:txt "05abcd")
     (:txt "")
     (:svcb "00010000030001 35")
     (:https "000100000000020001"))
  (ok (signals (setf *sink* (make-record type "owner.example"
                                         :rdata (hex-octets (remove #\Space hex))))
               'dns-format-error)
      (format nil "~s ~a" type hex)))

(deftest make-record-text-rdata-argument-errors
  ;; :TEXT, :RDATA and the type's fields exclude each other
  (ok (signals (setf *sink* (make-record :a "x.example" :text "192.0.2.1"
                                                        :rdata (hex-octets "c0000201")))
               'dns-syntax-error))
  (ok (signals (setf *sink* (make-record :a "x.example" :text "192.0.2.1" :address "192.0.2.1"))
               'dns-syntax-error))
  (ok (signals (setf *sink* (make-record :a "x.example" :rdata (hex-octets "c0000201")
                                                        :address "192.0.2.1"))
               'dns-syntax-error))
  (ok (signals (setf *sink* (make-record :a "x.example" :text 42)) 'type-error))
  (ok (signals (setf *sink* (make-record :a "x.example" :rdata "c0000201")) 'type-error))
  (ok (signals (setf *sink* (make-record :a "x.example" :rdata (vector 192 0 2 256))) 'type-error)))

(deftest parse-record-text-fields
  (let ((r (parse-record-text "Example.COM. 300 IN MX 10 mail.example.com.")))
    (ok (typep r 'mx-record))
    (ok (equal "Example.COM" (record-name r)))
    (ok (= 300 (record-ttl r)))
    (ok (eq :in (record-class r)))
    (ok (eq :mx (record-type r)))
    (ok (equal "mail.example.com" (mx-exchange r))))
  (let ((r (parse-record-text "version.bind. 0 CH TXT \"x\"")))
    (ok (eq :ch (record-class r)))
    (ok (equal '("x") (txt-strings r))))
  (let ((r (parse-record-text "x.example 4294967295 CLASS3 type1 192.0.2.1")))
    (ok (typep r 'a-record))
    (ok (= 4294967295 (record-ttl r)))
    (ok (eq :ch (record-class r))))
  (let ((r (parse-record-text "x.example. 60 IN TYPE65282 \\# 1 ff")))
    (ok (typep r 'generic-record))
    (ok (eql 65282 (record-type r)))
    (ok (equalp #(255) (record-data r))))
  (let ((r (parse-record-text ". 60 IN NS a.root-servers.net.")))
    (ok (equal "" (record-name r)))))

(deftest-parametrize parse-record-text-errors
    ((text)
     ("")
     ("example.com.")
     ("example.com. IN A 192.0.2.1")
     ("example.com. 300 A 192.0.2.1")
     ("example.com. 300 IN")
     ("example.com. -1 IN A 192.0.2.1")
     ("example.com. 1h IN A 192.0.2.1")
     ("example.com. 4294967296 IN A 192.0.2.1")
     ("example.com. 300 ZZ A 192.0.2.1")
     ("example.com. 300 IN NOTATYPE 192.0.2.1")
     ("example.com. 300 IN A")
     ("example.com. 300 IN A 192.0.2.1 ; comment")
     ("example.com. 300 IN MX ( 10 mail.example.com. )"))
  (ok (signals (setf *sink* (parse-record-text text)) 'dns-syntax-error)
      (format nil "~s" text)))

(deftest parse-record-text-argument
  (ok (signals (setf *sink* (parse-record-text 42)) 'type-error)))
