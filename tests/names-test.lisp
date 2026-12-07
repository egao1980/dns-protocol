(in-package #:dns-protocol/tests)

(deftest name-labels-and-text
  (ok (equalp (name-labels "www.example.com.")
              (list (hex-octets "777777") (hex-octets "6578616d706c65") (hex-octets "636f6d"))))
  (ok (null (name-labels "")))
  (ok (null (name-labels ".")))
  (ok (string= (name-text "example.com") "example.com."))
  (ok (string= (name-text "") "."))
  (ok (equalp (name-labels "a\\.b.c") (list (hex-octets "612e62") (hex-octets "63"))))
  (ok (equalp (name-labels "\\032x") (list (hex-octets "2078"))))
  (ok (string= (normalize-name "\\097 b.com.") "a\\032b.com"))
  (ok (name-equal "WWW.Example.COM." "www.example.com"))
  (ng (name-equal "www.example.com" "www.example.org")))

(deftest name-syntax-errors
  (ok (signals (name-labels "a..b") 'dns-syntax-error))
  (ok (signals (name-labels (make-string 64 :initial-element #\a)) 'dns-syntax-error))
  (ok (signals (name-labels (format nil "~{~a~^.~}" (make-list 5 :initial-element (make-string 63 :initial-element #\a))))
               'dns-syntax-error))
  (ok (signals (name-labels "bücher.de") 'dns-syntax-error))
  (ok (signals (name-labels "a\\256") 'dns-syntax-error))
  (ok (signals (name-labels "a\\") 'dns-syntax-error)))

(deftest reverse-names
  (ok (string= (reverse-name "192.0.2.1") "1.2.0.192.in-addr.arpa"))
  (ok (string= (reverse-name "2001:db8::1")
               "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"))
  (ok (signals (reverse-name "not-an-ip") 'dns-syntax-error)))

(deftest type-and-class-codes
  (ok (= (rr-type-code :mx) 15))
  (ok (= (rr-type-code "aaaa") 28))
  (ok (= (rr-type-code "TYPE65") 65))
  (ok (eq (rr-type-keyword 33) :srv))
  (ok (eql (rr-type-keyword 999) 999))
  (ok (string= (rr-type-text 999) "TYPE999"))
  (ok (string= (rr-class-text :ch) "CH"))
  (ok (signals (rr-type-code :bogus) 'dns-syntax-error))
  (ok (signals (rr-type-code 70000) 'dns-syntax-error)))
