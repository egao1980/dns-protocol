(in-package #:dns-protocol/tests)

;;; SVCB and HTTPS records (#28): RFC 9460, dohpath (RFC 9461), ohttp (RFC 9540).
;;; tests/svcb-gold.sexp comes from dnspython (parity/svcb-gold.py): the RFC 9460
;;; Appendix D vectors and DDR answers, both ways, and malformed RDATA it refuses.

(defun svcb-gold ()
  "tests/svcb-gold.sexp → (values good bad)."
  (let ((form (with-open-file (in (asdf:system-relative-pathname "dns-protocol" "tests/svcb-gold.sexp")
                                  :external-format :utf-8)
                (with-standard-io-syntax
                  (let ((*read-eval* nil)) (read in))))))
    (values (getf form :good) (getf form :bad))))

(defun svcb-gold-message (name)
  (decode-message (hex-octets (second (assoc name (svcb-gold) :test #'string=)))))

(defun svcb-gold-hex (name)
  (second (assoc name (svcb-gold) :test #'string=)))

(defun ip-strings (addresses) (mapcar #'ip-protocol:ip-string addresses))

(defvar *svcb-sink* nil "Keeps encoder results alive in SIGNALS forms.")

(deftest svcb-gold-decode
  (let ((good (svcb-gold)))
    (ok (>= (length good) 17))
    (loop for (name hex text) in good
          do (ok (string= (message-text (decode-message (hex-octets hex))) text)
                 (format nil "~a: text matches dnspython" name)))))

(deftest svcb-gold-encode
  (loop for (name hex) in (svcb-gold)
        do (ok (string= (octets-hex (encode-message (decode-message (hex-octets hex)))) hex)
               (format nil "~a: octets match dnspython" name))))

(deftest svcb-gold-malformed
  (multiple-value-bind (good bad) (svcb-gold)
    (declare (ignore good))
    (ok (>= (length bad) 20))
    (loop for (name hex dnspython) in bad
          do (ok (string/= dnspython "accepted") (format nil "~a: dnspython refuses it" name))
             (ok (signals (decode-message (hex-octets hex)) 'dns-format-error)
                 (format nil "~a: DNS-FORMAT-ERROR" name)))))

(deftest svcb-record-classes
  (let ((https (first (dns-message-answers (svcb-gold-message "https-all-keys"))))
        (svcb (first (dns-message-answers (svcb-gold-message "d2-port")))))
    (ok (typep https 'https-record))
    (ok (typep https 'svcb-record))
    (ok (eq :https (record-type https)))
    (ok (typep svcb 'svcb-record))
    (ok (not (typep svcb 'https-record)))
    (ok (eq :svcb (record-type svcb)))))

(deftest svcb-ddr-answer
  (destructuring-bind (doh dot) (dns-message-answers (svcb-gold-message "ddr-answer"))
    (ok (= 1 (svcb-priority doh)))
    (ok (string= "dns.example.net" (svcb-target doh)))
    (ok (not (svcb-alias-mode-p doh)))
    (ok (equal '(:alpn :ipv4hint :ipv6hint :dohpath) (mapcar #'car (svcb-params doh))))
    (ok (equal '("h2" "h3") (svcb-param doh :alpn)))
    (ok (string= "/dns-query{?dns}" (svcb-param doh :dohpath)))
    (ok (equal '("192.0.2.53") (ip-strings (svcb-param doh :ipv4hint))))
    (ok (equal '("2001:db8::53") (ip-strings (svcb-param doh :ipv6hint))))
    (testing "a key not there: NIL, NIL"
      (ok (equal '(nil nil) (multiple-value-list (svcb-param doh :port)))))
    (ok (= 2 (svcb-priority dot)))
    (ok (equal '("dot") (svcb-param dot :alpn)))
    (ok (= 853 (svcb-param dot :port)))
    (testing "keys by keyword, code or text"
      (ok (= 853 (svcb-param dot 3)))
      (ok (= 853 (svcb-param dot "port")))
      (ok (equal '("dot") (svcb-param dot "ALPN"))))))

(deftest svcb-param-values
  (let ((all (first (dns-message-answers (svcb-gold-message "https-all-keys")))))
    (ok (equal '(:alpn :no-default-alpn :port :ipv4hint :ech :ipv6hint)
               (mapcar #'car (svcb-params all))))
    (ok (equal '(t t) (multiple-value-list (svcb-param all :no-default-alpn))))
    (ok (= 443 (svcb-param all :port)))
    (ok (equal '("192.0.2.1" "192.0.2.2") (ip-strings (svcb-param all :ipv4hint))))
    (ok (equalp #(0 4 254 13 0 0) (svcb-param all :ech)))
    (ok (typep (svcb-param all :ech) '(vector (unsigned-byte 8)))))
  (testing "ohttp: present, no value"
    (ok (eq t (svcb-param (first (dns-message-answers (svcb-gold-message "https-ohttp"))) :ohttp))))
  (testing "mandatory: the keys, in key order"
    (ok (equal '(:alpn :ipv4hint)
               (svcb-param (first (dns-message-answers (svcb-gold-message "d2-mandatory-unsorted")))
                           :mandatory))))
  (testing "an unknown key: its code, the raw octets"
    (let ((r (first (dns-message-answers (svcb-gold-message "d2-generic-escaped")))))
      (ok (equal '(667) (mapcar #'car (svcb-params r))))
      (ok (equalp #(104 101 108 108 111 210 113 111 111) (svcb-param r 667)))
      (ok (equalp #(104 101 108 108 111 210 113 111 111) (svcb-param r "key667"))))))

(deftest svcb-alias-mode
  (let ((r (first (dns-message-answers (svcb-gold-message "d1-alias")))))
    (ok (= 0 (svcb-priority r)))
    (ok (svcb-alias-mode-p r))
    (ok (string= "foo.example.com" (svcb-target r)))
    (ok (null (svcb-params r))))
  (testing "AliasMode with SvcParams decodes; recipients ignore them (RFC 9460 §2.4.2; dnspython refuses)"
    (let ((r (first (dns-message-answers
                     (decode-message
                      (hex-octets "00018180000100010000000003666f6f0000400001c00c004000010000003c00090000000003000201bb"))))))
      (ok (svcb-alias-mode-p r))
      (ok (= 443 (svcb-param r :port))))))

(deftest svcb-make-record
  (testing "MAKE-RECORD sorts the params by key; the octets match dnspython"
    (let ((r (make-record :https "example.com" :ttl 300 :priority 1 :target "."
                                               :params '((:port . 443) (:alpn "h2" "h3"))))
          (gold (svcb-gold-message "built-https")))
      (ok (equal '(:alpn :port) (mapcar #'car (svcb-params r))))
      (ok (string= "1 . alpn=\"h2,h3\" port=\"443\"" (rdata-text r)))
      (setf (dns-message-answers gold) (list r))
      (ok (string= (svcb-gold-hex "built-https") (octets-hex (encode-message gold))))))
  (testing "text addresses become ip-protocol addresses; mandatory keys"
    (let ((r (make-record :svcb "_8443._foo.api.example.com" :ttl 300 :priority 1
                                                             :target "dns.example.net"
                                                             :params '((:ipv4hint "192.0.2.53") (:port . 853)
                                                                       (:alpn "dot") (:mandatory :port))))
          (gold (svcb-gold-message "built-svcb")))
      (ok (equal '("192.0.2.53") (ip-strings (svcb-param r :ipv4hint))))
      (setf (dns-message-answers gold) (list r))
      (ok (string= (svcb-gold-hex "built-svcb") (octets-hex (encode-message gold)))))))

(deftest svcb-encoder-refuses
  (flet ((enc (params &key (priority 1))
           (setf *svcb-sink*
                 (encode-message
                  (make-dns-message :id 1 :qr t
                                    :answers (list (make-record :svcb "example.com" :priority priority
                                                                                   :target "." :params params)))))))
    (ok (enc '((:port . 853))))
    (ok (signals (enc '((:port . 70000))) 'dns-syntax-error))
    (ok (signals (enc '((:alpn "h2") (:alpn "h3"))) 'dns-syntax-error) "a key twice")
    (ok (signals (enc '((:alpn ""))) 'dns-syntax-error) "an empty ALPN id")
    (ok (signals (enc '((:alpn))) 'dns-syntax-error) "no ALPN ids")
    (ok (signals (enc '((:mandatory :port))) 'dns-syntax-error) "a mandatory key not present")
    (ok (signals (enc '((:mandatory :mandatory))) 'dns-syntax-error))
    (ok (signals (enc '((:ipv4hint "2001:db8::1"))) 'dns-syntax-error))
    (ok (signals (enc '((:ipv6hint "192.0.2.1"))) 'dns-syntax-error))
    (ok (signals (enc '((:ipv4hint))) 'dns-syntax-error) "no addresses")
    (ok (signals (enc '((:no-such-key . 1))) 'dns-syntax-error))
    (ok (signals (enc '((70000 . #()))) 'dns-syntax-error) "a key code over 65535")))
