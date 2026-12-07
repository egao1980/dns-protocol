(in-package #:dns-protocol/tests)

;;; Live cross-check: dnspython decodes what we encode and prints the same
;;; text. Needs uv; skipped without it, except in CI (CI=true) where it fails.

(defun messages-to-check ()
  (append
   (list (list "query" (make-query "example.com" :a :id 9))
         (list "query-do" (make-query "example.org" :mx :id 10 :dnssec-ok t :udp-size 4096))
         (list "records"
               (make-dns-message
                :id 11 :qr t :aa t :ra t
                :questions (list (make-dns-question "example.com" :any))
                :answers (list (make-record :a "example.com" :ttl 60 :address "192.0.2.1")
                               (make-record :aaaa "example.com" :ttl 60 :address "2001:db8::1")
                               (make-record :mx "example.com" :preference 5 :exchange "mx.example.com")
                               (make-record :txt "example.com" :data (list "a\"b" (coerce #(0 200 10) '(vector (unsigned-byte 8)))))
                               (make-record :srv "_x._udp.example.com" :priority 1 :weight 2 :port 3
                                                                       :target "t.example.com")
                               (make-record :cname "c.example.com" :target "example.com")
                               (make-record :ptr "1.2.0.192.in-addr.arpa" :target "h.example.com")
                               (make-record 999 "example.com" :data #(222 173)))
                :authority (list (make-record :soa "example.com" :mname "ns.example.com"
                                                                 :rname "h\\.m.example.com" :serial 9
                                                                 :refresh 1 :retry 2 :expire 3 :minimum 4))
                :additional (list (make-record :ns "example.com" :target "ns.example.com"))
                :edns (make-dns-edns)))
         (list "nxdomain" (make-dns-message :id 12 :qr t :rcode :nxdomain))
         (list "query-padded" (pad-message (make-query "example.com" :aaaa :id 13)))
         (list "response-padded" (pad-message (make-dns-message :id 14 :qr t :ra t :edns (make-dns-edns)) :block 468)))
   ;; and every gold message after a round trip through us
   (mapcar (lambda (g) (list (concatenate 'string "gold-" (first g))
                             (decode-message (hex-octets (second g)))))
           (gold))))

(deftest dnspython-decodes-ours
  (cond ((dns-protocol/parity:dnspython-available-p)
         (let* ((cases (messages-to-check))
                (results (dns-protocol/parity:dnspython-decode
                          (mapcar (lambda (c) (list (first c) (encode-message (second c)))) cases))))
           (ok (= (length results) (length cases)))
           (loop for (name message) in cases
                 for result = (find name results :key #'first :test #'string=)
                 do (ok (and result (stringp (second result))
                             (string= (second result) (message-text message)))
                        (format nil "~a: dnspython prints what we print~@[ (~a)~]"
                                name (and result (cddr result) (third result)))))))
        ((equal (uiop:getenv "CI") "true")
         (fail "uv with dnspython is missing in CI"))
        (t (skip "uv not on PATH"))))
