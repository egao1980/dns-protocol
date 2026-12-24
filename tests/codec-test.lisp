(in-package #:dns-protocol/tests)

(defun round-trip (message)
  (decode-message (encode-message message)))

(deftest query-encoding
  (let* ((q (make-query "example.com" :a :id 1))
         (wire (encode-message q)))
    ;; same octets dnspython writes for make_query("example.com", "A", use_edns=0, payload=1232)
    (ok (string= (octets-hex wire)
                 "000101000001000000000001076578616d706c6503636f6d000001000100002904d0000000000000"))
    (let ((back (decode-message wire)))
      (ok (= 1 (dns-message-id back)))
      (ok (dns-message-rd back))
      (ok (= 1232 (dns-edns-udp-size (dns-message-edns back))))
      (ok (eq :a (dns-question-type (first (dns-message-questions back))))))))

(deftest record-round-trip
  (let* ((records (list (make-record :a "example.com" :ttl 60 :address "192.0.2.1")
                        (make-record :aaaa "example.com" :ttl 60 :address "2001:db8::1")
                        (make-record :mx "example.com" :ttl 300 :preference 10
                                                       :exchange "mail.example.com")
                        (make-record :txt "example.com" :data '("v=spf1 -all" "two"))
                        (make-record :srv "_sip._tcp.example.com" :priority 1 :weight 2
                                                                   :port 5060 :target "sip.example.com")
                        (make-record :cname "www.example.com" :target "example.com")
                        (make-record :ptr "1.2.0.192.in-addr.arpa" :target "host.example.com")
                        (make-record :ns "example.com" :target "ns1.example.com")
                        (make-record :soa "example.com" :mname "ns1.example.com"
                                                        :rname "hostmaster.example.com" :serial 1
                                                        :refresh 2 :retry 3 :expire 4 :minimum 5)
                        (make-record 4242 "example.com" :data #(1 2 3))))
         (m (make-dns-message :id 77 :qr t :ra t :answers records
                              :edns (make-dns-edns :options (list (cons 10 (hex-octets "0102030405060708"))))))
         (back (round-trip m)))
    (ok (string= (message-text back) (message-text m)))
    (ok (equalp (dns-edns-options (dns-message-edns back))
                (list (cons 10 (hex-octets "0102030405060708")))))
    (ok (equal (txt-strings (fourth (dns-message-answers back))) '("v=spf1 -all" "two")))
    (ok (string= (txt-text (fourth (dns-message-answers back))) "v=spf1 -alltwo"))
    (ok (= 5060 (srv-port (fifth (dns-message-answers back)))))
    (ok (string= (record-text (third records)) "example.com. 300 IN MX 10 mail.example.com."))))

(deftest edns-do-bit-has-one-home
  (testing "#22: clearing DO with the setter clears it on the wire"
    (let* ((q (decode-message (encode-message (make-query "a.example" :a :id 1 :dnssec-ok t))))
           (e (dns-message-edns q)))
      (ok (dns-edns-dnssec-ok e))
      (setf (dns-edns-dnssec-ok e) nil)
      (ok (= 0 (dns-edns-flags e)))
      (ok (not (dns-edns-dnssec-ok (dns-message-edns (round-trip q)))))))
  (testing "setting it sets bit 15 and keeps the other flags"
    (let ((e (make-dns-edns :flags 1)))
      (setf (dns-edns-dnssec-ok e) t)
      (ok (= #x8001 (dns-edns-flags e)))
      (ok (= #x8001 (dns-edns-flags (dns-message-edns
                                     (round-trip (make-dns-message :id 2 :edns e))))))))
  (testing "the constructor keeps :dnssec-ok"
    (ok (= #x8000 (dns-edns-flags (make-dns-edns :dnssec-ok t))))
    (ok (= 0 (dns-edns-flags (make-dns-edns :flags #x8000 :dnssec-ok nil))))
    (ok (dns-edns-dnssec-ok (make-dns-edns :flags #x8000)))))

(deftest compression
  (let* ((m (make-dns-message
             :answers (loop for i below 3
                            collect (make-record :mx "example.com" :preference i
                                                                   :exchange "mail.example.com"))
             :questions (list (make-dns-question "example.com" :mx))))
         (wire (encode-message m)))
    ;; one full copy of example.com; the rest are pointers
    (ok (= 1 (count-subseq (hex-octets "076578616d706c6503636f6d00") wire)))
    (ok (string= (message-text (decode-message wire)) (message-text m)))))

(defun count-subseq (needle haystack)
  (loop with n = 0 and start = 0
        for at = (search needle haystack :start2 start)
        while at do (incf n) (setf start (1+ at))
        finally (return n)))

(deftest srv-target-not-compressed
  (let ((wire (encode-message
               (make-dns-message :answers (list (make-record :srv "example.com" :priority 0 :weight 0
                                                                                :port 1 :target "example.com"))))))
    (ok (= 2 (count-subseq (hex-octets "076578616d706c6503636f6d00") wire)))))

(deftest extended-rcode
  (let ((m (make-dns-message :qr t :rcode :badvers :edns (make-dns-edns))))
    (ok (eq :badvers (dns-message-rcode (round-trip m)))))
  (ok (signals (encode-message (make-dns-message :rcode :badvers)) 'dns-syntax-error)))

(deftest txt-too-long
  (ok (signals (encode-message
                (make-dns-message :answers (list (make-record :txt "x" :data (list (make-string 256 :initial-element #\a))))))
               'dns-syntax-error)))

(deftest-parametrize header-flag-alone
    ((flag bit text) :ids ("qr" "aa" "tc" "rd" "ra" "ad" "cd")
     (:qr 15 "QR") (:aa 10 "AA") (:tc 9 "TC") (:rd 8 "RD")
     (:ra 7 "RA") (:ad 5 "AD") (:cd 4 "CD"))
  ;; #20: each flag alone goes to its bit, comes back, and prints alone
  (let* ((m (make-dns-message :id 1 flag t))
         (octets (encode-message m))
         (back (decode-message octets)))
    (ok (= (ash 1 bit) (logior (ash (aref octets 2) 8) (aref octets 3))))
    (ok (equal (format nil "flags ~a" text)
               (find-if (lambda (line) (eql 0 (search "flags" line)))
                        (uiop:split-string (message-text back) :separator '(#\Newline)))))
    (ok (equalp m back))))

;;; #15: a type stated once with DEFINE-RECORD-TYPE (a private-use code)
(define-record-type test-uri-record 65280
  (priority :u16)
  (weight :u16)
  (host :name :compress nil)
  (address :ipv4)
  (notes :strings))

(define-record-type test-blob-record "TYPE65281"
  (flag :u8)
  (serial :u32 :accessor test-blob-number :initarg :number)
  (address :ipv6)
  (blob :octets))

(deftest define-record-type-round-trip
  (let* ((r (make-record 65280 "svc.example" :ttl 30 :priority 1 :weight 2
                                             :host "Target.Example" :address "192.0.2.7"
                                             :notes '("a b" "c")))
         (b (make-record 65281 "svc.example" :flag 7 :number 70000
                                             :address "2001:db8::5" :blob #(1 2 255)))
         (m (make-dns-message :id 9 :answers (list r b)))
         (answers (dns-message-answers (round-trip m)))
         (back (first answers))
         (bback (second answers)))
    (ok (typep r 'test-uri-record))
    (ok (typep back 'test-uri-record))
    (ok (= 1 (test-uri-priority back)))
    (ok (= 2 (test-uri-weight back)))
    (ok (equal "Target.Example" (test-uri-host back)))
    (ok (equal "192.0.2.7" (ip-protocol:ip-string (test-uri-address back))))
    (ok (equalp (list (map 'vector #'char-code "a b") (map 'vector #'char-code "c"))
                (test-uri-notes back)))
    (ok (string= (record-text back)
                 "svc.example. 30 IN TYPE65280 1 2 Target.Example. 192.0.2.7 \"a b\" \"c\""))
    (ok (typep bback 'test-blob-record))
    (ok (= 7 (test-blob-flag bback)))
    (ok (= 70000 (test-blob-number bback)))
    (ok (equalp #(1 2 255) (test-blob-blob bback)))
    (ok (string= (rdata-text bback) "7 70000 2001:db8::5 0102ff"))))

(deftest encode-refuses-bad-edns-options
  (dolist (options (list (list (cons 65536 #()))
                         (list (cons -1 #()))
                         (list (cons 10 (make-array 65536 :element-type '(unsigned-byte 8)
                                                          :initial-element 0)))))
    (ok (signals (encode-message (make-dns-message :edns (make-dns-edns :options options)))
                 'dns-syntax-error))))

(deftest encoder-message-shows-the-value
  ;; #24: an address prints as text, not as the object
  (handler-case (progn (encode-message (make-dns-message
                                        :answers (list (make-record :a "x.example" :address "2001:db8::1"))))
                  (ok nil))
    (dns-syntax-error (e)
      (ok (search "2001:db8::1" (princ-to-string e))))))

(deftest-parametrize encode-refuses-out-of-range
    ((type args)
     :ids ("mx-preference-high" "mx-preference-negative" "srv-priority" "srv-weight"
           "srv-port" "srv-port-negative" "soa-serial" "soa-minimum-negative"
           "ttl-high" "ttl-negative" "a-holds-ipv6" "aaaa-holds-ipv4" "txt-empty"
           "txt-long" "mx-unbound" "srv-unbound" "generic-unbound")
     (:mx '(:preference 65536 :exchange "mx.example.com"))
     (:mx '(:preference -1 :exchange "mx.example.com"))
     (:srv '(:priority 65536 :weight 0 :port 1 :target "t.example"))
     (:srv '(:priority 0 :weight 65536 :port 1 :target "t.example"))
     (:srv '(:priority 0 :weight 0 :port 65536 :target "t.example"))
     (:srv '(:priority 0 :weight 0 :port -1 :target "t.example"))
     (:soa '(:mname "a.example" :rname "b.example" :serial 4294967296
             :refresh 1 :retry 1 :expire 1 :minimum 1))
     (:soa '(:mname "a.example" :rname "b.example" :serial 1
             :refresh 1 :retry 1 :expire 1 :minimum -1))
     (:a '(:ttl 4294967296 :address "192.0.2.1"))
     (:a '(:ttl -1 :address "192.0.2.1"))
     (:a '(:address "2001:db8::1"))
     (:aaaa '(:address "192.0.2.1"))
     (:txt '(:data ()))
     (:txt (list :data (list (make-string 256 :initial-element #\a))))
     (:mx '())
     (:srv '(:priority 1 :weight 1 :target "t.example"))
     (4242 '()))
  ;; #13: a value that does not fit its field is an error, never cut to the width
  (ok (signals (encode-message
                (make-dns-message :answers (list (apply #'make-record type "x.example" args))))
               'dns-syntax-error)))
