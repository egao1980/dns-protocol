(in-package #:dns-protocol/tests)

;;; RESOLVE over a fake resolver: canned responses, keyed by (name type).

(defclass fake-resolver (dns-resolver)
  ((zone :initarg :zone :reader fake-zone
         :documentation "List of ((name type) rcode answers).")
   (search :initarg :search :initform '() :reader fake-search)
   (queries :initform '() :accessor fake-queries)))

(defmethod resolver-query ((r fake-resolver) message)
  (let* ((q (first (dns-message-questions message)))
         (key (list (dns-question-name q) (dns-question-type q)))
         (entry (find key (fake-zone r) :key #'first :test #'equalp)))
    (push key (fake-queries r))
    (make-dns-message :id (dns-message-id message) :qr t :rd t :ra t
                      :rcode (if entry (second entry) :nxdomain)
                      :questions (dns-message-questions message)
                      :answers (and entry (third entry)))))

(defmethod resolver-candidate-names ((r fake-resolver) name)
  (if (find #\. name)
      (list name)
      (mapcar (lambda (d) (format nil "~a.~a" name d)) (fake-search r))))

(defparameter *zone*
  (list (list '("example.com" :a) :noerror
              (list (make-record :a "example.com" :ttl 60 :address "192.0.2.1")))
        (list '("example.com" :aaaa) :noerror
              (list (make-record :aaaa "example.com" :ttl 60 :address "2001:db8::1")))
        (list '("example.com" :mx) :noerror '())
        (list '("www.example.com" :a) :noerror
              (list (make-record :cname "www.example.com" :target "Example.COM")
                    (make-record :a "example.com" :ttl 60 :address "192.0.2.1")))
        (list '("v4only.example.com" :a) :noerror
              (list (make-record :a "v4only.example.com" :address "192.0.2.9")))
        (list '("v4only.example.com" :aaaa) :noerror '())
        (list '("broken.example.com" :a) :servfail '())
        (list '("closed.example.com" :a) :refused '())
        (list '("host.corp.example" :a) :noerror
              (list (make-record :a "host.corp.example" :address "10.0.0.7")))
        (list '("1.2.0.192.in-addr.arpa" :ptr) :noerror
              (list (make-record :ptr "1.2.0.192.in-addr.arpa" :target "host.example.com")))))

(defun fake (&rest args)
  (apply #'make-instance 'fake-resolver :zone *zone* args))

(deftest resolve-records
  (let ((*dns-resolver* (fake)))
    (multiple-value-bind (records response) (resolve "example.com" :a)
      (ok (= 1 (length records)))
      (ok (string= "192.0.2.1" (ip-protocol:ip-string (record-address (first records)))))
      (ok (= 60 (record-ttl (first records))))
      (ok (typep response 'dns-message)))
    (ok (string= "192.0.2.1"
                 (ip-protocol:ip-string (record-address (first (resolve "www.example.com" "A"))))))
    (ok (equal '("192.0.2.1" "2001:db8::1")
               (mapcar #'ip-protocol:ip-string (resolve-addresses "example.com"))))
    (ok (equal '("192.0.2.9")
               (mapcar #'ip-protocol:ip-string (resolve-addresses "v4only.example.com"))))
    (ok (equal '("host.example.com") (reverse-lookup "192.0.2.1")))))

(deftest answer-records-type-designators
  ;; #14: the same type designators as RESOLVE.
  (let ((response (make-dns-message
                   :answers (list (make-record :cname "www.example.com" :target "Example.COM")
                                  (make-record :mx "example.com" :preference 10
                                               :exchange "mx.example.com")))))
    (dolist (type (list :mx "MX" "mx" 15 "TYPE15"))
      (ok (= 1 (length (answer-records response "www.example.com" type)))
          (format nil "type ~S" type)))
    (ok (equal "Example.COM" (nth-value 1 (answer-records response "www.example.com" :mx))))
    (ok (= 1 (length (answer-records response "www.example.com" :any))))
    (ok (= 1 (length (answer-records response "www.example.com" "CNAME"))))
    (ok (signals (answer-records response "www.example.com" "NOPE") 'dns-syntax-error)))
  ;; a CNAME loop: no records, and the third value says the chain ran out
  (let ((loop (make-dns-message
               :answers (list (make-record :cname "a.example" :target "b.example")
                              (make-record :cname "b.example" :target "a.example"))))
        (nodata (make-dns-message :answers '())))
    (multiple-value-bind (records final too-long) (answer-records loop "a.example" :a)
      (declare (ignore final))
      (ok (null records))
      (ok too-long))
    (ok (null (nth-value 2 (answer-records nodata "a.example" :a))))))

(deftest resolve-conditions
  (let ((*dns-resolver* (fake)))
    (ok (signals (resolve "missing.example.com" :a) 'dns-name-error))
    (ok (signals (resolve "example.com" :mx) 'dns-no-answer))
    (ok (signals (resolve "broken.example.com" :a) 'dns-server-failure))
    (ok (signals (resolve "closed.example.com" :a) 'dns-refused))
    (ok (signals (resolve "broken.example.com" :a) 'dns-response-error))
    (handler-case (resolve "missing.example.com" :a)
      (dns-name-error (e)
        (ok (string= "missing.example.com" (dns-error-name e)))
        (ok (eq :nxdomain (dns-response-error-rcode e)))))))

(defparameter *search-zone*
  (append *zone*
          (list (list '("www.corp.example" :a) :noerror
                      (list (make-record :a "www.corp.example" :address "10.0.0.8")))
                (list '("www.corp.example" :aaaa) :noerror '())
                (list '("www.example.com" :aaaa) :noerror
                      (list (make-record :aaaa "www.example.com" :address "2001:db8::8")))
                (list '("mail.corp.example" :aaaa) :noerror '())
                (list '("mail.example.com" :aaaa) :noerror '()))))

(deftest resolve-search-goes-on-after-nodata
  ;; #10 (a): NODATA for one candidate does not end the search (glibc res_search).
  (let ((r (make-instance 'fake-resolver :zone *search-zone*
                                         :search '("corp.example" "example.com"))))
    (ok (equal '("2001:db8::8")
               (mapcar (lambda (rr) (ip-protocol:ip-string (record-address rr)))
                       (resolve "www" :aaaa :resolver r))))
    (ok (equal '(("www.example.com" :aaaa) ("www.corp.example" :aaaa)) (fake-queries r))))
  (let ((r (make-instance 'fake-resolver :zone *search-zone*
                                         :search '("corp.example" "example.com" "other.example"))))
    (handler-case (progn (resolve "mail" :aaaa :resolver r) (ok nil "no records anywhere"))
      (dns-no-answer (e)
        (ok (string= "mail.corp.example" (dns-error-name e))
            "NODATA wins over a later NXDOMAIN, naming the first NODATA candidate")
        (ok (typep (dns-no-answer-response e) 'dns-message))))
    (ok (= 3 (length (fake-queries r))) "every candidate was asked")))

(defclass counting-secrets (secrets-protocol:secrets-backend)
  ((calls :initform 0 :accessor counting-calls)))

(defmethod secrets-protocol:backend-random-bytes ((b counting-secrets) n)
  (incf (counting-calls b))
  (let ((octets (make-array n :element-type '(unsigned-byte 8) :initial-element 0)))
    (when (>= n 2) (setf (aref octets 0) #x12 (aref octets 1) #x34))
    octets))

(defclass failing-secrets () ())

(defmethod secrets-protocol:backend-random-bytes ((b failing-secrets) n)
  (declare (ignore n))
  (error 'secrets-protocol:secrets-error :message "no randomness"))

(deftest message-ids-come-from-secrets-protocol
  ;; #10 (b): ids from the secrets backend's CSPRNG, not CL:RANDOM.
  (let* ((backend (make-instance 'counting-secrets))
         (secrets-protocol:*secrets-backend* backend))
    (ok (= #x1234 (random-message-id)))
    (ok (= #x1234 (dns-message-id (make-query "example.com" :a))))
    (ok (= 2 (counting-calls backend)))
    (ok (= 7 (dns-message-id (make-query "example.com" :a :id 7))))
    (ok (= 2 (counting-calls backend)) "an explicit id draws nothing"))
  (let ((secrets-protocol:*secrets-backend* (make-instance 'failing-secrets)))
    (ok (signals (random-message-id) 'secrets-protocol:secrets-error)
        "the backend fails: an error, never a weak fallback"))
  ;; #12: secrets-protocol 0.4.0 takes a NIL binding as the OS CSPRNG.
  (let ((secrets-protocol:*secrets-backend* nil))
    (ok (typep (random-message-id) '(unsigned-byte 16))))
  (ok (typep (random-message-id) '(unsigned-byte 16))))

(deftest resolve-restarts
  (let ((*dns-resolver* (fake)))
    (ok (equal '(:fallback)
               (handler-bind ((dns-name-error (lambda (c) (use-value '(:fallback) c))))
                 (resolve "missing.example.com" :a))))
    (let ((tries 0))
      (ok (= 1 (length (handler-bind ((dns-no-answer
                                         (lambda (c)
                                           (declare (ignore c))
                                           (incf tries)
                                           (setf (third (find '("example.com" :mx) (fake-zone *dns-resolver*)
                                                              :key #'first :test #'equal))
                                                 (list (make-record :mx "example.com" :preference 1
                                                                                     :exchange "mx.example.com")))
                                           (invoke-restart 'dns-protocol:retry))))
                         (resolve "example.com" :mx)))))
      (ok (= 1 tries))
      (setf (third (find '("example.com" :mx) *zone* :key #'first :test #'equal)) '()))))

(deftest resolve-search-list
  (let ((r (fake :search '("lan.example" "corp.example"))))
    (ok (string= "10.0.0.7" (ip-protocol:ip-string
                             (record-address (first (resolve "host" :a :resolver r))))))
    (ok (equal '(("host.corp.example" :a) ("host.lan.example" :a)) (fake-queries r)))
    (ok (signals (resolve "host" :a :resolver r :search nil) 'dns-name-error))))

(deftest no-resolver
  (let ((*dns-resolver* nil))
    (ok (signals (resolve "example.com" :a) 'dns-error))))

;;; dns-backend-stub#3: the resolver builds RESOLVE's queries (its EDNS settings)

(defclass no-edns-resolver (fake-resolver)
  ((seen :initform '() :accessor seen-messages)))

(defmethod resolver-make-query ((r no-edns-resolver) name type class)
  (make-query name type :class class :edns nil))

(defmethod resolver-query :before ((r no-edns-resolver) message)
  (push message (seen-messages r)))

(deftest resolver-make-query-builds-resolve-queries
  (let ((r (make-instance 'no-edns-resolver :zone *zone*)))
    (resolve "example.com" :a :resolver r)
    (ok (= 1 (length (seen-messages r))))
    (ok (null (dns-message-edns (first (seen-messages r)))) "no OPT record"))
  (let ((m (resolver-make-query (fake) "example.com" :a :in)))
    (ok (dns-message-edns m) "default: MAKE-QUERY with EDNS")
    (ok (eq :a (dns-question-type (first (dns-message-questions m)))))))
