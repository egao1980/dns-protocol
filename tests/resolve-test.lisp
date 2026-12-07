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
