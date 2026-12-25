(in-package #:dns-protocol/tests)

;;; RESOLVER-RESPONSE-LIFETIME (#36): a backend lowers the lifetime of one
;;; answer before the cache stores it (DoH max-age, RFC 8484 §5.1). Contract:
;;; docs/brief-response-lifetime.md. Uses the zone and clock of cache-test.lisp
;;; and the downable resolver of stale-test.lisp.

(defclass capping-mixin ()
  ((cap :initarg :cap :initform nil :accessor capping-cap
        :documentation "What the method returns: an integer, NIL, any value, or a
function of LIFETIME.")
   (calls :initform '() :accessor capping-calls
          :documentation "(qname lifetime rcode response-p) per call, newest first.")))

(defclass capped-resolver (capping-mixin zone-resolver) ())
(defclass capped-downable (capping-mixin downable-resolver) ())

(defmethod resolver-response-lifetime ((r capping-mixin) query response lifetime)
  (push (list (dns-question-name (first (dns-message-questions query)))
              lifetime
              (dns-message-rcode response)
              (typep response 'dns-message))
        (capping-calls r))
  (let ((cap (capping-cap r)))
    (if (functionp cap) (funcall cap lifetime) cap)))

(defun capped (cap &rest cache-args)
  (make-instance 'capped-resolver :cap cap
                                  :cache (apply #'make-dns-cache :clock #'test-clock cache-args)))

(defun call-names (r) (mapcar #'first (capping-calls r)))

(defun addrs (records) (ip-strings (mapcar #'record-address records)))

(deftest response-lifetime-api
  (ok (eq :external (nth-value 1 (find-symbol "RESOLVER-RESPONSE-LIFETIME" :dns-protocol))))
  (ok (typep #'resolver-response-lifetime 'generic-function))
  (testing "the default method gives LIFETIME back"
    (let* ((r (make-instance 'zone-resolver))
           (q (make-query "a.example" :a))
           (response (%zone-answer q)))
      (ok (eql 60 (resolver-response-lifetime r q response 60)))
      (ok (eql 7 (resolver-response-lifetime r q response 7))))))

(deftest response-lifetime-lowers
  (let* ((*now* 0)
         (r (capped 20)))
    (testing "a cap below the TTL is the lifetime"
      (ok (equal '("192.0.2.1") (addrs (resolve "a.example" :a :resolver r))))
      (setf *now* 10)
      (ok (equal '(10) (ttls (resolve "a.example" :a :resolver r))) "min(60, 20) - 10")
      (ok (= 1 (zone-asked r)))
      (setf *now* 19)
      (resolve "a.example" :a :resolver r)
      (ok (= 1 (zone-asked r)) "still fresh at 19")
      (setf *now* 20)
      (resolve "a.example" :a :resolver r)
      (ok (= 2 (zone-asked r)) "expired at the lowered lifetime")))
  (testing "a cap above the TTL changes nothing"
    (let* ((*now* 0)
           (r (capped 300)))
      (resolve "a.example" :a :resolver r)
      (setf *now* 59)
      (ok (equal '(1) (ttls (resolve "a.example" :a :resolver r))))
      (ok (= 1 (zone-asked r)))
      (setf *now* 60)
      (resolve "a.example" :a :resolver r)
      (ok (= 2 (zone-asked r)))))
  (testing "a cap equal to the lifetime changes nothing"
    (let* ((*now* 0)
           (r (capped #'identity)))
      (resolve "a.example" :a :resolver r)
      (setf *now* 59)
      (resolve "a.example" :a :resolver r)
      (ok (= 1 (zone-asked r))))))

(deftest response-lifetime-not-stored
  (dolist (cap '(nil 0 -5))
    (testing (format nil "~s: not stored, the caller still gets the answer" cap)
      (let* ((*now* 0)
             (r (capped cap)))
        (ok (equal '("192.0.2.1") (addrs (resolve "a.example" :a :resolver r))))
        (ok (equal '("192.0.2.1") (addrs (resolve "a.example" :a :resolver r))))
        (ok (= 2 (zone-asked r)))
        (ok (= 0 (dns-cache-size (resolver-cache r))))
        (ok (= 2 (length (capping-calls r))))))))

(deftest response-lifetime-arguments
  (let* ((*now* 0)
         (r (capped #'identity :max-ttl 45)))
    (testing "positive: the smallest TTL after max-ttl, the response itself"
      (resolve "two.example" :a :resolver r)
      (resolve "long.example" :a :resolver r)
      (ok (equal '(("long.example" 45 :noerror t) ("two.example" 45 :noerror t))
                 (capping-calls r))))
    (testing "negative: min(SOA TTL, MINIMUM), the NXDOMAIN response"
      (setf (capping-calls r) '())
      (ok (signals (resolve "missing.example" :a :resolver r) 'dns-name-error))
      (ok (equal '(("missing.example" 300 :nxdomain t)) (capping-calls r))))
    (testing "a cap lowers a negative answer too"
      (let* ((*now* 0)
             (r (capped 50)))
        (ok (signals (resolve "missing.example" :a :resolver r) 'dns-name-error))
        (setf *now* 49)
        (ok (signals (resolve "missing.example" :a :resolver r) 'dns-name-error))
        (ok (= 1 (zone-asked r)))
        (setf *now* 50)
        (ok (signals (resolve "missing.example" :a :resolver r) 'dns-name-error))
        (ok (= 2 (zone-asked r)))))))

(deftest response-lifetime-not-called
  (let* ((*now* 0)
         (r (capped #'identity)))
    (testing "not on a hit"
      (resolve "a.example" :a :resolver r)
      (resolve "a.example" :a :resolver r)
      (ok (equal '("a.example") (call-names r))))
    (testing "not for what the cache rule keeps out"
      (setf (capping-calls r) '())
      (resolve "short.example" :a :resolver r)                         ; TTL 0
      (ok (signals (resolve "fail.example" :a :resolver r) 'dns-error)) ; SERVFAIL
      (ok (signals (resolve "nosoa.example" :a :resolver r) 'dns-name-error))
      (query (make-query "tc.example" :a) :resolver r)                 ; TC
      (ok (null (capping-calls r)))))
  (testing "not without a cache"
    (let ((r (make-instance 'capped-resolver :cap 10)))
      (resolve "a.example" :a :resolver r)
      (ok (null (capping-calls r))))))

(defvar *bad-cap-sink* nil)

(deftest response-lifetime-bad-value
  (dolist (cap (list "60" 1/2 12.5 :forever))
    (testing (format nil "~s: type-error, nothing stored" cap)
      (let* ((*now* 0)
             (r (capped cap))
             (c (handler-case (progn (setf *bad-cap-sink* (resolve "a.example" :a :resolver r)) nil)
                  (type-error (e) e))))
        (ok (typep c 'type-error))
        (ok (and c (equal cap (type-error-datum c))))
        (ok (and c (equal '(or null integer) (type-error-expected-type c))))
        (ok (= 0 (dns-cache-size (resolver-cache r))))))))

(deftest response-lifetime-conditions-propagate
  (let* ((*now* 0)
         (r (capped (lambda (lifetime) (declare (ignore lifetime))
                      (error 'dns-format-error :message "bad max-age")))))
    (ok (signals (resolve "a.example" :a :resolver r) 'dns-format-error))
    (ok (= 0 (dns-cache-size (resolver-cache r))))))

(deftest response-lifetime-and-serve-stale
  (let* ((*now* 1000)
         (*zone-down* nil)
         (r (make-instance 'capped-downable
                           :cap 20
                           :cache (make-dns-cache :clock #'test-clock :stale-window 100)))
         (seen '()))
    (resolve "a.example" :a :resolver r)        ; lifetime 20: stale from 1020 to 1120
    (setf *zone-down* :timeout)
    (testing "fresh before the lowered lifetime"
      (setf *now* 1019)
      (ok (equal '(1) (ttls (resolve "a.example" :a :resolver r))))
      (ok (= 1 (zone-asked r))))
    (testing "stale from the lowered lifetime on"
      (setf *now* 1020)
      (ok (equal '(30) (ttls (collecting-stale (seen) (resolve "a.example" :a :resolver r)))))
      (ok (eql 20 (dns-stale-answer-age (first seen)))))
    (testing "the window ends 100 s after the lowered lifetime"
      (setf *now* 1119)
      (ok (equal '(30) (ttls (collecting-stale (seen) (resolve "a.example" :a :resolver r)))))
      (setf *now* 1120)
      (ok (signals (collecting-stale (seen) (resolve "a.example" :a :resolver r)) 'dns-timeout)))
    (testing "a stale answer served does not call the method"
      (ok (= 1 (length (capping-calls r))))))
  (testing "NIL on a refresh leaves the stale entry in place"
    (let* ((*now* 0)
           (*zone-down* nil)
           (r (make-instance 'capped-downable
                             :cap 20
                             :cache (make-dns-cache :clock #'test-clock :stale-window 100)))
           (seen '()))
      (resolve "a.example" :a :resolver r)
      (setf *now* 25 (capping-cap r) nil)
      (ok (equal '(60) (ttls (resolve "a.example" :a :resolver r))) "the zone's answer")
      (ok (= 2 (zone-asked r)))
      (ok (= 1 (dns-cache-size (resolver-cache r))))
      (setf *now* 30 *zone-down* :timeout)
      (ok (equal '(30) (ttls (collecting-stale (seen) (resolve "a.example" :a :resolver r)))))
      (ok (eql 30 (dns-stale-answer-age (first seen)))))))
