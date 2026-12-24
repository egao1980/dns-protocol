(in-package #:dns-protocol/tests)

;;; Serve-stale (#27, RFC 8767), contract docs/brief-serve-stale.md. Uses the
;;; test zone and clock of cache-test.lisp.

(defvar *zone-down* nil
  "NIL, or how a DOWNABLE-RESOLVER fails: :TIMEOUT, :NO-NAMESERVERS, :TRANSPORT,
:SERVFAIL, :REFUSED or :FORMAT.")

(defclass downable-resolver (zone-resolver) ()
  (:documentation "The test zone, or a failure as *ZONE-DOWN* says. Every query
counts in ZONE-ASKED."))

(defmethod resolver-query ((r downable-resolver) message)
  (let ((name (dns-question-name (first (dns-message-questions message)))))
    (case *zone-down*
      ((nil) (call-next-method))
      (t (incf (zone-asked r))
         (ecase *zone-down*
           (:timeout (error 'dns-timeout :seconds 1 :name name))
           (:no-nameservers (error 'dns-no-nameservers :errors '() :name name
                                                       :message "every server failed"))
           (:transport (error 'dns-transport-error :message "connection refused"))
           (:servfail (%reply message :rcode :servfail))
           (:refused (%reply message :rcode :refused))
           (:format (error 'dns-format-error :message "garbage")))))))

(defun downable (&rest cache-args)
  (make-instance 'downable-resolver
                 :cache (apply #'make-dns-cache :clock #'test-clock cache-args)))

(defmacro collecting-stale ((var) &body body)
  "Run BODY with every DNS-STALE-ANSWER pushed onto VAR (newest first) and
muffled. → BODY's values."
  `(handler-bind ((dns-stale-answer (lambda (w) (push w ,var) (muffle-warning w))))
     ,@body))

(deftest stale-defaults
  (let ((c (make-dns-cache)))
    (ok (= 0 (dns-cache-stale-window c)))
    (ok (= 30 (dns-cache-stale-ttl c)))
    (ok (= 0 (dns-cache-stale-hits c))))
  (let ((c (make-dns-cache :stale-window 86400 :stale-ttl 10)))
    (ok (= 86400 (dns-cache-stale-window c)))
    (ok (= 10 (dns-cache-stale-ttl c))))
  (testing "bad arguments"
    (ok (signals (make-dns-cache :stale-window -1) 'type-error))
    (ok (signals (make-dns-cache :stale-window 1.5) 'type-error))
    (ok (signals (make-dns-cache :stale-ttl 0) 'type-error)))
  (testing "the warning"
    (ok (subtypep 'dns-stale-answer 'warning))))

(deftest stale-off-by-default
  (let* ((*now* 1000)
         (*zone-down* nil)
         (r (downable)))
    (resolve "a.example" :a :resolver r)
    (setf *now* 1100 *zone-down* :timeout)
    (let ((seen '()))
      (collecting-stale (seen)
        (ok (signals (resolve "a.example" :a :resolver r) 'dns-timeout)))
      (ok (null seen)))
    (ok (= 0 (dns-cache-stale-hits (resolver-cache r))))
    (ok (= 0 (dns-cache-size (resolver-cache r))) "dropped at its lifetime, as in 0.9.0")))

(deftest-parametrize stale-served-on-failure
    ((down cause-type)
     (:timeout 'dns-timeout)
     (:no-nameservers 'dns-no-nameservers)
     (:transport 'dns-transport-error)
     (:servfail 'dns-server-failure))
  (let* ((*now* 1000)
         (*zone-down* nil)
         (r (downable :stale-window 86400))
         (c (resolver-cache r))
         (seen '()))
    (ok (equal '(60) (ttls (resolve "a.example" :a :resolver r))))
    (setf *now* 1100.5 *zone-down* down)
    (let ((records (collecting-stale (seen) (resolve "a.example" :a :resolver r))))
      (ok (equal '(30) (ttls records)) "every record gets the stale TTL")
      (ok (string= "192.0.2.1" (ip-protocol:ip-string (record-address (first records))))))
    (ok (= 2 (zone-asked r)) "the zone was asked first")
    (ok (= 1 (length seen)))
    (let ((w (first seen)))
      (ok (typep w 'warning))
      (ok (string= "a.example" (dns-stale-answer-name w)))
      (ok (eq :a (dns-stale-answer-rr-type w)))
      (ok (eql 100 (dns-stale-answer-age w)))
      (ok (typep (dns-stale-answer-cause w) cause-type) (princ-to-string (dns-stale-answer-cause w))))
    (ok (= 1 (dns-cache-stale-hits c)))
    (ok (= 0 (dns-cache-hits c)))
    (ok (= 2 (dns-cache-misses c)))))

(deftest stale-servfail-cause-carries-the-response
  (let* ((*now* 1000)
         (*zone-down* nil)
         (r (downable :stale-window 600))
         (seen '()))
    (resolve "a.example" :a :resolver r)
    (setf *now* 1200 *zone-down* :servfail)
    (collecting-stale (seen) (resolve "a.example" :a :resolver r))
    (let ((cause (dns-stale-answer-cause (first seen))))
      (ok (typep cause 'dns-server-failure))
      (ok (typep (dns-response-error-response cause) 'dns-message))
      (ok (eq :servfail (dns-message-rcode (dns-response-error-response cause)))))))

(deftest stale-not-for-other-outcomes
  (let* ((*now* 1000)
         (*zone-down* nil)
         (r (downable :stale-window 86400))
         (seen '()))
    (resolve "a.example" :a :resolver r)
    (setf *now* 1100)
    (collecting-stale (seen)
      (setf *zone-down* :refused)
      (ok (signals (resolve "a.example" :a :resolver r) 'dns-refused) "REFUSED is an answer")
      (setf *zone-down* :format)
      (ok (signals (resolve "a.example" :a :resolver r) 'dns-format-error)))
    (ok (null seen))
    (ok (= 0 (dns-cache-stale-hits (resolver-cache r))))
    (ok (= 1 (dns-cache-size (resolver-cache r))) "the stale entry is still kept")))

(deftest stale-window-bounds
  (let* ((*now* 1000)
         (*zone-down* nil)
         (r (downable :stale-window 3600))
         (c (resolver-cache r))
         (seen '()))
    (resolve "a.example" :a :resolver r)        ; lifetime 60: stale from 1060 to 4660
    (setf *zone-down* :timeout)
    (testing "a fresh entry is a hit: the zone is not asked"
      (setf *now* 1059)
      (ok (equal '(1) (ttls (resolve "a.example" :a :resolver r))))
      (ok (= 1 (zone-asked r))))
    (testing "stale at the lifetime"
      (setf *now* 1060)
      (ok (equal '(30) (ttls (collecting-stale (seen) (resolve "a.example" :a :resolver r))))))
    (testing "still stale one second before the window ends"
      (setf *now* 4659)
      (ok (equal '(30) (ttls (collecting-stale (seen) (resolve "a.example" :a :resolver r)))))
      (ok (eql 3659 (dns-stale-answer-age (first seen)))))
    (testing "dropped once the window is used up"
      (setf *now* 4660)
      (ok (signals (collecting-stale (seen) (resolve "a.example" :a :resolver r)) 'dns-timeout))
      (ok (= 0 (dns-cache-size c))))
    (ok (= 2 (length seen)))
    (ok (= 2 (dns-cache-stale-hits c)))))

(deftest stale-not-refreshed
  (let* ((*now* 1000)
         (*zone-down* nil)
         (r (downable :stale-window 86400))
         (seen '()))
    (resolve "a.example" :a :resolver r)
    (setf *now* 2000 *zone-down* :timeout)
    (collecting-stale (seen) (resolve "a.example" :a :resolver r))
    (setf *now* 2010)
    (collecting-stale (seen) (resolve "a.example" :a :resolver r))
    (ok (= 3 (zone-asked r)) "every query asks again")
    (ok (equal '(1010 1000) (mapcar #'dns-stale-answer-age seen)) "age counts from the store")
    (ok (= 2 (dns-cache-stale-hits (resolver-cache r))))))

(deftest stale-replaced-by-fresh-answer
  (let* ((*now* 1000)
         (*zone-down* nil)
         (r (downable :stale-window 86400))
         (seen '()))
    (resolve "a.example" :a :resolver r)
    (setf *now* 1100)
    (ok (equal '(60) (ttls (resolve "a.example" :a :resolver r))) "the zone is up: a fresh answer")
    (ok (= 2 (zone-asked r)))
    (setf *now* 1200 *zone-down* :timeout)
    (collecting-stale (seen) (resolve "a.example" :a :resolver r))
    (ok (eql 100 (dns-stale-answer-age (first seen))) "stored again at 1100")))

(deftest stale-negative-answer
  (let* ((*now* 1000)
         (*zone-down* nil)
         (r (downable :stale-window 86400))
         (seen '()))
    (ok (signals (resolve "missing.example" :a :resolver r) 'dns-name-error))
    (setf *now* 1400 *zone-down* :timeout)       ; negative lifetime min(900, 300) = 300
    (ok (signals (collecting-stale (seen) (resolve "missing.example" :a :resolver r))
                 'dns-name-error)
        "a stale NXDOMAIN is still NXDOMAIN")
    (ok (= 1 (length seen)))
    (ok (eql 400 (dns-stale-answer-age (first seen))))))

(deftest stale-reply-is-a-response-to-this-query
  (let* ((*now* 1000)
         (*zone-down* nil)
         (r (downable :stale-window 86400))
         (seen '()))
    (query (make-query "two.example" :a :id 11) :resolver r)
    (setf *now* 2000 *zone-down* :servfail)
    (let ((reply (collecting-stale (seen)
                   (query (make-query "two.example" :a :id 4242 :recursion-desired nil)
                          :resolver r))))
      (ok (= 4242 (dns-message-id reply)))
      (ok (eq :noerror (dns-message-rcode reply)))
      (ok (not (dns-message-rd reply)))
      (ok (not (dns-message-aa reply)))
      (ok (equal '(30 30) (ttls (dns-message-answers reply)))))
    (ok (= 1 (length seen)))))

(deftest stale-flush
  (let* ((*now* 1000)
         (*zone-down* nil)
         (r (downable :stale-window 86400))
         (c (resolver-cache r)))
    (resolve "a.example" :a :resolver r)
    (setf *now* 2000)
    (ok (= 1 (dns-cache-size c)) "a stale entry is held")
    (ok (= 1 (dns-cache-flush c :name "a.example")))
    (setf *zone-down* :timeout)
    (ok (signals (resolve "a.example" :a :resolver r) 'dns-timeout))))
