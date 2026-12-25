(in-package #:dns-protocol/tests)

;;; Discovery of designated resolvers (#8, RFC 9462), contract docs/brief-ddr.md.
;;; The plain resolver is a stub DNS-RESOLVER answering _dns.resolver.arpa SVCB
;;; from *DDR-ANSWER*; the clock is cache-test's *NOW*.

(defvar *ddr-answer* '()
  "The SVCB answer records for _dns.resolver.arpa, or :NXDOMAIN, :NODATA, :TIMEOUT.")
(defvar *ddr-additional* '() "Records for the additional section.")

(defclass ddr-plain-resolver (dns-resolver)
  ((asked :initform '() :accessor ddr-asked
          :documentation "(name type) of every query, newest first."))
  (:documentation "The plain resolver: DDR answers from *DDR-ANSWER*, A queries 192.0.2.1."))

(defmethod resolver-query ((r ddr-plain-resolver) message)
  (let ((q (first (dns-message-questions message))))
    (push (list (dns-question-name q) (dns-question-type q)) (ddr-asked r))
    (flet ((reply (&key (rcode :noerror) answers additional authority)
             (make-dns-message :id (dns-message-id message) :qr t :rd t :ra t :rcode rcode
                               :questions (dns-message-questions message)
                               :answers answers :authority authority
                               :additional additional)))
      (cond ((eq (dns-question-type q) :a)
             (reply :answers (list (make-record :a (dns-question-name q) :ttl 60
                                                   :address "192.0.2.1"))))
            ((eq *ddr-answer* :nxdomain)
             (reply :rcode :nxdomain :authority (list (%soa 300 300))))
            ((eq *ddr-answer* :nodata) (reply :authority (list (%soa 300 300))))
            ((eq *ddr-answer* :timeout)
             (error 'dns-timeout :seconds 1 :name (dns-question-name q)))
            (t (reply :answers *ddr-answer* :additional *ddr-additional*))))))

(defun ddr-svcb-asked (r)
  "How many SVCB queries for _dns.resolver.arpa reached R."
  (count-if (lambda (e) (and (eq :svcb (second e))
                             (name-equal "_dns.resolver.arpa" (first e))))
            (ddr-asked r)))

(defun svcb (priority target ttl &rest params)
  (make-record :svcb "_dns.resolver.arpa" :ttl ttl :priority priority :target target
                                         :params params))

(defparameter +dohpath+ "/dns-query{?dns}")

(defun %doh-record (&key (priority 1) (target "dns.example") (ttl 300) port hints)
  (apply #'svcb priority target ttl
         (append (list '(:alpn "h2"))
                 (and port (list (cons :port port)))
                 (and hints (list (cons :ipv4hint hints)))
                 (list (cons :dohpath +dohpath+)))))

(defun %dot-record (&key (priority 2) (target "dot.example") (ttl 600) port)
  (apply #'svcb priority target ttl
         (append (list '(:alpn "dot")) (and port (list (cons :port port))))))

(defun ips (addresses) (mapcar #'ip-protocol:ip-string addresses))

(defun discover (&rest keys &key (address "8.8.8.8") &allow-other-keys)
  "DISCOVER-DESIGNATED-RESOLVERS through a fresh plain resolver → (values ds skipped ttl r)."
  (let ((r (make-instance 'ddr-plain-resolver)))
    (remf keys :address)
    (multiple-value-bind (ds skipped ttl)
        (apply #'discover-designated-resolvers r address keys)
      (values ds skipped ttl r))))

(deftest ddr-designations-as-data
  (let ((*ddr-answer* (list (svcb 1 "dns.example" 300 '(:alpn "h2") '(:port . 443)
                                  '(:ipv4hint "192.0.2.53") '(:ipv6hint "2001:db8::53")
                                  (cons :dohpath +dohpath+))
                            (svcb 2 "dot.example" 600 '(:alpn "dot"))))
        (*ddr-additional* '()))
    (multiple-value-bind (ds skipped ttl r) (discover)
      (ok (= 1 (ddr-svcb-asked r)) "one SVCB query for _dns.resolver.arpa")
      (ok (= 1 (length (ddr-asked r))) "nothing else asked")
      (ok (null skipped))
      (ok (eql 300 ttl) "the smallest TTL of the answer")
      (ok (= 2 (length ds)))
      (destructuring-bind (doh dot) ds
        (ok (typep doh 'doh-designation))
        (ok (typep doh 'dns-designation))
        (ok (eq :doh (designation-protocol doh)))
        (ok (equal "dns.example" (designation-target doh)))
        (ok (eql 443 (designation-port doh)))
        (ok (equal +dohpath+ (designation-dohpath doh)))
        (ok (equal '("h2") (designation-alpn doh)))
        (ok (equal '("192.0.2.53" "2001:db8::53") (ips (designation-addresses doh))))
        (ok (eql 1 (designation-priority doh)))
        (ok (equal "8.8.8.8" (ip-protocol:ip-string (designation-resolver-address doh))))
        (ok (eq :verified (designation-mode doh)))
        (ok (eql 300 (designation-ttl doh)))
        (ok (eq (first *ddr-answer*) (designation-record doh)))
        (ok (equal "https://dns.example/dns-query{?dns}" (designation-url doh)))
        (ok (typep dot 'dot-designation))
        (ok (eq :dot (designation-protocol dot)))
        (ok (equal "dot.example" (designation-target dot)))
        (ok (eql 853 (designation-port dot)) "DoT's default port")
        (ok (null (designation-dohpath dot)))
        (ok (null (designation-url dot)))
        (ok (equal '("dot") (designation-alpn dot)))
        (ok (null (designation-addresses dot)) "no hints, no glue")
        (ok (eql 600 (designation-ttl dot)))))))

(deftest ddr-address-as-ip-object
  (let ((*ddr-answer* (list (%dot-record))))
    (let ((ds (discover :address (ip-protocol:parse-ip "9.9.9.9"))))
      (ok (equal "9.9.9.9" (ip-protocol:ip-string (designation-resolver-address (first ds))))))))

(deftest ddr-ports-and-urls
  (let ((*ddr-answer* (list (%doh-record :port 8443) (%dot-record :port 8853)
                            (%doh-record :priority 3 :target "plain.example"))))
    (destructuring-bind (doh dot doh443) (discover)
      (ok (eql 8443 (designation-port doh)))
      (ok (equal "https://dns.example:8443/dns-query{?dns}" (designation-url doh)))
      (ok (eql 8853 (designation-port dot)))
      (ok (eql 443 (designation-port doh443)) "DoH's default port")
      (ok (equal "https://plain.example/dns-query{?dns}" (designation-url doh443))))))

(deftest ddr-glue-addresses
  (testing "hints first, then A / AAAA glue for the TargetName, no duplicates"
    (let ((*ddr-answer* (list (%doh-record :hints '("192.0.2.53"))))
          (*ddr-additional* (list (make-record :a "dns.example" :ttl 300 :address "192.0.2.53")
                                  (make-record :a "dns.example" :ttl 300 :address "192.0.2.54")
                                  (make-record :aaaa "dns.example" :ttl 300
                                                     :address "2001:db8::54")
                                  (make-record :a "other.example" :ttl 300
                                                  :address "192.0.2.99"))))
      (ok (equal '("192.0.2.53" "192.0.2.54" "2001:db8::54")
                 (ips (designation-addresses (first (discover)))))))))

(deftest ddr-order
  (let* ((a (svcb 3 "a.example" 300 '(:alpn "dot")))
         (b (%doh-record :priority 1 :target "b.example"))
         (c (svcb 1 "c.example" 300 '(:alpn "dot")))
         (mixed (svcb 2 "mixed.example" 300 '(:alpn "h2" "dot") (cons :dohpath +dohpath+)))
         (*ddr-answer* (list a b c mixed)))
    (let ((ds (discover)))
      (ok (equal '(("b.example" :doh) ("c.example" :dot) ("mixed.example" :doh)
                   ("mixed.example" :dot) ("a.example" :dot))
                 (mapcar (lambda (d) (list (designation-target d) (designation-protocol d))) ds))
          "priority, then answer order, then alpn order")
      (ok (equal '(443 853) (mapcar #'designation-port (remove mixed ds :key #'designation-record :test-not #'eq)))
          "a record with no port: each protocol on its default port"))))

(deftest ddr-alpn
  (let ((*ddr-answer* (list (svcb 1 "http.example" 300 '(:alpn "h3" "h2" "http/1.1")
                                  (cons :dohpath +dohpath+))
                            (svcb 2 "doq.example" 300 '(:alpn "doq" "dot")))))
    (multiple-value-bind (ds skipped) (discover)
      (ok (null skipped))
      (ok (equal '(:doh :dot) (mapcar #'designation-protocol ds)))
      (ok (equal '("h2" "http/1.1") (designation-alpn (first ds))) "h3 dropped")
      (ok (equal '("dot") (designation-alpn (second ds))) "doq dropped"))))

(deftest ddr-skipped-records
  (let* ((doq (svcb 1 "doq.example" 300 '(:alpn "doq")))
         (h3 (svcb 1 "h3.example" 300 '(:alpn "h3") (cons :dohpath +dohpath+)))
         (alias (svcb 0 "dns.example" 300))
         (no-alpn (svcb 1 "none.example" 300 '(:port . 853)))
         (no-dohpath (svcb 1 "nopath.example" 300 '(:alpn "h2" "dot")))
         (root (svcb 1 "." 300 '(:alpn "dot")))
         (arpa (svcb 1 "resolver.arpa" 300 '(:alpn "dot")))
         (mandatory (svcb 1 "ohttp.example" 300 '(:mandatory :ohttp) '(:alpn "dot")
                          '(:ohttp . t)))
         (known-mandatory (svcb 1 "ok.example" 300 '(:mandatory :alpn :port) '(:alpn "dot")
                                '(:port . 853)))
         (other (make-record :a "_dns.resolver.arpa" :ttl 300 :address "192.0.2.1"))
         (*ddr-answer* (list doq h3 alias no-alpn no-dohpath root arpa mandatory
                             known-mandatory other)))
    (multiple-value-bind (ds skipped) (discover)
      (ok (equal '("ok.example") (mapcar #'designation-target ds)))
      (ok (equal (list (cons doq :unsupported-alpn) (cons h3 :unsupported-alpn)
                       (cons alias :alias-mode) (cons no-alpn :no-alpn)
                       (cons no-dohpath :no-dohpath) (cons root :bad-target)
                       (cons arpa :bad-target) (cons mandatory :unknown-mandatory))
                 skipped)
          "each skipped record with its reason, in answer order; the A record is ignored"))))

(deftest ddr-no-designations
  (dolist (answer '(:nxdomain :nodata))
    (let ((*ddr-answer* answer))
      (ok (equal '(nil nil nil) (subseq (multiple-value-list (discover)) 0 3))
          (format nil "~a: no designations" answer))))
  (let ((*ddr-answer* :timeout))
    (ok (signals (discover) 'dns-timeout) "other failures are signalled")))

(deftest ddr-bad-arguments
  (let ((*ddr-answer* (list (%dot-record))))
    (ok (signals (discover :address "dns.example") 'ip-protocol:ip-parse-error)
        "a resolver known by name is not in this slice")
    (ok (signals (discover :privacy :maybe) 'type-error))
    (ok (signals (make-ddr-resolver (make-instance 'ddr-plain-resolver) "8.8.8.8"
                                    :privacy :maybe)
                 'type-error))))

(deftest-parametrize ddr-modes
    ((address privacy mode rule)
     ("8.8.8.8" :strict :verified "strict-privacy")
     ("8.8.8.8" :opportunistic :verified "not-local-address")
     ("192.168.1.1" :strict :verified "strict-privacy")
     ("192.168.1.1" :opportunistic :opportunistic "opportunistic-designation")
     ("10.0.0.1" :opportunistic :opportunistic "opportunistic-designation")
     ("fd00::1" :opportunistic :opportunistic "opportunistic-designation")
     ("169.254.1.1" :opportunistic :opportunistic "opportunistic-designation")
     ("fe80::1" :opportunistic :opportunistic "opportunistic-designation")
     ("127.0.0.1" :opportunistic :verified "not-local-address"))
  (let* ((*ddr-answer* (list (%doh-record :hints '("192.0.2.53"))))
         (d (first (discover :address address :privacy privacy))))
    (ok (eq mode (designation-mode d)))
    (ok (equal rule (rule-id (designation-decision d))))
    (ok (eq (if (eq mode :opportunistic) :permit :forbid)
            (policy-protocol:decision-effect (designation-decision d))))
    (ok (equal (if (eq mode :opportunistic)
                   (list (ip-protocol:ip-string (ip-protocol:parse-ip address)))
                   '("192.0.2.53"))
               (ips (designation-addresses d)))
        "opportunistic: the plain resolver's IP only; verified: the hints")))

(deftest ddr-modes-come-from-the-policy
  (let ((*ddr-answer* (list (%dot-record)))
        (*dns-privacy-policy*
          (policy-protocol:make-policy :name "lenient"
                                       :default '(permit :id "anything-goes")
                                       :rules '())))
    (let ((d (first (discover :address "8.8.8.8" :privacy :strict))))
      (ok (eq :opportunistic (designation-mode d)) "read at discovery time")
      (ok (equal "anything-goes" (rule-id (designation-decision d)))))))

(deftest make-designated-resolver-without-backend
  (let ((*ddr-answer* (list (%doh-record) (%dot-record))))
    (destructuring-bind (doh dot) (discover)
      (loop for (d system) in (list (list doh "dns-backend-doh") (list dot "dns-backend-dot"))
            do (let ((e (handler-case (progn (make-designated-resolver d :timeout 2) nil)
                          (dns-designation-unsupported (e) e))))
                 (ok (typep e 'dns-designation-unsupported))
                 (ok (typep e 'dns-error))
                 (ok (and e (eq d (dns-designation-unsupported-designation e))))
                 (ok (and e (search system (princ-to-string e)))
                     (format nil "the report names ~a" system)))))))

;;; DDR-RESOLVER

(defclass designated-stub (dns-resolver)
  ((designation :initarg :designation :reader stub-designation)
   (keys :initarg :keys :reader stub-keys)
   (asked :initform 0 :accessor stub-asked))
  (:documentation "What a test MAKER builds: answers A 192.0.2.99."))

(defmethod resolver-query ((r designated-stub) message)
  (incf (stub-asked r))
  (let ((q (first (dns-message-questions message))))
    (make-dns-message :id (dns-message-id message) :qr t :rd t :ra t
                      :questions (dns-message-questions message)
                      :answers (list (make-record :a (dns-question-name q) :ttl 60
                                                     :address "192.0.2.99")))))

(defvar *made* '() "(designation . keys) of every MAKER call, newest first.")

(defun stub-maker (designation &rest keys)
  (push (cons designation keys) *made*)
  (make-instance 'designated-stub :designation designation :keys keys))

(defun ddr (plain &rest keys)
  (apply #'make-ddr-resolver plain "8.8.8.8" :clock #'test-clock :maker #'stub-maker keys))

(defun answer-ip (resolver)
  (ip-protocol:ip-string (record-address (first (resolve "a.example" :a :resolver resolver)))))

(deftest ddr-resolver-uses-the-first-designation
  (let* ((*now* 0) (*made* '())
         (*ddr-answer* (list (%dot-record) (%doh-record)))
         (plain (make-instance 'ddr-plain-resolver))
         (r (ddr plain :initargs '(:timeout 2))))
    (ok (typep r 'ddr-resolver))
    (ok (typep r 'dns-resolver))
    (ok (null (ddr-resolver-designation r)) "nothing discovered before the first query")
    (ok (= 0 (ddr-resolver-discoveries r)))
    (ok (equal "192.0.2.99" (answer-ip r)) "the query went to the designated resolver")
    (ok (= 1 (ddr-svcb-asked plain)))
    (ok (= 1 (length (ddr-asked plain))) "the plain resolver saw only the discovery")
    (ok (= 1 (ddr-resolver-discoveries r)))
    (ok (= 1 (length *made*)))
    (let ((d (ddr-resolver-designation r)))
      (ok (eq :doh (designation-protocol d)) "priority 1 first")
      (ok (eq d (car (first *made*))))
      (ok (equal '(:privacy :strict :timeout 2) (cdr (first *made*))))
      (ok (eq d (stub-designation (ddr-resolver-current r)))))
    (ok (equal "192.0.2.99" (answer-ip r)))
    (ok (= 1 (ddr-svcb-asked plain)) "no second discovery")
    (ok (= 2 (stub-asked (ddr-resolver-current r))))))

(deftest ddr-resolver-rediscovers-on-ttl-expiry
  (let* ((*now* 1000) (*made* '())
         (*ddr-answer* (list (%doh-record :ttl 300) (%dot-record :ttl 600)))
         (plain (make-instance 'ddr-plain-resolver))
         (r (ddr plain)))
    (answer-ip r)
    (setf *now* 1299.5)
    (answer-ip r)
    (ok (= 1 (ddr-svcb-asked plain)) "still inside the smallest TTL")
    (setf *now* 1300
          *ddr-answer* (list (%doh-record :target "new.example" :ttl 60)))
    (ok (equal "192.0.2.99" (answer-ip r)))
    (ok (= 2 (ddr-svcb-asked plain)) "TTL used up: discovered again")
    (ok (= 2 (ddr-resolver-discoveries r)))
    (ok (= 2 (length *made*)) "and built again")
    (ok (equal "new.example" (designation-target (ddr-resolver-designation r))))
    (setf *now* 1359)
    (answer-ip r)
    (ok (= 2 (ddr-svcb-asked plain)))
    (setf *now* 1360)
    (answer-ip r)
    (ok (= 3 (ddr-svcb-asked plain)) "the new TTL counts from the new discovery")))

(deftest ddr-resolver-passes-over-unsupported-designations
  (let* ((*now* 0) (*made* '())
         (*ddr-answer* (list (%doh-record) (%dot-record)))
         (plain (make-instance 'ddr-plain-resolver))
         (r (make-ddr-resolver plain "8.8.8.8"
                               :clock #'test-clock
                               :maker (lambda (d &rest keys)
                                        (if (typep d 'dot-designation)
                                            (apply #'stub-maker d keys)
                                            (apply #'make-designated-resolver d keys))))))
    (ok (equal "192.0.2.99" (answer-ip r)))
    (ok (eq :dot (designation-protocol (ddr-resolver-designation r))) "no DoH backend: DoT")))

(deftest ddr-resolver-signals-other-maker-errors
  (let* ((*now* 0)
         (*ddr-answer* (list (%doh-record) (%dot-record)))
         (r (make-ddr-resolver (make-instance 'ddr-plain-resolver) "8.8.8.8"
                               :clock #'test-clock
                               :maker (lambda (d &rest keys)
                                        (declare (ignore d keys))
                                        (error 'dns-tls-error :message "no TLS context")))))
    (ok (signals (answer-ip r) 'dns-tls-error))))

(deftest ddr-resolver-reentrant-maker
  ;; #40: a MAKER that queries the same DDR-RESOLVER gets an error, never a hang,
  ;; and the resolver still works afterwards.
  (let* ((*now* 0) (*made* '()) (r nil) (reenter t)
         (*ddr-answer* (list (%doh-record)))
         (plain (make-instance 'ddr-plain-resolver)))
    (setf r (make-ddr-resolver plain "8.8.8.8" :clock #'test-clock
                                               :maker (lambda (d &rest keys)
                                                        (when reenter (answer-ip r))
                                                        (apply #'stub-maker d keys))))
    (ok (signals (answer-ip r) 'concurrency-protocol:lock-already-owned)
        "re-entry from the MAKER signals")
    (ok (null (ddr-resolver-designation r)) "nothing stored")
    (ok (null *made*))
    (setf reenter nil)
    (ok (equal "192.0.2.99" (answer-ip r)) "the lock was released")
    (ok (= 2 (ddr-resolver-discoveries r)))))

(deftest-parametrize ddr-resolver-no-designation
    ((answer)
     (:nodata)
     (:nxdomain)
     ((list (svcb 1 "doq.example" 300 '(:alpn "doq")))))
  (let* ((*now* 0)
         (*ddr-answer* answer)
         (plain (make-instance 'ddr-plain-resolver))
         (r (ddr plain)))
    (let ((e (handler-case (progn (answer-ip r) nil) (dns-no-designation (e) e))))
      (ok (typep e 'dns-no-designation))
      (ok (typep e 'dns-error))
      (ok (and e (search "8.8.8.8" (princ-to-string e))) "the report names the address"))
    (ok (equal "192.0.2.1"
               (handler-bind ((dns-no-designation
                                (lambda (e) (declare (ignore e))
                                  (invoke-restart 'use-plain-resolver))))
                 (answer-ip r)))
        "USE-PLAIN-RESOLVER: this query goes to the plain resolver")
    (ok (= 2 (ddr-svcb-asked plain)) "nothing kept: each query discovers again")
    (ok (null (ddr-resolver-current r)))))

(deftest ddr-resolver-every-designation-unsupported
  (let* ((*now* 0)
         (*ddr-answer* (list (%doh-record) (%dot-record)))
         (r (make-ddr-resolver (make-instance 'ddr-plain-resolver) "8.8.8.8"
                               :clock #'test-clock)))
    (ok (signals (answer-ip r) 'dns-no-designation)
        "default MAKER, no backend loaded")))

(deftest ddr-resolver-discovery-failure
  (let* ((*now* 0) (*ddr-answer* :timeout)
         (r (ddr (make-instance 'ddr-plain-resolver))))
    (ok (signals (answer-ip r) 'dns-timeout))))

(deftest ddr-resolver-privacy
  (let* ((*now* 0) (*made* '())
         (*ddr-answer* (list (%dot-record)))
         (r (make-ddr-resolver (make-instance 'ddr-plain-resolver) "192.168.1.1"
                               :privacy :opportunistic :clock #'test-clock
                               :maker #'stub-maker :initargs '(:attempts 1))))
    (answer-ip r)
    (ok (equal '(:privacy :opportunistic :attempts 1) (cdr (first *made*))))
    (ok (eq :opportunistic (designation-mode (ddr-resolver-designation r)))
        "discovery ran with the resolver's privacy")))
