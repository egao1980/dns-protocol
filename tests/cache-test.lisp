(in-package #:dns-protocol/tests)

;;; The answer cache (#9): DNS-CACHE on any DNS-RESOLVER (:CACHE), RFC 2308
;;; negative caching, TTL caps, LRU bound, flush. A fake zone answers; a fake
;;; clock moves time. Expected values: docs/brief-cache.md.

(defvar *now* 0 "Seconds on the test clock.")
(defun test-clock () *now*)

(defun %reply (query &key (rcode :noerror) answers authority tc)
  (make-dns-message :id (dns-message-id query) :qr t :rd t :ra t :rcode rcode :tc tc
                    :questions (dns-message-questions query)
                    :answers answers :authority authority))

(defun %soa (ttl minimum)
  (make-record :soa "example" :ttl ttl :mname "ns.example" :rname "hostmaster.example"
                              :serial 1 :refresh 7200 :retry 900 :expire 1209600
                              :minimum minimum))

(defun %zone-answer (query)
  "The test zone. Signals DNS-TIMEOUT for slow.example."
  (let* ((q (first (dns-message-questions query)))
         (name (string-downcase (dns-question-name q)))
         (type (dns-question-type q)))
    (flet ((a (owner ttl address) (make-record :a owner :ttl ttl :address address)))
      (cond ((and (string= name "a.example") (eq type :a))
             (%reply query :answers (list (a name 60 "192.0.2.1"))))
            ((string= name "a.example")  ; other types: NODATA
             (%reply query :authority (list (%soa 600 600))))
            ((string= name "short.example")
             (%reply query :answers (list (a name 0 "192.0.2.2"))))
            ((string= name "two.example")
             (%reply query :answers (list (a name 300 "192.0.2.3") (a name 120 "192.0.2.4"))))
            ((string= name "alias.example")
             (%reply query :answers (list (make-record :cname name :ttl 3600
                                                                 :target "target.example")
                                          (a "target.example" 30 "192.0.2.5"))))
            ((string= name "long.example")
             (%reply query :answers (list (a name 999999 "192.0.2.6"))))
            ((string= name "missing.example")
             (%reply query :rcode :nxdomain :authority (list (%soa 900 300))))
            ((string= name "nodata.example")
             (%reply query :authority (list (%soa 120 3600))))
            ((string= name "nosoa.example") (%reply query :rcode :nxdomain))
            ((string= name "fail.example") (%reply query :rcode :servfail))
            ((string= name "tc.example")
             (%reply query :tc t :answers (list (a name 60 "192.0.2.7"))))
            ((string= name "slow.example") (error 'dns-timeout :seconds 1 :name name))
            ((eq type :a) (%reply query :answers (list (a name 60 "192.0.2.9"))))
            (t (%reply query :authority (list (%soa 600 600))))))))

(defclass zone-resolver (dns-resolver)
  ((asked :initform 0 :accessor zone-asked :documentation "Queries that reached the zone."))
  (:documentation "A plain DNS-RESOLVER (no server list) over the test zone."))

(defmethod resolver-query ((r zone-resolver) message)
  (incf (zone-asked r))
  (%zone-answer message))

(defun cached (&rest cache-args)
  (make-instance 'zone-resolver
                 :cache (apply #'make-dns-cache :clock #'test-clock cache-args)))

(defun ttls (records) (mapcar #'record-ttl records))

(deftest cache-defaults
  (let ((c (make-dns-cache)))
    (ok (typep c 'dns-cache))
    (ok (= 4096 (dns-cache-max-entries c)))
    (ok (= 86400 (dns-cache-max-ttl c)))
    (ok (= 10800 (dns-cache-max-negative-ttl c)))
    (ok (= 0 (dns-cache-size c) (dns-cache-hits c) (dns-cache-misses c))))
  (testing "no cache unless asked"
    (ok (null (resolver-cache (make-instance 'zone-resolver)))))
  (testing ":cache t makes a fresh cache"
    (let ((r (make-instance 'zone-resolver :cache t)))
      (ok (typep (resolver-cache r) 'dns-cache))
      (ok (not (eq (resolver-cache r) (resolver-cache (make-instance 'zone-resolver :cache t)))))))
  (testing "bad arguments"
    (ok (signals (make-dns-cache :max-entries 0) 'type-error))
    (ok (signals (make-dns-cache :max-ttl -1) 'type-error))
    (ok (signals (make-instance 'zone-resolver :cache 42) 'type-error))))

(deftest cache-positive-answer
  (let* ((*now* 1000)
         (r (cached)))
    (ok (equal '(60) (ttls (resolve "a.example" :a :resolver r))))
    (ok (= 1 (zone-asked r)))
    (testing "a hit does not ask the zone; TTLs count down in whole seconds"
      (setf *now* 1010.7)
      (let ((records (resolve "a.example" :a :resolver r)))
        (ok (equal '(50) (ttls records)))
        (ok (string= "192.0.2.1" (ip-protocol:ip-string (record-address (first records))))))
      (setf *now* 1059)
      (ok (equal '(1) (ttls (resolve "a.example" :a :resolver r))))
      (ok (= 1 (zone-asked r)))
      (ok (= 2 (dns-cache-hits (resolver-cache r))))
      (ok (= 1 (dns-cache-misses (resolver-cache r)))))
    (testing "expired once the TTL is used up"
      (setf *now* 1060)
      (ok (equal '(60) (ttls (resolve "a.example" :a :resolver r))))
      (ok (= 2 (zone-asked r)))
      (ok (= 2 (dns-cache-misses (resolver-cache r)))))))

(deftest cache-hit-is-a-response-to-this-query
  (let* ((*now* 0)
         (r (cached)))
    (query (make-query "a.example" :a :id 1111) :resolver r)
    (let ((response (query (make-query "a.example" :a :id 2222) :resolver r)))
      (ok (= 1 (zone-asked r)))
      (ok (= 2222 (dns-message-id response)))
      (ok (eq :noerror (dns-message-rcode response))))
    (testing "what the caller does to a response does not change the cache"
      (let ((response (query (make-query "a.example" :a :id 3) :resolver r)))
        (setf (dns-message-answers response) '()))
      (setf *now* 5)
      (ok (equal '(55) (ttls (dns-message-answers
                              (query (make-query "a.example" :a :id 4) :resolver r)))))
      (ok (= 1 (zone-asked r))))))

(deftest cache-key
  (let* ((*now* 0)
         (r (cached)))
    (resolve "a.example" :a :resolver r)
    (testing "names compare without case (RFC 4343)"
      (resolve "A.Example" :a :resolver r)
      (ok (= 1 (zone-asked r))))
    (testing "type and class are part of the key"
      (ok (signals (resolve "a.example" :aaaa :resolver r) 'dns-no-answer))
      (ok (= 2 (zone-asked r)))
      (query (make-query "a.example" :a :class :ch) :resolver r)
      (ok (= 3 (zone-asked r))))
    (testing "a query with two questions is passed through, uncounted"
      (let ((two (make-dns-message :id 9 :rd t
                                   :questions (list (make-dns-question "a.example" :a)
                                                    (make-dns-question "b.example" :a)))))
        (query two :resolver r)
        (query two :resolver r)
        (ok (= 5 (zone-asked r)))
        (ok (= 1 (dns-cache-hits (resolver-cache r))))
        (ok (= 3 (dns-cache-misses (resolver-cache r))))))))

(deftest cache-lifetime-is-the-smallest-ttl
  (let* ((*now* 0)
         (r (cached)))
    (testing "an RRset with different TTLs: the smallest (RFC 2181 §5.2)"
      (resolve "two.example" :a :resolver r)
      (setf *now* 10)
      (ok (equal '(110 110) (ttls (resolve "two.example" :a :resolver r))))
      (setf *now* 120)
      (resolve "two.example" :a :resolver r)
      (ok (= 2 (zone-asked r))))
    (testing "a CNAME chain: the smallest TTL in the answer"
      (setf *now* 1000)
      (resolve "alias.example" :a :resolver r)
      (setf *now* 1029)
      (ok (equal '(1 1) (ttls (dns-message-answers
                               (nth-value 1 (resolve "alias.example" :a :resolver r))))))
      (ok (= 3 (zone-asked r)))
      (setf *now* 1030)
      (resolve "alias.example" :a :resolver r)
      (ok (= 4 (zone-asked r))))
    (testing "TTL 0 is not cached (RFC 1035 §3.2.1)"
      (resolve "short.example" :a :resolver r)
      (resolve "short.example" :a :resolver r)
      (ok (= 6 (zone-asked r))))))

(deftest cache-ttl-caps
  (let* ((*now* 0)
         (r (cached :max-ttl 100 :max-negative-ttl 60)))
    (resolve "long.example" :a :resolver r)
    (setf *now* 99)
    (ok (equal '(1) (ttls (resolve "long.example" :a :resolver r))))
    (setf *now* 100)
    (resolve "long.example" :a :resolver r)
    (ok (= 2 (zone-asked r)))
    (testing ":max-negative-ttl caps negative entries"
      (setf *now* 1000)
      (ok (signals (resolve "missing.example" :a :resolver r) 'dns-name-error))
      (setf *now* 1059)
      (ok (signals (resolve "missing.example" :a :resolver r) 'dns-name-error))
      (ok (= 3 (zone-asked r)))
      (setf *now* 1060)
      (ok (signals (resolve "missing.example" :a :resolver r) 'dns-name-error))
      (ok (= 4 (zone-asked r))))))

(deftest cache-negative-answers
  (let* ((*now* 0)
         (r (cached)))
    (testing "NXDOMAIN: min(SOA TTL, SOA MINIMUM) (RFC 2308 §5)"
      (ok (signals (resolve "missing.example" :a :resolver r) 'dns-name-error))
      (setf *now* 100)
      (let ((c (handler-case (resolve "missing.example" :a :resolver r)
                 (dns-name-error (c) c))))
        (ok (typep c 'dns-name-error))
        (ok (= 1 (zone-asked r)))
        (testing "the SOA in the cached reply counts down from the negative TTL"
          (ok (equal '(200) (ttls (dns-message-authority (dns-response-error-response c)))))))
      (setf *now* 300)
      (ok (signals (resolve "missing.example" :a :resolver r) 'dns-name-error))
      (ok (= 2 (zone-asked r))))
    (testing "NODATA: the same rule"
      (setf *now* 1000)
      (ok (signals (resolve "nodata.example" :a :resolver r) 'dns-no-answer))
      (setf *now* 1119)
      (ok (signals (resolve "nodata.example" :a :resolver r) 'dns-no-answer))
      (ok (= 3 (zone-asked r)))
      (setf *now* 1120)
      (ok (signals (resolve "nodata.example" :a :resolver r) 'dns-no-answer))
      (ok (= 4 (zone-asked r))))
    (testing "no SOA in the authority section: not cached (RFC 2308 §5)"
      (ok (signals (resolve "nosoa.example" :a :resolver r) 'dns-name-error))
      (ok (signals (resolve "nosoa.example" :a :resolver r) 'dns-name-error))
      (ok (= 6 (zone-asked r))))))

(deftest cache-skips-failures
  (let* ((*now* 0)
         (r (cached)))
    (testing "SERVFAIL"
      (ok (signals (resolve "fail.example" :a :resolver r) 'dns-server-failure))
      (ok (signals (resolve "fail.example" :a :resolver r) 'dns-server-failure))
      (ok (= 2 (zone-asked r))))
    (testing "a truncated reply"
      (query (make-query "tc.example" :a) :resolver r)
      (query (make-query "tc.example" :a) :resolver r)
      (ok (= 4 (zone-asked r))))
    (testing "a timeout"
      (ok (signals (resolve "slow.example" :a :resolver r) 'dns-timeout))
      (ok (signals (resolve "slow.example" :a :resolver r) 'dns-timeout))
      (ok (= 6 (zone-asked r))))
    (ok (= 0 (dns-cache-size (resolver-cache r))))))

(deftest cache-lru-bound
  (let* ((*now* 0)
         (r (cached :max-entries 2)))
    (resolve "x1.example" :a :resolver r)
    (resolve "x2.example" :a :resolver r)
    (resolve "x1.example" :a :resolver r)   ; a hit: x1 is now the most recent
    (resolve "x3.example" :a :resolver r)   ; evicts x2
    (ok (= 2 (dns-cache-size (resolver-cache r))))
    (ok (= 3 (zone-asked r)))
    (resolve "x1.example" :a :resolver r)
    (ok (= 3 (zone-asked r)))
    (resolve "x2.example" :a :resolver r)
    (ok (= 4 (zone-asked r)))))

(deftest cache-flush
  (let* ((*now* 0)
         (r (cached))
         (c (resolver-cache r)))
    (flet ((refill ()
             (query (make-query "x1.example" :a) :resolver r)
             (query (make-query "x1.example" :txt) :resolver r)
             (query (make-query "x2.example" :a) :resolver r)))
      (refill)
      (ok (= 3 (dns-cache-size c)))
      (ok (= 1 (dns-cache-flush c :name "X1.example" :type :txt)))
      (ok (= 2 (dns-cache-size c)))
      (refill)
      (ok (= 4 (zone-asked r)))
      (ok (= 2 (dns-cache-flush c :name "x1.example")))
      (ok (= 1 (dns-cache-size c)))
      (ok (= 0 (dns-cache-flush c :name "nothing.example")))
      (refill)
      (ok (= 3 (dns-cache-flush c)))
      (ok (= 0 (dns-cache-size c)))
      (resolve "x2.example" :a :resolver r)
      (ok (= 7 (zone-asked r))))))

(deftest cache-on-resolvers
  (testing "one cache shared by two resolvers"
    (let* ((*now* 0)
           (c (make-dns-cache :clock #'test-clock))
           (r1 (make-instance 'zone-resolver :cache c))
           (r2 (make-instance 'zone-resolver :cache c)))
      (resolve "a.example" :a :resolver r1)
      (resolve "a.example" :a :resolver r2)
      (ok (= 1 (zone-asked r1)))
      (ok (= 0 (zone-asked r2)))))
  (testing "(setf resolver-cache) nil turns it off"
    (let ((r (cached)))
      (resolve "a.example" :a :resolver r)
      (setf (resolver-cache r) nil)
      (resolve "a.example" :a :resolver r)
      (ok (= 2 (zone-asked r)))))
  (testing "a SERVER-RESOLVER: a hit asks no server"
    (let ((r (scripted '(:ok) :cache (make-dns-cache :clock #'test-clock))))
      (resolve "a.example" :a :resolver r)
      (resolve "a.example" :a :resolver r)
      (ok (equal '(:ok) (asked r)))))
  (testing "a SERVER-RESOLVER: a failed query is not cached"
    (let ((r (scripted '(:dead) :cache t)))
      (ok (signals (resolve "a.example" :a :resolver r) 'dns-no-nameservers))
      (ok (signals (resolve "a.example" :a :resolver r) 'dns-no-nameservers))
      (ok (equal '(:dead :dead) (asked r))))))

(deftest cache-threads
  (let* ((*now* 0)
         (r (cached :max-entries 16))
         (threads (loop for i below 4
                        collect (let ((i i))
                                  (concurrency-protocol:make-thread
                                   (lambda ()
                                     (let ((*now* 0))
                                       (dotimes (j 50)
                                         (resolve (format nil "t~d.example" (mod (+ i j) 24)) :a
                                                  :resolver r))))
                                   :name "dns-cache-test")))))
    (mapc #'concurrency-protocol:join-thread threads)
    (let ((c (resolver-cache r)))
      (ok (= 200 (+ (dns-cache-hits c) (dns-cache-misses c))))
      (ok (<= (dns-cache-size c) 16)))))

;;; #30: review follow-ups.

(deftest cache-key-has-do-and-cd
  (let* ((*now* 0)
         (r (cached)))
    (query (make-query "a.example" :a) :resolver r)
    (query (make-query "a.example" :a :dnssec-ok t) :resolver r)
    (ok (= 2 (zone-asked r)) "a DNSSEC-OK query does not get the plain answer")
    (query (make-query "a.example" :a :checking-disabled t) :resolver r)
    (ok (= 3 (zone-asked r)) "nor does a CD query")
    (query (make-query "a.example" :a :dnssec-ok t) :resolver r)
    (ok (= 3 (zone-asked r)) "the same bits hit")
    (ok (= 3 (dns-cache-flush (resolver-cache r) :name "a.example" :type :a))
        "flush by name and type drops every DO / CD variant")))

(deftest cache-bad-hit-is-a-miss
  (let* ((*now* 0)
         (r (cached))
         (c (resolver-cache r)))
    (resolve "a.example" :a :resolver r)
    ;; spoil the stored octets: the next lookup cannot decode them
    (maphash (lambda (k e) (declare (ignore k))
               (fill (dns-protocol::%entry-octets e) 255))
             (slot-value c 'dns-protocol::table))
    (resolve "a.example" :a :resolver r)
    (ok (= 2 (zone-asked r)))
    (ok (= 0 (dns-cache-hits c)))
    (ok (= 2 (dns-cache-misses c)))
    (resolve "a.example" :a :resolver r)
    (ok (= 1 (dns-cache-hits c)) "the fresh answer replaced the spoilt one")))

(deftest cache-lru-ring
  (let* ((*now* 0)
         (r (cached :max-entries 3))
         (c (resolver-cache r)))
    (dotimes (i 50)
      (resolve (format nil "x~d.example" i) :a :resolver r))
    (ok (= 3 (dns-cache-size c)))
    (resolve "x47.example" :a :resolver r)
    (ok (= 50 (zone-asked r)) "the last three stay")
    (resolve "x50.example" :a :resolver r)   ; evicts x48: x47 was used
    (resolve "x47.example" :a :resolver r)
    (resolve "x49.example" :a :resolver r)
    (ok (= 51 (zone-asked r)))
    (resolve "x48.example" :a :resolver r)
    (ok (= 52 (zone-asked r)))
    (ok (= 1 (dns-cache-flush c :name "x47.example")))
    (ok (= 2 (dns-cache-size c)))))

(defclass downgrading-resolver (zone-resolver) ()
  (:documentation "Warns DNS-PRIVACY-DOWNGRADE on every answer, as an opportunistic
SERVER-RESOLVER does after a failed authentication."))

(defmethod resolver-query ((r downgrading-resolver) message)
  (warn 'dns-privacy-downgrade :kind :cleartext)
  (call-next-method))

(deftest cache-hit-warns-downgrade-again
  (let* ((*now* 0)
         (r (make-instance 'downgrading-resolver
                           :cache (make-dns-cache :clock #'test-clock)))
         (count 0))
    (handler-bind ((dns-privacy-downgrade
                     (lambda (w) (incf count) (muffle-warning w))))
      (resolve "a.example" :a :resolver r)
      (resolve "a.example" :a :resolver r)
      (resolve "a.example" :a :resolver r))
    (ok (= 1 (zone-asked r)))
    (ok (= 3 count) "each answer from the downgraded exchange warns")))
