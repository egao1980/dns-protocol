(in-package #:dns-protocol/tests)

;;; SERVER-RESOLVER: the failover loop, search list, padding and privacy modes,
;;; over a fake transport. Each server is a keyword naming what it does.

(defclass scripted-resolver (server-resolver)
  ((log :initform '() :accessor scripted-log
        :documentation "(server authenticate query-octets) per exchange, newest first.")))

(defun %answer (query &key (rcode :noerror))
  (let ((q (first (dns-message-questions query))))
    (make-dns-message :id (dns-message-id query) :qr t :rd t :ra t :rcode rcode
                      :questions (dns-message-questions query)
                      :answers (and (eq rcode :noerror)
                                    (list (make-record :a (dns-question-name q) :ttl 60
                                                       :address "192.0.2.1"))))))

(defmethod resolver-exchange ((r scripted-resolver) server query &key timeout (authenticate t))
  (declare (ignore timeout))
  (push (list server authenticate (encode-message query)) (scripted-log r))
  (ecase server
    (:ok (%answer query))
    (:wrong-id (let ((m (%answer query)))
                 (setf (dns-message-id m) (logxor 1 (dns-message-id query)))
                 m))
    (:no-qr (let ((m (%answer query))) (setf (dns-message-qr m) nil) m))
    (:wrong-question (let ((m (%answer query)))
                       (setf (dns-message-questions m)
                             (list (make-dns-question "evil.example" :a)))
                       m))
    (:no-question (let ((m (%answer query)))
                    (setf (dns-message-questions m) '())
                    m))
    (:no-question-refused (let ((m (%answer query :rcode :refused)))
                            (setf (dns-message-questions m) '())
                            m))
    (:servfail (%answer query :rcode :servfail))
    (:timeout (error 'dns-timeout :seconds 1))
    (:dead (error 'dns-transport-error :server server :message "connection refused"))
    (:unauthorized (error 'dns-http-error :server server :status 401
                                          :content-type "text/plain"))
    (:bad-cert (if authenticate
                   (error 'dns-tls-authentication-error :server server
                                                        :message "certificate name mismatch")
                   (%answer query)))
    (:bad-pin (if authenticate
                  (error 'dns-tls-pin-error :server server :pins '("AAAA")
                                            :actual "BBBB")
                  (%answer query)))))

(defun scripted (servers &rest args)
  (apply #'make-instance 'scripted-resolver :servers servers :timeout 1 :attempts 2 args))

(defun asked (r) (mapcar #'first (reverse (scripted-log r))))

(deftest failover-to-next-server
  (let ((r (scripted '(:dead :ok))))
    (ok (string= "192.0.2.1"
                 (ip-protocol:ip-string (record-address (first (resolve "a.example" :a
                                                                        :resolver r))))))
    (ok (equal '(:dead :ok) (asked r))))
  (testing "an error code moves on too"
    (let ((r (scripted '(:servfail :ok))))
      (ok (resolve "a.example" :a :resolver r))
      (ok (equal '(:servfail :ok) (asked r))))))

(deftest every-server-fails
  (let* ((r (scripted '(:dead :unauthorized)))
         (c (handler-case (resolve "a.example" :a :resolver r)
              (dns-no-nameservers (c) c))))
    (ok (typep c 'dns-no-nameservers))
    (ok (equal '(:dead :unauthorized) (mapcar #'car (dns-no-nameservers-errors c))))
    (ok (typep (cdr (second (dns-no-nameservers-errors c))) 'dns-http-error))
    (ok (= 401 (dns-http-error-status (cdr (second (dns-no-nameservers-errors c))))))
    (testing "a server with a transport error is not asked again in the next attempt"
      (ok (equal '(:dead :unauthorized) (asked r)))))
  (testing "timeouts are retried, then DNS-TIMEOUT"
    (let ((r (scripted '(:timeout))))
      (ok (signals (resolve "a.example" :a :resolver r) 'dns-timeout))
      (ok (equal '(:timeout :timeout) (asked r)))))
  (testing "error codes everywhere: the last response's code"
    (ok (signals (resolve "a.example" :a :resolver (scripted '(:servfail)))
                 'dns-server-failure))))

(deftest caller-sees-each-server-error
  (testing "a HANDLER-CASE on ERROR around RESOLVE does not stop the failover"
    (let ((r (scripted '(:dead :ok))))
      (ok (handler-case (resolve "a.example" :a :resolver r)
            (error () nil)))))
  (let ((r (scripted '(:unauthorized :ok)))
        (seen '()))
    (handler-bind ((dns-exchange-failed
                     (lambda (c)
                       (push (dns-http-error-status (dns-exchange-failed-error c)) seen)
                       (ok (eq :unauthorized (dns-exchange-failed-server c)))
                       (ok (find-restart 'try-next-server c)))))
      (ok (resolve "a.example" :a :resolver r)))
    (ok (equal '(401) seen)))
  (testing "USE-VALUE from a server error: a message taken as its response (#21)"
    (let ((r (scripted '(:unauthorized :ok))))
      (ok (equal '("198.51.100.7")
                 (mapcar (lambda (rec) (ip-protocol:ip-string (record-address rec)))
                         (handler-bind ((dns-exchange-failed
                                          (lambda (c)
                                            (use-value (make-dns-message
                                                        :qr t :rd t :ra t
                                                        :answers (list (make-record :a "a.example" :ttl 60
                                                                                    :address "198.51.100.7")))
                                                       c))))
                           (resolve "a.example" :a :resolver r)))))
      (ok (equal '(:unauthorized) (asked r))))))

(deftest exchange-restarts
  (testing "declining: a timed-out server is asked again next round"
    (let ((r (scripted '(:timeout :servfail)))
          (rounds '()))
      (handler-bind ((dns-exchange-failed
                       (lambda (c)
                         (push (dns-exchange-failed-attempt c) rounds)
                         (ok (realp (dns-exchange-failed-time-left c))))))
        (ok (signals (resolve "a.example" :a :resolver r) 'dns-server-failure)))
      (ok (equal '(:timeout :servfail :timeout) (asked r)))
      (ok (equal '(1 2) (reverse rounds)))))
  (testing "TRY-NEXT-SERVER: not asked again for this query"
    (let ((r (scripted '(:timeout :servfail))))
      (handler-bind ((dns-exchange-failed (lambda (c) (invoke-restart (find-restart 'try-next-server c)))))
        (ok (signals (resolve "a.example" :a :resolver r) 'dns-server-failure)))
      (ok (equal '(:timeout :servfail) (asked r)))))
  (testing "RETRY-EXCHANGE: the same server again, now"
    (let ((r (scripted '(:timeout :ok)))
          (n 0))
      (handler-bind ((dns-exchange-failed
                       (lambda (c) (when (< (incf n) 3)
                                     (invoke-restart (find-restart 'retry-exchange c))))))
        (ok (resolve "a.example" :a :resolver r)))
      (ok (equal '(:timeout :timeout :timeout :ok) (asked r)))))
  (testing "RETRY-EXCHANGE stops at the lifetime"
    (let ((r (scripted '(:timeout) :lifetime 1/100)))
      (handler-bind ((dns-exchange-failed
                       (lambda (c) (sleep 1/200) (invoke-restart (find-restart 'retry-exchange c)))))
        (ok (signals (resolve "a.example" :a :resolver r) 'dns-timeout)))
      (ok (<= 1 (length (asked r)) 4))))
  (testing "USE-VALUE wants a DNS-MESSAGE"
    (let ((r (scripted '(:dead :ok))))
      (ok (signals (handler-bind ((dns-exchange-failed (lambda (c) (use-value '(:x) c))))
                     (resolve "a.example" :a :resolver r))
                   'type-error)))))

(deftest responses-checked-against-the-query
  (testing "#19: a response for another query is a failed exchange"
    (dolist (bad '(:wrong-id :no-qr :wrong-question :no-question))
      (let ((r (scripted (list bad :ok)))
            (seen '()))
        (handler-bind ((dns-exchange-failed
                         (lambda (c) (push (type-of (dns-exchange-failed-error c)) seen))))
          (ok (resolve "a.example" :a :resolver r) (string bad)))
        (ok (equal (list bad :ok) (asked r)))
        (ok (equal '(dns-format-error) seen)))))
  (testing "names compare without ASCII case"
    (ok (response-matches-query-p
         (make-dns-message :id 3 :questions (list (make-dns-question "A.Example" :a)))
         (make-dns-message :id 3 :qr t :questions (list (make-dns-question "a.example" :a))))))
  (testing "no question: only an error rcode with empty sections"
    (let ((r (scripted '(:no-question-refused :ok))))
      (ok (resolve "a.example" :a :resolver r))
      (ok (equal '(:no-question-refused :ok) (asked r)))))
  (testing "CHECK-ID NIL"
    (ok (response-matches-query-p
         (make-dns-message :id 3 :questions (list (make-dns-question "a.example" :a)))
         (make-dns-message :id 0 :qr t :questions (list (make-dns-question "a.example" :a)))
         :check-id nil))))

(deftest server-search-list
  (let ((r (scripted '(:ok) :search '("corp.example" "lan.example") :ndots 1)))
    (ok (equal '("printer.corp.example" "printer.lan.example" "printer")
               (resolver-candidate-names r "printer")))
    (ok (equal '("a.b" "a.b.corp.example" "a.b.lan.example")
               (resolver-candidate-names r "a.b")))
    (ok (equal '("a.b.") (resolver-candidate-names r "a.b.")))))

(deftest padding-blocks
  (dolist (name '("a.example" "a-much-longer-name.with.several.labels.example"
                  "x.y" "abcdefghijklmnopqrstuvwxyz.abcdefghijklmnopqrstuvwxyz.example"))
    (let* ((padded (pad-message (make-query name :aaaa) :block 128))
           (octets (encode-message padded)))
      (ok (zerop (mod (length octets) 128)) name)
      (ok (message-padding padded))
      (ok (every #'zerop (message-padding padded)))
      (testing "decodes with the padding"
        (ok (= (length (message-padding (decode-message octets)))
               (length (message-padding padded)))))))
  (testing "padding again replaces the option"
    (let* ((m (pad-message (pad-message (make-query "a.example" :a) :block 128) :block 468)))
      (ok (= 1 (count +edns-padding-option+ (dns-edns-options (dns-message-edns m)) :key #'car)))
      (ok (zerop (mod (length (encode-message m)) 468)))))
  (testing "a message without EDNS gets an OPT record"
    (let ((m (pad-message (make-query "a.example" :a :edns nil))))
      (ok (dns-message-edns m))
      (ok (zerop (mod (length (encode-message m)) 128))))))

(deftest resolver-pads-queries
  (let ((r (scripted '(:ok) :padding 128)))
    (resolve "a.example" :a :resolver r)
    (ok (zerop (mod (length (third (first (scripted-log r)))) 128))))
  (let ((r (scripted '(:ok))))
    (resolve "a.example" :a :resolver r)
    (ok (null (message-padding (decode-message (third (first (scripted-log r)))))))))

(deftest strict-privacy
  (testing "authentication failures are not retried without it"
    (dolist (server '(:bad-cert :bad-pin))
      (let ((r (scripted (list server))))
        (ok (eq :strict (resolver-privacy r)))
        (ok (signals (resolve "a.example" :a :resolver r) 'dns-no-nameservers))
        (ok (every #'second (scripted-log r))))))
  (testing "a fallback resolver needs opportunistic mode"
    (ok (signals (scripted '(:ok) :fallback (scripted '(:ok))) 'error))))

(deftest opportunistic-privacy
  (testing "unauthenticated encryption, with a warning"
    (let ((r (scripted '(:bad-cert) :privacy :opportunistic))
          (warnings '()))
      (handler-bind ((dns-privacy-downgrade (lambda (w)
                                              (push (dns-privacy-downgrade-kind w) warnings)
                                              (muffle-warning w))))
        (ok (resolve "a.example" :a :resolver r)))
      (ok (equal '(:unauthenticated) warnings))
      (ok (equal '(t nil) (mapcar #'second (reverse (scripted-log r)))))))
  (testing "cleartext fallback only after every encrypted server failed"
    (let* ((plain (scripted '(:ok)))
           (r (scripted '(:dead) :privacy :opportunistic :fallback plain))
           (warnings '()))
      (handler-bind ((dns-privacy-downgrade (lambda (w)
                                              (push (dns-privacy-downgrade-kind w) warnings)
                                              (muffle-warning w))))
        (ok (resolve "a.example" :a :resolver r)))
      (ok (equal '(:cleartext) warnings))
      (ok (equal '(:dead) (asked r)))
      (ok (equal '(:ok) (asked plain)))))
  (testing "no fallback given: the error stands"
    (ok (signals (resolve "a.example" :a :resolver (scripted '(:dead) :privacy :opportunistic))
                 'dns-no-nameservers))))

;;; #18: the privacy decisions come from one policy, and say why.
(defun rule-id (decision)
  (policy-protocol:policy-rule-id (policy-protocol:decision-rule decision)))

(deftest privacy-decisions-explained
  (testing "a strict refusal names its rule"
    (let ((r (scripted '(:bad-cert))))
      (handler-case (progn (resolve "a.example" :a :resolver r) (ok nil))
        (dns-no-nameservers (e)
          (let ((refusals (dns-no-nameservers-refusals e)))
            (ok (= 1 (length refusals)))
            (ok (eq :forbid (policy-protocol:decision-effect (first refusals))))
            (ok (equal "strict-privacy" (rule-id (first refusals)))))))))
  (testing "a downgrade names its rule"
    (let ((r (scripted '(:bad-cert) :privacy :opportunistic))
          (decisions '()))
      (handler-bind ((dns-privacy-downgrade
                       (lambda (w)
                         (push (dns-privacy-downgrade-decision w) decisions)
                         (muffle-warning w))))
        (ok (resolve "a.example" :a :resolver r)))
      (ok (equal '("opportunistic-unauthenticated") (mapcar #'rule-id decisions)))
      (ok (eq :permit (policy-protocol:decision-effect (first decisions))))))
  (testing "strict set after construction refuses the fallback too"
    (let* ((plain (scripted '(:ok)))
           (r (scripted '(:dead) :privacy :opportunistic :fallback plain)))
      (setf (resolver-privacy r) :strict)
      (handler-case (progn (resolve "a.example" :a :resolver r) (ok nil))
        (dns-no-nameservers (e)
          (ok (equal '("strict-privacy") (mapcar #'rule-id (dns-no-nameservers-refusals e))))))
      (ok (null (asked plain))))))

(deftest refused-fallback-after-timeouts-says-why
  ;; #24: every server timed out, the fallback is refused: the refusal reaches the caller
  (let* ((plain (scripted '(:ok)))
         (r (scripted '(:timeout) :privacy :opportunistic :fallback plain :attempts 1)))
    (setf (resolver-privacy r) :strict)
    (handler-case (progn (resolve "a.example" :a :resolver r) (ok nil))
      (dns-no-nameservers (e)
        (ok (equal '("strict-privacy") (mapcar #'rule-id (dns-no-nameservers-refusals e))))
        (ok (every (lambda (x) (typep (cdr x) 'dns-timeout)) (dns-no-nameservers-errors e)))))
    (ok (null (asked plain)))))

(defclass labelled-server () ())

(defmethod server-label ((s labelled-server)) "dot.example")

(deftest server-label-in-reports-and-decisions
  (ok (equal "127.0.0.1:5353" (server-label (cons "127.0.0.1" 5353))))
  (let ((w (make-condition 'dns-privacy-downgrade :kind :unauthenticated
                                                  :server (make-instance 'labelled-server))))
    (ok (search "for dot.example" (princ-to-string w))))
  (let ((r (scripted '(:bad-cert) :privacy :opportunistic))
        (resources '()))
    (handler-bind ((dns-privacy-downgrade
                     (lambda (w)
                       (push (with-output-to-string (s)
                               (policy-protocol:policy-explain (dns-privacy-downgrade-decision w) s))
                             resources)
                       (muffle-warning w))))
      (resolve "a.example" :a :resolver r))
    (ok (search (server-label (first (resolver-servers r))) (first resources)))))
