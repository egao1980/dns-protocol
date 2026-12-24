(in-package #:dns-protocol)

;;;; SERVER-RESOLVER (0.3.0): the part every resolver with a list of servers
;;;; shares. A backend implements RESOLVER-EXCHANGE (one query, one server,
;;;; one try); this file asks the servers in turn, retries, pads, keeps the
;;;; lifetime, and applies the privacy mode. DNS over HTTPS and TLS backends
;;;; build on it.

;;; --- padding (RFC 7830, RFC 8467) -----------------------------------------------

(defconstant +edns-padding-option+ 12
  "EDNS option code of the Padding option (RFC 7830).")

(defun message-padding (message)
  "The octets of MESSAGE's EDNS padding option, or NIL when it has none."
  (let ((edns (dns-message-edns message)))
    (and edns (cdr (assoc +edns-padding-option+ (dns-edns-options edns))))))

(defun pad-message (message &key (block 128))
  "A copy of MESSAGE with an EDNS Padding option (RFC 7830) that makes its
wire length a multiple of BLOCK. RFC 8467 recommends 128 for queries and 468
for responses. An OPT record is added when MESSAGE has none; an earlier
padding option is replaced."
  (check-type block (integer 1 65535))
  (let* ((m (copy-dns-message message))
         (edns (if (dns-message-edns m) (copy-dns-edns (dns-message-edns m)) (make-dns-edns))))
    (setf (dns-edns-options edns)
          (remove +edns-padding-option+ (dns-edns-options edns) :key #'car)
          (dns-message-edns m) edns)
    (let* ((unpadded (+ 4 (length (encode-message m))))   ; with the option's own header
           (pad (mod (- unpadded) block)))
      (setf (dns-edns-options edns)
            (append (dns-edns-options edns)
                    (list (cons +edns-padding-option+
                                (make-array pad :element-type '(unsigned-byte 8)
                                                :initial-element 0)))))
      m)))

;;; --- the resolver ------------------------------------------------------------------

(defparameter *dns-privacy-policy*
  (policy-protocol:make-policy
   :name "dns-privacy"
   :default '(forbid :id "no-permit"
              :feedback "No rule permits less protection for this query.")
   :rules '((forbid :id "strict-privacy" :when (privacy strict)
                    :feedback "Strict privacy (RFC 8310 §5): the server is authenticated or the query fails; nothing goes out in clear.")
            (forbid :id "lifetime-used-up" :action "unauthenticated" :when (no-time-left)
                    :feedback "The query's lifetime is used up.")
            (forbid :id "no-fallback" :action "cleartext" :when (not (fallback))
                    :feedback "There is no fallback resolver.")
            (permit :id "opportunistic-unauthenticated" :action "unauthenticated"
                    :when (privacy opportunistic))
            (permit :id "opportunistic-cleartext" :action "cleartext"
                    :when (privacy opportunistic))
            ;; DDR (0.11.0, RFC 9462 §4.3)
            (forbid :id "not-local-address" :action "unverified-designation"
                    :when (not (local-address))
                    :feedback "RFC 9462 §4.3: opportunistic discovery only for a private or link-local resolver address.")
            (permit :id "opportunistic-designation" :action "unverified-designation"
                    :when (privacy opportunistic))))
  "How far SERVER-RESOLVER may go below what its privacy mode asks for. Actions:
\"unauthenticated\" (ask a server whose authentication failed again without
it; resource: the server), \"cleartext\" (ask the fallback resolver once
every server failed) and \"unverified-designation\" (DISCOVER-DESIGNATED-RESOLVERS:
use a designation in :OPPORTUNISTIC mode instead of :VERIFIED; resource: the
TargetName). Context facts: (privacy strict|opportunistic), (fallback) when
there is one, (no-time-left), (local-address) when the plain resolver's IP is
private or link-local. Forbid wins over permit. The decisions travel in
DNS-PRIVACY-DOWNGRADE, DNS-NO-NAMESERVERS and DESIGNATION-DECISION.")

(defclass server-resolver (dns-resolver)
  ((servers :initarg :servers :initform '() :accessor resolver-servers
            :documentation "The servers, in order. What a server is belongs to the backend.")
   (timeout :initarg :timeout :initform 5 :accessor resolver-timeout
            :documentation "Seconds for one exchange with one server.")
   (attempts :initarg :attempts :initform 2 :accessor resolver-attempts
             :documentation "Rounds over the servers. A server that failed below
DNS (no connection, TLS, HTTP) is not asked again; one that timed out is.")
   (lifetime :initarg :lifetime :initform nil :accessor resolver-lifetime
             :documentation "Seconds for one RESOLVER-QUERY, every server and
attempt included. NIL: timeout × attempts × servers.")
   (rotate :initarg :rotate :initform nil :accessor resolver-rotate
           :documentation "Start each query at a random server.")
   (search :initarg :search :initform '() :accessor resolver-search
           :documentation "Search domains (resolv.conf search).")
   (ndots :initarg :ndots :initform 1 :accessor resolver-ndots
          :documentation "A name with at least this many dots is tried as is first.")
   (padding :initarg :padding :initform nil :accessor resolver-padding
            :documentation "NIL, or the block size queries are padded to
(RFC 8467: 128). Use it on encrypted transports only.")
   (privacy :initarg :privacy :initform :strict :accessor resolver-privacy
            :type (member :strict :opportunistic)
            :documentation ":STRICT (RFC 8310 §5): the server is authenticated or
the query fails, never sent in clear. :OPPORTUNISTIC: an authentication failure
goes on encrypted but unchecked, and when every server failed the FALLBACK
resolver is asked; each step signals a DNS-PRIVACY-DOWNGRADE warning.
Each step is decided by *DNS-PRIVACY-POLICY* at the time of the query.")
   (fallback :initarg :fallback :initform nil :accessor resolver-fallback
             :documentation "Resolver for :OPPORTUNISTIC mode once every server
failed (usually a plain one). Not allowed in :STRICT mode."))
  (:documentation "A resolver that asks a list of servers in turn. Subclasses
implement RESOLVER-EXCHANGE."))

(defun %privacy-decision (resolver downgrade &key server (time-left 1))
  "The privacy policy's decision on DOWNGRADE (\"unauthenticated\" or \"cleartext\")."
  (policy-protocol:evaluate-policy
   *dns-privacy-policy*
   (list :action downgrade
         :resources (and server (list (server-label server)))
         :context (append (list (list "privacy" (string-downcase (resolver-privacy resolver))))
                          (and (resolver-fallback resolver) (list (list "fallback")))
                          (and (not (plusp time-left)) (list (list "no-time-left")))))))

(defun %permitted-p (decision)
  (eq :permit (policy-protocol:decision-effect decision)))

(defmethod initialize-instance :after ((r server-resolver) &key)
  (when (resolver-fallback r)
    (let ((decision (%privacy-decision r "cleartext")))
      (unless (%permitted-p decision)
        (error 'dns-error :message (format nil "a fallback resolver is never asked: ~a"
                                           (policy-protocol:decision-feedback decision)))))))

(defgeneric resolver-exchange (resolver server query &key timeout authenticate)
  (:documentation "Send QUERY (a DNS-MESSAGE) to SERVER once, wait at most
TIMEOUT seconds → the response DNS-MESSAGE, whatever its rcode. AUTHENTICATE
NIL (opportunistic mode only) skips the certificate and pin checks.
Signals DNS-TIMEOUT, DNS-FORMAT-ERROR or a DNS-TRANSPORT-ERROR."))

(defparameter *questionless-rcodes* '(:formerr :notimp :servfail :refused)
  "Response codes with which a reply may leave out the question section (some
servers drop it on FORMERR). Such a reply carries no records.")

(defun response-matches-query-p (query response &key (check-id t))
  "True when RESPONSE answers QUERY: QR set, the same id (unless CHECK-ID is
NIL), the same questions (name without ASCII case, type, class). A reply with
no question matches only with rcode FORMERR, NOTIMP, SERVFAIL or REFUSED and
empty answer and authority sections."
  (and (dns-message-qr response)
       (or (not check-id) (= (dns-message-id query) (dns-message-id response)))
       (let ((q (dns-message-questions query))
             (r (dns-message-questions response)))
         (if (null r)
             (and (member (dns-message-rcode response) *questionless-rcodes*)
                  (null (dns-message-answers response))
                  (null (dns-message-authority response))
                  t)
             (and (= (length q) (length r))
                  (every (lambda (a b)
                           (and (name-equal (dns-question-name a) (dns-question-name b))
                                (eql (rr-type-code (dns-question-type a))
                                     (rr-type-code (dns-question-type b)))
                                (eql (rr-class-code (dns-question-class a))
                                     (rr-class-code (dns-question-class b)))))
                         q r))))))

(defgeneric resolver-response-matches-p (resolver query response)
  (:documentation "True when RESPONSE (from RESOLVER-EXCHANGE) answers QUERY.
SERVER-RESOLVER checks every response with it once; one that does not match is
a failed exchange (a DNS-FORMAT-ERROR) and the next server is asked. The
default is RESPONSE-MATCHES-QUERY-P; a transport that relaxes a rule
specialises it.")
  (:method ((resolver server-resolver) query response)
    (response-matches-query-p query response)))

(defparameter *retry-elsewhere-rcodes* '(:servfail :refused :notimp :formerr)
  "Response codes after which SERVER-RESOLVER asks the next server.")

(defun %exchange-step (response failure)
  "What the failover loop does after one exchange:
:RETURN the response; :RETRY-ELSEWHERE (an rcode another server may not give:
drop the server, keep the response); :RETRY-LATER (timed out: the same server
next round); :AUTHENTICATION-FAILED (the privacy policy decides); :DROP-SERVER
(any other failure below DNS)."
  (cond ((null failure)
         (if (member (dns-message-rcode response) *retry-elsewhere-rcodes*)
             :retry-elsewhere
             :return))
        ((typep failure 'dns-tls-authentication-error) :authentication-failed)
        ((typep failure 'dns-timeout) :retry-later)
        (t :drop-server)))

(defun %question-name (m) (let ((q (first (dns-message-questions m)))) (and q (dns-question-name q))))
(defun %question-type (m) (let ((q (first (dns-message-questions m)))) (and q (dns-question-type q))))

(defun %exchange-once (resolver server query timeout authenticate attempt time-left)
  "One exchange → (values response nil), or (values nil condition action) when
it signalled a DNS-ERROR. The error is announced first as a DNS-EXCHANGE-FAILED
notice (not an error, so a HANDLER-CASE on ERROR around RESOLVE does not stop
the failover) with three restarts. ACTION: NIL (declined: the usual failover),
:NEXT-SERVER (TRY-NEXT-SERVER) or :RETRY (RETRY-EXCHANGE). USE-VALUE returns
its message as this server's response."
  (handler-case (let ((response (resolver-exchange resolver server query
                                                   :timeout timeout :authenticate authenticate)))
                  (unless (resolver-response-matches-p resolver query response)
                    (error 'dns-format-error
                           :message "the response does not match the query (id, QR or question)"))
                  (values response nil))
    (dns-error (c)
      (restart-case
          (progn (signal 'dns-exchange-failed :server server :error c
                                              :attempt attempt :time-left time-left)
            (values nil c nil))
        (try-next-server ()
          :report "Give up on this server for this query and ask the next one."
          (values nil c :next-server))
        (retry-exchange ()
          :report "Ask this server again (within the resolver's lifetime)."
          (values nil c :retry))
        (use-value (response)
          :report "Take a DNS-MESSAGE given instead as this server's response."
          :interactive (lambda ()
                         (format *query-io* "Response (evaluated): ")
                         (force-output *query-io*)
                         (list (eval (read *query-io*))))
          (check-type response dns-message)
          (values response nil))))))

(defun %ordered-servers (resolver)
  (let ((servers (resolver-servers resolver)))
    (if (and (resolver-rotate resolver) (rest servers))
        (let ((k (random (length servers))))
          (append (nthcdr k servers) (subseq servers 0 k)))
        servers)))

(defun %ask-servers (resolver query)
  "The failover loop → (values response nil), or (values nil condition errors)
when no server answered: the condition to signal and each (server . condition)."
  (let* ((servers (%ordered-servers resolver))
         (timeout (resolver-timeout resolver))
         (lifetime (or (resolver-lifetime resolver)
                       (* timeout (resolver-attempts resolver) (max 1 (length servers)))))
         (started (get-internal-real-time))
         (errors '())
         (refusals '())
         (error-response nil)
         (done '()))
    (flet ((left ()
             (- lifetime (/ (- (get-internal-real-time) started)
                            internal-time-units-per-second))))
      (dotimes (attempt (resolver-attempts resolver))
        (dolist (server servers)
          (unless (member server done :test #'equal)
            (when (<= (left) 0)
              (return))
            (loop with authenticate = t
                  for (response failure action)
                    = (multiple-value-list
                       (%exchange-once resolver server query (min timeout (left)) authenticate
                                       (1+ attempt) (max 0 (left))))
                  do (when failure (push (cons server failure) errors))
                     (case action
                       (:next-server (push server done) (return))
                       (:retry (when (<= (left) 0) (return)))
                       (t
                        (ecase (%exchange-step response failure)
                          (:return (return-from %ask-servers (values response nil)))
                          (:retry-elsewhere
                           (push server done)
                           (setf error-response response)
                           (push (cons server (make-condition 'dns-response-error
                                                              :rcode (dns-message-rcode response)
                                                              :response response))
                                 errors)
                           (return))
                          (:retry-later (return))
                          (:drop-server (push server done) (return))
                          (:authentication-failed
                           (let ((decision (%privacy-decision resolver "unauthenticated"
                                                              :server server :time-left (left))))
                             (cond ((and authenticate (%permitted-p decision))
                                    (warn 'dns-privacy-downgrade :kind :unauthenticated
                                                                 :server server :cause failure
                                                                 :decision decision)
                                    (setf authenticate nil))
                                   (t (push decision refusals)
                                      (push server done)
                                      (return))))))))))))
      (cond (error-response (values error-response nil))
            ((and errors (every (lambda (e) (typep (cdr e) 'dns-timeout)) errors))
             (values nil (make-condition 'dns-timeout
                                         :seconds lifetime :name (%question-name query)
                                         :rr-type (%question-type query))
                     (reverse errors)))
            (t (values nil (make-condition
                            'dns-no-nameservers
                            :errors (reverse errors) :refusals (reverse refusals)
                            :name (%question-name query) :rr-type (%question-type query)
                            :message (if errors
                                         (princ-to-string (cdr (first errors)))
                                         "no servers, or the lifetime was used up"))
                       (reverse errors)))))))

(defmethod resolver-query ((r server-resolver) message)
  (let ((query (if (resolver-padding r)
                   (pad-message message :block (resolver-padding r))
                   message)))
    (multiple-value-bind (response failure errors) (%ask-servers r query)
      (cond (response response)
            ((null (resolver-fallback r)) (error failure))
            (t (let ((decision (%privacy-decision r "cleartext")))
                 (cond ((%permitted-p decision)
                        (warn 'dns-privacy-downgrade :kind :cleartext :cause failure
                                                     :decision decision)
                        (resolver-query (resolver-fallback r) message))
                       ;; the fallback is refused: say why, timeouts included (#24)
                       (t (error 'dns-no-nameservers
                                 :errors errors
                                 :refusals (append (and (typep failure 'dns-no-nameservers)
                                                        (dns-no-nameservers-refusals failure))
                                                   (list decision))
                                 :name (dns-error-name failure)
                                 :rr-type (dns-error-rr-type failure)
                                 :message (if errors
                                              (princ-to-string (cdr (first errors)))
                                              "no servers, or the lifetime was used up"))))))))))

(defmethod resolver-candidate-names ((r server-resolver) name)
  "resolv.conf rules: a name with a final dot alone; one with at least NDOTS
dots as is, then with each search domain; a shorter one through the search
domains first."
  (let ((search (resolver-search r)))
    (cond ((and (plusp (length name)) (char= #\. (char name (1- (length name)))))
           (list name))
          ((null search) (list name))
          (t (let ((expanded (mapcar (lambda (d) (format nil "~a.~a" name d)) search)))
               (if (>= (count #\. name) (resolver-ndots r))
                   (cons name expanded)
                   (append expanded (list name))))))))
