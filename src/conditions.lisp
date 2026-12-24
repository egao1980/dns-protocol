(in-package #:dns-protocol)

(defun %text (control &rest args)
  "FORMAT nil CONTROL ARGS for a condition message. *PRINT-READABLY* is off:
a caller under WITH-STANDARD-IO-SYNTAX (a server thread, say) gets the DNS
condition, not PRINT-NOT-READABLE for a value such as an IP address."
  (let ((*print-readably* nil))
    (apply #'format nil control args)))

(defgeneric server-label (server)
  (:documentation "A short text naming SERVER (a name server of a SERVER-RESOLVER) in
reports and policy decisions. The default prints (host . port) as host:port and
anything else with PRINC; backends specialize it on their server class.")
  (:method (server)
    (if (and (consp server) (stringp (car server)) (integerp (cdr server)))
        (format nil "~a:~d" (car server) (cdr server))
        (princ-to-string server))))

;;;; Conditions. Backends signal these; callers bind on the type.

(define-condition dns-error (error)
  ((message :initarg :message :initform nil :reader dns-error-message)
   (name :initarg :name :initform nil :reader dns-error-name
         :documentation "The queried name, when there is one.")
   (rr-type :initarg :rr-type :initform nil :reader dns-error-rr-type
            :documentation "The queried type keyword, when there is one.")
   (cause :initarg :cause :initform nil :reader dns-error-cause
          :documentation "The underlying condition, when one was wrapped."))
  (:report (lambda (c s)
             (format s "DNS error~@[ for ~a~]~@[ ~a~]~@[: ~a~]"
                     (dns-error-name c) (dns-error-rr-type c) (dns-error-message c))))
  (:documentation "Root of every DNS condition."))

(define-condition dns-syntax-error (dns-error)
  ()
  (:documentation "A bad name or type in the caller's input (text, not wire)."))

(define-condition dns-format-error (dns-error)
  ((offset :initarg :offset :initform nil :reader dns-format-error-offset
           :documentation "Octet offset in the message where decoding stopped."))
  (:report (lambda (c s)
             (format s "Malformed DNS message~@[ at octet ~d~]: ~a"
                     (dns-format-error-offset c) (dns-error-message c))))
  (:documentation "A DNS message that does not decode: truncated, looping
compression pointers, a label or name over its limit, junk after the last record."))

(define-condition dns-response-error (dns-error)
  ((rcode :initarg :rcode :reader dns-response-error-rcode
          :documentation "The response code, a keyword (:SERVFAIL) or an integer.")
   (response :initarg :response :initform nil :reader dns-response-error-response
             :documentation "The DNS-MESSAGE that carried the code."))
  (:report (lambda (c s)
             (format s "DNS server answered ~a~@[ for ~a~]~@[ ~a~]"
                     (dns-response-error-rcode c) (dns-error-name c) (dns-error-rr-type c))))
  (:documentation "The server answered with an error response code."))

(define-condition dns-name-error (dns-response-error)
  ()
  (:default-initargs :rcode :nxdomain)
  (:report (lambda (c s)
             (format s "No such domain: ~a" (dns-error-name c))))
  (:documentation "NXDOMAIN: the name does not exist."))

(define-condition dns-server-failure (dns-response-error)
  ()
  (:default-initargs :rcode :servfail)
  (:documentation "SERVFAIL: the server could not answer."))

(define-condition dns-refused (dns-response-error)
  ()
  (:default-initargs :rcode :refused)
  (:documentation "REFUSED: the server will not answer this client."))

(define-condition dns-no-answer (dns-error)
  ((response :initarg :response :initform nil :reader dns-no-answer-response))
  (:report (lambda (c s)
             (format s "~a has no ~a records" (dns-error-name c) (dns-error-rr-type c))))
  (:documentation "The name exists but has no records of the asked type."))

(define-condition dns-timeout (dns-error)
  ((seconds :initarg :seconds :initform nil :reader dns-timeout-seconds))
  (:report (lambda (c s)
             (format s "DNS query~@[ for ~a~]~@[ ~a~] timed out~@[ after ~a s~]"
                     (dns-error-name c) (dns-error-rr-type c) (dns-timeout-seconds c))))
  (:documentation "No name server answered in time."))

(define-condition dns-no-nameservers (dns-error)
  ((errors :initarg :errors :initform nil :reader dns-no-nameservers-errors
           :documentation "List of (server . condition), one per failed try.")
   (refusals :initarg :refusals :initform nil :reader dns-no-nameservers-refusals
             :documentation "The privacy policy's forbid decisions
(POLICY-PROTOCOL:DECISION) for the downgrades not taken, in order: why a server
was not asked unauthenticated, why the fallback resolver was not asked."))
  (:report (lambda (c s)
             (format s "No name server could answer~@[ for ~a~]~@[ ~a~]~@[: ~a~]"
                     (dns-error-name c) (dns-error-rr-type c) (dns-error-message c))))
  (:documentation "Every name server failed (unreachable, bad replies, error codes
that another server might not give)."))

;;; Encrypted transports (0.3.0): DNS over HTTPS and TLS backends signal these.

(define-condition dns-transport-error (dns-error)
  ((server :initarg :server :initform nil :reader dns-transport-error-server
           :documentation "The server the exchange was with (backend-specific)."))
  (:report (lambda (c s)
             (format s "DNS transport error~@[ with ~a~]~@[: ~a~]~@[ (~a)~]"
                     (dns-transport-error-server c) (dns-error-message c)
                     (dns-error-cause c))))
  (:documentation "One exchange with one server failed below DNS: no
connection, a reset, a TLS or HTTP failure. Another server may still answer."))

(define-condition dns-http-error (dns-transport-error)
  ((status :initarg :status :initform nil :reader dns-http-error-status
           :documentation "The HTTP status code.")
   (content-type :initarg :content-type :initform nil
                 :reader dns-http-error-content-type
                 :documentation "The response's Content-Type, when it had one."))
  (:report (lambda (c s)
             (format s "DNS over HTTPS~@[ to ~a~]: HTTP ~a~@[, content type ~s~]~@[: ~a~]"
                     (dns-transport-error-server c) (dns-http-error-status c)
                     (dns-http-error-content-type c) (dns-error-message c))))
  (:documentation "A DoH server answered with a status other than 200, or with
a body that is not application/dns-message (RFC 8484 §4.2.1)."))

(define-condition dns-tls-error (dns-transport-error)
  ()
  (:documentation "The TLS handshake or session with a server failed."))

(define-condition dns-tls-authentication-error (dns-tls-error)
  ()
  (:documentation "The server's certificate did not check out: untrusted chain,
wrong host name, expired. Opportunistic privacy may go on without it."))

(define-condition dns-tls-pin-error (dns-tls-authentication-error)
  ((pins :initarg :pins :initform nil :reader dns-tls-pin-error-pins
         :documentation "The configured SPKI SHA-256 pins (base64).")
   (actual :initarg :actual :initform nil :reader dns-tls-pin-error-actual
           :documentation "The pin of the certificate the server sent."))
  (:report (lambda (c s)
             (format s "TLS key of ~a does not match its pins: got ~a, want one of ~{~a~^, ~}"
                     (dns-transport-error-server c) (dns-tls-pin-error-actual c)
                     (dns-tls-pin-error-pins c))))
  (:documentation "The server's public key is not one of the pinned keys (RFC 7858 §4.2)."))

(define-condition dns-privacy-downgrade (warning)
  ((kind :initarg :kind :reader dns-privacy-downgrade-kind
         :documentation ":UNAUTHENTICATED (encrypted, server not checked) or
:CLEARTEXT (the plain fallback resolver).")
   (server :initarg :server :initform nil :reader dns-privacy-downgrade-server)
   (cause :initarg :cause :initform nil :reader dns-privacy-downgrade-cause)
   (decision :initarg :decision :initform nil :reader dns-privacy-downgrade-decision
             :documentation "The privacy policy's permit (POLICY-PROTOCOL:DECISION):
its rule and proof say why the downgrade was allowed."))
  (:report (lambda (c s)
             (format s "DNS privacy downgrade: ~a~@[ for ~a~]~@[ after: ~a~]"
                     (ecase (dns-privacy-downgrade-kind c)
                       (:unauthenticated "encrypted without authenticating the server")
                       (:cleartext "plain DNS through the fallback resolver"))
                     (and (dns-privacy-downgrade-server c)
                          (server-label (dns-privacy-downgrade-server c)))
                     (dns-privacy-downgrade-cause c))))
  (:documentation "Opportunistic privacy (RFC 8310 §5) went on with less than
it was asked for. Signalled with WARN; MUFFLE-WARNING silences it."))

(define-condition dns-stale-answer (warning)
  ((name :initarg :name :reader dns-stale-answer-name
         :documentation "The question's name, as in the query.")
   (rr-type :initarg :rr-type :reader dns-stale-answer-rr-type
            :documentation "The question's type keyword.")
   (age :initarg :age :reader dns-stale-answer-age
        :documentation "Seconds since the answer was stored, an integer.")
   (cause :initarg :cause :reader dns-stale-answer-cause
          :documentation "The failure: the condition signalled, or a
DNS-SERVER-FAILURE carrying the SERVFAIL response."))
  (:report (lambda (c s)
             (write-string (%text "Stale DNS answer for ~a ~a, ~d s old, after: ~a"
                                  (dns-stale-answer-name c) (dns-stale-answer-rr-type c)
                                  (dns-stale-answer-age c) (dns-stale-answer-cause c))
                           s)))
  (:documentation "The cache answered from an expired entry (RFC 8767) after the
resolver failed. Signalled with WARN; MUFFLE-WARNING silences it."))

(define-condition dns-exchange-failed (condition)
  ((server :initarg :server :reader dns-exchange-failed-server)
   (error :initarg :error :reader dns-exchange-failed-error
          :documentation "The DNS-ERROR of that exchange.")
   (attempt :initarg :attempt :initform 1 :reader dns-exchange-failed-attempt
            :documentation "The round over the servers, from 1.")
   (time-left :initarg :time-left :initform nil :reader dns-exchange-failed-time-left
              :documentation "Seconds left of the resolver's lifetime for this query."))
  (:report (lambda (c s)
             (format s "Exchange with ~a failed (round ~d): ~a"
                     (dns-exchange-failed-server c) (dns-exchange-failed-attempt c)
                     (dns-exchange-failed-error c))))
  (:documentation "Signalled (SIGNAL, not ERROR) by SERVER-RESOLVER when one
exchange with one server failed. Restarts, around that one exchange:

- TRY-NEXT-SERVER: this server is not asked again for this query.
- RETRY-EXCHANGE: ask the same server again now, within the lifetime.
- USE-VALUE: a DNS-MESSAGE taken as this server's response.

Declining is the usual failover: a timed-out server is asked again next round,
one that failed below DNS is not. RESOLVE's USE-VALUE and RETRY are further out."))

;;; Designated resolvers (0.11.0, RFC 9462).

(define-condition dns-designation-unsupported (dns-error)
  ((designation :initarg :designation :reader dns-designation-unsupported-designation)
   (system :initarg :system :initform nil
           :documentation "The system whose method would handle the designation."))
  (:report (lambda (c s)
             (write-string
              (%text "No resolver for the designation ~a: load ~:[its backend~;~:*~a~]"
                     (dns-designation-unsupported-designation c)
                     (slot-value c 'system))
              s)))
  (:documentation "MAKE-DESIGNATED-RESOLVER has no method for this designation: its
backend (dns-backend-doh, dns-backend-dot) is not loaded."))

(define-condition dns-no-designation (dns-error)
  ((address :initarg :address :initform nil :reader dns-no-designation-address
            :documentation "The plain resolver's IP."))
  (:report (lambda (c s)
             (write-string
              (%text "No designated resolver of ~a can be used"
                     (and (dns-no-designation-address c)
                          (ip-protocol:ip-string (dns-no-designation-address c))))
              s)))
  (:documentation "A DDR-RESOLVER found no usable designation (none, all skipped,
no backend). Restart USE-PLAIN-RESOLVER: send this query to the plain resolver."))
