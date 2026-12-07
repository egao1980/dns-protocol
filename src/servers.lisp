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
resolver is asked; each step signals a DNS-PRIVACY-DOWNGRADE warning.")
   (fallback :initarg :fallback :initform nil :accessor resolver-fallback
             :documentation "Resolver for :OPPORTUNISTIC mode once every server
failed (usually a plain one). Not allowed in :STRICT mode."))
  (:documentation "A resolver that asks a list of servers in turn. Subclasses
implement RESOLVER-EXCHANGE."))

(defmethod initialize-instance :after ((r server-resolver) &key)
  (when (and (resolver-fallback r) (eq (resolver-privacy r) :strict))
    (error 'dns-error :message "a fallback resolver needs :privacy :opportunistic; strict privacy never falls back")))

(defgeneric resolver-exchange (resolver server query &key timeout authenticate)
  (:documentation "Send QUERY (a DNS-MESSAGE) to SERVER once, wait at most
TIMEOUT seconds → the response DNS-MESSAGE, whatever its rcode. AUTHENTICATE
NIL (opportunistic mode only) skips the certificate and pin checks.
Signals DNS-TIMEOUT, DNS-FORMAT-ERROR or a DNS-TRANSPORT-ERROR."))

(defparameter *retry-elsewhere-rcodes* '(:servfail :refused :notimp :formerr)
  "Response codes after which SERVER-RESOLVER asks the next server.")

(defun %question-name (m) (let ((q (first (dns-message-questions m)))) (and q (dns-question-name q))))
(defun %question-type (m) (let ((q (first (dns-message-questions m)))) (and q (dns-question-type q))))

(defun %exchange-once (resolver server query timeout authenticate)
  "One exchange → (values response nil), or (values nil condition) when it
signalled a DNS-ERROR. The error is announced first as a DNS-EXCHANGE-FAILED
notice (not an error, so a HANDLER-CASE on ERROR around RESOLVE does not stop
the failover) with the TRY-NEXT-SERVER restart."
  (handler-case (values (resolver-exchange resolver server query
                                           :timeout timeout :authenticate authenticate)
                        nil)
    (dns-error (c)
      (restart-case (signal 'dns-exchange-failed :server server :error c)
        (try-next-server ()
          :report "Give up on this server and ask the next one."))
      (values nil c))))

(defun %ordered-servers (resolver)
  (let ((servers (resolver-servers resolver)))
    (if (and (resolver-rotate resolver) (rest servers))
        (let ((k (random (length servers))))
          (append (nthcdr k servers) (subseq servers 0 k)))
        servers)))

(defun %ask-servers (resolver query)
  "The failover loop → the response, or signals."
  (let* ((servers (%ordered-servers resolver))
         (timeout (resolver-timeout resolver))
         (lifetime (or (resolver-lifetime resolver)
                       (* timeout (resolver-attempts resolver) (max 1 (length servers)))))
         (started (get-internal-real-time))
         (opportunistic (eq (resolver-privacy resolver) :opportunistic))
         (errors '())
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
            (multiple-value-bind (response failure)
                (%exchange-once resolver server query (min timeout (left)) t)
              (when (and failure opportunistic
                         (typep failure 'dns-tls-authentication-error)
                         (plusp (left)))
                (warn 'dns-privacy-downgrade :kind :unauthenticated :server server
                                             :cause failure)
                (push (cons server failure) errors)
                (multiple-value-setq (response failure)
                  (%exchange-once resolver server query (min timeout (left)) nil)))
              (cond (failure
                     (push (cons server failure) errors)
                     (unless (typep failure 'dns-timeout)
                       (push server done)))
                    ((member (dns-message-rcode response) *retry-elsewhere-rcodes*)
                     (push server done)
                     (setf error-response response)
                     (push (cons server (make-condition 'dns-response-error
                                                        :rcode (dns-message-rcode response)
                                                        :response response))
                           errors))
                    (t (return-from %ask-servers response)))))))
      (cond (error-response error-response)
            ((and errors (every (lambda (e) (typep (cdr e) 'dns-timeout)) errors))
             (error 'dns-timeout :seconds lifetime
                                 :name (%question-name query) :rr-type (%question-type query)))
            (t (error 'dns-no-nameservers
                      :errors (reverse errors)
                      :name (%question-name query) :rr-type (%question-type query)
                      :message (if errors
                                   (princ-to-string (cdr (first errors)))
                                   "no servers, or the lifetime was used up")))))))

(defmethod resolver-query ((r server-resolver) message)
  (let ((query (if (resolver-padding r)
                   (pad-message message :block (resolver-padding r))
                   message)))
    (if (and (eq (resolver-privacy r) :opportunistic) (resolver-fallback r))
        (handler-case (%ask-servers r query)
          (dns-error (e)
            (warn 'dns-privacy-downgrade :kind :cleartext :cause e)
            (resolver-query (resolver-fallback r) message)))
        (%ask-servers r query))))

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
