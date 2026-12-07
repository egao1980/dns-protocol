(in-package #:dns-protocol)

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
           :documentation "List of (server . condition), one per failed try."))
  (:report (lambda (c s)
             (format s "No name server could answer~@[ for ~a~]~@[ ~a~]~@[: ~a~]"
                     (dns-error-name c) (dns-error-rr-type c) (dns-error-message c))))
  (:documentation "Every name server failed (unreachable, bad replies, error codes
that another server might not give)."))
