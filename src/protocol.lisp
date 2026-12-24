(in-package #:dns-protocol)

;;;; The resolver protocol. A backend implements RESOLVER-QUERY (one query
;;;; message in, the response out); RESOLVE turns responses into records and
;;;; conditions the same way for every backend.

(defclass dns-resolver ()
  ((cache :initarg :cache :initform nil :accessor resolver-cache
          :documentation "NIL, or the DNS-CACHE answers are kept in (T at
initialization: a fresh one)."))
  (:documentation "Base class of resolver backends."))

(defvar *dns-resolver* nil
  "The resolver RESOLVE uses by default. Loading a backend may set it.")

(defgeneric resolver-query (resolver message)
  (:documentation "Send query MESSAGE through RESOLVER. → the response DNS-MESSAGE,
whatever its rcode. Signals DNS-TIMEOUT when nothing answered in time and
DNS-NO-NAMESERVERS when every server failed."))

(defgeneric resolver-candidate-names (resolver name)
  (:documentation "Names to try, in order, for NAME (search list expansion).
The default is NAME alone.")
  (:method (resolver name)
    (declare (ignore resolver))
    (list name)))

(defgeneric resolver-make-query (resolver name type class)
  (:documentation "The query message RESOLVE sends RESOLVER for NAME, TYPE and
CLASS. A backend specializes it to put its own settings in the query (EDNS on
or off, the advertised UDP size). The default is (MAKE-QUERY NAME TYPE :CLASS
CLASS).")
  (:method (resolver name type class)
    (declare (ignore resolver))
    (make-query name type :class class)))

(defmethod resolver-query ((resolver null) message)
  (declare (ignore message))
  (error 'dns-error :message "no resolver: load a backend (dns-backend-stub) or bind *DNS-RESOLVER*"))

(defun query (message &key (resolver *dns-resolver*))
  "Send MESSAGE (see MAKE-QUERY) and return the raw response."
  (resolver-query resolver message))

(defparameter *max-cname-chain* 16)

(defun answer-records (response name type)
  "The records of TYPE for NAME in RESPONSE's answer section, following the
CNAME chain from NAME. TYPE is a keyword, code or text, as for RESOLVE; :ANY
matches every type. → (values records final-name chain-too-long-p): the third
value is true when the chain is longer than *MAX-CNAME-CHAIN* (no records)."
  (let ((type (rr-type-keyword (rr-type-code type)))
        (answers (mapcar (lambda (r) (cons (name-labels (record-name r)) r))
                         (dns-message-answers response)))
        (current name)
        (steps 0))
    (loop
      (let* ((labels (name-labels current))
             (owned (loop for (owner . r) in answers
                          when (%labels-equal owner labels) collect r))
             (hits (remove-if-not (lambda (r) (or (eq type :any) (eql (record-type r) type)))
                                  owned))
             (cname (find-if (lambda (r) (typep r 'cname-record)) owned)))
        (when (or hits (null cname))
          (return (values hits current nil)))
        (setf current (record-target cname))
        (when (>= (incf steps) *max-cname-chain*)
          (return (values '() current t)))))))

(defun %rcode-condition (rcode)
  (case rcode
    (:nxdomain 'dns-name-error)
    (:servfail 'dns-server-failure)
    (:refused 'dns-refused)
    (t 'dns-response-error)))

(defun %resolve-once (resolver name type class search)
  "Ask each candidate name in turn. A NOERROR answer with no records of TYPE
(NODATA) does not end the search, as in glibc's res_search: the next candidate
is asked, and DNS-NO-ANSWER for the first NODATA candidate is signalled only when
no candidate had records. NXDOMAIN for every candidate is DNS-NAME-ERROR."
  (let ((nxdomain nil)
        (nodata nil))                   ; (candidate . response), the first one
    (dolist (candidate (if search (resolver-candidate-names resolver name) (list name)))
      (let* ((response (resolver-query resolver (resolver-make-query resolver candidate type class)))
             (rcode (dns-message-rcode response)))
        (case rcode
          (:noerror
           (let ((records (answer-records response (normalize-name candidate) type)))
             (if records
                 (return-from %resolve-once (values records response))
                 (unless nodata (setf nodata (cons candidate response))))))
          (:nxdomain (setf nxdomain response))
          (t (error (%rcode-condition rcode) :rcode rcode :name candidate :rr-type type
                                             :response response)))))
    (when nodata
      (error 'dns-no-answer :name (car nodata) :rr-type type :response (cdr nodata)))
    (error 'dns-name-error :name name :rr-type type :response nxdomain)))

(defun resolve (name type &key (resolver *dns-resolver*) (class :in) (search t))
  "Look up the TYPE records (:A :AAAA :MX :TXT :SRV :CNAME :PTR :NS :SOA, a
code, or \"MX\") of NAME. CNAMEs in the answer are followed. With SEARCH the
resolver's search list applies (as /etc/resolv.conf ndots says).
→ (values records response).

Signals DNS-NAME-ERROR (NXDOMAIN), DNS-NO-ANSWER (no records of TYPE),
DNS-SERVER-FAILURE, DNS-REFUSED, other DNS-RESPONSE-ERRORs, DNS-TIMEOUT and
DNS-NO-NAMESERVERS. Restarts: USE-VALUE (return the given records) and RETRY."
  (let ((type (rr-type-keyword (rr-type-code type)))
        (class (rr-class-keyword (rr-class-code class))))
    (loop
      (restart-case (return (%resolve-once resolver name type class search))
        (use-value (records)
          :report "Return records given instead."
          :interactive (lambda ()
                         (format *query-io* "Records (evaluated): ")
                         (force-output *query-io*)
                         (list (eval (read *query-io*))))
          (return (values records nil)))
        (retry ()
          :report "Query again.")))))

(defun resolve-addresses (name &key (resolver *dns-resolver*) (family nil))
  "The IP addresses of NAME: A then AAAA records (FAMILY :IPV4 or :IPV6 for
one). A family with no records is skipped; when neither has any,
DNS-NO-ANSWER is signalled. → list of IP-PROTOCOL addresses."
  (let ((types (ecase family ((nil) '(:a :aaaa)) (:ipv4 '(:a)) (:ipv6 '(:aaaa))))
        (found '())
        (no-answer nil))
    (dolist (type types)
      (handler-case
          (setf found (append found (mapcar #'record-address
                                            (resolve name type :resolver resolver))))
        (dns-no-answer (c) (setf no-answer c))))
    (or found (error no-answer))))

(defun reverse-lookup (address &key (resolver *dns-resolver*))
  "Names for ADDRESS (IP-PROTOCOL address or text) from its PTR records."
  (mapcar #'record-target (resolve (reverse-name address) :ptr :resolver resolver
                                                                :search nil)))
