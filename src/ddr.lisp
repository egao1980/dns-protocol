(in-package #:dns-protocol)

;;;; Discovery of designated resolvers (DDR, RFC 9462; 0.11.0). Ask the plain
;;;; resolver for _dns.resolver.arpa SVCB; each usable record becomes DoH / DoT
;;;; designations, as data. Backends (dns-backend-doh, dns-backend-dot) turn one
;;;; into a resolver through MAKE-DESIGNATED-RESOLVER.

;;; --- designations ---------------------------------------------------------------

(defclass dns-designation ()
  ((target :initarg :target :reader designation-target
           :documentation "TargetName, no final dot.")
   (port :initarg :port :reader designation-port)
   (alpn :initarg :alpn :reader designation-alpn
         :documentation "This protocol's alpn ids, in record order.")
   (addresses :initarg :addresses :initform '() :reader designation-addresses
              :documentation "IP-PROTOCOL addresses to connect to; NIL: resolve the TargetName.")
   (priority :initarg :priority :reader designation-priority)
   (resolver-address :initarg :resolver-address :reader designation-resolver-address
                     :documentation "The plain resolver's IP: the certificate must name it.")
   (mode :initarg :mode :reader designation-mode
         :type (member :verified :opportunistic))
   (decision :initarg :decision :reader designation-decision
             :documentation "*DNS-PRIVACY-POLICY*'s decision on the mode.")
   (ttl :initarg :ttl :reader designation-ttl)
   (record :initarg :record :reader designation-record
           :documentation "The SVCB-RECORD."))
  (:documentation "One designated resolver (RFC 9462), as data. MAKE-DESIGNATED-RESOLVER
turns it into a DNS-RESOLVER."))

(defclass doh-designation (dns-designation)
  ((dohpath :initarg :dohpath :reader designation-dohpath
            :documentation "URI template, \"/dns-query{?dns}\"."))
  (:documentation "A DNS over HTTPS designation."))

(defclass dot-designation (dns-designation)
  ()
  (:documentation "A DNS over TLS designation."))

(defgeneric designation-protocol (designation)
  (:documentation ":DOH or :DOT.")
  (:method ((d doh-designation)) :doh)
  (:method ((d dot-designation)) :dot))

(defmethod designation-dohpath ((d dns-designation)) nil)

(defgeneric designation-url (designation)
  (:documentation "DoH: the URI template, \"https://dns.example/dns-query{?dns}\", the port
shown when it is not 443. Others: NIL.")
  (:method ((d dns-designation)) nil)
  (:method ((d doh-designation))
    (%text "https://~a~@[:~d~]~a" (designation-target d)
           (and (/= 443 (designation-port d)) (designation-port d))
           (designation-dohpath d))))

(defgeneric %designation-system (designation)
  (:documentation "The system whose method of MAKE-DESIGNATED-RESOLVER handles DESIGNATION.")
  (:method ((d dns-designation)) nil)
  (:method ((d doh-designation)) "dns-backend-doh")
  (:method ((d dot-designation)) "dns-backend-dot"))

(defmethod print-object ((d dns-designation) stream)
  (print-unreadable-object (d stream :type t :identity t)
    (format stream "~a:~d ~(~a~)" (designation-target d) (designation-port d)
            (designation-mode d))))

(defgeneric make-designated-resolver (designation &rest initargs &key &allow-other-keys)
  (:documentation "A DNS-RESOLVER for DESIGNATION; INITARGS go to the backend's
constructor (:PRIVACY among them). dns-backend-doh specializes DOH-DESIGNATION,
dns-backend-dot DOT-DESIGNATION. Without the backend loaded:
DNS-DESIGNATION-UNSUPPORTED.")
  (:method ((d dns-designation) &rest initargs &key &allow-other-keys)
    (declare (ignore initargs))
    (error 'dns-designation-unsupported :designation d :system (%designation-system d))))

;;; --- record → designations ------------------------------------------------------

(defparameter *ddr-name* "_dns.resolver.arpa")

(defparameter *ddr-mandatory-keys* '(:alpn :port :ipv4hint :ipv6hint :dohpath)
  "Keys a record may list as mandatory and still be used (RFC 9460 §8).")

(defparameter *doh-alpn* '("h2" "http/1.1") "HTTP alpn ids DoH supports.")
(defparameter *http-alpn* '("h2" "http/1.1" "h3") "HTTP alpn ids that need dohpath (RFC 9461 §5).")

(defun %coerce-ip (address)
  (if (stringp address)
      (ip-protocol:parse-ip address)
      (progn (check-type address ip-protocol:ip-address) address)))

(defun %record-alpn (record) (values (svcb-param record :alpn)))

(defun %skip-reason (record)
  "Why RECORD gives no designation (a keyword), or NIL. Checked in the brief's order."
  (let ((alpn (%record-alpn record)))
    (cond ((svcb-alias-mode-p record) :alias-mode)
          ((or (string= "." (svcb-target record))
               (name-equal "resolver.arpa" (svcb-target record)))
           :bad-target)
          ((set-difference (values (svcb-param record :mandatory)) *ddr-mandatory-keys*)
           :unknown-mandatory)
          ((null alpn) :no-alpn)
          ((and (intersection alpn *http-alpn* :test #'string=)
                (not (nth-value 1 (svcb-param record :dohpath))))
           :no-dohpath)
          ((not (or (member "dot" alpn :test #'string=)
                    (intersection alpn *doh-alpn* :test #'string=)))
           :unsupported-alpn))))

(defun %local-address-p (address)
  ;; RFC 9462 §4.3: private (RFC 1918, ULA) or link-local; loopback is not
  (or (ip-protocol:ip-private-p address) (ip-protocol:ip-link-local-p address)))

(defun %designation-decision (target address privacy)
  "*DNS-PRIVACY-POLICY*'s decision on an unverified (opportunistic) designation."
  (policy-protocol:evaluate-policy
   *dns-privacy-policy*
   (list :action "unverified-designation"
         :resources (list target)
         :context (append (list (list "privacy" (string-downcase privacy)))
                          (and (%local-address-p address) (list (list "local-address")))))))

(defun %glue (response target)
  "A / AAAA addresses for TARGET in RESPONSE's additional section."
  (and response
       (loop for r in (dns-message-additional response)
             when (and (typep r '(or a-record aaaa-record))
                       (name-equal target (record-name r)))
               collect (record-address r))))

(defun %record-designations (record address privacy response)
  "RECORD's designations, in alpn order."
  (let* ((target (svcb-target record))
         (alpn (%record-alpn record))
         (port (svcb-param record :port))
         (addresses nil)
         (addresses-done nil))
    (flet ((make (class ids default-port &rest more)
             (let* ((decision (%designation-decision target address privacy))
                    (mode (if (%permitted-p decision) :opportunistic :verified)))
               (apply #'make-instance class
                      :target target :port (or port default-port) :alpn ids
                      :addresses (if (eq mode :opportunistic)
                                     (list address)
                                     (if addresses-done
                                         addresses
                                         (setf addresses-done t
                                               addresses
                                               (remove-duplicates
                                                (append (svcb-param record :ipv4hint)
                                                        (svcb-param record :ipv6hint)
                                                        (%glue response target))
                                                :test #'ip-protocol:ip-equal :from-end t))))
                      :priority (svcb-priority record) :resolver-address address
                      :mode mode :decision decision :ttl (record-ttl record) :record record
                      more))))
      (let ((doh-ids (remove-if-not (lambda (id) (member id *doh-alpn* :test #'string=)) alpn))
            (out '()))
        (loop for id in alpn
              do (cond ((and doh-ids (string= id (first doh-ids)))
                        (push (make 'doh-designation doh-ids 443
                                    :dohpath (svcb-param record :dohpath))
                              out))
                       ((and (string= id "dot")
                             (not (find 'dot-designation out :key #'type-of)))
                        (push (make 'dot-designation (list "dot") 853) out))))
        (nreverse out)))))

(defun discover-designated-resolvers (resolver address &key (privacy :strict))
  "Ask RESOLVER (the plain resolver, any DNS-RESOLVER) for _dns.resolver.arpa
SVCB (RFC 9462). ADDRESS is RESOLVER's IP (an IP-PROTOCOL address or text).
→ (values designations skipped ttl): DNS-DESIGNATIONs in use order (SvcPriority,
answer order, alpn order); ((svcb-record . reason) …) in answer order; the
smallest TTL of the SVCB answer records, NIL with none. NXDOMAIN or NODATA →
(values nil nil nil); other failures are signalled as RESOLVE signals them.
ADDRESS not an IP: IP-PROTOCOL:IP-PARSE-ERROR; PRIVACY not :STRICT or
:OPPORTUNISTIC: TYPE-ERROR."
  (check-type privacy (member :strict :opportunistic))
  (let ((address (%coerce-ip address)))
    (multiple-value-bind (records response)
        (handler-case (resolve *ddr-name* :svcb :resolver resolver :search nil)
          ((or dns-name-error dns-no-answer) ()
            (return-from discover-designated-resolvers (values nil nil nil))))
      (let ((records (remove-if-not (lambda (r) (typep r 'svcb-record)) records))
            (skipped '())
            (groups '()))
        (dolist (record records)
          (let ((reason (%skip-reason record)))
            (if reason
                (push (cons record reason) skipped)
                (push (%record-designations record address privacy response) groups))))
        (values (loop for group in (stable-sort (nreverse groups) #'<
                                                :key (lambda (g) (designation-priority (first g))))
                      append group)
                (nreverse skipped)
                (and records (reduce #'min records :key #'record-ttl)))))))

;;; --- DDR-RESOLVER ---------------------------------------------------------------

(defstruct (%ddr-state (:constructor %make-ddr-state (designation resolver expires))
                       (:copier nil))
  (designation nil :read-only t)
  (resolver nil :read-only t)
  (expires 0 :read-only t))

(defclass ddr-resolver (dns-resolver)
  ((plain :initarg :plain :reader %ddr-plain)
   (address :initarg :address :reader %ddr-address)
   (privacy :initarg :privacy :reader %ddr-privacy)
   (clock :initarg :clock :reader %ddr-clock)
   (maker :initarg :maker :reader %ddr-maker)
   (initargs :initarg :initargs :reader %ddr-initargs)
   (lock :initform (concurrency-protocol:make-lock :name "ddr-resolver"))
   (state :initform nil
          :documentation "NIL or one %DDR-STATE, replaced whole, never changed.")
   (discoveries :initform 0 :reader ddr-resolver-discoveries
                :documentation "Discoveries run so far."))
  (:documentation "Sends every query to the designated resolver its plain resolver
names (RFC 9462); discovers on the first query and again once the SVCB TTL is
used up. The lock is not recursive: a MAKER that queries this resolver from its
own thread gets CONCURRENCY-PROTOCOL:LOCK-ALREADY-OWNED (the lock is released
and nothing is stored); one that waits on another thread querying it deadlocks."))

(defun make-ddr-resolver (resolver address &key (privacy :strict) clock
                                             (maker #'make-designated-resolver) initargs)
  "A DDR-RESOLVER that discovers designated resolvers through RESOLVER (the plain
resolver, at ADDRESS) and builds the first designation MAKER accepts, called as
(apply maker designation :privacy privacy initargs). A MAKER that signals
DNS-DESIGNATION-UNSUPPORTED is passed over; other conditions are signalled. No
usable designation: the query signals DNS-NO-DESIGNATION, restart
USE-PLAIN-RESOLVER. CLOCK: a function of no arguments → seconds; default
monotonic. MAKER runs under the resolver's lock, which is not recursive: a MAKER
that queries the same DDR-RESOLVER signals CONCURRENCY-PROTOCOL:LOCK-ALREADY-OWNED
(query the plain resolver instead)."
  (check-type privacy (member :strict :opportunistic))
  (check-type clock (or null function symbol))
  (make-instance 'ddr-resolver :plain resolver :address (%coerce-ip address)
                               :privacy privacy :clock (or clock #'%monotonic-seconds)
                               :maker maker :initargs initargs))

(defun ddr-resolver-designation (r)
  "The designation R uses, or NIL."
  (let ((state (slot-value r 'state))) (and state (%ddr-state-designation state))))

(defun ddr-resolver-current (r)
  "The resolver MAKER built for R's designation, or NIL."
  (let ((state (slot-value r 'state))) (and state (%ddr-state-resolver state))))

(defun %ddr-discover (r now)
  "Under the lock: discover, build, store → the new state or NIL."
  (setf (slot-value r 'state) nil)
  (incf (slot-value r 'discoveries))
  (multiple-value-bind (designations skipped ttl)
      (discover-designated-resolvers (%ddr-plain r) (%ddr-address r) :privacy (%ddr-privacy r))
    (declare (ignore skipped))
    (dolist (d designations nil)
      (let ((made (handler-case (apply (%ddr-maker r) d :privacy (%ddr-privacy r)
                                       (%ddr-initargs r))
                    (dns-designation-unsupported () nil))))
        (when made
          (return (setf (slot-value r 'state) (%make-ddr-state d made (+ now ttl)))))))))

(defun %ddr-current-state (r)
  (concurrency-protocol:with-lock ((slot-value r 'lock))
    (let ((now (funcall (%ddr-clock r)))
          (state (slot-value r 'state)))
      (if (and state (< now (%ddr-state-expires state)))
          state
          (%ddr-discover r now)))))

(defmethod resolver-query ((r ddr-resolver) message)
  (let ((state (%ddr-current-state r)))   ; no lock from here on
    (if state
        (resolver-query (%ddr-state-resolver state) message)
        (restart-case (error 'dns-no-designation :address (%ddr-address r))
          (use-plain-resolver ()
            :report "Send this query to the plain resolver."
            (resolver-query (%ddr-plain r) message))))))
