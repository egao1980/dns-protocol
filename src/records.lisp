(in-package #:dns-protocol)

;;;; Resource records. One class per type this library decodes; everything
;;;; else is a GENERIC-RECORD carrying the raw RDATA (RFC 3597).

(defclass dns-record ()
  ((name :initarg :name :initform "" :accessor record-name
         :documentation "Owner name (string, no final dot).")
   (rr-type :initarg :rr-type :accessor record-type
            :documentation "Type keyword (:MX), or the code when unknown.")
   (rr-class :initarg :rr-class :initform :in :accessor record-class)
   (ttl :initarg :ttl :initform 0 :accessor record-ttl
        :documentation "Time to live in seconds."))
  (:documentation "A resource record."))

(defclass a-record (dns-record)
  ((address :initarg :address :accessor record-address
            :documentation "An IP-PROTOCOL:IPV4-ADDRESS."))
  (:default-initargs :rr-type :a))

(defclass aaaa-record (dns-record)
  ((address :initarg :address :accessor record-address
            :documentation "An IP-PROTOCOL:IPV6-ADDRESS."))
  (:default-initargs :rr-type :aaaa))

(defclass name-record (dns-record)
  ((target :initarg :target :accessor record-target
           :documentation "The name the record points at."))
  (:documentation "A record whose data is one name: NS, CNAME, PTR."))

(defclass ns-record (name-record) () (:default-initargs :rr-type :ns))
(defclass cname-record (name-record) () (:default-initargs :rr-type :cname))
(defclass ptr-record (name-record) () (:default-initargs :rr-type :ptr))

(defclass mx-record (dns-record)
  ((preference :initarg :preference :accessor mx-preference)
   (exchange :initarg :exchange :accessor mx-exchange))
  (:default-initargs :rr-type :mx))

(defclass txt-record (dns-record)
  ((data :initarg :data :accessor txt-data
         :documentation "List of character-strings, each an octet vector."))
  (:default-initargs :rr-type :txt))

(defclass srv-record (dns-record)
  ((priority :initarg :priority :accessor srv-priority)
   (weight :initarg :weight :accessor srv-weight)
   (port :initarg :port :accessor srv-port)
   (target :initarg :target :accessor srv-target))
  (:default-initargs :rr-type :srv))

(defclass soa-record (dns-record)
  ((mname :initarg :mname :accessor soa-mname)
   (rname :initarg :rname :accessor soa-rname)
   (serial :initarg :serial :accessor soa-serial)
   (refresh :initarg :refresh :accessor soa-refresh)
   (retry :initarg :retry :accessor soa-retry)
   (expire :initarg :expire :accessor soa-expire)
   (minimum :initarg :minimum :accessor soa-minimum))
  (:default-initargs :rr-type :soa))

(defclass generic-record (dns-record)
  ((data :initarg :data :accessor record-data
         :documentation "Raw RDATA octets."))
  (:documentation "A record of a type this library does not decode."))

(defparameter *record-classes*
  '((:a . a-record) (:aaaa . aaaa-record) (:ns . ns-record) (:cname . cname-record)
    (:ptr . ptr-record) (:mx . mx-record) (:txt . txt-record) (:srv . srv-record)
    (:soa . soa-record))
  "Type keyword → record class. Types not listed decode as GENERIC-RECORD.")

(defun record-class-for (type)
  (or (cdr (assoc type *record-classes*)) 'generic-record))

(defun make-record (type name &rest initargs &key (ttl 0) (class :in) &allow-other-keys)
  "Make a record of TYPE (:A, :MX, …) owned by NAME. The other INITARGS are the
type's slots: :ADDRESS (an IP address or its text), :TARGET, :PREFERENCE
:EXCHANGE, :DATA (TXT: a list of strings or octet vectors; generic: octets),
:PRIORITY :WEIGHT :PORT :TARGET, :MNAME :RNAME :SERIAL :REFRESH :RETRY :EXPIRE :MINIMUM."
  (let* ((type (rr-type-keyword (rr-type-code type)))
         (initargs (loop for (k v) on initargs by #'cddr
                         unless (member k '(:ttl :class))
                           append (list k (%coerce-initarg type k v)))))
    (apply #'make-instance (record-class-for type)
           :name (normalize-name name) :rr-type type :ttl ttl
           :rr-class (rr-class-keyword (rr-class-code class))
           initargs)))

(defun %coerce-initarg (type key value)
  (case key
    (:address (if (stringp value) (ip-protocol:parse-ip value) value))
    ((:target :exchange :mname :rname) (normalize-name value))
    (:data (if (eq type :txt)
               (mapcar #'%to-octets value)
               (%to-octets value)))
    (t value)))

(defun %to-octets (x)
  (etypecase x
    (string (map 'octets (lambda (c)
                           (let ((code (char-code c)))
                             (if (< code 256) code
                                 (error 'dns-syntax-error
                                        :message (format nil "character ~s is not one octet" c)))))
                 x))
    (vector (coerce x 'octets))))

(defun txt-strings (record)
  "TXT-RECORD's character-strings as Lisp strings, one character per octet
(Latin-1, nothing lost). Decode TXT-DATA yourself for UTF-8."
  (mapcar (lambda (o) (map 'string #'code-char o)) (txt-data record)))

(defun txt-text (record)
  "All of TXT-RECORD's strings joined (Latin-1), as SPF and DKIM read them."
  (apply #'concatenate 'string (txt-strings record)))

;;; Presentation text (RFC 1035 master-file form, as dnspython prints it).

(defgeneric rdata-text (record)
  (:documentation "RECORD's data in presentation form."))

(defmethod rdata-text ((r a-record)) (ip-protocol:ip-string (record-address r)))
(defmethod rdata-text ((r aaaa-record)) (ip-protocol:ip-string (record-address r)))
(defmethod rdata-text ((r name-record)) (name-text (record-target r)))
(defmethod rdata-text ((r mx-record))
  (format nil "~d ~a" (mx-preference r) (name-text (mx-exchange r))))
(defmethod rdata-text ((r srv-record))
  (format nil "~d ~d ~d ~a" (srv-priority r) (srv-weight r) (srv-port r)
          (name-text (srv-target r))))
(defmethod rdata-text ((r soa-record))
  (format nil "~a ~a ~d ~d ~d ~d ~d" (name-text (soa-mname r)) (name-text (soa-rname r))
          (soa-serial r) (soa-refresh r) (soa-retry r) (soa-expire r) (soa-minimum r)))

(defun %quote-string (octets stream)
  (write-char #\" stream)
  (loop for b across octets
        do (cond ((or (= b 34) (= b 92)) (write-char #\\ stream) (write-char (code-char b) stream))
                 ((<= #x20 b #x7e) (write-char (code-char b) stream))
                 (t (format stream "\\~3,'0d" b))))
  (write-char #\" stream))

(defmethod rdata-text ((r txt-record))
  (with-output-to-string (s)
    (loop for (o . more) on (txt-data r)
          do (%quote-string o s)
             (when more (write-char #\Space s)))))

(defmethod rdata-text ((r generic-record))
  (let ((d (record-data r)))
    (with-output-to-string (s)
      (format s "\\# ~d " (length d))
      (loop for b across d for i from 0
            do (when (and (plusp i) (zerop (mod i 64))) (write-char #\Space s))
               (format s "~(~2,'0x~)" b)))))

(defun record-text (record)
  "RECORD as one master-file line: owner TTL class type data."
  (format nil "~a ~d ~a ~a ~a" (name-text (record-name record)) (record-ttl record)
          (rr-class-text (record-class record)) (rr-type-text (record-type record))
          (rdata-text record)))

(defmethod print-object ((r dns-record) stream)
  (print-unreadable-object (r stream :type t)
    (write-string (record-text r) stream)))
