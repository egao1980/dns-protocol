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

(defun %to-octets (x)
  (etypecase x
    (string (map 'octets (lambda (c)
                           (let ((code (char-code c)))
                             (if (< code 256) code
                                 (error 'dns-syntax-error
                                        :message (format nil "character ~s is not one octet" c)))))
                 x))
    (vector (coerce x 'octets))))

(defun %quote-string (octets stream)
  (write-char #\" stream)
  (loop for b across octets
        do (cond ((or (= b 34) (= b 92)) (write-char #\\ stream) (write-char (code-char b) stream))
                 ((<= #x20 b #x7e) (write-char (code-char b) stream))
                 (t (format stream "\\~3,'0d" b))))
  (write-char #\" stream))

;;; Field kinds: how one RDATA field is read, written, printed and coerced
;;; from a MAKE-RECORD argument. READ takes the reader (bounded to the RDATA),
;;; WRITE the writer, the value and :COMPRESS. SIZE is the fixed wire size or NIL.
(defstruct (%field-kind (:constructor %make-field-kind
                                      (name size read write text coerce valid what)))
  name size read write text coerce valid what)

(defvar *field-kinds* (make-hash-table :test 'eq))

(defmacro %define-field-kind (name &key size read write text (coerce '#'identity)
                                     (valid '(constantly t)) what)
  "VALID: a predicate the encoder checks a value with; WHAT names what it wants."
  `(setf (gethash ,name *field-kinds*)
         (%make-field-kind ,name ,size ,read ,write ,text ,coerce ,valid ,what)))

(defun %field-kind (kind)
  (or (gethash kind *field-kinds*)
      (error 'dns-syntax-error :message (format nil "unknown RDATA field kind ~s" kind))))

(%define-field-kind :u8
                    :size 1
                    :read (lambda (rd) (%u8 rd))
                    :write (lambda (w v &key compress) (declare (ignore compress)) (%w8 w v))
                    :text (lambda (v) (format nil "~d" v))
                    :valid (lambda (v) (typep v '(unsigned-byte 8)))
                    :what "an integer from 0 to 255")

(%define-field-kind :u16
                    :size 2
                    :read (lambda (rd) (%u16 rd))
                    :write (lambda (w v &key compress) (declare (ignore compress)) (%w16 w v))
                    :text (lambda (v) (format nil "~d" v))
                    :valid (lambda (v) (typep v 'u16))
                    :what "an integer from 0 to 65535")

(%define-field-kind :u32
                    :size 4
                    :read (lambda (rd) (%u32 rd))
                    :write (lambda (w v &key compress) (declare (ignore compress)) (%w32 w v))
                    :text (lambda (v) (format nil "~d" v))
                    :valid (lambda (v) (typep v 'u32))
                    :what "an integer from 0 to 4294967295")

(%define-field-kind :name
                    :read (lambda (rd) (%read-name rd))
                    :write (lambda (w v &key (compress t)) (%write-name w v :compress compress))
                    :text #'name-text
                    :coerce #'normalize-name
                    :valid #'stringp
                    :what "a name")

(%define-field-kind :ipv4
                    :size 4
                    :read (lambda (rd) (ip-protocol:ip-from-octets (%octets rd 4)))
                    :write (lambda (w v &key compress)
                             (declare (ignore compress))
                             (%wbytes w (ip-protocol:ip-octets v)))
                    :text #'ip-protocol:ip-string
                    :coerce (lambda (v) (if (stringp v) (ip-protocol:parse-ip v) v))
                    :valid (lambda (v) (typep v 'ip-protocol:ipv4-address))
                    :what "an IPv4 address")

(%define-field-kind :ipv6
                    :size 16
                    :read (lambda (rd) (ip-protocol:ip-from-octets (%octets rd 16)))
                    :write (lambda (w v &key compress)
                             (declare (ignore compress))
                             (%wbytes w (ip-protocol:ip-octets v)))
                    :text #'ip-protocol:ip-string
                    :coerce (lambda (v) (if (stringp v) (ip-protocol:parse-ip v) v))
                    :valid (lambda (v) (typep v 'ip-protocol:ipv6-address))
                    :what "an IPv6 address")

(%define-field-kind :strings
                    ;; one or more <character-string>s up to the end of the RDATA
                    :read (lambda (rd) (%read-character-strings rd))
                    :write (lambda (w v &key compress)
                             (declare (ignore compress))
                             (dolist (o v)
                               (%w8 w (length o))
                               (%wbytes w o)))
                    :text (lambda (v)
                            (with-output-to-string (s)
                              (loop for (o . more) on v
                                    do (%quote-string o s)
                                       (when more (write-char #\Space s)))))
                    :coerce (lambda (v) (mapcar #'%to-octets v))
                    :valid (lambda (v)
                             (and (consp v)
                                  (every (lambda (o) (and (typep o 'octets) (< (length o) 256))) v)))
                    :what "one or more character-strings of at most 255 octets")

(%define-field-kind :octets
                    ;; the rest of the RDATA
                    :read (lambda (rd) (%read-rest rd))
                    :write (lambda (w v &key compress) (declare (ignore compress)) (%wbytes w v))
                    :text (lambda (v) (format nil "~(~{~2,'0x~}~)" (coerce v 'list)))
                    :coerce #'%to-octets
                    :valid (lambda (v) (typep v 'octets))
                    :what "an octet vector")

;;; Record types. A layout is the list of (slot kind initarg compress) in
;;; RDATA order, the superclass's fields first.
(defvar *record-layouts* (make-hash-table :test 'eq))

(defvar *record-classes* '()
  "Type keyword (or code) → record class. Types not listed decode as GENERIC-RECORD.")

(defun %register-record-type (class type superclass fields)
  (dolist (f fields) (%field-kind (second f)))
  (setf (gethash class *record-layouts*)
        (append (gethash superclass *record-layouts*) fields))
  (when type
    (let ((type (rr-type-keyword (rr-type-code type))))
      (setf *record-classes*
            (acons type class (remove type *record-classes* :key #'car)))))
  class)

(defun %record-layout (record)
  (values (gethash (class-name (class-of record)) *record-layouts*)))

(defmacro define-record-type (name type &body specs)
  "Define record class NAME for TYPE (keyword, code or text; NIL for a class
other record types build on) from its RDATA layout, in wire order. Each spec is
(SLOT KIND &key ACCESSOR INITARG INITFORM COMPRESS DOCUMENTATION); KIND is one of :U8
:U16 :U32 :NAME :IPV4 :IPV6 :STRINGS (character-strings to the end) :OCTETS
(the rest of the RDATA) :UNCOMPRESSED-NAME (never compressed, a compression
pointer refused on read: SVCB's TargetName) :SVC-PARAMS (SVCB SvcParams to the
end, an alist in key order). ACCESSOR defaults to NAME without -RECORD, a hyphen
and SLOT (SRV-RECORD's PORT: SRV-PORT); INITARG to SLOT's keyword; INITFORM
(none by default) to the slot's value when MAKE-RECORD is not given it; COMPRESS
(names only, default T) to compressing the name. Options: (:SUPERCLASS class),
(:DOCUMENTATION text). The class gets the codec, MAKE-RECORD's coercion and the
presentation text; specialize RDATA-TEXT for a different text."
  (let* ((options (remove-if-not (lambda (s) (keywordp (first s))) specs))
         (fields (remove-if (lambda (s) (keywordp (first s))) specs))
         (superclass (or (second (assoc :superclass options)) 'dns-record))
         (doc (second (assoc :documentation options)))
         (stem (let ((n (symbol-name name)))
                 (if (and (> (length n) 7) (string= "-RECORD" n :start2 (- (length n) 7)))
                     (subseq n 0 (- (length n) 7))
                     n))))
    (flet ((initarg (slot plist)
             (or (getf plist :initarg) (intern (symbol-name slot) :keyword))))
      `(progn
         (defclass ,name (,superclass)
           ,(loop for (slot nil . plist) in fields
                  collect `(,slot :initarg ,(initarg slot plist)
                            :accessor ,(or (getf plist :accessor)
                                           (intern (format nil "~a-~a" stem slot)
                                                   (symbol-package name)))
                            ,@(when (get-properties plist '(:initform))
                                `(:initform ,(getf plist :initform)))
                            ,@(when (getf plist :documentation)
                                `(:documentation ,(getf plist :documentation)))))
           ,@(when type `((:default-initargs :rr-type (rr-type-keyword (rr-type-code ,type)))))
           ,@(when doc `((:documentation ,doc))))
         (%register-record-type
          ',name ,type ',superclass
          ',(loop for (slot kind . plist) in fields
                  collect (list slot kind (initarg slot plist) (getf plist :compress t))))))))

(define-record-type a-record :a
  (address :ipv4 :accessor record-address :documentation "An IP-PROTOCOL:IPV4-ADDRESS."))

(define-record-type aaaa-record :aaaa
  (address :ipv6 :accessor record-address :documentation "An IP-PROTOCOL:IPV6-ADDRESS."))

(define-record-type name-record nil
  (target :name :accessor record-target :documentation "The name the record points at.")
  (:documentation "A record whose data is one name: NS, CNAME, PTR."))

(define-record-type ns-record :ns (:superclass name-record))
(define-record-type cname-record :cname (:superclass name-record))
(define-record-type ptr-record :ptr (:superclass name-record))

(define-record-type mx-record :mx
  (preference :u16)
  (exchange :name))

(define-record-type txt-record :txt
  (data :strings :documentation "List of character-strings, each an octet vector."))

(define-record-type srv-record :srv
  (priority :u16) (weight :u16) (port :u16)
  ;; RFC 2782: the target is not compressed
  (target :name :compress nil))

(define-record-type soa-record :soa
  (mname :name) (rname :name)
  (serial :u32) (refresh :u32) (retry :u32) (expire :u32) (minimum :u32))

(define-record-type generic-record nil
  (data :octets :accessor record-data :documentation "Raw RDATA octets.")
  (:documentation "A record of a type this library does not decode."))

(defun record-class-for (type)
  (or (cdr (assoc type *record-classes*)) 'generic-record))

(defun make-record (type name &rest initargs &key (ttl 0) (class :in) &allow-other-keys)
  "Make a record of TYPE (:A, :MX, …) owned by NAME. The other INITARGS are the
type's fields: :ADDRESS (an IP address or its text), :TARGET, :PREFERENCE
:EXCHANGE, :DATA (TXT: a list of strings or octet vectors; generic: octets),
:PRIORITY :WEIGHT :PORT :TARGET, :MNAME :RNAME :SERIAL :REFRESH :RETRY :EXPIRE :MINIMUM,
SVCB / HTTPS :PRIORITY :TARGET :PARAMS (an alist; sorted by key code, mandatory
keys sorted, hint addresses parsed from text)."
  (let* ((type (rr-type-keyword (rr-type-code type)))
         (class-name (record-class-for type))
         (layout (gethash class-name *record-layouts*))
         (initargs (loop for (k v) on initargs by #'cddr
                         for field = (find k layout :key #'third)
                         unless (member k '(:ttl :class))
                           append (list k (if field
                                              (funcall (%field-kind-coerce
                                                        (%field-kind (second field)))
                                                       v)
                                              v)))))
    (apply #'make-instance class-name
           :name (normalize-name name) :rr-type type :ttl ttl
           :rr-class (rr-class-keyword (rr-class-code class))
           initargs)))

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

(defmethod rdata-text ((r dns-record))
  (format nil "~{~a~^ ~}"
          (loop for (slot kind) in (%record-layout r)
                collect (if (slot-boundp r slot)
                            (funcall (%field-kind-text (%field-kind kind)) (slot-value r slot))
                            "?"))))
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
