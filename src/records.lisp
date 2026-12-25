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

;;; Presentation text in: one line, word by word (RFC 1035 §5.1 without
;;; parentheses, comments or directives).

(defstruct (%scanner (:constructor %make-scanner (text &optional rr-type)))
  (text "" :type string)
  (pos 0 :type fixnum)
  (rr-type nil))

(defun %scan-fail (s fmt &rest args)
  (error 'dns-syntax-error
         :rr-type (%scanner-rr-type s)
         :message (%text "~? (column ~d of ~s)" fmt args (1+ (%scanner-pos s)) (%scanner-text s))))

(defun %line-scanner (text &optional rr-type)
  "A scanner over TEXT, which must be one line."
  (let ((s (%make-scanner text rr-type))
        (at (position-if (lambda (c)
                           (and (char/= c #\Tab)
                                (or (< (char-code c) 32) (= (char-code c) 127))))
                         text)))
    (when at
      (setf (%scanner-pos s) at)
      (%scan-fail s "control character ~s: a record is one line" (char text at)))
    s))

(defun %blank-p (c) (or (char= c #\Space) (char= c #\Tab)))

(defun %scan-peek (s)
  (let ((text (%scanner-text s)))
    (and (< (%scanner-pos s) (length text)) (char text (%scanner-pos s)))))

(defun %scan-end-p (s)
  "Skip blanks; true at the end of the text."
  (loop for c = (%scan-peek s)
        while (and c (%blank-p c))
        do (incf (%scanner-pos s)))
  (null (%scan-peek s)))

(defun %scan-word (s)
  "The next word as written (escapes kept), or NIL at the end. An unquoted ( ) ;
or quote is refused."
  (unless (%scan-end-p s)
    (let ((start (%scanner-pos s)))
      (loop for c = (%scan-peek s)
            until (or (null c) (%blank-p c))
            do (case c
                 ((#\( #\)) (%scan-fail s "~s: a record is one line, no parentheses" c))
                 (#\; (%scan-fail s "comments are not part of a record"))
                 (#\" (%scan-fail s "a quote inside an unquoted word"))
                 (#\\ (incf (%scanner-pos s))
                  (unless (%scan-peek s) (%scan-fail s "\\ at the end of the text"))))
               (incf (%scanner-pos s)))
      (subseq (%scanner-text s) start (%scanner-pos s)))))

(defun %scan-escape (s)
  "At a backslash: the octet it stands for, \\X or \\DDD (three digits, at most 255)."
  (let ((text (%scanner-text s))
        (at (incf (%scanner-pos s))))
    (when (>= at (length text)) (%scan-fail s "\\ at the end of the text"))
    (let ((c (char text at)))
      (cond ((char<= #\0 c #\9)
             (let ((digits (and (<= (+ at 3) (length text)) (subseq text at (+ at 3)))))
               (unless (and digits (every (lambda (d) (char<= #\0 d #\9)) digits))
                 (%scan-fail s "\\DDD wants three digits"))
               (let ((n (parse-integer digits)))
                 (when (> n 255) (%scan-fail s "\\~a is above 255" digits))
                 (setf (%scanner-pos s) (+ at 3))
                 n)))
            ((> (char-code c) 255) (%scan-fail s "character ~s is not one octet" c))
            (t (setf (%scanner-pos s) (1+ at))
               (char-code c))))))

(defun %scan-string (s)
  "The next <character-string>, quoted or bare, as octets; NIL at the end."
  (unless (%scan-end-p s)
    (let ((out (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
          (quoted (eql (%scan-peek s) #\")))
      (when quoted (incf (%scanner-pos s)))
      (loop for c = (%scan-peek s)
            do (cond ((null c)
                      (when quoted (%scan-fail s "unterminated quoted string"))
                      (return))
                     ((and quoted (char= c #\"))
                      (incf (%scanner-pos s))
                      (let ((next (%scan-peek s)))
                        (when (and next (not (%blank-p next)))
                          (%scan-fail s "no blank after a quoted string")))
                      (return))
                     ((and (not quoted) (%blank-p c)) (return))
                     ((and (not quoted) (find c "();\""))
                      (%scan-fail s "unquoted ~s in a character-string" c))
                     ((char= c #\\) (vector-push-extend (%scan-escape s) out))
                     ((> (char-code c) 255) (%scan-fail s "character ~s is not one octet" c))
                     (t (vector-push-extend (char-code c) out)
                        (incf (%scanner-pos s)))))
      (coerce out 'octets))))

(defun %scan-decimal (s bits what)
  "The next word as a decimal integer below 2^BITS: ASCII digits only."
  (let ((w (or (%scan-word s) (%scan-fail s "~a is missing" what))))
    (unless (every (lambda (c) (char<= #\0 c #\9)) w)
      (%scan-fail s "~a ~s is not a decimal number" what w))
    (let ((n (parse-integer w)))
      (if (< n (ash 1 bits))
          n
          (%scan-fail s "~a ~d is above ~d" what n (1- (ash 1 bits)))))))

(defun %scan-name (s what)
  "The next word as a name, for the kind's coercion to check."
  (let ((w (or (%scan-word s) (%scan-fail s "~a is missing" what))))
    (when (string= w "@") (%scan-fail s "@ (the origin) is not supported: write the name"))
    w))

(defun %scan-address (s what)
  "The next word through IP-PROTOCOL:PARSE-IP."
  (let ((w (or (%scan-word s) (%scan-fail s "~a is missing" what))))
    (handler-case (ip-protocol:parse-ip w)
      (ip-protocol:ip-error (c)
        (error 'dns-syntax-error :rr-type (%scanner-rr-type s) :cause c
                                 :message (%text "~s is not ~a" w what))))))

(defun %scan-strings (s)
  "One or more character-strings up to the end."
  (or (loop for o = (%scan-string s)
            while o
            do (when (> (length o) 255)
                 (%scan-fail s "character-string of ~d octets: at most 255" (length o)))
            collect o)
      (%scan-fail s "no character-string")))

(defun %scan-hex (s)
  "The rest of the words as hex digits, any case → octets."
  (let ((hex (with-output-to-string (o)
               (loop for w = (%scan-word s) while w do (write-string w o)))))
    (unless (and (evenp (length hex))
                 (every (lambda (c) (find c "0123456789abcdefABCDEF")) hex))
      (%scan-fail s "~s is not an even number of hex digits" hex))
    (coerce (encoding-protocol:decode hex :encoding :base16) 'octets)))

;;; Field kinds: how one RDATA field is read, written, printed and coerced
;;; from a MAKE-RECORD argument. READ takes the reader (bounded to the RDATA),
;;; WRITE the writer, the value and :COMPRESS. SIZE is the fixed wire size or NIL.
(defstruct (%field-kind (:constructor %make-field-kind
                                      (name size read write text parse coerce valid what)))
  name size read write text
  parse   ; (scanner) -> value before COERCE, the inverse of TEXT; NIL: no text form
  coerce valid what)

(defvar *field-kinds* (make-hash-table :test 'eq))

(defmacro %define-field-kind (name &key size read write text parse (coerce '#'identity)
                                     (valid '(constantly t)) what)
  "VALID: a predicate the encoder checks a value with; WHAT names what it wants.
PARSE reads the value from presentation text (a scanner), the inverse of TEXT."
  `(setf (gethash ,name *field-kinds*)
         (%make-field-kind ,name ,size ,read ,write ,text ,parse ,coerce ,valid ,what)))

(defun %field-kind (kind)
  (or (gethash kind *field-kinds*)
      (error 'dns-syntax-error :message (format nil "unknown RDATA field kind ~s" kind))))

(%define-field-kind :u8
                    :size 1
                    :read (lambda (rd) (%u8 rd))
                    :write (lambda (w v &key compress) (declare (ignore compress)) (%w8 w v))
                    :text (lambda (v) (format nil "~d" v))
                    :parse (lambda (s) (%scan-decimal s 8 "an integer"))
                    :valid (lambda (v) (typep v '(unsigned-byte 8)))
                    :what "an integer from 0 to 255")

(%define-field-kind :u16
                    :size 2
                    :read (lambda (rd) (%u16 rd))
                    :write (lambda (w v &key compress) (declare (ignore compress)) (%w16 w v))
                    :text (lambda (v) (format nil "~d" v))
                    :parse (lambda (s) (%scan-decimal s 16 "an integer"))
                    :valid (lambda (v) (typep v 'u16))
                    :what "an integer from 0 to 65535")

(%define-field-kind :u32
                    :size 4
                    :read (lambda (rd) (%u32 rd))
                    :write (lambda (w v &key compress) (declare (ignore compress)) (%w32 w v))
                    :text (lambda (v) (format nil "~d" v))
                    :parse (lambda (s) (%scan-decimal s 32 "an integer"))
                    :valid (lambda (v) (typep v 'u32))
                    :what "an integer from 0 to 4294967295")

(%define-field-kind :name
                    :read (lambda (rd) (%read-name rd))
                    :write (lambda (w v &key (compress t)) (%write-name w v :compress compress))
                    :text #'name-text
                    :parse (lambda (s) (%scan-name s "a name"))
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
                    :parse (lambda (s) (%scan-address s "an IPv4 address"))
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
                    :parse (lambda (s) (%scan-address s "an IPv6 address"))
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
                    :parse #'%scan-strings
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
                    :parse #'%scan-hex
                    :coerce #'%to-octets
                    :valid (lambda (v) (typep v 'octets))
                    :what "an octet vector")

(%define-field-kind :string-rest
                    ;; one <character-string> to the end of the RDATA, no length octet
                    :read (lambda (rd) (%read-rest rd))
                    :write (lambda (w v &key compress) (declare (ignore compress)) (%wbytes w v))
                    :text (lambda (v) (with-output-to-string (s) (%quote-string v s)))
                    :parse (lambda (s) (or (%scan-string s) (%scan-fail s "no character-string")))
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
:U16 :U32 :NAME :IPV4 :IPV6 :STRINGS (character-strings to the end) :STRING-REST
(one character-string to the end, no length octet: URI's target) :OCTETS
(the rest of the RDATA) :UNCOMPRESSED-NAME (never compressed, a compression
pointer refused on read: SVCB's TargetName) :SVC-PARAMS (SVCB SvcParams to the
end, an alist in key order). ACCESSOR defaults to NAME without -RECORD, a hyphen
and SLOT (SRV-RECORD's PORT: SRV-PORT); INITARG to SLOT's keyword; INITFORM
(none by default) to the slot's value when MAKE-RECORD is not given it; COMPRESS
(names only, default T) to compressing the name. Options: (:SUPERCLASS class),
(:DOCUMENTATION text). The class gets the codec, MAKE-RECORD's coercion and the
presentation text both ways (RDATA-TEXT out; MAKE-RECORD :TEXT and
PARSE-RECORD-TEXT in); specialize RDATA-TEXT for a different text."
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

(defun make-record (type name &rest initargs
                    &key (ttl 0) (class :in) (text nil text-p) (rdata nil rdata-p)
                    &allow-other-keys)
  "Make a record of TYPE (:A, :MX, …) owned by NAME. The other INITARGS are the
type's fields: :ADDRESS (an IP address or its text), :TARGET, :PREFERENCE
:EXCHANGE, :DATA (TXT: a list of strings or octet vectors; generic: octets),
:PRIORITY :WEIGHT :PORT :TARGET, :MNAME :RNAME :SERIAL :REFRESH :RETRY :EXPIRE :MINIMUM,
SVCB / HTTPS :PRIORITY :TARGET :PARAMS (an alist; sorted by key code, mandatory
keys sorted, hint addresses parsed from text).

Or the data in one of two other forms, instead of the fields:
:TEXT, the RDATA in presentation form (the inverse of RDATA-TEXT: \"10 mail.example.\";
RFC 3597 \"\\# LENGTH HEX\" for any type, the only form for a type with no layout),
bad text signalling DNS-SYNTAX-ERROR; or :RDATA, the RDATA octets (any vector of
(UNSIGNED-BYTE 8), no compression pointer), decoded as DECODE-MESSAGE decodes them,
bad octets signalling DNS-FORMAT-ERROR. :TEXT, :RDATA and field initargs exclude
each other (DNS-SYNTAX-ERROR); a :TEXT that is not a string or :RDATA that is not
octets is a TYPE-ERROR. A layout field whose initarg is :TEXT or :RDATA keeps its
field meaning."
  (let* ((type (rr-type-keyword (rr-type-code type)))
         (class-name (record-class-for type))
         (layout (gethash class-name *record-layouts*))
         (text-p (and text-p (not (find :text layout :key #'third))))
         (rdata-p (and rdata-p (not (find :rdata layout :key #'third))))
         (fields-p (loop for (k) on initargs by #'cddr
                         thereis (and (find k layout :key #'third) t))))
    (when (< 1 (count-if #'identity (list text-p rdata-p fields-p)))
      (error 'dns-syntax-error
             :name name :rr-type type
             :message (%text "give one of ~{~a~^, ~}"
                             (append (when text-p '(":TEXT")) (when rdata-p '(":RDATA"))
                                     (when fields-p '("the field initargs"))))))
    (let ((name (normalize-name name))
          (rr-class (rr-class-keyword (rr-class-code class))))
      (cond (text-p
             (check-type text string)
             (%record-from-text (%line-scanner text type) class-name type name ttl rr-class))
            (rdata-p
             (unless (and (vectorp rdata)
                          (every (lambda (o) (typep o '(unsigned-byte 8))) rdata))
               (error 'type-error :datum rdata :expected-type '(vector (unsigned-byte 8))))
             (%record-from-rdata class-name type name ttl rr-class rdata))
            (t
             (apply #'make-instance class-name
                    :name name :rr-type type :ttl ttl :rr-class rr-class
                    (loop for (k v) on initargs by #'cddr
                          for field = (find k layout :key #'third)
                          unless (and (member k '(:ttl :class :text :rdata)) (not field))
                            append (list k (if field
                                               (funcall (%field-kind-coerce
                                                         (%field-kind (second field)))
                                                        v)
                                               v)))))))))

(defun %scan-fields (s layout)
  "Initargs for LAYOUT's fields, read from S in layout order to the end."
  (prog1 (loop for (slot kind-name initarg) in layout
               for kind = (%field-kind kind-name)
               for parse = (or (%field-kind-parse kind)
                               (%scan-fail s "field kind ~s has no text form" kind-name))
               for value = (funcall (%field-kind-coerce kind) (funcall parse s))
               do (unless (funcall (%field-kind-valid kind) value)
                    (%scan-fail s "~(~a~) is not ~a" slot (%field-kind-what kind)))
               append (list initarg value))
    (unless (%scan-end-p s)
      (%scan-fail s "text left over after the RDATA"))))

(defun %scan-generic-p (s)
  "True, past it, when the next word is \\# (RFC 3597 generic form)."
  (unless (%scan-end-p s)
    (let* ((text (%scanner-text s))
           (at (%scanner-pos s))
           (end (+ at 2)))
      (when (and (<= end (length text))
                 (string= "\\#" text :start2 at :end2 end)
                 (or (= end (length text)) (%blank-p (char text end))))
        (setf (%scanner-pos s) end)
        t))))

(defun %record-from-text (s class-name type name ttl rr-class)
  "A record of CLASS-NAME from the RDATA text in S: the layout's fields, or \\# LENGTH HEX."
  (cond ((%scan-generic-p s)
         (let* ((length (%scan-decimal s 16 "the RDATA length"))
                (octets (%scan-hex s)))
           (unless (= length (length octets))
             (%scan-fail s "RDATA length ~d, but ~d octet~:p of hex" length (length octets)))
           (handler-case (%record-from-rdata class-name type name ttl rr-class octets)
             (dns-format-error (c)
               (error 'dns-syntax-error
                      :name name :rr-type type :cause c
                      :message (%text "~a RDATA does not decode: ~a"
                                      (rr-type-text type) (dns-error-message c)))))))
        ((subtypep class-name 'generic-record)
         (%scan-fail s "type ~a has no layout: write its RDATA as \\# LENGTH HEX"
                     (rr-type-text type)))
        (t
         (apply #'make-instance class-name
                :name name :rr-type type :ttl ttl :rr-class rr-class
                (%scan-fields s (gethash class-name *record-layouts*))))))

(defun parse-record-text (text)
  "One master-file line → a record: the inverse of RECORD-TEXT. Owner (a name as
NAME-LABELS reads it), TTL (decimal), class (IN, CH, CLASS3), type (MX, TYPE65282,
any case), then the RDATA as MAKE-RECORD's :TEXT reads it. One line only: no
$ORIGIN or other directive, no @, no parentheses, no comments, no TTL units. Bad
text signals DNS-SYNTAX-ERROR."
  (check-type text string)
  (let* ((s (%line-scanner text))
         (owner (progn
                  (when (and (not (%scan-end-p s)) (eql (%scan-peek s) #\$))
                    (%scan-fail s "directives such as $ORIGIN are not records"))
                  (normalize-name (%scan-name s "the owner name"))))
         (ttl (%scan-decimal s 32 "the TTL"))
         (rr-class (rr-class-keyword
                    (rr-class-code (or (%scan-word s) (%scan-fail s "the class is missing")))))
         (type (rr-type-keyword
                (rr-type-code (or (%scan-word s) (%scan-fail s "the type is missing"))))))
    (setf (%scanner-rr-type s) type)
    (%record-from-text s (record-class-for type) type owner ttl rr-class)))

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
