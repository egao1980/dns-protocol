(in-package #:dns-protocol)

;;;; SVCB and HTTPS records (RFC 9460; dohpath RFC 9461 §5, ohttp RFC 9540).
;;;; Two field kinds: :UNCOMPRESSED-NAME (the TargetName) and :SVC-PARAMS (the
;;;; SvcParams, an alist in key order). One table entry per known key.

;;; --- TargetName -------------------------------------------------------------

(defun %root-dot (name)
  "NAME, or \".\" for the root."
  (if (string= name "") "." name))

(%define-field-kind :uncompressed-name
  ;; RFC 9460 §2.2: never compressed, a pointer is malformed, and not a
  ;; compression target for later names
  :read (lambda (rd) (%root-dot (labels-name (%read-labels rd :pointers nil))))
  :write (lambda (w v &key compress)
           (declare (ignore compress))
           (%write-name w v :compress nil))
  :text #'name-text
  :parse
  (lambda (s) (%scan-name s "a name"))
  :coerce (lambda (v) (if (stringp v) (%root-dot (normalize-name v)) v))
  :valid #'stringp
  :what "a name")

;;; --- SvcParam keys ----------------------------------------------------------

(defstruct (%svc-entry (:constructor %make-svc-entry
                                     (keyword code read write text parse coerce valid)))
  keyword code
  read     ; (reader length) -> value; the reader's end is the value's end
  write    ; (writer value): the value's octets
  text     ; value -> octets before presentation escaping, NIL for a bare key
  parse    ; (key octets) -> value before COERCE, the inverse of TEXT; octets NIL: bare key
  coerce   ; MAKE-RECORD input -> value; input it cannot convert is returned
  valid)   ; value -> true when the encoder may write it

(defvar *svc-keys* '()
  "Known SvcParam keys, by code.")

(defun %define-svc-key (keyword code &key read write text parse (coerce #'identity) valid)
  (setf *svc-keys*
        (merge 'list (remove code *svc-keys* :key #'%svc-entry-code)
               (list (%make-svc-entry keyword code read write text parse coerce valid))
               #'< :key #'%svc-entry-code))
  keyword)

(defun %proper-list-p (x)
  (loop for tail = x then (cdr tail)
        while (consp tail)
        finally (return (null tail))))

(defun %octet-vector-p (x)
  (and (vectorp x) (not (stringp x)) (every (lambda (b) (typep b '(unsigned-byte 8))) x)))

(defun %svc-key-name (designator)
  "DESIGNATOR (keyword, code, or text such as \"alpn\", \"ALPN\", \"key667\") -> the key
as SVCB-PARAMS holds it: a keyword for a known key, the code for any other. NIL when
it names no key."
  (typecase designator
    (keyword (and (find designator *svc-keys* :key #'%svc-entry-keyword) designator))
    ((unsigned-byte 16)
     (let ((entry (find designator *svc-keys* :key #'%svc-entry-code)))
       (if entry (%svc-entry-keyword entry) designator)))
    (string
     (let ((entry (find designator *svc-keys*
                        :test #'string-equal
                        :key (lambda (e) (symbol-name (%svc-entry-keyword e))))))
       (cond (entry (%svc-entry-keyword entry))
             ((and (< 3 (length designator) 9)
                   (string-equal "key" designator :end2 3)
                   (every (lambda (c) (char<= #\0 c #\9)) (subseq designator 3)))
              (%svc-key-name (parse-integer designator :start 3))))))))

(defun %svc-canonical-key-p (key)
  (and (or (keywordp key) (integerp key)) (eql key (%svc-key-name key))))

(defvar *generic-svc-entry*)

(defun %svc-key-entry (key)
  "The table entry for canonical KEY; the generic one for an unknown code."
  (if (integerp key)
      (or (find key *svc-keys* :key #'%svc-entry-code) *generic-svc-entry*)
      (find key *svc-keys* :key #'%svc-entry-keyword)))

(defun %svc-key-code (key)
  (if (integerp key) key (%svc-entry-code (%svc-key-entry key))))

(defun %svc-key-text (key)
  "Canonical KEY's presentation name: \"alpn\", \"key667\"."
  (if (integerp key) (format nil "key~d" key) (string-downcase (symbol-name key))))

(defun %join-octets (texts)
  (%to-octets (format nil "~{~a~^,~}" texts)))

(defun %strictly-increasing-p (codes)
  (loop for (a b) on codes while b always (< a b)))

;;; Presentation values in (RFC 9460 Appendix A), after character-string unescaping.

(defun %svc-fail (key fmt &rest args)
  (error 'dns-syntax-error
         :message (%text "~a SvcParam: ~?" (%svc-key-text key) fmt args)))

(defun %svc-value-string (key octets)
  "OCTETS of KEY's value as a string, one character per octet; refused when KEY came bare."
  (unless octets (%svc-fail key "needs a value"))
  (map 'string #'code-char octets))

(defun %split-commas (string)
  (loop for start = 0 then (1+ end)
        for end = (position #\, string :start start)
        collect (subseq string start end)
        while end))

(defun %split-alpn (key string)
  "Ids split at commas; inside an id \\, and \\\\ stand for a comma and a backslash."
  (let ((ids '())
        (id (make-string-output-stream))
        (i 0))
    (loop while (< i (length string))
          do (let ((c (char string i)))
               (cond ((char= c #\\)
                      (let ((next (and (< (1+ i) (length string)) (char string (1+ i)))))
                        (unless (member next '(#\, #\\))
                          (%svc-fail key "\\ escapes only a comma or a backslash"))
                        (write-char next id)
                        (incf i 2)))
                     ((char= c #\,)
                      (push (get-output-stream-string id) ids)
                      (incf i))
                     (t (write-char c id)
                        (incf i)))))
    (push (get-output-stream-string id) ids)
    (nreverse ids)))

(defun %parse-mandatory (key o)
  (mapcar (lambda (text)
            (or (%svc-key-name text) (%svc-fail key "~s names no key" text)))
          (%split-commas (%svc-value-string key o))))

(defun %parse-alpn (key o) (%split-alpn key (%svc-value-string key o)))

(defun %parse-flag (key o)
  (when o (%svc-fail key "takes no value"))
  t)

(defun %parse-port (key o)
  (let ((w (%svc-value-string key o)))
    (unless (and (plusp (length w)) (every (lambda (c) (char<= #\0 c #\9)) w))
      (%svc-fail key "~s is not a decimal number" w))
    (parse-integer w)))

(defun %parse-hints (key o)
  ;; address texts: the key's COERCE parses them
  (%split-commas (%svc-value-string key o)))

(defun %parse-ech (key o)
  (let ((w (%svc-value-string key o)))
    (handler-case (coerce (encoding-protocol:decode w :encoding :base64) 'octets)
      (encoding-protocol:encoding-error (c)
        (error 'dns-syntax-error :cause c
                                 :message (%text "ech SvcParam: ~s is not base64" w))))))

(defun %parse-dohpath (key o)
  (unless o (%svc-fail key "needs a value"))
  (handler-case (encoding-protocol:decode-utf-8-strict o)
    (encoding-protocol:encoding-error (c)
      (error 'dns-syntax-error :cause c :message "dohpath SvcParam is not UTF-8"))))

(defun %parse-generic (key o)
  ;; a bare key: the empty value
  (declare (ignore key))
  (or o (make-array 0 :element-type '(unsigned-byte 8))))

;;; Value shapes, by key.

(%define-svc-key :mandatory 0
  :read (lambda (rd length)
          (when (or (zerop length) (oddp length))
            (%bad rd "mandatory SvcParam of ~d octet~:p: not a non-empty even length" length))
          (loop with last = -1
                while (< (%reader-pos rd) (%reader-end rd))
                collect (let ((code (%u16 rd)))
                          (cond ((zerop code) (%bad rd "mandatory SvcParam lists mandatory"))
                                ((<= code last)
                                 (%bad rd "mandatory SvcParam key ~d after ~d: keys must increase"
                                       code last)))
                          (setf last code)
                          (%svc-key-name code))))
  :write (lambda (w v) (dolist (key v) (%w16 w (%svc-key-code key))))
  :text (lambda (v) (%join-octets (mapcar #'%svc-key-text v)))
  :parse
  #'%parse-mandatory
  :coerce (lambda (v)
            (if (%proper-list-p v)
                (let ((keys (mapcar (lambda (k) (or (%svc-key-name k) k)) v)))
                  (if (every #'%svc-canonical-key-p keys)
                      (stable-sort keys #'< :key #'%svc-key-code)
                      keys))
                v))
  :valid (lambda (v)
           (and (consp v) (%proper-list-p v)
                (every #'%svc-canonical-key-p v)
                (not (member :mandatory v))
                (%strictly-increasing-p (mapcar #'%svc-key-code v)))))

(%define-svc-key :alpn 1
  ;; ids as strings, one character per octet (as TXT-STRINGS): any id round-trips
  :read (lambda (rd length)
          (when (zerop length) (%bad rd "alpn SvcParam is empty"))
          (loop while (< (%reader-pos rd) (%reader-end rd))
                collect (let ((n (%u8 rd)))
                          (when (zerop n) (%bad rd "empty alpn id"))
                          (map 'string #'code-char (%octets rd n)))))
  :write (lambda (w v)
           (dolist (id v)
             (let ((o (%to-octets id)))
               (%w8 w (length o))
               (%wbytes w o))))
  ;; RFC 9460 Appendix A.1: "," and "\" escaped inside an id, ids joined with ","
  :text (lambda (v)
          (let ((out (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0)))
            (loop for (id . more) on v
                  do (loop for b across (%to-octets id)
                           do (when (or (= b 44) (= b 92)) (vector-push-extend 92 out))
                              (vector-push-extend b out))
                     (when more (vector-push-extend 44 out)))
            out))
  :parse
  #'%parse-alpn
  :coerce (lambda (v)
            (if (%proper-list-p v)
                (mapcar (lambda (id) (if (%octet-vector-p id) (map 'string #'code-char id) id)) v)
                v))
  :valid (lambda (v)
           (and (consp v) (%proper-list-p v)
                (every (lambda (id)
                         (and (stringp id) (<= 1 (length id) 255)
                              (every (lambda (c) (< (char-code c) 256)) id)))
                       v))))

(flet ((flag (keyword code)
         (%define-svc-key keyword code
           ;; no value: anything in it is left over
           :read (lambda (rd length) (declare (ignore rd length)) t)
           :write (lambda (w v) (declare (ignore w v)))
           :text (constantly nil)
           :parse
           #'%parse-flag
           :coerce (lambda (v) (if (null v) t v))
           :valid (lambda (v) (eq v t)))))
  (flag :no-default-alpn 2)
  (flag :ohttp 8))

(%define-svc-key :port 3
  :read (lambda (rd length) (declare (ignore length)) (%u16 rd))
  :write (lambda (w v) (%w16 w v))
  :text (lambda (v) (%to-octets (princ-to-string v)))
  :parse
  #'%parse-port
  :valid (lambda (v) (typep v 'u16)))

(flet ((hint (keyword code size type)
         (%define-svc-key keyword code
           :read (lambda (rd length)
                   (when (zerop length) (%bad rd "~(~a~) SvcParam is empty" keyword))
                   (loop collect (ip-protocol:ip-from-octets (%octets rd size))
                         while (< (%reader-pos rd) (%reader-end rd))))
           :write (lambda (w v) (dolist (a v) (%wbytes w (ip-protocol:ip-octets a))))
           :text (lambda (v) (%join-octets (mapcar #'ip-protocol:ip-string v)))
           :parse
           #'%parse-hints
           :coerce (lambda (v)
                     (if (%proper-list-p v)
                         (mapcar (lambda (a)
                                   (if (stringp a)
                                       (handler-case (ip-protocol:parse-ip a)
                                         (ip-protocol:ip-error (c)
                                           (error 'dns-syntax-error
                                                  :cause c
                                                  :message (%text "~(~a~) ~s is not an IP address" keyword a))))
                                       a))
                                 v)
                         v))
           :valid (lambda (v)
                    (and (consp v) (%proper-list-p v)
                         (every (lambda (a) (typep a type)) v))))))
  (hint :ipv4hint 4 4 'ip-protocol:ipv4-address)
  (hint :ipv6hint 6 16 'ip-protocol:ipv6-address))

(defun %ech-config-list-p (o)
  "O holds an ECHConfigList: a 2-octet length prefix that matches the rest."
  (and (>= (length o) 2)
       (= (- (length o) 2) (logior (ash (aref o 0) 8) (aref o 1)))))

(%define-svc-key :ech 5
  :read (lambda (rd length)
          (declare (ignore length))
          (let ((at (%reader-pos rd))
                (o (%read-rest rd)))
            (unless (%ech-config-list-p o)
              (setf (%reader-pos rd) at)
              (%bad rd "ech SvcParam of ~d octet~:p is not an ECHConfigList" (length o)))
            o))
  :write (lambda (w v) (%wbytes w v))
  :text (lambda (v) (%to-octets (encoding-protocol:encode v :encoding :base64)))
  :parse
  #'%parse-ech
  :coerce (lambda (v) (if (%octet-vector-p v) (coerce v 'octets) v))
  :valid (lambda (v) (and (typep v 'octets) (%ech-config-list-p v))))

(%define-svc-key :dohpath 7
  :read (lambda (rd length)
          (declare (ignore length))
          (let ((at (%reader-pos rd)))
            (handler-case (encoding-protocol:decode-utf-8-strict (%read-rest rd))
              (encoding-protocol:encoding-error (c)
                (error 'dns-format-error :offset at :cause c
                                         :message "dohpath SvcParam is not UTF-8")))))
  :write (lambda (w v) (%wbytes w (coerce (encoding-protocol:encode-utf-8 v) 'octets)))
  :text (lambda (v) (encoding-protocol:encode-utf-8 v))
  :parse
  #'%parse-dohpath
  :valid #'stringp)

(setf *generic-svc-entry*
      (%make-svc-entry nil nil
                       (lambda (rd length) (declare (ignore length)) (%read-rest rd))
                       (lambda (w v) (%wbytes w v))
                       ;; an empty value prints as a bare key, as in dnspython
                       (lambda (v) (and (plusp (length v)) v))
                       #'%parse-generic
                       (lambda (v)
                         (cond ((stringp v) (%to-octets v))
                               ((%octet-vector-p v) (coerce v 'octets))
                               (t v)))
                       (lambda (v) (typep v 'octets))))

;;; --- SvcParams --------------------------------------------------------------

(defun %read-svc-value (rd key length)
  "Read KEY's value of LENGTH octets, which it must use exactly."
  (%need rd length)
  (let* ((end (+ (%reader-pos rd) length))
         (saved (%reader-end rd))
         (value (progn (setf (%reader-end rd) end)
                       (unwind-protect (funcall (%svc-entry-read (%svc-key-entry key)) rd length)
                         (setf (%reader-end rd) saved)))))
    (unless (= (%reader-pos rd) end)
      (%bad rd "SvcParam ~a has ~d octet~:p left over" (%svc-key-text key) (- end (%reader-pos rd))))
    value))

(defun %read-svc-params (rd)
  (let ((params '())
        (last -1))
    (loop while (< (%reader-pos rd) (%reader-end rd))
          do (let* ((at (%reader-pos rd))
                    (code (%u16 rd))
                    (length (%u16 rd))
                    (key (%svc-key-name code)))
               (unless (> code last)
                 (setf (%reader-pos rd) at)
                 (%bad rd "SvcParam key ~d after key ~d: keys must increase" code last))
               (setf last code)
               (push (cons key (%read-svc-value rd key length)) params)))
    (setf params (nreverse params))
    ;; RFC 9460 §8: every mandatory key is in the record
    (dolist (key (cdr (assoc :mandatory params)) params)
      (unless (assoc key params)
        (%bad rd "mandatory SvcParam key ~a is not in the record" (%svc-key-text key))))))

(defun %write-svc-params (w params)
  (loop for (key . value) in params
        do (%w16 w (%svc-key-code key))
           (let ((at (%wpos w)))
             (%w16 w 0)
             (funcall (%svc-entry-write (%svc-key-entry key)) w value)
             (let ((length (- (%wpos w) at 2))
                   (buf (%writer-buf w)))
               (when (> length #xFFFF)
                 (error 'dns-syntax-error
                        :message (format nil "SvcParam ~a: value longer than 65535 octets"
                                         (%svc-key-text key))))
               (setf (aref buf at) (ldb (byte 8 8) length)
                     (aref buf (1+ at)) (ldb (byte 8 0) length))))))

(defun %svc-params-valid-p (params)
  "True when PARAMS is an alist the encoder can write: known keys (codes for the
others) in increasing order, each value one its key allows, every mandatory key present."
  (and (%proper-list-p params)
       (every #'consp params)
       (every (lambda (cell) (%svc-canonical-key-p (car cell))) params)
       (%strictly-increasing-p (mapcar (lambda (cell) (%svc-key-code (car cell))) params))
       (every (lambda (cell)
                (funcall (%svc-entry-valid (%svc-key-entry (car cell))) (cdr cell)))
              params)
       (every (lambda (key) (assoc key params)) (cdr (assoc :mandatory params)))))

(defun %coerce-svc-params (params)
  "MAKE-RECORD's PARAMS: keys made canonical, values coerced, sorted by key code.
What cannot be placed is left as given, for the encoder to refuse."
  (if (not (and (%proper-list-p params) (every #'consp params)))
      params
      (let ((cells (mapcar (lambda (cell)
                             (let ((key (%svc-key-name (car cell))))
                               (if key
                                   (cons key (funcall (%svc-entry-coerce (%svc-key-entry key))
                                                      (cdr cell)))
                                   (cons (car cell) (cdr cell)))))
                           params)))
        (if (every (lambda (cell) (%svc-canonical-key-p (car cell))) cells)
            (stable-sort cells #'< :key (lambda (cell) (%svc-key-code (car cell))))
            cells))))

(defun %svc-params-text (params)
  "dnspython's to_text(): key=\"value\" …, valueless keys bare."
  (if (not (%svc-params-valid-p params))
      (prin1-to-string params)
      (format nil "~{~a~^ ~}"
              (loop for (key . value) in params
                    for octets = (funcall (%svc-entry-text (%svc-key-entry key)) value)
                    collect (if octets
                                (with-output-to-string (s)
                                  (write-string (%svc-key-text key) s)
                                  (write-char #\= s)
                                  (%quote-string octets s))
                                (%svc-key-text key))))))

(defun %scan-svc-param (s seen)
  "One key or key=value word → (values key value-before-coerce). A key in SEEN is refused."
  (let* ((text (%scanner-text s))
         (start (%scanner-pos s))
         (end (or (position-if-not (lambda (c)
                                     (or (char<= #\a c #\z) (char<= #\A c #\Z)
                                         (char<= #\0 c #\9) (char= c #\-)))
                                   text :start start)
                  (length text)))
         (name (subseq text start end))
         (key (%svc-key-name name)))
    (unless key
      (%scan-fail s "~s is not a SvcParam key"
                  (subseq text start (or (position-if #'%blank-p text :start start) (length text)))))
    (when (member key seen)
      (%scan-fail s "SvcParam ~a given twice" (%svc-key-text key)))
    (setf (%scanner-pos s) end)
    (let ((parse (%svc-entry-parse (%svc-key-entry key)))
          (next (%scan-peek s)))
      (cond ((or (null next) (%blank-p next))
             (values key (funcall parse key nil)))
            ((char= next #\=)
             (incf (%scanner-pos s))
             (let ((after (%scan-peek s)))
               (when (or (null after) (%blank-p after))
                 (%scan-fail s "~a= has no value" name)))
             (values key (funcall parse key (%scan-string s))))
            (t (%scan-fail s "~s after SvcParam key ~a" next name))))))

(defun %scan-svc-params (s)
  "SvcParams text up to the end → an alist in the order given; a key twice is refused."
  (let ((params '()))
    (loop until (%scan-end-p s)
          do (multiple-value-bind (key value) (%scan-svc-param s (mapcar #'car params))
               (push (cons key value) params)))
    (nreverse params)))

(%define-field-kind :svc-params
  ;; the SvcParams up to the end of the RDATA
  :read #'%read-svc-params
  :write (lambda (w v &key compress)
           (declare (ignore compress))
           (%write-svc-params w v))
  :text #'%svc-params-text
  :parse
  #'%scan-svc-params
  :coerce #'%coerce-svc-params
  :valid #'%svc-params-valid-p
  :what "SvcParams: known keys (codes up to 65535 for others) in increasing order, each once, with a value its key allows, every mandatory key present")

;;; --- Records ----------------------------------------------------------------

(define-record-type svcb-record :svcb
  (priority :u16 :documentation "0: AliasMode; otherwise ServiceMode, lowest first.")
  (target :uncompressed-name :documentation "TargetName, no final dot (\".\" for the root).")
  (params :svc-params :initform '()
          :documentation "SvcParams: alist ((key . value) …) in key order; default none.")
  (:documentation "SVCB (RFC 9460). PARAMS keys are keywords (:MANDATORY :ALPN
:NO-DEFAULT-ALPN :PORT :IPV4HINT :ECH :IPV6HINT :DOHPATH :OHTTP), codes for others."))

(define-record-type https-record :https
  (:superclass svcb-record)
  (:documentation "HTTPS (RFC 9460 §9): SVCB for https URLs."))

(defun svcb-alias-mode-p (record)
  "True when SVCB-RECORD is in AliasMode (priority 0)."
  (eql 0 (svcb-priority record)))

(defun svcb-param (record key)
  "RECORD's value for SvcParam KEY (a keyword, a code, or text such as \"alpn\",
\"ALPN\", \"key667\") → (values value present-p). A KEY that names no key signals
DNS-SYNTAX-ERROR."
  (let* ((name (or (%svc-key-name key)
                   (error 'dns-syntax-error
                          :message (%text "~s does not name a SvcParam key" key))))
         (cell (assoc name (svcb-params record))))
    (if cell (values (cdr cell) t) (values nil nil))))

(defmethod rdata-text ((r svcb-record))
  ;; no trailing space when there are no params
  (flet ((field (slot kind)
           (if (slot-boundp r slot)
               (funcall (%field-kind-text (%field-kind kind)) (slot-value r slot))
               "?")))
    (let ((params (field 'params :svc-params)))
      (format nil "~a ~a~:[ ~a~;~]"
              (field 'priority :u16) (field 'target :uncompressed-name)
              (string= params "") params))))
