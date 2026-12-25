(in-package #:dns-protocol)

;;;; Wire format. Decoding treats every octet as untrusted: each read is
;;;; bounds-checked, compression pointers must point strictly backward (so
;;;; they cannot loop), labels and names keep their limits, RDATA must be used
;;;; exactly, and nothing may follow the last record.

;;; --- reader -----------------------------------------------------------------------

(defstruct (%reader (:constructor %make-reader (buf end)))
  (buf nil :type octets)
  (pos 0 :type fixnum)
  (end 0 :type fixnum)
  ;; NIL: no message around the data, so no name may be compressed
  (pointers t :type boolean))

(defun %bad (r fmt &rest args)
  (error 'dns-format-error :offset (and r (%reader-pos r))
                           :message (apply #'%text fmt args)))

(defun %need (r n)
  (when (> (+ (%reader-pos r) n) (%reader-end r))
    (%bad r "~d octet~:p needed, ~d left" n (- (%reader-end r) (%reader-pos r)))))

(defun %u8 (r)
  (%need r 1)
  (prog1 (aref (%reader-buf r) (%reader-pos r)) (incf (%reader-pos r))))

(defun %u16 (r)
  (%need r 2)
  (let ((b (%reader-buf r)) (p (%reader-pos r)))
    (setf (%reader-pos r) (+ p 2))
    (logior (ash (aref b p) 8) (aref b (1+ p)))))

(defun %u32 (r)
  (logior (ash (%u16 r) 16) (%u16 r)))

(defun %octets (r n)
  (%need r n)
  (let ((p (%reader-pos r)))
    (setf (%reader-pos r) (+ p n))
    (subseq (%reader-buf r) p (+ p n))))

(defun %read-labels (r &key (pointers t))
  "Read a possibly compressed name at the reader's position → labels. With POINTERS
NIL a compression pointer is malformed (SVCB's TargetName, RFC 9460 §2.2)."
  (let* ((buf (%reader-buf r))
         (msg-end (length buf))
         (pos (%reader-pos r))
         (lowest pos)                   ; every pointer must go below this
         (limit (%reader-end r))        ; bound for the current run of labels
         (jumped nil)
         (wire-length 1)
         (labels '()))
    (loop
      (when (>= pos limit)
        (%bad r "name runs past the end"))
      (let ((len (aref buf pos)))
        (case (ldb (byte 2 6) len)
          (0
           (when (zerop len)
             (unless jumped (setf (%reader-pos r) (1+ pos)))
             (return (nreverse labels)))
           (when (> (+ pos 1 len) limit)
             (%bad r "label runs past the end"))
           (incf wire-length (1+ len))
           (when (> wire-length +max-name-length+)
             (%bad r "name longer than 255 octets"))
           (push (subseq buf (1+ pos) (+ pos 1 len)) labels)
           (incf pos (1+ len)))
          (3
           (unless (and pointers (%reader-pointers r))
             (%bad r (if pointers
                         "compression pointer in RDATA with no message around it"
                         "compression pointer in a name that is never compressed")))
           (when (> (+ pos 2) limit)
             (%bad r "compression pointer runs past the end"))
           (let ((target (logior (ash (ldb (byte 6 0) len) 8) (aref buf (1+ pos)))))
             (unless (< target lowest)
               (%bad r "compression pointer to ~d does not point backward" target))
             (unless jumped
               (setf (%reader-pos r) (+ pos 2)
                     jumped t))
             (setf lowest target
                   pos target
                   limit msg-end)))
          (t (%bad r "label type ~b is not supported" (ldb (byte 2 6) len))))))))

(defun %read-name (r)
  (labels-name (%read-labels r)))

(defun %read-rest (r)
  "The octets up to the reader's end."
  (%octets r (- (%reader-end r) (%reader-pos r))))

(defun %read-character-strings (r)
  "One or more <character-string>s up to the reader's end."
  (when (= (%reader-pos r) (%reader-end r))
    (%bad r "no character-string in the RDATA"))
  (loop while (< (%reader-pos r) (%reader-end r))
        collect (%octets r (%u8 r))))

;;; --- writer -----------------------------------------------------------------------

(defstruct (%writer (:constructor %make-writer ()))
  (buf (make-array 512 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
  (names (make-hash-table :test 'equalp)))

(defun %w8 (w b)
  (unless (typep b '(unsigned-byte 8))
    (error 'dns-syntax-error :message (%text "~s does not fit in one octet" b)))
  (vector-push-extend b (%writer-buf w)))
(defun %w16 (w n)
  (unless (typep n 'u16)
    (error 'dns-syntax-error :message (%text "~s does not fit in 16 bits" n)))
  (%w8 w (ldb (byte 8 8) n)) (%w8 w (ldb (byte 8 0) n)))
(defun %w32 (w n)
  (unless (typep n 'u32)
    (error 'dns-syntax-error :message (%text "~s does not fit in 32 bits" n)))
  (%w16 w (ldb (byte 16 16) n)) (%w16 w (ldb (byte 16 0) n)))
(defun %wbytes (w octets) (loop for b across octets do (%w8 w b)))
(defun %wpos (w) (fill-pointer (%writer-buf w)))

(defun %write-name (w name &key (compress t))
  "Write NAME. With COMPRESS a known suffix becomes a pointer (suffixes compare
ignoring ASCII case, as in BIND and dnspython)."
  (let ((labels (name-labels name)))
    (loop for tail on labels
          for key = (mapcar (lambda (l) (map 'octets #'%down l)) tail)
          do (let ((known (and compress (gethash key (%writer-names w)))))
               (when known
                 (%w16 w (logior #xC000 known))
                 (return-from %write-name)))
             (when (and compress (< (%wpos w) #x4000))
               (setf (gethash key (%writer-names w)) (%wpos w)))
             (%w8 w (length (first tail)))
             (%wbytes w (first tail)))
    (%w8 w 0)))

;;; --- RDATA ------------------------------------------------------------------------

(defgeneric %write-rdata (record writer))
(defgeneric %read-rdata (record reader length)
  (:documentation "Fill RECORD's data slots from READER (LENGTH octets)."))

(defmethod %write-rdata ((r dns-record) w)
  (loop for (slot kind-name nil compress) in (%record-layout r)
        for kind = (%field-kind kind-name)
        do (unless (slot-boundp r slot)
             (error 'dns-syntax-error
                    :message (format nil "~a record ~a has no ~(~a~)"
                                     (rr-type-text (record-type r)) (record-name r) slot)))
           (let ((value (slot-value r slot)))
             (unless (funcall (%field-kind-valid kind) value)
               (error 'dns-syntax-error
                      :message (format nil "~a record ~a: ~(~a~) ~a is not ~a"
                                       (rr-type-text (record-type r)) (record-name r) slot
                                       (if (typep value 'ip-protocol:ip-address)
                                           (ip-protocol:ip-string value)
                                           (%text "~s" value))
                                       (%field-kind-what kind))))
             (funcall (%field-kind-write kind) w value :compress compress))))
(defmethod %read-rdata ((r dns-record) rd length)
  (let* ((layout (%record-layout r))
         (kinds (mapcar (lambda (f) (%field-kind (second f))) layout))
         (sizes (mapcar #'%field-kind-size kinds)))
    (when (and sizes (every #'identity sizes) (/= length (reduce #'+ sizes)))
      (%bad rd "~a RDATA of ~d octets" (rr-type-text (record-type r)) length))
    (loop for (slot) in layout
          for kind in kinds
          do (setf (slot-value r slot) (funcall (%field-kind-read kind) rd)))))

(defun %record-from-rdata (class-name type name ttl rr-class octets)
  "A record of CLASS-NAME from RDATA OCTETS alone, decoded as DECODE-MESSAGE decodes
RDATA: offsets count from the RDATA's start, and any compression pointer is malformed."
  (let* ((buf (coerce octets 'octets))
         (length (length buf))
         (rd (%make-reader buf length))
         (record (make-instance class-name :name name :rr-type type :ttl ttl
                                           :rr-class rr-class)))
    (setf (%reader-pointers rd) nil)
    (%read-rdata record rd length)
    (unless (= (%reader-pos rd) length)
      (%bad rd "~a RDATA has ~d octet~:p left over" type (- length (%reader-pos rd))))
    record))

;;; --- records and messages ---------------------------------------------------------

(defun %write-record (w r)
  (%write-name w (record-name r))
  (%w16 w (rr-type-code (record-type r)))
  (%w16 w (rr-class-code (record-class r)))
  (let ((ttl (record-ttl r)))
    (unless (typep ttl 'u32)
      (error 'dns-syntax-error
             :message (%text "~a record ~a: TTL ~s is not an integer from 0 to 4294967295"
                             (rr-type-text (record-type r)) (record-name r) ttl)))
    (%w32 w ttl))
  (let ((at (%wpos w)))
    (%w16 w 0)
    (%write-rdata r w)
    (let ((len (- (%wpos w) at 2))
          (buf (%writer-buf w)))
      (when (> len #xFFFF)
        (error 'dns-syntax-error :message "RDATA longer than 65535 octets"))
      (setf (aref buf at) (ldb (byte 8 8) len)
            (aref buf (1+ at)) (ldb (byte 8 0) len)))))

(defun %write-opt (w edns rcode)
  (%w8 w 0)
  (%w16 w 41)
  (%w16 w (dns-edns-udp-size edns))
  (%w8 w (ash rcode -4))
  (%w8 w (dns-edns-version edns))
  (%w16 w (dns-edns-flags edns))
  (%w16 w (loop for (nil . data) in (dns-edns-options edns) sum (+ 4 (length data))))
  (loop for (code . data) in (dns-edns-options edns)
        do (%w16 w code) (%w16 w (length data)) (%wbytes w data)))

(defun encode-message (message)
  "MESSAGE → octets (names compressed)."
  (let* ((w (%make-writer))
         (m message)
         (rcode (rcode-code (dns-message-rcode m)))
         (edns (dns-message-edns m)))
    (when (and (> rcode 15) (null edns))
      (error 'dns-syntax-error :message "an extended rcode needs EDNS"))
    (%w16 w (dns-message-id m))
    (%w16 w (logior (%flags-word m)
                    (ash (opcode-code (dns-message-opcode m)) 11)
                    (ldb (byte 4 0) rcode)))
    (%w16 w (length (dns-message-questions m)))
    (loop for (nil accessor initarg) in *sections*
          do (%w16 w (+ (length (funcall accessor m))
                        (if (and edns (eq initarg :additional)) 1 0))))
    (dolist (q (dns-message-questions m))
      (%write-name w (dns-question-name q))
      (%w16 w (rr-type-code (dns-question-type q)))
      (%w16 w (rr-class-code (dns-question-class q))))
    (loop for (nil accessor) in *sections*
          do (dolist (r (funcall accessor m)) (%write-record w r)))
    (when edns (%write-opt w edns rcode))
    (when (> (%wpos w) #xFFFF)
      (error 'dns-syntax-error :message "message longer than 65535 octets"))
    (coerce (%writer-buf w) 'octets)))

(defun %read-record (r)
  "→ a record, or (values :opt edns-without-rcode high-rcode-bits) for OPT."
  (let* ((owner-at (%reader-pos r))
         (labels (%read-labels r))
         (code (%u16 r))
         (class (%u16 r))
         (ttl (%u32 r))
         (length (%u16 r)))
    (%need r length)
    (when (= code 41)
      (unless (null labels)
        (setf (%reader-pos r) owner-at)
        (%bad r "OPT record owner is not the root"))
      (let ((opt-end (+ (%reader-pos r) length))
            (options '()))
        (loop while (< (%reader-pos r) opt-end)
              do (let* ((ocode (%u16 r)) (olen (%u16 r)))
                   (when (> (+ (%reader-pos r) olen) opt-end)
                     (%bad r "EDNS option runs past the OPT record"))
                   (push (cons ocode (%octets r olen)) options)))
        (return-from %read-record
          (values :opt
                  (make-dns-edns :udp-size class
                                 :version (ldb (byte 8 16) ttl)
                                 :flags (ldb (byte 16 0) ttl)
                                 :options (nreverse options))
                  (ldb (byte 8 24) ttl)))))
    (let* ((type (rr-type-keyword code))
           (record (make-instance (record-class-for type)
                                  :name (labels-name labels) :rr-type type
                                  :rr-class (rr-class-keyword class) :ttl ttl))
           (end (+ (%reader-pos r) length))
           (saved (%reader-end r)))
      (setf (%reader-end r) end)
      (unwind-protect (%read-rdata record r length)
        (setf (%reader-end r) saved))
      (unless (= (%reader-pos r) end)
        (%bad r "~a RDATA has ~d octet~:p left over" type (- end (%reader-pos r))))
      record)))

(defun decode-message (octets &key (max-size 65535))
  "OCTETS (one DNS message) → a DNS-MESSAGE. Anything malformed signals
DNS-FORMAT-ERROR with the octet offset; input longer than MAX-SIZE too."
  (let* ((buf (coerce octets 'octets))
         (r (%make-reader buf (length buf))))
    (when (> (length buf) max-size)
      (%bad nil "message of ~d octets is over the ~d limit" (length buf) max-size))
    (when (< (length buf) 12)
      (%bad r "message of ~d octets is shorter than the header" (length buf)))
    (let* ((id (%u16 r))
           (flags (%u16 r))
           (qd (%u16 r))
           (counts (loop repeat (length *sections*) collect (%u16 r)))
           (edns nil)
           (high-rcode 0))
      ;; cheap bound before allocating: a question takes ≥ 5 octets, a record ≥ 11
      (when (> (+ (* 5 qd) (* 11 (reduce #'+ counts))) (- (length buf) 12))
        (%bad r "section counts (~d~{ ~d~}) do not fit in ~d octets"
              qd counts (length buf)))
      (let ((questions (loop repeat qd
                             collect (let ((name (%read-name r)))
                                       (%make-dns-question name (rr-type-keyword (%u16 r))
                                                           (rr-class-keyword (%u16 r))))))
            (sections '()))
        (flet ((section (count where)
                 (loop repeat count
                       for at = (%reader-pos r)
                       for (rec opt high) = (multiple-value-list (%read-record r))
                       if (eq rec :opt)
                         do (unless (eq where :additional)
                              (setf (%reader-pos r) at)
                              (%bad r "OPT record outside the additional section"))
                            (when edns
                              (setf (%reader-pos r) at)
                              (%bad r "more than one OPT record"))
                            (setf edns opt high-rcode high)
                       else collect rec)))
          (loop for (nil nil initarg) in *sections*
                for count in counts
                do (setf sections (list* (section count initarg) initarg sections))))
        (unless (= (%reader-pos r) (length buf))
          (%bad r "~d octet~:p after the last record" (- (length buf) (%reader-pos r))))
        (apply #'make-dns-message
               :id id
               :opcode (opcode-keyword (ldb (byte 4 11) flags))
               :rcode (rcode-keyword (logior (ash high-rcode 4) (ldb (byte 4 0) flags)))
               :questions questions :edns edns
               (append (reverse sections) (%flags-initargs flags)))))))
