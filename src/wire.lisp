(in-package #:dns-protocol)

;;;; Wire format. Decoding treats every octet as untrusted: each read is
;;;; bounds-checked, compression pointers must point strictly backward (so
;;;; they cannot loop), labels and names keep their limits, RDATA must be used
;;;; exactly, and nothing may follow the last record.

;;; --- reader -----------------------------------------------------------------------

(defstruct (%reader (:constructor %make-reader (buf end)))
  (buf nil :type octets)
  (pos 0 :type fixnum)
  (end 0 :type fixnum))

(defun %bad (r fmt &rest args)
  (error 'dns-format-error :offset (and r (%reader-pos r))
                           :message (apply #'format nil fmt args)))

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

(defun %read-labels (r)
  "Read a possibly compressed name at the reader's position → labels."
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

;;; --- writer -----------------------------------------------------------------------

(defstruct (%writer (:constructor %make-writer ()))
  (buf (make-array 512 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
  (names (make-hash-table :test 'equalp)))

(defun %w8 (w b) (vector-push-extend b (%writer-buf w)))
(defun %w16 (w n) (%w8 w (ldb (byte 8 8) n)) (%w8 w (ldb (byte 8 0) n)))
(defun %w32 (w n) (%w16 w (ldb (byte 16 16) n)) (%w16 w (ldb (byte 16 0) n)))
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

(defmethod %write-rdata ((r a-record) w)
  (%w32 w (ip-protocol:ip-integer (record-address r))))
(defmethod %read-rdata ((r a-record) rd length)
  (unless (= length 4) (%bad rd "A RDATA of ~d octets" length))
  (setf (record-address r) (make-instance 'ip-protocol:ipv4-address :value (%u32 rd))))

(defmethod %write-rdata ((r aaaa-record) w)
  (let ((v (ip-protocol:ip-integer (record-address r))))
    (loop for i from 15 downto 0 do (%w8 w (ldb (byte 8 (* 8 i)) v)))))
(defmethod %read-rdata ((r aaaa-record) rd length)
  (unless (= length 16) (%bad rd "AAAA RDATA of ~d octets" length))
  (setf (record-address r)
        (make-instance 'ip-protocol:ipv6-address
                       :value (loop with v = 0 repeat 16
                                    do (setf v (logior (ash v 8) (%u8 rd)))
                                    finally (return v)))))

(defmethod %write-rdata ((r name-record) w)
  (%write-name w (record-target r)))
(defmethod %read-rdata ((r name-record) rd length)
  (declare (ignore length))
  (setf (record-target r) (%read-name rd)))

(defmethod %write-rdata ((r mx-record) w)
  (%w16 w (mx-preference r))
  (%write-name w (mx-exchange r)))
(defmethod %read-rdata ((r mx-record) rd length)
  (declare (ignore length))
  (setf (mx-preference r) (%u16 rd)
        (mx-exchange r) (%read-name rd)))

(defmethod %write-rdata ((r srv-record) w)
  (%w16 w (srv-priority r)) (%w16 w (srv-weight r)) (%w16 w (srv-port r))
  ;; RFC 2782: the target is not compressed
  (%write-name w (srv-target r) :compress nil))
(defmethod %read-rdata ((r srv-record) rd length)
  (declare (ignore length))
  (setf (srv-priority r) (%u16 rd) (srv-weight r) (%u16 rd) (srv-port r) (%u16 rd)
        (srv-target r) (%read-name rd)))

(defmethod %write-rdata ((r soa-record) w)
  (%write-name w (soa-mname r))
  (%write-name w (soa-rname r))
  (dolist (f (list #'soa-serial #'soa-refresh #'soa-retry #'soa-expire #'soa-minimum))
    (%w32 w (funcall f r))))
(defmethod %read-rdata ((r soa-record) rd length)
  (declare (ignore length))
  (setf (soa-mname r) (%read-name rd) (soa-rname r) (%read-name rd)
        (soa-serial r) (%u32 rd) (soa-refresh r) (%u32 rd) (soa-retry r) (%u32 rd)
        (soa-expire r) (%u32 rd) (soa-minimum r) (%u32 rd)))

(defmethod %write-rdata ((r txt-record) w)
  (dolist (o (txt-data r))
    (unless (< (length o) 256)
      (error 'dns-syntax-error :message "TXT string longer than 255 octets"))
    (%w8 w (length o))
    (%wbytes w o)))
(defmethod %read-rdata ((r txt-record) rd length)
  (when (zerop length) (%bad rd "empty TXT RDATA"))
  (setf (txt-data r)
        (loop while (< (%reader-pos rd) (%reader-end rd))
              collect (%octets rd (%u8 rd)))))

(defmethod %write-rdata ((r generic-record) w)
  (%wbytes w (record-data r)))
(defmethod %read-rdata ((r generic-record) rd length)
  (setf (record-data r) (%octets rd length)))

;;; --- records and messages ---------------------------------------------------------

(defun %write-record (w r)
  (%write-name w (record-name r))
  (%w16 w (rr-type-code (record-type r)))
  (%w16 w (rr-class-code (record-class r)))
  (%w32 w (record-ttl r))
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
  (%w16 w (logior (dns-edns-flags edns) (if (dns-edns-dnssec-ok edns) #x8000 0)))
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
    (%w16 w (logior (if (dns-message-qr m) #x8000 0)
                    (ash (opcode-code (dns-message-opcode m)) 11)
                    (if (dns-message-aa m) #x0400 0)
                    (if (dns-message-tc m) #x0200 0)
                    (if (dns-message-rd m) #x0100 0)
                    (if (dns-message-ra m) #x0080 0)
                    (if (dns-message-ad m) #x0020 0)
                    (if (dns-message-cd m) #x0010 0)
                    (ldb (byte 4 0) rcode)))
    (%w16 w (length (dns-message-questions m)))
    (%w16 w (length (dns-message-answers m)))
    (%w16 w (length (dns-message-authority m)))
    (%w16 w (+ (length (dns-message-additional m)) (if edns 1 0)))
    (dolist (q (dns-message-questions m))
      (%write-name w (dns-question-name q))
      (%w16 w (rr-type-code (dns-question-type q)))
      (%w16 w (rr-class-code (dns-question-class q))))
    (dolist (r (dns-message-answers m)) (%write-record w r))
    (dolist (r (dns-message-authority m)) (%write-record w r))
    (dolist (r (dns-message-additional m)) (%write-record w r))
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
                                 :dnssec-ok (logbitp 15 ttl)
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
           (qd (%u16 r)) (an (%u16 r)) (ns (%u16 r)) (ar (%u16 r))
           (edns nil)
           (high-rcode 0))
      ;; cheap bound before allocating: a question takes ≥ 5 octets, a record ≥ 11
      (when (> (+ (* 5 qd) (* 11 (+ an ns ar))) (- (length buf) 12))
        (%bad r "section counts (~d ~d ~d ~d) do not fit in ~d octets"
              qd an ns ar (length buf)))
      (let* ((questions (loop repeat qd
                              collect (let ((name (%read-name r)))
                                        (%make-dns-question name (rr-type-keyword (%u16 r))
                                                            (rr-class-keyword (%u16 r))))))
             (answers '()) (authority '()) (additional '()))
        (flet ((section (count where)
                 (loop repeat count
                       for at = (%reader-pos r)
                       collect (multiple-value-bind (rec opt high) (%read-record r)
                                 (if (eq rec :opt)
                                     (progn
                                       (unless (eq where :additional)
                                         (setf (%reader-pos r) at)
                                         (%bad r "OPT record outside the additional section"))
                                       (when edns
                                         (setf (%reader-pos r) at)
                                         (%bad r "more than one OPT record"))
                                       (setf edns opt high-rcode high)
                                       nil)
                                     rec)))))
          (setf answers (section an :answer)
                authority (section ns :authority)
                additional (remove nil (section ar :additional))))
        (unless (= (%reader-pos r) (length buf))
          (%bad r "~d octet~:p after the last record" (- (length buf) (%reader-pos r))))
        (make-dns-message
         :id id
         :qr (logbitp 15 flags)
         :opcode (opcode-keyword (ldb (byte 4 11) flags))
         :aa (logbitp 10 flags) :tc (logbitp 9 flags) :rd (logbitp 8 flags)
         :ra (logbitp 7 flags) :ad (logbitp 5 flags) :cd (logbitp 4 flags)
         :rcode (rcode-keyword (logior (ash high-rcode 4) (ldb (byte 4 0) flags)))
         :questions questions :answers answers :authority authority
         :additional additional :edns edns)))))
