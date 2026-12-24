(in-package #:dns-protocol)

;;;; The answer cache (#9). An :AROUND method on RESOLVER-QUERY for every
;;;; DNS-RESOLVER with a cache. Entries hold the response's wire form, so a
;;;; hit decodes a fresh message: nothing is shared with any caller.
;;;; LRU through a use ring (O(1) per lookup and store); RFC 2308 negative
;;;; caching.

(defstruct (%entry (:constructor %make-entry (key octets lifetime stored warnings))
                   (:copier nil))
  (key nil :read-only t)
  (octets #() :type (simple-array (unsigned-byte 8) (*)) :read-only t)
  (lifetime 1 :type (integer 1) :read-only t)
  (stored 0 :type real :read-only t)
  (warnings '() :type list :read-only t)
  ;; the use list: a ring through the cache's sentinel, most recent first
  (prev nil)
  (next nil))

(defun %ring ()
  "An empty use list: a sentinel entry linked to itself."
  (let ((s (%make-entry nil (make-array 0 :element-type '(unsigned-byte 8)) 1 0 '())))
    (setf (%entry-prev s) s (%entry-next s) s)
    s))

(defun %unlink (e)
  (setf (%entry-next (%entry-prev e)) (%entry-next e)
        (%entry-prev (%entry-next e)) (%entry-prev e)
        (%entry-prev e) nil (%entry-next e) nil))

(defun %push-front (ring e)
  (setf (%entry-prev e) ring
        (%entry-next e) (%entry-next ring)
        (%entry-prev (%entry-next ring)) e
        (%entry-next ring) e))

(defun %monotonic-seconds ()
  (/ (get-internal-real-time) internal-time-units-per-second))

(defclass dns-cache ()
  ((max-entries :initarg :max-entries :initform 4096 :reader dns-cache-max-entries)
   (max-ttl :initarg :max-ttl :initform 86400 :reader dns-cache-max-ttl)
   (max-negative-ttl :initarg :max-negative-ttl :initform 10800
                     :reader dns-cache-max-negative-ttl)
   (clock :initarg :clock :initform nil)
   (lock :initform (concurrency-protocol:make-lock :name "dns-cache"))
   (table :initform (make-hash-table :test 'equal))
   (ring :initform (%ring))
   (hits :initform 0)
   (misses :initform 0))
  (:documentation "Answers kept by key (name, type, class, DO, CD) for their TTL.
LRU bound; safe to share between resolvers and threads."))

(defmethod initialize-instance :after ((c dns-cache) &key)
  (with-slots (max-entries max-ttl max-negative-ttl clock) c
    (check-type max-entries (integer 1))
    (check-type max-ttl (integer 0))
    (check-type max-negative-ttl (integer 0))
    (check-type clock (or null function symbol))
    (unless clock (setf clock #'%monotonic-seconds))))

(defmethod print-object ((c dns-cache) stream)
  (print-unreadable-object (c stream :type t :identity t)
    (format stream "~d/~d" (dns-cache-size c) (dns-cache-max-entries c))))

(defun make-dns-cache (&key (max-entries 4096) (max-ttl 86400) (max-negative-ttl 10800) clock)
  "A DNS-CACHE for at most MAX-ENTRIES answers. Positive lifetimes are capped
at MAX-TTL seconds, negative ones (NXDOMAIN, NODATA) at MAX-NEGATIVE-TTL.
CLOCK: a function of no arguments → seconds (a real); default monotonic.
Bad arguments signal TYPE-ERROR."
  (make-instance 'dns-cache :max-entries max-entries :max-ttl max-ttl
                            :max-negative-ttl max-negative-ttl :clock clock))

(defmacro %with-cache-lock ((cache) &body body)
  ;; Only table, tick and counter code inside: the lock is not recursive.
  `(concurrency-protocol:with-lock ((slot-value ,cache 'lock)) ,@body))

(defun dns-cache-size (cache)
  "Entries CACHE holds (expired ones too, until looked up or evicted)."
  (%with-cache-lock (cache) (hash-table-count (slot-value cache 'table))))

(defun dns-cache-hits (cache)
  "Queries CACHE answered."
  (%with-cache-lock (cache) (slot-value cache 'hits)))

(defun dns-cache-misses (cache)
  "Queries CACHE could not answer (absent or expired)."
  (%with-cache-lock (cache) (slot-value cache 'misses)))

(defun %now (cache)
  (funcall (slot-value cache 'clock)))

(defun %fold-name (name)
  "NAME normalised, ASCII letters downcased (RFC 4343)."
  (map 'string (lambda (ch) (if (char<= #\A ch #\Z) (char-downcase ch) ch))
       (normalize-name name)))

(defun %key (name type class &optional dnssec-ok checking-disabled)
  (list (%fold-name name) (rr-type-code type) (rr-class-code class)
        (and dnssec-ok t) (and checking-disabled t)))

(defun %cache-key (message)
  "Key of MESSAGE's only question with its DO and CD bits, or NIL: pass through,
uncounted."
  (let ((questions (dns-message-questions message))
        (edns (dns-message-edns message)))
    (when (and (eq (dns-message-opcode message) :query)
               questions (null (rest questions)))
      (let ((q (first questions)))
        (handler-case (%key (dns-question-name q) (dns-question-type q)
                            (dns-question-class q)
                            (and edns (or (dns-edns-dnssec-ok edns)
                                          (logbitp 15 (dns-edns-flags edns))))
                            (dns-message-cd message))
          (dns-syntax-error () nil))))))     ; the backend reports it its own way

(defun %ttl (record)                          ; RFC 2181 §8: top bit set = 0
  (let ((ttl (record-ttl record)))
    (if (typep ttl '(integer 0 #x7FFFFFFF)) ttl 0)))

(defun %cache-lifetime (cache response)
  "Seconds RESPONSE may be kept, or NIL. The only cacheability rule:
positive, negative (RFC 2308 §5) or none."
  (let ((rcode (dns-message-rcode response))
        (answers (dns-message-answers response)))
    (flet ((keep (seconds cap)
             (let ((s (min seconds cap))) (and (plusp s) s))))
      (cond ((dns-message-tc response) nil)
            ((and (eq rcode :noerror) answers)
             (keep (reduce #'min answers :key #'%ttl) (dns-cache-max-ttl cache)))
            ((member rcode '(:noerror :nxdomain))
             (let ((soa (find-if (lambda (r) (typep r 'soa-record))
                                 (dns-message-authority response))))
               (and soa (keep (min (%ttl soa) (soa-minimum soa))
                              (dns-cache-max-negative-ttl cache)))))))))

(defun %cache-lookup (cache key)
  "Count one hit or miss for KEY. → (values octets lifetime age warnings) on a
hit, else NIL."
  (let ((now (%now cache)))
    (%with-cache-lock (cache)
      (with-slots (table ring hits misses) cache
        (let ((entry (gethash key table)))
          (if entry
              (let ((age (max 0 (- now (%entry-stored entry)))))
                (cond ((< age (%entry-lifetime entry))
                       (incf hits)
                       (%unlink entry)
                       (%push-front ring entry)
                       (values (%entry-octets entry) (%entry-lifetime entry) age
                               (%entry-warnings entry)))
                      (t (%remove cache entry)
                         (incf misses)
                         nil)))
              (progn (incf misses) nil)))))))

(defun %remove (cache entry)
  "Under the lock: drop ENTRY from CACHE."
  (remhash (%entry-key entry) (slot-value cache 'table))
  (%unlink entry))

(defun %bad-hit (cache key)
  "KEY's stored answer did not decode: drop it and count the lookup as a miss."
  (%with-cache-lock (cache)
    (with-slots (table hits misses) cache
      (let ((entry (gethash key table)))
        (when entry (%remove cache entry)))
      (decf hits)
      (incf misses))))

(defun %hit-reply (octets lifetime age query)
  "A fresh reply to QUERY from stored OCTETS, TTLs reduced by AGE."
  (let ((reply (decode-message octets))
        (elapsed (floor age)))
    (setf (dns-message-id reply) (dns-message-id query)
          (dns-message-questions reply) (mapcar #'copy-dns-question
                                                (dns-message-questions query))
          (dns-message-rd reply) (dns-message-rd query)
          (dns-message-cd reply) (dns-message-cd query)
          (dns-message-aa reply) nil)       ; an answer from a cache is not authoritative
    (unless (dns-message-edns query)
      (setf (dns-message-edns reply) nil))
    (dolist (section (list (dns-message-answers reply) (dns-message-authority reply)
                           (dns-message-additional reply)))
      (dolist (r section)
        (setf (record-ttl r) (max 0 (- (min (%ttl r) lifetime) elapsed)))))
    reply))

(defun %storable-octets (response)
  "RESPONSE's wire form, EDNS options dropped (they belong to one exchange).
NIL when the codec refuses it."
  (let ((copy (copy-dns-message response)))
    (when (dns-message-edns copy)
      (setf (dns-message-edns copy) (copy-dns-edns (dns-message-edns copy))
            (dns-edns-options (dns-message-edns copy)) '()))
    (handler-case (coerce (encode-message copy) '(simple-array (unsigned-byte 8) (*)))
      (dns-syntax-error () nil))))

(defun %make-room (cache)
  "Under the lock, table full: drop the least recently used entry."
  (let ((last (%entry-prev (slot-value cache 'ring))))
    (unless (eq last (slot-value cache 'ring))
      (%remove cache last))))

(defun %cache-store (cache key response &optional warnings)
  (let ((lifetime (%cache-lifetime cache response)))
    (when lifetime
      (let ((octets (%storable-octets response))
            (now (%now cache)))
        (when octets
          (%with-cache-lock (cache)
            (with-slots (table ring max-entries) cache
              (let ((old (gethash key table)))
                (if old
                    (%remove cache old)
                    (when (>= (hash-table-count table) max-entries)
                      (%make-room cache))))
              (let ((entry (%make-entry key octets lifetime now warnings)))
                (setf (gethash key table) entry)
                (%push-front ring entry)))))))))

(defun dns-cache-flush (cache &key name type (class :in))
  "Remove entries from CACHE. No NAME: everything; NAME: every type and class
of NAME; NAME and TYPE: that name, type and CLASS (default :IN), whatever the
DO and CD bits. → number removed."
  (let ((key (and name type (subseq (%key name type class) 0 3)))
        (folded (and name (%fold-name name))))
    (%with-cache-lock (cache)
      (let ((table (slot-value cache 'table))
            (doomed '()))
        (if (null name)
            (prog1 (hash-table-count table)
              (clrhash table)
              (setf (slot-value cache 'ring) (%ring)))
            (progn
              (maphash (lambda (k e)
                         (when (if key
                                   (equal (subseq k 0 3) key)
                                   (string= (first k) folded))
                           (push e doomed)))
                       table)
              (dolist (e doomed) (%remove cache e))
              (length doomed)))))))

(defun %coerce-cache (value)
  (typecase value
    (null nil)
    ((eql t) (make-dns-cache))
    (dns-cache value)
    (t (error 'type-error :datum value :expected-type '(or boolean dns-cache)))))

(defmethod shared-initialize :after ((r dns-resolver) slot-names &key)
  (declare (ignore slot-names))
  (setf (slot-value r 'cache) (%coerce-cache (slot-value r 'cache))))

(defmethod (setf resolver-cache) :before (value (r dns-resolver))
  ;; a plain TYPE-ERROR: CHECK-TYPE's STORE-VALUE would not reach the primary writer
  (unless (typep value '(or null dns-cache))
    (error 'type-error :datum value :expected-type '(or null dns-cache))))

(defmethod resolver-query :around ((r dns-resolver) message)
  (let* ((cache (resolver-cache r))
         (key (and cache (%cache-key message))))
    (if (null key)
        (call-next-method)
        (multiple-value-bind (octets lifetime age warnings) (%cache-lookup cache key)
          (let ((reply (and octets
                            (handler-case (%hit-reply octets lifetime age message)
                              (dns-format-error () (%bad-hit cache key) nil)))))
            (if reply
                (progn (dolist (w warnings) (warn w))
                  reply)
                (let* ((seen '())
                       (response (handler-bind ((dns-privacy-downgrade
                                                  (lambda (w) (push w seen))))
                                   (call-next-method))))   ; no lock held here
                  (%cache-store cache key response (reverse seen))
                  response)))))))
