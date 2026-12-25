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
   (stale-window :initarg :stale-window :initform 0 :reader dns-cache-stale-window)
   (stale-ttl :initarg :stale-ttl :initform 30 :reader dns-cache-stale-ttl)
   (clock :initarg :clock :initform nil)
   (lock :initform (concurrency-protocol:make-lock :name "dns-cache"))
   (table :initform (make-hash-table :test 'equal))
   (ring :initform (%ring))
   (hits :initform 0)
   (misses :initform 0)
   (stale-hits :initform 0))
  (:documentation "Answers kept by key (name, type, class, DO, CD) for their TTL.
LRU bound; safe to share between resolvers and threads."))

(defmethod initialize-instance :after ((c dns-cache) &key)
  (with-slots (max-entries max-ttl max-negative-ttl stale-window stale-ttl clock) c
    (check-type max-entries (integer 1))
    (check-type max-ttl (integer 0))
    (check-type max-negative-ttl (integer 0))
    (check-type stale-window (integer 0))
    (check-type stale-ttl (integer 1))
    (check-type clock (or null function symbol))
    (unless clock (setf clock #'%monotonic-seconds))))

(defmethod print-object ((c dns-cache) stream)
  (print-unreadable-object (c stream :type t :identity t)
    (format stream "~d/~d" (dns-cache-size c) (dns-cache-max-entries c))))

(defun make-dns-cache (&key (max-entries 4096) (max-ttl 86400) (max-negative-ttl 10800)
                         (stale-window 0) (stale-ttl 30) clock)
  "A DNS-CACHE for at most MAX-ENTRIES answers. Positive lifetimes are capped
at MAX-TTL seconds, negative ones (NXDOMAIN, NODATA) at MAX-NEGATIVE-TTL.
STALE-WINDOW: seconds an expired entry may still be served after a failure
(RFC 8767); 0 turns serve-stale off. STALE-TTL: the TTL of every record in a
stale answer. CLOCK: a function of no arguments → seconds (a real); default
monotonic. Bad arguments signal TYPE-ERROR."
  (make-instance 'dns-cache :max-entries max-entries :max-ttl max-ttl
                            :max-negative-ttl max-negative-ttl
                            :stale-window stale-window :stale-ttl stale-ttl :clock clock))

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

(defun dns-cache-stale-hits (cache)
  "Stale answers CACHE served after a failure."
  (%with-cache-lock (cache) (slot-value cache 'stale-hits)))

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
                            (and edns (dns-edns-dnssec-ok edns))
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
  "Count one hit or miss for KEY. → (values entry age state): STATE :FRESH (a
hit), :STALE (a miss; kept for serve-stale), or NIL (a miss, no entry)."
  (let ((now (%now cache)))
    (%with-cache-lock (cache)
      (with-slots (table ring hits misses stale-window) cache
        (let* ((entry (gethash key table))
               (age (and entry (max 0 (- now (%entry-stored entry))))))
          (cond ((null entry) (incf misses) nil)
                ((< age (%entry-lifetime entry))
                 (incf hits)
                 (%unlink entry)
                 (%push-front ring entry)
                 (values entry age :fresh))
                ((< age (+ (%entry-lifetime entry) stale-window)) ; never with window 0
                 (incf misses)
                 (values entry age :stale))       ; kept, ring untouched
                (t (%remove cache entry)
                   (incf misses)
                   nil)))))))

(defun %remove (cache entry)
  "Under the lock: drop ENTRY from CACHE."
  (remhash (%entry-key entry) (slot-value cache 'table))
  (%unlink entry))

(defun %current-p (cache entry)
  "Under the lock: ENTRY is still CACHE's entry for its key."
  (eq entry (gethash (%entry-key entry) (slot-value cache 'table))))

(defun %bad-hit (cache entry)
  "ENTRY's stored answer did not decode: drop it and count the lookup as a miss."
  (%with-cache-lock (cache)
    (with-slots (hits misses) cache
      (when (%current-p cache entry) (%remove cache entry))
      (decf hits)
      (incf misses))))

(defun %drop (cache entry)
  "Remove ENTRY if it is still current."
  (%with-cache-lock (cache)
    (when (%current-p cache entry) (%remove cache entry))))

(defun %count-stale-hit (cache entry)
  "Count a stale answer served from ENTRY, if ENTRY is still current. → boolean"
  (%with-cache-lock (cache)
    (when (%current-p cache entry)
      (incf (slot-value cache 'stale-hits))
      t)))

(defun %reply-from (octets query ttl)
  "A reply to QUERY from stored OCTETS; each record's TTL is (funcall TTL record)."
  (let ((reply (decode-message octets)))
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
        (setf (record-ttl r) (funcall ttl r))))
    reply))

(defun %hit-reply (entry age query)
  "A fresh reply to QUERY from ENTRY, TTLs reduced by AGE."
  (let ((lifetime (%entry-lifetime entry))
        (elapsed (floor age)))
    (%reply-from (%entry-octets entry) query
                 (lambda (r) (max 0 (- (min (%ttl r) lifetime) elapsed))))))

(defun %stale-reply (cache entry query)
  "A stale reply to QUERY from ENTRY, every TTL the cache's STALE-TTL, or NIL
(the stored answer did not decode: ENTRY is dropped)."
  (handler-case (%reply-from (%entry-octets entry) query
                             (constantly (dns-cache-stale-ttl cache)))
    (dns-format-error () (%drop cache entry) nil)))

(deftype %stale-cause ()
  "Failures of the next method after which a stale answer is served."
  '(or dns-timeout dns-no-nameservers dns-transport-error))

(defun %servfail-cause (response query)
  "The DNS-SERVER-FAILURE for a SERVFAIL RESPONSE to QUERY, not signalled."
  (let ((q (first (dns-message-questions query))))
    (make-condition (%rcode-condition :servfail) :rcode :servfail
                                                 :name (dns-question-name q)
                                                 :rr-type (dns-question-type q)
                                                 :response response)))

(defun %warn-stale (entry age query cause)
  (let ((q (first (dns-message-questions query))))
    (warn 'dns-stale-answer :name (dns-question-name q) :rr-type (dns-question-type q)
                            :age (floor age) :cause cause))
  (dolist (w (%entry-warnings entry)) (warn w)))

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

(defgeneric resolver-response-lifetime (resolver query response lifetime)
  (:documentation "Seconds RESOLVER's cache may keep RESPONSE, the DNS-MESSAGE returned for
QUERY, or NIL. LIFETIME is the cache rule's (a positive integer). Called by the
cache once per response the rule would keep, before the store; never on a hit,
without a cache or for a stale answer. Lower only: the cache keeps
(min result LIFETIME). NIL or an integer <= 0: not stored, an entry already
there is left alone. Anything else: TYPE-ERROR, nothing stored. Do not modify
RESPONSE. The default returns LIFETIME."))

(defmethod resolver-response-lifetime ((r dns-resolver) query response lifetime)
  (declare (ignore query response))
  lifetime)

(defun %kept-lifetime (resolver cache query response)
  "Seconds to keep RESPONSE: the rule's lifetime, lowered by RESOLVER-RESPONSE-LIFETIME. NIL: no store."
  (let ((lifetime (%cache-lifetime cache response)))
    (when lifetime                      ; rule keeps it out: hook not called
      (let ((v (resolver-response-lifetime resolver query response lifetime)))
        (cond ((null v) nil)
              ((integerp v) (and (plusp v) (min v lifetime)))
              (t (error 'type-error :datum v :expected-type '(or null integer))))))))

(defun %cache-store (resolver cache key query response &optional warnings)
  ;; rule and hook first: no lock held, no entry touched yet
  (let* ((now (%now cache))
         (lifetime (%kept-lifetime resolver cache query response)))
    (when lifetime
      (let ((octets (%storable-octets response)))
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
        (multiple-value-bind (entry age state) (%cache-lookup cache key)
          (let ((hit (and (eq state :fresh)
                          (handler-case (%hit-reply entry age message)
                            (dns-format-error () (%bad-hit cache entry) nil)))))
            (if hit
                (progn (dolist (w (%entry-warnings entry)) (warn w))
                  hit)
                (let ((stale (and (eq state :stale) entry)))
                  (multiple-value-bind (reply cause)
                      (block asked
                        (flet ((serve (cause)   ; returns only when nothing can be served
                                 (let ((reply (%stale-reply cache stale message)))
                                   (when (and reply (%count-stale-hit cache stale))
                                     (return-from asked (values reply cause))))))
                          (let* ((seen '())
                                 (response (handler-bind ((dns-privacy-downgrade
                                                            (lambda (w) (push w seen)))
                                                          (%stale-cause
                                                            (lambda (c) (when stale (serve c)))))
                                             (call-next-method)))) ; no lock held here
                            (when (and stale (eq (dns-message-rcode response) :servfail))
                              (serve (%servfail-cause response message)))
                            (%cache-store r cache key message response (reverse seen))
                            response)))
                    (when cause                 ; after the unwind: no handler of ours
                      (%warn-stale stale age message cause))
                    reply))))))))
