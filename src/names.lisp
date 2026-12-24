(in-package #:dns-protocol)

;;;; Domain names. On the Lisp side a name is a string in presentation form
;;;; (RFC 1035 §5.1 escapes \X and \DDD) without the final dot; the root is "".
;;;; On the wire it is a list of labels, each an octet vector of 1..63.

(defconstant +max-label-length+ 63)
(defconstant +max-name-length+ 255
  "Longest name on the wire, length octets and the final zero included.")

(defun %syntax (name fmt &rest args)
  (error 'dns-syntax-error :name name :message (apply #'format nil fmt args)))

(defun %labels-wire-length (labels)
  (1+ (loop for l in labels sum (1+ (length l)))))

(defun name-labels (name)
  "NAME (a string; a final dot is optional) → list of labels (octet vectors).
Checks label and name length. Non-ASCII characters signal DNS-SYNTAX-ERROR:
convert internationalized names to A-labels (IDNA) first."
  (check-type name string)
  (when (or (string= name "") (string= name "."))
    (return-from name-labels '()))
  (let ((labels '())
        (label (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
        (i 0)
        (n (length name)))
    (flet ((finish ()
             (when (zerop (length label))
               (%syntax name "empty label in ~s" name))
             (when (> (length label) +max-label-length+)
               (%syntax name "label longer than 63 octets in ~s" name))
             (push (coerce label 'octets) labels)
             (setf label (make-array 0 :element-type '(unsigned-byte 8)
                                       :adjustable t :fill-pointer 0))))
      (loop while (< i n)
            do (let ((c (char name i)))
                 (cond ((char= c #\.)
                        (finish)
                        (incf i)
                        (when (= i n) (return)))
                       ((char= c #\\)
                        (when (= (1+ i) n)
                          (%syntax name "trailing backslash in ~s" name))
                        (let ((d (char name (1+ i))))
                          (if (digit-char-p d)
                              (let ((code (and (<= (+ i 4) n)
                                               (every #'digit-char-p (subseq name (1+ i) (+ i 4)))
                                               (parse-integer name :start (1+ i) :end (+ i 4)))))
                                (unless (and code (<= code 255))
                                  (%syntax name "bad \\DDD escape in ~s" name))
                                (vector-push-extend code label)
                                (incf i 4))
                              (progn
                                (when (> (char-code d) 127)
                                  (%syntax name "non-ASCII character in ~s (use IDNA A-labels)" name))
                                (vector-push-extend (char-code d) label)
                                (incf i 2)))))
                       ((> (char-code c) 127)
                        (%syntax name "non-ASCII character in ~s (use IDNA A-labels)" name))
                       (t (vector-push-extend (char-code c) label)
                          (incf i))))
            finally (finish)))
    (let ((labels (nreverse labels)))
      (when (> (%labels-wire-length labels) +max-name-length+)
        (%syntax name "name longer than 255 octets: ~s" name))
      labels)))

(defun %escape-label (label stream)
  (loop for b across label
        do (cond ((find b #.(map 'vector #'char-code "\"().;\\@$"))
                  (write-char #\\ stream) (write-char (code-char b) stream))
                 ((< #x20 b #x7f) (write-char (code-char b) stream))
                 (t (format stream "\\~3,'0d" b)))))

(defun labels-name (labels)
  "List of labels → name string (escaped, no final dot)."
  (with-output-to-string (s)
    (loop for (l . more) on labels
          do (%escape-label l s)
             (when more (write-char #\. s)))))

(defun name-text (name)
  "NAME in absolute presentation form, with the final dot (root: \".\")."
  (let ((n (labels-name (name-labels name))))
    (if (string= n "") "." (concatenate 'string n "."))))

(defun normalize-name (name)
  "NAME checked and in canonical form: escapes as printed, no final dot."
  (labels-name (name-labels name)))

(defun %label-equal (a b)
  (and (= (length a) (length b))
       (every (lambda (x y) (= (%down x) (%down y))) a b)))

(defun %down (b)
  (if (<= 65 b 90) (+ b 32) b))

(defun %labels-equal (la lb)
  (and (= (length la) (length lb))
       (every #'%label-equal la lb)))

(defun name-equal (a b)
  "True when names A and B are the same name (ASCII case ignored)."
  (%labels-equal (name-labels a) (name-labels b)))

(defun reverse-name (address)
  "ADDRESS (an IP-PROTOCOL address or its text) → its PTR name:
\"4.3.2.1.in-addr.arpa\" or the IPv6 nibble form under ip6.arpa."
  (let* ((ip (if (stringp address)
                 (handler-case (ip-protocol:parse-ip address)
                   (ip-protocol:ip-error (e)
                     (error 'dns-syntax-error :cause e
                                              :message (format nil "not an IP address: ~s" address))))
                 address))
         (v (ip-protocol:ip-integer ip)))
    (if (ip-protocol:ipv4-address-p ip)
        (format nil "~d.~d.~d.~d.in-addr.arpa"
                (ldb (byte 8 0) v) (ldb (byte 8 8) v) (ldb (byte 8 16) v) (ldb (byte 8 24) v))
        (format nil "~{~(~x~).~}ip6.arpa"
                (loop for i from 0 below 32 collect (ldb (byte 4 (* 4 i)) v))))))
