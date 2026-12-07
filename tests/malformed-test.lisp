(in-package #:dns-protocol/tests)

;;; Every malformed message in tests/gold.sexp is refused, as dnspython refuses it.

(deftest malformed-gold
  (multiple-value-bind (good bad) (gold)
    (declare (ignore good))
    (ok (>= (length bad) 15))
    (loop for (name hex dnspython) in bad
          do (ok (string/= dnspython "accepted") (format nil "~a: dnspython refuses it" name))
             (ok (signals (decode-message (hex-octets hex)) 'dns-format-error)
                 (format nil "~a: DNS-FORMAT-ERROR" name)))))

(deftest format-error-offset
  (handler-case (progn (decode-message (hex-octets "000181800001000000000000c00c00010001")) (ok nil))
    (dns-format-error (e)
      (ok (eql 12 (dns-format-error-offset e))))))

(deftest size-limit
  (ok (signals (decode-message (make-array 600 :element-type '(unsigned-byte 8) :initial-element 0)
                               :max-size 512)
               'dns-format-error)))

(defun random-octets (state n)
  (let ((v (make-array n :element-type '(unsigned-byte 8))))
    (dotimes (i n v) (setf (aref v i) (random 256 state)))))

(deftest fuzz-never-escapes
  ;; Random octets and random corruptions of gold messages: decoding either
  ;; works or signals DNS-FORMAT-ERROR, nothing else.
  (let ((state #+sbcl (sb-ext:seed-random-state 588) #-sbcl (make-random-state t))
        (good (mapcar (lambda (g) (hex-octets (second g))) (gold)))
        (other 0))
    (dotimes (i 3000)
      (let ((input (if (evenp i)
                       (random-octets state (random 80 state))
                       (let ((m (copy-seq (nth (random (length good) state) good))))
                         (dotimes (k (1+ (random 4 state)) m)
                           (setf (aref m (random (length m) state)) (random 256 state)))))))
        (handler-case (decode-message input)
          (dns-format-error () nil)
          (error () (incf other)))))
    (ok (zerop other) "only DNS-FORMAT-ERROR escapes")))
