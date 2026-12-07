(in-package #:dns-protocol/tests)

;;; tests/gold.sexp: messages dnspython built and printed (parity/dnspython-gold.py).

(deftest dnspython-gold-decode
  (let ((good (gold)))
    (ok (>= (length good) 20))
    (loop for (name hex text) in good
          do (let ((m (decode-message (hex-octets hex))))
               (ok (string= (message-text m) text) (format nil "~a: text matches dnspython" name))))))

(deftest dnspython-gold-encode
  ;; Decoding dnspython's octets and encoding them again gives the same octets:
  ;; same order, same name compression.
  (loop for (name hex) in (gold)
        do (ok (string= (octets-hex (encode-message (decode-message (hex-octets hex)))) hex)
               (format nil "~a: octets match dnspython" name))))
